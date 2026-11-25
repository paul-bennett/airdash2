{-# LANGUAGE GADTs #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}

module Airdash.Mux
  ( -- * Pure Streaming Reducers
    stepResponsePolicy
  , mergeReplyAttrs

    -- * Concurrent Multiplexing Runtime & Policy Interpreters
  , MuxRuntime (..)
  , newMuxRuntime
  , executeMux
  , runPolicyIO
  , runPolicyIOWith
  , realizeDecision
  ) where

import Control.Concurrent.Async (Async, async, cancel, waitCatch)
import Control.Concurrent.STM
import Control.Exception (SomeException, catch)
import Control.Monad (when)
import Data.ByteString (ByteString)
import Data.List (find, nub)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Time (getCurrentTime)
import Data.Word (Word8)
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict.Compile (lookupByName)
import Network.ProtoDict.Types (AttrDef (..), AttrOid (..), Dictionary)
import Network.Radius'.Attribute (getAttrByName, setAttrByName)
import Network.Radius'.Crypto
import Network.Radius'.NAI (formatNai, parseNai, stripDecoration)
import Network.Radius'.Types
import Airdash.Auth.Backend (AuthBackendDriver (..), BackendRegistry, lookupBackend)
import Airdash.Mux.ChallengePin (ChallengePinCache, insertChallengePinCache, lookupChallengePinCache)
import Airdash.Policy
import Airdash.StatusServer (HealthTracker, getTargetHealth)
import Airdash.Telemetry
import Airdash.Telemetry.Types (SpanContext, SpanKind (..))
import Airdash.Transport (UpstreamPoolManager, sendToUpstreamWithRetransmit)
import Airdash.Types

-- | Pure streaming reducer for 'ResponsePolicy'.
-- Evaluates incremental upstream arrivals and returns @Just winningPacket@ as
-- soon as the policy condition is satisfied.
stepResponsePolicy :: ResponsePolicy -> FanOutState -> Maybe Packet
stepResponsePolicy policy st =
  case policy of
    CustomPolicy fn -> fn st
    PrimaryOnly primaryTid ->
      case lookup primaryTid (fosResponses st) of
        Just p -> Just p
        Nothing
          | fosCompleted st ->
              case fosResponses st of
                ((_, p) : _) -> Just p
                [] -> Nothing
          | otherwise -> Nothing
    FirstResponse ->
      case fosResponses st of
        ((_, p) : _) -> Just p
        [] -> Nothing
    FirstAccept ->
      case find (\(_, p) -> isPositiveResponse (pktCode p)) (fosResponses st) of
        Just (_, p) -> Just p
        Nothing
          | fosCompleted st ->
              case fosResponses st of
                ((_, p) : _) -> Just p
                [] -> Nothing
          | otherwise -> Nothing
    AllAck ->
      let total = length (fosTargets st)
       in if total > 0 && length (fosResponses st) >= total && all (\(_, p) -> isPositiveResponse (pktCode p)) (fosResponses st)
            then pickPrimaryOrFirst MergeFromPrimary st
            else
              if fosCompleted st && not (null (fosResponses st))
                then
                  case find (\(_, p) -> not (isPositiveResponse (pktCode p))) (fosResponses st) of
                    Just (_, neg) -> Just neg
                    Nothing -> Nothing
                else Nothing
    Quorum k mergePol ->
      let needed = max 1 k
          positives = filter (\(_, p) -> isPositiveResponse (pktCode p)) (fosResponses st)
       in if length positives >= needed
            then pickPrimaryOrFirst mergePol st {fosResponses = positives}
            else
              if fosCompleted st
                then pickPrimaryOrFirst mergePol st
                else Nothing
    AllAccept mergePol ->
      -- Short-circuit immediately on any non-positive (e.g. Access-Reject) response!
      case find (\(_, p) -> not (isPositiveResponse (pktCode p))) (fosResponses st) of
        Just (_, neg) -> Just neg
        Nothing ->
          let total = length (fosTargets st)
           in if total > 0 && length (fosResponses st) >= total
                then pickPrimaryOrFirst mergePol st
                else
                  if fosCompleted st
                    then pickPrimaryOrFirst mergePol st
                    else Nothing

pickPrimaryOrFirst :: AttrMergePolicy -> FanOutState -> Maybe Packet
pickPrimaryOrFirst mergePol st =
  case fosTargets st of
    (primaryTid : _)
      | Just p <- lookup primaryTid (fosResponses st) ->
          Just (mergeReplyAttrs mergePol (fosTargets st) (fosResponses st) p)
    _ ->
      case fosResponses st of
        ((_, p) : _) -> Just (mergeReplyAttrs mergePol (fosTargets st) (fosResponses st) p)
        [] -> Nothing

-- | Pure attribute merging across multiple upstream responses.
mergeReplyAttrs :: AttrMergePolicy -> [TargetId] -> [(TargetId, Packet)] -> Packet -> Packet
mergeReplyAttrs MergeFromPrimary _ _ winner = winner
mergeReplyAttrs MergePreferOrder targetOrder resps winner =
  let orderedPkts = [p | tid <- targetOrder, Just p <- [lookup tid resps]]
      allAvps = nub (pktAvps winner <> concatMap pktAvps orderedPkts)
   in winner {pktAvps = allAvps}
mergeReplyAttrs MergeConcatAll targetOrder resps winner =
  let orderedPkts = [p | tid <- targetOrder, Just p <- [lookup tid resps]]
      extra = concat [pktAvps p | p <- orderedPkts, p /= winner]
   in winner {pktAvps = pktAvps winner <> extra}
mergeReplyAttrs (MergeCustom fn) targetOrder resps winner =
  let orderedPkts = [p | tid <- targetOrder, Just p <- [lookup tid resps]]
   in winner {pktAvps = fn orderedPkts}

-- Runtime Multiplexing Engine & Policy Interpreter

data MuxRuntime = MuxRuntime
  { mrPoolMgr :: !UpstreamPoolManager
  , mrHealth :: !HealthTracker
  , mrChallengePin :: !ChallengePinCache
  , mrTelemetry :: !TelemetryHandle
  , mrActiveDrainers :: !(TVar Int)
  }

newMuxRuntime ::
  UpstreamPoolManager ->
  HealthTracker ->
  ChallengePinCache ->
  TelemetryHandle ->
  IO MuxRuntime
newMuxRuntime poolMgr health pinCache tel = do
  drainers <- newTVarIO 0
  pure
    MuxRuntime
      { mrPoolMgr = poolMgr
      , mrHealth = health
      , mrChallengePin = pinCache
      , mrTelemetry = tel
      , mrActiveDrainers = drainers
      }

-- | Interpret a standard 'Policy' action (@RadiusM NoExt a@) against live Airdash2 services.
runPolicyIO ::
  Dictionary ->
  Map TargetId UpstreamDef ->
  MuxRuntime ->
  BackendRegistry ->
  RequestContext ->
  SpanContext ->
  TVar [(Text, Text)] ->
  RadiusM NoExt a ->
  IO a
runPolicyIO = runPolicyIOWith absurdExt

-- | Interpret an extensible 'RadiusM ext a' action against live Airdash2 services,
-- wrapping every backend lookup in an OpenTelemetry 'SpanKindClient' span.
runPolicyIOWith ::
  (forall x. ext x -> IO x) ->
  Dictionary ->
  Map TargetId UpstreamDef ->
  MuxRuntime ->
  BackendRegistry ->
  RequestContext ->
  SpanContext ->
  TVar [(Text, Text)] ->
  RadiusM ext a ->
  IO a
runPolicyIOWith runExt dict upMap mr backendReg ctx spanCtx attrsVar = go
  where
    go (Pure a) = pure a
    go (Bind instr k) =
      case instr of
        GetDictionary -> go (k dict)
        GetRequestContext -> go (k ctx)
        GetTimestamp -> getCurrentTime >>= go . k
        LookupChallengePin st -> lookupChallengePinCache (mrChallengePin mr) st >>= go . k
        SaveChallengePin st tid -> insertChallengePinCache (mrChallengePin mr) st tid >> go (k ())
        LogEvent lvl msg attrs -> emitLog (mrTelemetry mr) (Just spanCtx) lvl msg attrs >> go (k ())
        IncCounter name delta attrs -> recordCounter (mrTelemetry mr) name (fromIntegral delta) attrs >> go (k ())
        AddSpanAttr attrK attrV -> atomically (modifyTVar' attrsVar ((attrK, attrV) :)) >> go (k ())
        MultiplexTargets plan -> executeMux mr dict upMap ctx (Just spanCtx) plan >>= go . k
        LookupUser bid uname -> do
          res <- runBackendOp bid "lookup_user" (\drv -> abdLookupUser drv uname)
          go (k res)
        VerifyExternal bid chk -> do
          res <- runBackendOp bid "verify_external" (\drv -> abdVerifyExternal drv chk)
          go (k res)
        QueryAttrs bid key params -> do
          res <- runBackendOp bid "query_attrs" (\drv -> abdQueryAttrs drv key params)
          go (k res)
        LiftExt extAction ->
          runExt extAction >>= go . k

    runBackendOp :: BackendId -> Text -> (AuthBackendDriver -> IO (Either Text r)) -> IO (Either Text r)
    runBackendOp bid opName call =
      withSpan
        (mrTelemetry mr)
        (Just spanCtx)
        ("radius.backend." <> unBackendId bid <> "." <> opName)
        SpanKindClient
        [("airdash.backend", unBackendId bid), ("airdash.backend.op", opName)]
        $ \_ _ -> do
          mDrv <- lookupBackend backendReg bid
          case mDrv of
            Nothing -> do
              recordCounter (mrTelemetry mr) "airdash.backend.errors" 1 [("backend", unBackendId bid), ("reason", "not_found")]
              pure (Left ("Auth backend not registered: " <> unBackendId bid))
            Just drv -> do
              t0 <- getMonotonicTimeNSec
              res <- call drv
              t1 <- getMonotonicTimeNSec
              let latMs = fromIntegral (t1 - t0) / 1_000_000.0
              recordHistogram (mrTelemetry mr) "airdash.backend.latency_ms" latMs [("backend", unBackendId bid), ("op", opName)]
              case res of
                Left _ -> recordCounter (mrTelemetry mr) "airdash.backend.errors" 1 [("backend", unBackendId bid), ("op", opName)]
                Right _ -> pure ()
              pure res

-- | Turn a 'PacketDecision' into an optional finalized response 'Packet' for the NAS.
realizeDecision ::
  Dictionary ->
  Map TargetId UpstreamDef ->
  MuxRuntime ->
  RequestContext ->
  SpanContext ->
  Packet ->
  PacketDecision ->
  IO (Maybe Packet)
realizeDecision dict upMap mr ctx spanCtx req decision =
  let secret = cdSecret (rcClient ctx)
      reqAuth = pktAuthenticator req
      needMa = hasMessageAuthenticator dict req
   in case decision of
        DecisionDrop reason -> do
          emitLog (mrTelemetry mr) (Just spanCtx) LogDebug ("Dropped packet: " <> reason) []
          recordCounter (mrTelemetry mr) "airdash.decisions.drop" 1 []
          pure Nothing
        DecisionAccept avps -> do
          let code =
                case pktCode req of
                  AccountingRequest -> AccountingResponse
                  DisconnectRequest -> DisconnectAck
                  CoARequest -> CoAAck
                  _ -> AccessAccept
          pure (Just (finalizeResponse dict secret reqAuth needMa (Packet code (pktId req) reqAuth avps)))
        DecisionReject avps -> do
          let code =
                case pktCode req of
                  DisconnectRequest -> DisconnectNak
                  CoARequest -> CoANak
                  _ -> AccessReject
          pure (Just (finalizeResponse dict secret reqAuth needMa (Packet code (pktId req) reqAuth avps)))
        DecisionRespond customPkt ->
          pure (Just (finalizeResponse dict secret reqAuth needMa customPkt))
        DecisionMux plan -> do
          eResp <- executeMux mr dict upMap ctx (Just spanCtx) plan
          case eResp of
            Left err -> do
              emitLog (mrTelemetry mr) (Just spanCtx) LogWarn ("Multiplexing failed: " <> err) []
              recordCounter (mrTelemetry mr) "airdash.mux.errors" 1 []
              pure Nothing
            Right resp -> pure (Just resp)

-- | Concurrently fan out a request across multiple next-hop servers (UDP, TCP, RadSec),
-- streaming arrivals into 'stepResponsePolicy' and handling 'PostDecisionMode'.
executeMux ::
  MuxRuntime ->
  Dictionary ->
  Map TargetId UpstreamDef ->
  RequestContext ->
  Maybe SpanContext ->
  MuxPlan ->
  IO (Either Text Packet)
executeMux mr dict upMap ctx mSpanCtx plan = do
  pinnedTargets <- resolvePinnedTargets mr dict plan
  healthyTargets <- filterHealthyTargets (mrHealth mr) pinnedTargets
  let activeTargets = if null healthyTargets then pinnedTargets else healthyTargets
      outReq =
        if mpStripDecoration plan
          then stripNaiDecoration dict (mpRequestPacket plan)
          else mpRequestPacket plan
  case activeTargets of
    [] -> pure (Left "No upstream targets available")
    _ -> do
      outcomeQ <- newTQueueIO
      workers <-
        traverse
          ( \tid -> do
              a <- async $ do
                out <- sendOneTarget mr dict upMap ctx mSpanCtx (mpAddProxyState plan) tid outReq
                atomically (writeTQueue outcomeQ out)
              pure (tid, a)
          )
          activeTargets
      let total = length activeTargets
      res <- streamDecisions outcomeQ activeTargets total [] []
      handlePostDecision mr (mpPostDecision plan) workers
      pure res
  where
    streamDecisions outcomeQ targets total resps errs = do
      let completed = length resps + length errs >= total
          st =
            FanOutState
              { fosTargets = targets
              , fosResponses = reverse resps
              , fosErrors = reverse errs
              , fosCompleted = completed
              }
      case stepResponsePolicy (mpResponsePolicy plan) st of
        Just winningPkt ->
          let clientSec = cdSecret (rcClient ctx)
              clientReqAuth = pktAuthenticator (mpRequestPacket plan)
              maCode =
                case lookupByName "Message-Authenticator" dict of
                  Just AttrDef {adOid = StandardAttr w} -> w
                  _ -> 80
              needMa = hasMessageAuthenticator dict winningPkt || hasMessageAuthenticator dict (mpRequestPacket plan)
              cleanedAvps = filter (\a -> avpType a /= maCode) (pktAvps winningPkt)
              finalPkt =
                finalizeResponse
                  dict
                  clientSec
                  clientReqAuth
                  needMa
                  winningPkt {pktId = pktId (mpRequestPacket plan), pktAvps = cleanedAvps}
           in pure (Right finalPkt)
        Nothing
          | completed ->
              let summary =
                    if null errs
                      then "No upstream targets produced a matching response"
                      else T.intercalate "; " [unTargetId t <> ": " <> e | (t, e) <- reverse errs]
               in pure (Left summary)
          | otherwise -> do
              arrival <- atomically (readTQueue outcomeQ)
              case arrival of
                OutcomeOk tid pkt _ ->
                  streamDecisions outcomeQ targets total ((tid, pkt) : resps) errs
                OutcomeErr tid err ->
                  streamDecisions outcomeQ targets total resps ((tid, err) : errs)

handlePostDecision :: MuxRuntime -> PostDecisionMode -> [(TargetId, Async ())] -> IO ()
handlePostDecision _ CancelRemaining workers =
  mapM_ (\(_, a) -> cancel a) workers
handlePostDecision mr (DrainInBackground maxDrainers) workers = do
  admitted <- atomically $ do
    cur <- readTVar (mrActiveDrainers mr)
    if cur < max 1 maxDrainers
      then do
        writeTVar (mrActiveDrainers mr) (cur + 1)
        pure True
      else pure False
  if admitted
    then do
      recordUpDownCounter (mrTelemetry mr) "airdash.mux.background_drainers" 1 []
      _ <- async $ do
        mapM_ (\(_, a) -> voidWait a) workers
        atomically $ modifyTVar' (mrActiveDrainers mr) (\c -> max 0 (c - 1))
        recordUpDownCounter (mrTelemetry mr) "airdash.mux.background_drainers" (-1) []
      pure ()
    else do
      recordCounter (mrTelemetry mr) "airdash.mux.drain_saturated" 1 []
      mapM_ (\(_, a) -> cancel a) workers
  where
    voidWait a = do
      _ <- waitCatch a
      pure ()

proxyStateTagPrefix :: ByteString
proxyStateTagPrefix = "AD2:"

sendOneTarget ::
  MuxRuntime ->
  Dictionary ->
  Map TargetId UpstreamDef ->
  RequestContext ->
  Maybe SpanContext ->
  Bool ->
  TargetId ->
  Packet ->
  IO UpstreamOutcome
sendOneTarget mr dict upMap ctx mParentCtx addProxyState tid reqPkt =
  case Map.lookup tid upMap of
    Nothing -> pure (OutcomeErr tid ("Upstream not configured: " <> unTargetId tid))
    Just ud ->
      withSpan
        (mrTelemetry mr)
        mParentCtx
        ("radius.upstream." <> unTargetId tid)
        SpanKindClient
        [ ("radius.target", unTargetId tid)
        , ("radius.transport", T.pack (show (udTransport ud)))
        ]
        $ \_spanCtx attrsVar -> do
          t0 <- getMonotonicTimeNSec
          let upSec = upstreamSecret ud
              clientSec = cdSecret (rcClient ctx)
              clientReqAuth = pktAuthenticator reqPkt
              retxPolicy = effectiveRetransmitPolicy ud
          res <- dispatchWithPolicy attrsVar retxPolicy ud upSec clientSec clientReqAuth reqPkt
          t1 <- getMonotonicTimeNSec
          let durMs = fromIntegral (t1 - t0) / 1_000_000.0
          case res of
            Left err -> do
              recordCounter (mrTelemetry mr) "airdash.upstream.errors" 1 [("target", unTargetId tid)]
              pure (OutcomeErr tid err)
            Right (clientResp, retxCount) -> do
              when (retxCount > 0) $
                atomically (modifyTVar' attrsVar (("radius.retransmits", T.pack (show retxCount)) :))
              recordHistogram (mrTelemetry mr) "airdash.upstream.latency_ms" durMs [("target", unTargetId tid)]
              when (pktCode clientResp == AccessChallenge) $
                case getAttrByName dict "State" clientResp of
                  Right (Just (ValOctets stBytes)) ->
                    insertChallengePinCache (mrChallengePin mr) stBytes tid
                  _ -> pure ()
              pure (OutcomeOk tid clientResp durMs)
  where
    proxyStateCode =
      case lookupByName "Proxy-State" dict of
        Just AttrDef {adOid = StandardAttr w} -> w
        _ -> 33

    dispatchWithPolicy _attrsVar retxPolicy _ud upSec clientSec clientReqAuth pkt = do
      upReqAuth <- generateRequestAuthenticator
      sentAuthVar <- newTVarIO upReqAuth
      let proxyTag = proxyStateTagPrefix <> unAuthenticator clientReqAuth
          pktWithProxy =
            if addProxyState
              then pkt {pktAvps = pktAvps pkt <> [RawAvp proxyStateCode proxyTag]}
              else pkt
          onAttempt attempt _waitMs =
            when (attempt > 1) $
              recordCounter (mrTelemetry mr) "airdash.upstream.retransmits" 1 [("target", unTargetId tid)]
      eResp <- sendToUpstreamWithRetransmit (mrPoolMgr mr) tid retxPolicy onAttempt $ \pid -> do
        eRekeyed <- rekeyRequest dict clientSec clientReqAuth upSec upReqAuth (pktWithProxy {pktId = pid})
        case eRekeyed of
          Left err -> ioError (userError ("Re-key request failed: " <> show err))
          Right rekeyed -> do
            atomically (writeTVar sentAuthVar (pktAuthenticator rekeyed))
            pure rekeyed
      case eResp of
        Left err -> pure (Left err)
        Right (upResp, retxCount) -> do
          actualUpAuth <- readTVarIO sentAuthVar
          let authOk = verifyResponseAuth upSec actualUpAuth upResp
              maOk =
                case validateEapSecurity dict upSec actualUpAuth upResp of
                  Right () -> True
                  Left _ -> False
          if not (authOk && maOk)
            then pure (Left "Invalid upstream response authenticator or Message-Authenticator")
            else do
              let strippedResp =
                    if addProxyState
                      then upResp {pktAvps = stripOurProxyState proxyStateCode proxyTag (pktAvps upResp)}
                      else upResp
                  respWithClientId = strippedResp {pktId = pktId reqPkt}
              eCliResp <- rekeyResponse dict upSec actualUpAuth clientSec clientReqAuth respWithClientId
              case eCliResp of
                Left err -> pure (Left ("Re-key response failed: " <> T.pack (show err)))
                Right cliResp -> pure (Right (cliResp, retxCount))

-- | Strip only our own appended Proxy-State tag, preserving any downstream NAS Proxy-State attributes.
stripOurProxyState :: Word8 -> ByteString -> [RawAvp] -> [RawAvp]
stripOurProxyState psCode ourTag avps =
  reverse (dropFirst (reverse avps))
  where
    dropFirst [] = []
    dropFirst (a@(RawAvp t v) : rest)
      | t == psCode && v == ourTag = rest
      | otherwise = a : dropFirst rest

resolvePinnedTargets :: MuxRuntime -> Dictionary -> MuxPlan -> IO [TargetId]
resolvePinnedTargets mr dict plan
  | not (mpUseStatePinning plan) = pure (mpTargets plan)
  | otherwise =
      case getAttrByName dict "State" (mpRequestPacket plan) of
        Right (Just (ValOctets stBytes)) -> do
          mPin <- lookupChallengePinCache (mrChallengePin mr) stBytes
          case mPin of
            Just pinnedTid | pinnedTid `elem` mpTargets plan -> pure [pinnedTid]
            _ -> pure (mpTargets plan)
        _ -> pure (mpTargets plan)

filterHealthyTargets :: HealthTracker -> [TargetId] -> IO [TargetId]
filterHealthyTargets ht = go
  where
    go [] = pure []
    go (t : ts) = do
      h <- getTargetHealth ht t `catch` (\(_ :: SomeException) -> pure TargetHealthy)
      rest <- go ts
      pure (if h /= TargetDead then t : rest else rest)

stripNaiDecoration :: Dictionary -> Packet -> Packet
stripNaiDecoration dict pkt =
  case getAttrByName dict "User-Name" pkt of
    Right (Just (ValText rawUser)) ->
      case parseNai rawUser of
        Right nai ->
          either (const pkt) id (setAttrByName dict "User-Name" (ValText (formatNai (stripDecoration nai))) pkt)
        Left _ -> pkt
    _ -> pkt
