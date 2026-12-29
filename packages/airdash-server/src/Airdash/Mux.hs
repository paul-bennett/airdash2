{-# LANGUAGE GADTs #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}

-- |
-- Module      : Airdash.Mux
-- Description : Concurrent RADIUS multiplexing runtime, streaming reducers, and policy interpreter
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Implements pure streaming 'ResponsePolicy' reduction, attribute merging,
-- multi-target fan-out execution with RFC 5080 / RFC 5997 health awareness and
-- @State@ challenge pinning, and the IO interpreter for 'RadiusM' policies.
module Airdash.Mux
  ( -- * Pure Streaming Reducers
    stepResponsePolicy
  , mergeReplyAttrs

    -- * Concurrent Multiplexing Runtime & Policy Interpreters
  , MuxRuntime (..)
  , newMuxRuntime
  , setMuxSecurity
  , setMuxClients
  , setMuxSpoolAccounting
  , setMuxAttrFilters
  , setMuxDiscoverForward
  , setMuxEapHandler
  , executeMux
  , runPolicyIO
  , runPolicyIOWith
  , realiseDecision
  , realizeDecision
  , echoInboundProxyState
  , stripOurProxyState
  ) where

import Control.Concurrent.Async (Async, async, asyncWithUnmask, uninterruptibleCancel, waitCatch)
import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, bracket_, catch, finally, fromException, mask, mask_, onException, throwIO)
import Control.Monad (when)
import Crypto.Random (getRandomBytes)
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Char8 qualified as BS8
import Data.List (find, isSuffixOf)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Time (getCurrentTime)
import Data.Word (Word32, Word8)
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict.Compile (lookupByName)
import Network.ProtoDict.Types (AttrDef (..), AttrOid (..), Dictionary)
import Network.Radius'.Attribute (getAttrByName, setAttrByName)
import Network.Radius'.Crypto
import Network.Radius'.NAI (formatNai, parseNai, stripDecoration)
import Network.Radius'.Types
import Network.Radius'.Wire
  ( encodePacketWithMaxLen
  , encodeRadius11PacketWithMaxLen
  , maxAvpValueLength
  , maxPacketLength
  , maxStreamPacketLength
  )
import Text.Printf (printf)
import Airdash.Auth.Backend (AuthBackendDriver (..), BackendRegistry, withBackend)
import Airdash.EAP.Types (EapConfig)
import Airdash.Mux.ChallengePin (ChallengePinCache, insertChallengePinForClient, lookupChallengePinForClient)
import Airdash.Policy
import Airdash.Retransmit (RetransmitPolicy (..), applyAcctDelayTime)
import Airdash.StatusServer (HealthTracker, getTargetHealth, isTargetDrained, recordTargetOutcome)
import Airdash.Telemetry
import Airdash.Telemetry.Prometheus (packetCodeMetricLabel)
import Airdash.Telemetry.Types (SpanContext, SpanKind (..))
import Airdash.Transport (UpstreamPoolManager, sendToUpstreamWithRetransmitVersioned)
import Airdash.Transport.ReverseCoa
  ( ReverseCoaRegistry
  , lookupSessionClient
  , newReverseCoaRegistry
  , sendReverseCoaPacket
  )
import Airdash.AttrFilter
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
          negatives = filter (\(_, p) -> not (isPositiveResponse (pktCode p))) (fosResponses st)
       in if length positives >= needed
            then pickPrimaryOrFirst mergePol st {fosResponses = positives}
            else
              if fosCompleted st
                then pickPrimaryOrFirst MergeFromPrimary st {fosResponses = negatives}
                else Nothing
    AllAccept mergePol ->
      -- Short-circuit immediately on any non-positive (e.g. Access-Reject) response!
      case find (\(_, p) -> not (isPositiveResponse (pktCode p))) (fosResponses st) of
        Just (_, neg) -> Just neg
        Nothing ->
          let total = length (fosTargets st)
           in if total > 0 && length (fosResponses st) >= total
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

-- | Hop-by-hop attributes that must never be duplicated from secondary merged packets
-- (@Proxy-State@ = 33, @Message-Authenticator@ = 80).
isHopByHopAvp :: RawAvp -> Bool
isHopByHopAvp (RawAvp t _) = t == 33 || t == 80

-- | Compute an OID-level identity key for an AVP so 'MergePreferOrder' deduplicates
-- by attribute identity (Standard, VSA vendor+sub-type, Extended, Long-Extended)
-- rather than exact @(type, value)@ equality.
avpIdentityKey :: RawAvp -> (Word8, Maybe (Word32, Word8), Maybe Word8)
avpIdentityKey (RawAvp t v)
  | t == 26 && BS.length v >= 5 =
      let vid =
            (fromIntegral (BS.index v 0) `shiftL` 24)
              .|. (fromIntegral (BS.index v 1) `shiftL` 16)
              .|. (fromIntegral (BS.index v 2) `shiftL` 8)
              .|. fromIntegral (BS.index v 3)
          subType = BS.index v 4
       in (26, Just (vid, subType), Nothing)
  | t >= 241 && t <= 246 && BS.length v >= 1 =
      (t, Nothing, Just (BS.index v 0))
  | otherwise =
      (t, Nothing, Nothing)

dropFirstEq :: Eq a => a -> [a] -> [a]
dropFirstEq _ [] = []
dropFirstEq target (x : xs)
  | x == target = xs
  | otherwise = x : dropFirstEq target xs

-- | Pure attribute merging across multiple upstream responses.
-- Excludes hop-by-hop @Proxy-State@ (33) and @Message-Authenticator@ (80) from
-- secondary packets, and deduplicates by attribute OID identity under 'MergePreferOrder'.
mergeReplyAttrs :: AttrMergePolicy -> [TargetId] -> [(TargetId, Packet)] -> Packet -> Packet
mergeReplyAttrs MergeFromPrimary _ _ winner = winner
mergeReplyAttrs MergePreferOrder targetOrder resps winner =
  let orderedPkts = [p | tid <- targetOrder, Just p <- [lookup tid resps]]
      secondaries = dropFirstEq winner orderedPkts
      initSeen = Set.fromList (map avpIdentityKey (pktAvps winner))
      merged = pktAvps winner <> go initSeen secondaries
   in winner {pktAvps = merged}
  where
    go _ [] = []
    go seen (p : rest) =
      let keep = [a | a <- pktAvps p, not (isHopByHopAvp a), not (Set.member (avpIdentityKey a) seen)]
          seen' = foldl' (\s a -> Set.insert (avpIdentityKey a) s) seen keep
       in keep <> go seen' rest
mergeReplyAttrs MergeConcatAll targetOrder resps winner =
  let orderedPkts = [p | tid <- targetOrder, Just p <- [lookup tid resps]]
      secondaries = dropFirstEq winner orderedPkts
      extra = concatMap (filter (not . isHopByHopAvp) . pktAvps) secondaries
   in winner {pktAvps = pktAvps winner <> extra}
mergeReplyAttrs (MergeCustom fn) targetOrder resps winner =
  let orderedPkts = [p | tid <- targetOrder, Just p <- [lookup tid resps]]
   in winner {pktAvps = fn orderedPkts}

-- Runtime Multiplexing Engine & Policy Interpreter

-- | Live runtime handles shared by the multiplexing engine and policy interpreter.
data MuxRuntime = MuxRuntime
  { mrPoolMgr :: !UpstreamPoolManager
  , mrHealth :: !HealthTracker
  , mrChallengePin :: !ChallengePinCache
  , mrTelemetry :: !TelemetryHandle
  , mrActiveDrainers :: !(TVar Int)
  , mrInstanceTag :: !ByteString
  -- ^ Unique per-server-instance @Proxy-State@ prefix (@"AD2:<hex>:"@) for loop detection & stripping.
  , mrSecurity :: !(TVar SecurityConfig)
  , mrReverseCoa :: !ReverseCoaRegistry
  , mrClients :: !(TVar (Map ClientId ClientDef))
  , mrSpoolAccounting :: !(TVar (TargetId -> Packet -> IO (Either Text ())))
  -- ^ Callback persisting an @Accounting-Request@ into the optional durable WAL.
  , mrAttrFilters :: !(TVar (Map Text AttrFilterProfile))
  -- ^ Active named 't:AttrFilterProfile' map for upstream request\/reply attribute filtering (#144).
  , mrDiscoverForward :: !(TVar (Dictionary -> Text -> [Text] -> RequestContext -> Packet -> IO (Either Text Packet)))
  -- ^ Callback executing RFC 7585 dynamic peer discovery and RadSec forwarding.
  , mrEapHandler :: !(TVar (Dictionary -> EapConfig -> RequestContext -> Packet -> IO PacketDecision))
  -- ^ Callback executing local RFC 3748 \/ RFC 3579 EAP termination (#9).
  }

-- | Construct a 't:MuxRuntime' with a fresh random instance tag and default security settings.
newMuxRuntime ::
  UpstreamPoolManager ->
  HealthTracker ->
  ChallengePinCache ->
  TelemetryHandle ->
  IO MuxRuntime
newMuxRuntime poolMgr health pinCache tel = do
  drainers <- newTVarIO 0
  rawId <- getRandomBytes 4
  let hexId = BS8.pack (concatMap (\b -> printf "%02x" b :: String) (BS.unpack rawId))
  secVar <- newTVarIO defaultSecurityConfig
  revReg <- newReverseCoaRegistry
  clientsVar <- newTVarIO Map.empty
  spoolVar <- newTVarIO (\_ _ -> pure (Left "Durable accounting WAL (detail_wal) is not enabled"))
  filtersVar <- newTVarIO Map.empty
  discoverVar <- newTVarIO (\_ _ _ _ _ -> pure (Left "RFC 7585 dynamic peer discovery (dynamic_discovery) is not enabled"))
  eapVar <- newTVarIO (\_ _ _ _ -> pure (DecisionReject [RawAvp 18 "Local EAP termination is not initialised"]))
  pure
    MuxRuntime
      { mrPoolMgr = poolMgr
      , mrHealth = health
      , mrChallengePin = pinCache
      , mrTelemetry = tel
      , mrActiveDrainers = drainers
      , mrInstanceTag = "AD2:" <> hexId <> ":"
      , mrSecurity = secVar
      , mrReverseCoa = revReg
      , mrClients = clientsVar
      , mrSpoolAccounting = spoolVar
      , mrAttrFilters = filtersVar
      , mrDiscoverForward = discoverVar
      , mrEapHandler = eapVar
      }

-- | Atomically update the active 't:SecurityConfig' used during response realisation and upstream checks.
setMuxSecurity :: MuxRuntime -> SecurityConfig -> IO ()
setMuxSecurity mr sc = atomically (writeTVar (mrSecurity mr) sc)

-- | Atomically update the active client map used to authenticate reverse CoA targets.
setMuxClients :: MuxRuntime -> [ClientDef] -> IO ()
setMuxClients mr cs = atomically (writeTVar (mrClients mr) (Map.fromList [(cdId c, c) | c <- cs]))

-- | Atomically install the durable accounting WAL spool callback.
setMuxSpoolAccounting :: MuxRuntime -> (TargetId -> Packet -> IO (Either Text ())) -> IO ()
setMuxSpoolAccounting mr fn = atomically (writeTVar (mrSpoolAccounting mr) fn)

-- | Atomically update the active named 't:AttrFilterProfile' map used for upstream filtering.
setMuxAttrFilters :: MuxRuntime -> Map Text AttrFilterProfile -> IO ()
setMuxAttrFilters mr fs = atomically (writeTVar (mrAttrFilters mr) fs)
-- | Atomically install the RFC 7585 dynamic peer discovery forwarding callback.
setMuxDiscoverForward :: MuxRuntime -> (Dictionary -> Text -> [Text] -> RequestContext -> Packet -> IO (Either Text Packet)) -> IO ()
setMuxDiscoverForward mr fn = atomically (writeTVar (mrDiscoverForward mr) fn)

-- | Atomically install the local EAP termination callback (#9).
setMuxEapHandler :: MuxRuntime -> (Dictionary -> EapConfig -> RequestContext -> Packet -> IO PacketDecision) -> IO ()
setMuxEapHandler mr fn = atomically (writeTVar (mrEapHandler mr) fn)

-- | Interpret a standard 'Policy' action (@RadiusM NoExt a@) against live Airdash services.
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

-- | Interpret an extensible 'RadiusM ext a' action against live Airdash services,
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
    cid = cdId (rcClient ctx)
    go (Pure a) = pure a
    go (Bind instr k) =
      case instr of
        GetDictionary -> go (k dict)
        GetRequestContext -> go (k ctx)
        GetTimestamp -> getCurrentTime >>= go . k
        GetTargetHealth tid -> (getTargetHealth (mrHealth mr) tid `catch` (\(_ :: SomeException) -> pure TargetHealthy)) >>= go . k
        LookupChallengePin st -> lookupChallengePinForClient (mrChallengePin mr) cid st >>= go . k
        SaveChallengePin st tid -> insertChallengePinForClient (mrChallengePin mr) cid st tid >> go (k ())
        LogEvent lvl msg attrs -> emitLog (mrTelemetry mr) (Just spanCtx) lvl msg attrs >> go (k ())
        IncCounter name delta attrs -> recordCounter (mrTelemetry mr) name (fromIntegral delta) attrs >> go (k ())
        AddSpanAttr attrK attrV -> atomically (modifyTVar' attrsVar ((attrK, attrV) :)) >> go (k ())
        MultiplexTargets plan -> executeMux mr dict upMap ctx (Just spanCtx) plan >>= go . k
        ForwardReverseCoa mTargetCid timeoutMs revPkt -> do
          res <- executeReverseCoa mTargetCid timeoutMs revPkt
          go (k res)
        SpoolAccounting tid spPkt -> do
          spoolFn <- readTVarIO (mrSpoolAccounting mr)
          res <- spoolFn tid spPkt
          go (k res)
        DiscoverForward realm svcs dpPkt -> do
          discFn <- readTVarIO (mrDiscoverForward mr)
          res <- discFn dict realm svcs ctx dpPkt
          go (k res)
        TerminateEap ecfg epkt -> do
          eapFn <- readTVarIO (mrEapHandler mr)
          res <- eapFn dict ecfg ctx epkt
          go (k res)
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

    executeReverseCoa :: Maybe ClientId -> Int -> Packet -> IO (Either Text Packet)
    executeReverseCoa mExplicitCid timeoutMs revPkt = do
      eTargetCid <-
        case mExplicitCid of
          Just targetCid -> pure (Right targetCid)
          Nothing ->
            case getAttrByName dict "Acct-Session-Id" revPkt of
              Right (Just (ValText sid)) -> do
                mFound <- lookupSessionClient (mrReverseCoa mr) sid
                pure $ case mFound of
                  Just foundCid -> Right foundCid
                  Nothing -> Left ("No active reverse-CoA session affinity found for Acct-Session-Id '" <> sid <> "'")
              _ -> pure (Left "Reverse CoA route without explicit client_id requires Acct-Session-Id")
      case eTargetCid of
        Left err -> pure (Left err)
        Right targetCid -> do
          clientsMap <- readTVarIO (mrClients mr)
          case Map.lookup targetCid clientsMap of
            Nothing -> pure (Left ("Unknown reverse-CoA target client: " <> unClientId targetCid))
            Just targetClient -> do
              recordCounter (mrTelemetry mr) "airdash.reverse_coa.requests" 1 [("client", unClientId targetCid)]
              sendReverseCoaPacket (mrReverseCoa mr) dict targetClient revPkt timeoutMs

    runBackendOp :: BackendId -> Text -> (AuthBackendDriver -> IO (Either Text r)) -> IO (Either Text r)
    runBackendOp bid opName call =
      withSpan
        (mrTelemetry mr)
        (Just spanCtx)
        ("radius.backend." <> unBackendId bid <> "." <> opName)
        SpanKindClient
        [("airdash.backend", unBackendId bid), ("airdash.backend.op", opName)]
        $ \_ _ -> do
          t0 <- getMonotonicTimeNSec
          mRes <- withBackend backendReg bid call
          case mRes of
            Nothing -> do
              recordCounter (mrTelemetry mr) "airdash.backend.errors" 1 [("backend", unBackendId bid), ("reason", "not_found")]
              pure (Left ("Auth backend not registered: " <> unBackendId bid))
            Just res -> do
              t1 <- getMonotonicTimeNSec
              let latMs = if t1 >= t0 then fromIntegral (t1 - t0) / 1_000_000.0 else 0.0
              recordHistogram (mrTelemetry mr) "airdash.backend.latency_ms" latMs [("backend", unBackendId bid), ("op", opName)]
              case res of
                Left _ -> recordCounter (mrTelemetry mr) "airdash.backend.errors" 1 [("backend", unBackendId bid), ("op", opName)]
                Right _ -> pure ()
              pure res

-- | Per RFC 2865 §5.33, echo all inbound @Proxy-State@ (Attr 33) attributes unmodified
-- and in order onto locally generated responses (idempotent if already present at the tail).
echoInboundProxyState :: Dictionary -> Packet -> [RawAvp] -> [RawAvp]
echoInboundProxyState dict req replyAvps =
  let psCode =
        case lookupByName "Proxy-State" dict of
          Just AttrDef {adOid = StandardAttr w} -> w
          _ -> 33
      inboundPs = [a | a <- pktAvps req, avpType a == psCode]
      replyPs = [a | a <- replyAvps, avpType a == psCode]
   in if null inboundPs || inboundPs `isSuffixOf` replyPs
        then replyAvps
        else replyAvps <> inboundPs

-- | US-spelling alias for 'realiseDecision'.
realizeDecision ::
  Dictionary ->
  Map TargetId UpstreamDef ->
  MuxRuntime ->
  RequestContext ->
  SpanContext ->
  Packet ->
  PacketDecision ->
  IO (Maybe Packet)
realizeDecision = realiseDecision

-- | Turn a 'PacketDecision' into an optional finalised response 't:Packet' for the NAS,
-- echoing inbound @Proxy-State@ (RFC 2865 §5.33), enforcing configurable @Access-Reject@
-- throttling (RFC 5080 §2.4), and checking the RFC 2865 §3 4096-byte maximum wire size.
realiseDecision ::
  Dictionary ->
  Map TargetId UpstreamDef ->
  MuxRuntime ->
  RequestContext ->
  SpanContext ->
  Packet ->
  PacketDecision ->
  IO (Maybe Packet)
realiseDecision dict upMap mr ctx spanCtx req decision = do
  secCfg <- readTVarIO (mrSecurity mr)
  let secret = cdSecret (rcClient ctx)
      cidTxt = unClientId (cdId (rcClient ctx))
      reqCodeTxt = packetCodeMetricLabel (pktCode req)
      reqAuth = pktAuthenticator req
      isRadius11 = rcProtocolVersion ctx == Radius11
      isStream = rcTransport ctx /= TransportUDP
      maxTransportLen = if isStream then maxStreamPacketLength else maxPacketLength
      needMa =
        not isRadius11
          && ( hasMessageAuthenticator dict req
                || secRequireMessageAuthenticator secCfg
                || secRequireMessageAuthenticatorAll secCfg
             )
      handleOversized wireLen =
        if isStream && secEnableProtocolError secCfg
          then do
            recordCounter (mrTelemetry mr) "airdash.packets.oversized_response" 1 []
            recordCounter (mrTelemetry mr) "airdash.packets.protocol_error" 1 [("client", cidTxt), ("error_cause", "601")]
            emitLog (mrTelemetry mr) (Just spanCtx) LogWarn ("Outbound response exceeded stream limit (" <> T.pack (show wireLen) <> " bytes); returning RFC 7930 Protocol-Error (601)") []
            pure $
              Just $
                if isRadius11
                  then buildRadius11ProtocolError dict reqAuth (Just (pktCode req)) 601 (echoInboundProxyState dict req [])
                  else buildProtocolError dict secret req 601 []
          else do
            emitLog (mrTelemetry mr) (Just spanCtx) LogError ("Outbound response exceeded " <> T.pack (show maxTransportLen) <> "-byte limit (" <> T.pack (show wireLen) <> " bytes)") []
            recordCounter (mrTelemetry mr) "airdash.packets.oversized_response" 1 []
            recordCounter (mrTelemetry mr) "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "oversized_response")]
            pure Nothing
      safeFinaliseResp code avps =
        if any (\a -> BS.length (avpValue a) > maxAvpValueLength) avps
          then do
            emitLog (mrTelemetry mr) (Just spanCtx) LogError "Outbound response contains AVP exceeding 253 bytes" []
            recordCounter (mrTelemetry mr) "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "encode_error")]
            pure Nothing
          else
            if isRadius11
              then
                let rawPkt = Packet code 0 reqAuth avps
                    withoutMaLen = sum [BS.length (avpValue a) + 2 | a <- avps, avpType a /= 80]
                    estLen = 20 + withoutMaLen
                 in if estLen > maxTransportLen
                      then handleOversized estLen
                      else pure (Just (finaliseRadius11Response dict reqAuth rawPkt))
              else
                let rawPkt = Packet code (pktId req) reqAuth avps
                    willNeedMa = needMa || hasEapMessage dict rawPkt || code == ProtocolError || hasMessageAuthenticator dict rawPkt
                    withoutMaLen = sum [BS.length (avpValue a) + 2 | a <- avps, avpType a /= 80]
                    estLen = 20 + withoutMaLen + (if willNeedMa then 18 else 0)
                 in if estLen > maxTransportLen
                      then handleOversized estLen
                      else pure (Just (finaliseResponse dict secret reqAuth needMa rawPkt))
  mPkt <-
    case decision of
      DecisionDrop reason -> do
        emitLog (mrTelemetry mr) (Just spanCtx) LogDebug ("Dropped packet: " <> reason) []
        recordCounter (mrTelemetry mr) "airdash.decisions.drop" 1 [("client", cidTxt), ("code", reqCodeTxt)]
        recordCounter (mrTelemetry mr) "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "policy_drop")]
        pure Nothing
      DecisionAccept avps -> do
        let code =
              case pktCode req of
                AccountingRequest -> AccountingResponse
                DisconnectRequest -> DisconnectAck
                CoARequest -> CoAAck
                _ -> AccessAccept
            avpsWithPs = echoInboundProxyState dict req avps
        safeFinaliseResp code avpsWithPs
      DecisionReject avps -> do
        case pktCode req of
          DisconnectRequest ->
            safeFinaliseResp DisconnectNak (echoInboundProxyState dict req avps)
          CoARequest ->
            safeFinaliseResp CoANak (echoInboundProxyState dict req avps)
          AccessRequest ->
            safeFinaliseResp AccessReject (echoInboundProxyState dict req avps)
          _ -> do
            -- Per RFC 2866, Accounting-Request has no reject reply code; drop silently.
            emitLog (mrTelemetry mr) (Just spanCtx) LogDebug ("Suppressed invalid reject reply for " <> reqCodeTxt) []
            recordCounter (mrTelemetry mr) "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "policy_reject")]
            pure Nothing
      DecisionRespond customPkt ->
        safeFinaliseResp (pktCode customPkt) (echoInboundProxyState dict req (pktAvps customPkt))
      DecisionMux plan -> do
        eResp <- executeMux mr dict upMap ctx (Just spanCtx) plan
        case eResp of
          Left err -> do
            emitLog (mrTelemetry mr) (Just spanCtx) LogWarn ("Multiplexing failed: " <> err) []
            recordCounter (mrTelemetry mr) "airdash.mux.errors" 1 []
            recordCounter (mrTelemetry mr) "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "mux_error")]
            pure Nothing
          Right resp -> pure (Just resp)
  case mPkt of
    Nothing -> pure Nothing
    Just resp ->
      let eEncoded =
            if isRadius11
              then encodeRadius11PacketWithMaxLen maxTransportLen resp
              else encodePacketWithMaxLen maxTransportLen resp
       in case eEncoded of
            Left (CodecPacketTooLong wireLen) -> handleOversized wireLen
            Left err -> do
              emitLog (mrTelemetry mr) (Just spanCtx) LogError ("Outbound response failed wire encoding: " <> T.pack (show err)) []
              recordCounter (mrTelemetry mr) "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "encode_error")]
              pure Nothing
            Right _ -> pure (Just resp)

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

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
  let cid = cdId (rcClient ctx)
  pinnedTargets <- resolvePinnedTargets mr dict cid plan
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
      let cancelAll ws = mapM_ (\(_, a) -> uninterruptibleCancel a) ws
          spawnAll acc [] = pure (reverse acc)
          spawnAll acc (tid : rest) = do
            a <-
              async
                ( do
                    out <-
                      sendOneTarget mr dict upMap ctx mSpanCtx (mpAddProxyState plan) tid outReq
                        `catchSync` (\ex -> pure (OutcomeErr tid ("Upstream worker error: " <> T.pack (show ex))))
                    atomically (writeTQueue outcomeQ out)
                )
                `onException` cancelAll acc
            spawnAll ((tid, a) : acc) rest
      mask $ \restore -> do
        workers <- spawnAll [] activeTargets
        res <-
          restore (streamDecisions cid outcomeQ activeTargets total [] [])
            `onException` cancelAll workers
        handlePostDecision mr (mpPostDecision plan) workers
        pure res
  where
    total = length (mpTargets plan)

    streamDecisions cid outcomeQ targets _ resps errs = do
      let totalTargets = length targets
          completed = length resps + length errs >= totalTargets
          orderedResps = reverse resps
          st =
            FanOutState
              { fosTargets = targets
              , fosResponses = orderedResps
              , fosErrors = reverse errs
              , fosCompleted = completed
              }
      case stepResponsePolicy (mpResponsePolicy plan) st of
        Just winningPkt -> do
          -- Pin Challenge State ONLY for the winning Access-Challenge, scoped by ClientId
          when (pktCode winningPkt == AccessChallenge) $
            case getAttrByName dict "State" winningPkt of
              Right (Just (ValOctets stBytes)) ->
                let mWinTid =
                      case find (\(_, p) -> pktCode p == AccessChallenge && getAttrByName dict "State" p == Right (Just (ValOctets stBytes))) orderedResps of
                        Just (tid, _) -> Just tid
                        Nothing -> fst <$> find (\(_, p) -> pktCode p == AccessChallenge) orderedResps
                 in maybe (pure ()) (insertChallengePinForClient (mrChallengePin mr) cid stBytes) mWinTid
              _ -> pure ()
          let clientReqAuth = pktAuthenticator (mpRequestPacket plan)
          if rcProtocolVersion ctx == Radius11
            then pure (Right (finaliseRadius11Response dict clientReqAuth winningPkt))
            else do
              secCfg <- readTVarIO (mrSecurity mr)
              let clientSec = cdSecret (rcClient ctx)
                  maCode =
                    case lookupByName "Message-Authenticator" dict of
                      Just AttrDef {adOid = StandardAttr w} -> w
                      _ -> 80
                  isAccessResp = pktCode winningPkt `elem` [AccessAccept, AccessReject, AccessChallenge]
                  needMa =
                    hasMessageAuthenticator dict winningPkt
                      || hasMessageAuthenticator dict (mpRequestPacket plan)
                      || secRequireMessageAuthenticatorAll secCfg
                      || (isAccessResp && secRequireMessageAuthenticator secCfg)
                  cleanedAvps = filter (\a -> avpType a /= maCode) (pktAvps winningPkt)
                  finalPkt =
                    finaliseResponse
                      dict
                      clientSec
                      clientReqAuth
                      needMa
                      winningPkt {pktId = pktId (mpRequestPacket plan), pktAvps = cleanedAvps}
              pure (Right finalPkt)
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
                  streamDecisions cid outcomeQ targets totalTargets ((tid, pkt) : resps) errs
                OutcomeErr tid err ->
                  streamDecisions cid outcomeQ targets totalTargets resps ((tid, err) : errs)

handlePostDecision :: MuxRuntime -> PostDecisionMode -> [(TargetId, Async ())] -> IO ()
handlePostDecision _ CancelRemaining workers =
  mapM_ (\(_, a) -> uninterruptibleCancel a) workers
handlePostDecision mr (DrainInBackground maxDrainers) workers = mask_ $ do
  admitted <- atomically $ do
    cur <- readTVar (mrActiveDrainers mr)
    if cur < max 1 maxDrainers
      then do
        writeTVar (mrActiveDrainers mr) (cur + 1)
        pure True
      else pure False
  if admitted
    then
      ( do
          recordUpDownCounter (mrTelemetry mr) "airdash.mux.background_drainers" 1 []
          _ <- asyncWithUnmask $ \restore ->
            restore (mapM_ (\(_, a) -> voidWait a) workers)
              `finally` do
                atomically $ modifyTVar' (mrActiveDrainers mr) (\c -> max 0 (c - 1))
                recordUpDownCounter (mrTelemetry mr) "airdash.mux.background_drainers" (-1) []
          pure ()
      )
        `onException` do
          atomically $ modifyTVar' (mrActiveDrainers mr) (\c -> max 0 (c - 1))
          recordUpDownCounter (mrTelemetry mr) "airdash.mux.background_drainers" (-1) []
          mapM_ (\(_, a) -> uninterruptibleCancel a) workers
    else do
      recordCounter (mrTelemetry mr) "airdash.mux.drain_saturated" 1 []
      mapM_ (\(_, a) -> uninterruptibleCancel a) workers
  where
    voidWait a = do
      _ <- waitCatch a
      pure ()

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
    Just ud -> do
      drained <- isTargetDrained (mrHealth mr) tid
      if drained
        then pure (OutcomeErr tid ("Upstream target is administratively drained: " <> unTargetId tid))
        else
          let tidTxt = unTargetId tid
              reqCodeTxt = packetCodeMetricLabel (pktCode reqPkt)
              tel = mrTelemetry mr
           in withSpan
            tel
            mParentCtx
            ("radius.upstream." <> tidTxt)
            SpanKindClient
            [ ("radius.target", tidTxt)
            , ("radius.transport", T.pack (show (udTransport ud)))
            ]
            $ \_spanCtx attrsVar ->
              bracket_
                (recordUpDownCounter tel "airdash.upstream.pending" 1 [("target", tidTxt)])
                (recordUpDownCounter tel "airdash.upstream.pending" (-1) [("target", tidTxt)])
                $ do
                  t0 <- getMonotonicTimeNSec
                  secCfg <- readTVarIO (mrSecurity mr)
                  attrFilters <- readTVarIO (mrAttrFilters mr)
                  let mUpFilter = udAttrFilter ud >>= \pname -> fmap (pname,) (Map.lookup pname attrFilters)
                      upSec = upstreamSecret ud
                      clientSec = cdSecret (rcClient ctx)
                      clientReqAuth = pktAuthenticator reqPkt
                      retxPolicy = effectiveRetransmitPolicy ud
                  filteredReqPkt <-
                    case mUpFilter >>= \(pname, prof) -> fmap (pname,) (afpRequest prof) of
                      Nothing -> pure reqPkt
                      Just (pname, rs) -> do
                        let (fp, stripped) = applyAttrFilter dict rs reqPkt
                        when (not (null stripped)) $
                          recordCounter
                            tel
                            "airdash.attr_filter.stripped"
                            (fromIntegral (length stripped))
                            [("profile", pname), ("direction", "request"), ("scope", "upstream")]
                        pure fp
                  res <- dispatchWithPolicy tel tidTxt reqCodeTxt secCfg retxPolicy upSec clientSec clientReqAuth mUpFilter filteredReqPkt
                  t1 <- getMonotonicTimeNSec
                  let durMs = if t1 >= t0 then fromIntegral (t1 - t0) / 1_000_000.0 else 0.0
                  case res of
                    Left (errReason, err) -> do
                      recordTargetOutcome (mrHealth mr) tid False
                      recordCounter tel "airdash.upstream.errors" 1 [("target", tidTxt), ("reason", errReason)]
                      pure (OutcomeErr tid err)
                    Right (clientResp, retxCount) -> do
                      recordTargetOutcome (mrHealth mr) tid True
                      when (retxCount > 0) $
                        atomically (modifyTVar' attrsVar (("radius.retransmits", T.pack (show retxCount)) :))
                      recordCounter tel "airdash.upstream.responses" 1 [("target", tidTxt), ("code", packetCodeMetricLabel (pktCode clientResp))]
                      recordHistogram tel "airdash.upstream.latency_ms" durMs [("target", tidTxt)]
                      pure (OutcomeOk tid clientResp durMs)
  where
    inVer = rcProtocolVersion ctx
    proxyStateCode =
      case lookupByName "Proxy-State" dict of
        Just AttrDef {adOid = StandardAttr w} -> w
        _ -> 33

    classifyTransportError :: Text -> Text
    classifyTransportError err
      | "response authenticator" `T.isInfixOf` T.toLower err = "bad_authenticator"
      | "timed out" `T.isInfixOf` err || "reached MRD" `T.isInfixOf` err = "timeout"
      | "pool exhausted" `T.isInfixOf` err = "pool_exhausted"
      | "Re-key" `T.isInfixOf` err = "rekey_error"
      | "malformed" `T.isInfixOf` T.toLower err = "malformed"
      | otherwise = "transport_error"

    dispatchWithPolicy tel tidTxt reqCodeTxt secCfg retxPolicy upSec clientSec clientReqAuth mUpFilter pkt = do
      upReqAuth <- generateRequestAuthenticator
      sentAuthVar <- newTVarIO upReqAuth
      sentOutMaVar <- newTVarIO False
      let proxyTag = mrInstanceTag mr <> unAuthenticator clientReqAuth
          pktWithProxy =
            if addProxyState
              then pkt {pktAvps = pktAvps pkt <> [RawAvp proxyStateCode proxyTag]}
              else pkt
          onAttempt attempt _waitMs = do
            recordCounter tel "airdash.upstream.requests" 1 [("target", tidTxt), ("code", reqCodeTxt)]
            when (attempt > 1) $
              recordCounter tel "airdash.upstream.retransmits" 1 [("target", tidTxt)]
      eResp <-
        sendToUpstreamWithRetransmitVersioned (mrPoolMgr mr) tid retxPolicy onAttempt (\outVer pid mTok elapsedSec -> do
          let pktForAttempt =
                if elapsedSec > 0 && rpUpdateAcctDelayTime retxPolicy
                  then applyAcctDelayTime dict (fromIntegral elapsedSec) (pktWithProxy {pktId = pid})
                  else pktWithProxy {pktId = pid}
              needOutMa =
                secRequireMessageAuthenticatorAll secCfg
                  || ( pktCode pktForAttempt == AccessRequest
                        && (secRequireMessageAuthenticator secCfg || addProxyState)
                     )
          case (inVer, outVer) of
            (Radius11, Radius11) -> do
              let upTok = maybe upReqAuth id mTok
                  finalReq = (stripMessageAuthenticator dict pktForAttempt) {pktId = 0, pktAuthenticator = upTok}
              atomically $ do
                writeTVar sentAuthVar upTok
                writeTVar sentOutMaVar False
              pure finalReq
            (Radius10, Radius11) -> do
              let upTok = maybe upReqAuth id mTok
              case bridgeRequestTo11 dict clientSec clientReqAuth upTok pktForAttempt of
                Left err -> ioError (userError ("Re-key 1.0->1.1 request failed: " <> show err))
                Right finalReq -> do
                  atomically $ do
                    writeTVar sentAuthVar upTok
                    writeTVar sentOutMaVar False
                  pure finalReq
            (Radius11, Radius10) -> do
              eBridged <- bridgeRequestTo10 dict upSec pid upReqAuth needOutMa pktForAttempt
              case eBridged of
                Left err -> ioError (userError ("Re-key 1.1->1.0 request failed: " <> show err))
                Right finalReq -> do
                  atomically $ do
                    writeTVar sentAuthVar (pktAuthenticator finalReq)
                    writeTVar sentOutMaVar (hasMessageAuthenticator dict finalReq)
                  pure finalReq
            (Radius10, Radius10) -> do
              eRekeyed <- rekeyRequest dict clientSec clientReqAuth upSec upReqAuth pktForAttempt
              case eRekeyed of
                Left err -> ioError (userError ("Re-key request failed: " <> show err))
                Right rekeyed -> do
                  let addExtraMa = not (hasMessageAuthenticator dict rekeyed) && needOutMa
                      finalReq =
                        if addExtraMa
                          then finaliseRequest dict upSec True rekeyed
                          else rekeyed
                  atomically $ do
                    writeTVar sentAuthVar (pktAuthenticator finalReq)
                    writeTVar sentOutMaVar (hasMessageAuthenticator dict finalReq)
                  pure finalReq
        )
          `catchSync` (\ex -> pure (Left (T.pack (show ex))))
      case eResp of
        Left err -> pure (Left (classifyTransportError err, err))
        Right (outVer, upResp, retxCount) -> do
          (actualUpAuth, sentOutMa) <- atomically $ (,) <$> readTVar sentAuthVar <*> readTVar sentOutMaVar
          let codeOk = pktCode upResp `elem` expectedResponseCodes (pktCode reqPkt)
              authOk =
                case outVer of
                  Radius11 -> pktAuthenticator upResp == actualUpAuth
                  Radius10 -> verifyResponseAuth upSec actualUpAuth upResp
              reqUpMaAccess =
                secRequireMessageAuthenticator secCfg
                  || (sentOutMa && pktCode reqPkt == AccessRequest)
              reqUpMaAll =
                secRequireMessageAuthenticatorAll secCfg
                  || (sentOutMa && pktCode reqPkt /= AccessRequest)
              maOk =
                case outVer of
                  Radius11 -> True
                  Radius10 ->
                    case validateStrictMessageAuthenticator dict upSec actualUpAuth reqUpMaAccess reqUpMaAll False upResp of
                      Right () -> True
                      Left _ -> False
          if not codeOk
            then pure (Left ("unknown_code", "Unexpected upstream response code " <> T.pack (show (pktCode upResp)) <> " for " <> T.pack (show (pktCode reqPkt))))
            else
              if not authOk
                then pure (Left ("bad_authenticator", "Invalid upstream response authenticator"))
                else
                  if not maOk
                    then pure (Left ("blast_radius", "Invalid or missing upstream Message-Authenticator"))
                    else do
                      let eStripped =
                            if addProxyState
                              then case stripOurProxyState proxyStateCode proxyTag (pktAvps upResp) of
                                Nothing -> Left ("proxy_state_mismatch", "Upstream did not echo our Proxy-State tag")
                                Just strippedAvps -> Right (upResp {pktAvps = strippedAvps})
                              else Right upResp
                      case eStripped of
                        Left errPair -> pure (Left errPair)
                        Right strippedResp0 -> do
                          strippedResp <-
                            case mUpFilter >>= \(pname, prof) -> fmap (pname,) (afpReply prof) of
                              Nothing -> pure strippedResp0
                              Just (pname, rs) -> do
                                let (fp, stripped) = applyAttrFilter dict rs strippedResp0
                                when (not (null stripped)) $
                                  recordCounter
                                    tel
                                    "airdash.attr_filter.stripped"
                                    (fromIntegral (length stripped))
                                    [("profile", pname), ("direction", "reply"), ("scope", "upstream")]
                                pure fp
                          case (outVer, inVer) of
                            (Radius11, Radius11) ->
                              pure (Right (finaliseRadius11Response dict clientReqAuth strippedResp, retxCount))
                            (Radius11, Radius10) -> do
                              let needCliMa =
                                    hasMessageAuthenticator dict reqPkt
                                      || secRequireMessageAuthenticatorAll secCfg
                                      || (pktCode strippedResp `elem` [AccessAccept, AccessReject, AccessChallenge] && secRequireMessageAuthenticator secCfg)
                              eCliResp <- bridgeResponseTo10 dict clientSec (pktId reqPkt) clientReqAuth needCliMa strippedResp
                              case eCliResp of
                                Left err -> pure (Left ("rekey_error", "Re-key 1.1->1.0 response failed: " <> T.pack (show err)))
                                Right cliResp -> pure (Right (cliResp, retxCount))
                            (Radius10, Radius11) ->
                              case bridgeResponseTo11 dict upSec actualUpAuth clientReqAuth strippedResp of
                                Left err -> pure (Left ("rekey_error", "Re-key 1.0->1.1 response failed: " <> T.pack (show err)))
                                Right cliResp -> pure (Right (cliResp, retxCount))
                            (Radius10, Radius10) -> do
                              let respWithClientId = strippedResp {pktId = pktId reqPkt}
                              eCliResp <- rekeyResponse dict upSec actualUpAuth clientSec clientReqAuth respWithClientId
                              case eCliResp of
                                Left err -> pure (Left ("rekey_error", "Re-key response failed: " <> T.pack (show err)))
                                Right cliResp -> pure (Right (cliResp, retxCount))

-- | Verify that an upstream response echoed our appended @Proxy-State@ tag per
-- RFC 2865 §5.33 and strip only our tag while preserving any downstream NAS
-- @Proxy-State@ attributes. Returns 'Nothing' if our tag was not echoed.
stripOurProxyState :: Word8 -> ByteString -> [RawAvp] -> Maybe [RawAvp]
stripOurProxyState psCode ourTag avps =
  case dropFirst (reverse avps) of
    Nothing -> Nothing
    Just strippedRev -> Just (reverse strippedRev)
  where
    dropFirst [] = Nothing
    dropFirst (a@(RawAvp t v) : rest)
      | t == psCode && v == ourTag = Just rest
      | otherwise = (a :) <$> dropFirst rest

resolvePinnedTargets :: MuxRuntime -> Dictionary -> ClientId -> MuxPlan -> IO [TargetId]
resolvePinnedTargets mr dict cid plan
  | not (mpUseStatePinning plan) = pure (mpTargets plan)
  | otherwise =
      case getAttrByName dict "State" (mpRequestPacket plan) of
        Right (Just (ValOctets stBytes)) -> do
          mPin <- lookupChallengePinForClient (mrChallengePin mr) cid stBytes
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
