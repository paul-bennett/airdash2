{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.StatusServer
-- Description : RFC 5997 Status-Server responder and active upstream health/revival prober
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Handles inbound hop-by-hop RFC 5997 @Status-Server@ probes with mandatory
-- @Message-Authenticator@ verification and runs periodic outbound probes to
-- maintain each upstream target's 'TargetHealth' state machine
-- (@Healthy -> Zombie -> Dead@).
module Airdash.StatusServer
  ( -- * Inbound RFC 5997 Status-Server Handler
    handleStatusServer
  , buildStatusServerProbe

    -- * Outbound RFC 5997 Health & Revival Prober + Passive Circuit Breaker
  , HealthTracker
  , startHealthTracker
  , syncHealthTracker
  , stopHealthTracker
  , getTargetHealth
  , getAllTargetHealth
  , drainTarget
  , undrainTarget
  , isTargetDrained
  , getDrainedTargets
  , recordTargetOutcome
  , probeTargetOnce
  ) where

import Control.Concurrent (MVar, newMVar, threadDelay, withMVar)
import Control.Concurrent.Async (Async, async, uninterruptibleCancel)
import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, catch, fromException, mask_, onException, throwIO)
import Control.Monad (unless, when)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Word (Word64)
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Crypto
import Network.Radius'.Types
import Airdash.Telemetry (TelemetryHandle, recordCounter, recordGauge)
import Airdash.Transport (UpstreamPoolManager, sendToUpstreamVersioned)
import Airdash.Types

-- | Inbound RFC 5997 hop-by-hop @Status-Server@ handler.
-- Enforces mandatory @Message-Authenticator@ on RADIUS/1.0 (RFC 5997 §3.2) and
-- responds MD5-free on RFC 9765 RADIUS/1.1; never proxies.
-- Replies with 'AccessAccept' on Auth/TCP/RadSec, 'AccountingResponse' on Acct,
-- and silently discards on 'RoleCoA' by default per RFC 5997.
handleStatusServer :: Dictionary -> RequestContext -> Packet -> Maybe Packet
handleStatusServer dict ctx req
  | pktCode req /= StatusServer = Nothing
  | rcRole ctx == RoleCoA = Nothing
  | rcProtocolVersion ctx == Radius11 =
      let respCode =
            case rcRole ctx of
              RoleAcct -> AccountingResponse
              _ -> AccessAccept
          baseReply = Packet respCode 0 (pktAuthenticator req) []
       in Just (finalizeRadius11Response dict (pktAuthenticator req) baseReply)
  | otherwise =
      let secret = cdSecret (rcClient ctx)
       in case validateEapSecurity dict secret (pktAuthenticator req) req of
            Left _ -> Nothing
            Right () ->
              let respCode =
                    case rcRole ctx of
                      RoleAcct -> AccountingResponse
                      RoleAuth -> AccessAccept
                      RoleRadSec -> AccessAccept
                      RoleCoA -> AccessAccept
                  baseReply =
                    Packet
                      { pktCode = respCode
                      , pktId = pktId req
                      , pktAuthenticator = pktAuthenticator req
                      , pktAvps = []
                      }
               in Just (finalizeResponse dict secret (pktAuthenticator req) True baseReply)

-- | Build an RFC 5997 outbound @Status-Server@ probe with mandatory @Message-Authenticator@.
buildStatusServerProbe :: Dictionary -> SharedSecret -> PacketId -> Authenticator -> Packet
buildStatusServerProbe dict secret pid reqAuth =
  finalizeRequest dict secret True (Packet StatusServer pid reqAuth [])

-- Outbound periodic Status-Server health & revival prober + passive circuit breaker

data TargetHealthState = TargetHealthState
  { thsHealth :: !TargetHealth
  , thsConsecFail :: !Int
  , thsConsecOk :: !Int
  , thsConsecTrafficFail :: !Int
  , thsCircuitOpenUntilNs :: !Word64
  }
  deriving stock (Eq, Show)

initialHealthState :: TargetHealthState
initialHealthState = TargetHealthState TargetHealthy 0 0 0 0

-- | Opaque handle to background RFC 5997 health-probing workers, passive circuit
-- breaker state, and live upstream health snapshots.
data HealthTracker = HealthTracker
  { htDict :: !Dictionary
  , htPoolMgr :: !UpstreamPoolManager
  , htTelemetry :: !TelemetryHandle
  , htStates :: !(TVar (Map TargetId TargetHealthState))
  , htDrained :: !(TVar (Set TargetId))
  , htConfigs :: !(TVar (Map TargetId HealthCheckConfig))
  , htWorkers :: !(TVar (Map TargetId (UpstreamDef, Word64, Async ())))
  , htNextToken :: !(TVar Word64)
  , htStopped :: !(TVar Bool)
  , htLock :: !(MVar ())
  }

spawnWorkersSafely ::
  Dictionary ->
  UpstreamPoolManager ->
  TelemetryHandle ->
  TVar (Map TargetId TargetHealthState) ->
  TVar (Map TargetId (UpstreamDef, Word64, Async ())) ->
  TVar Word64 ->
  [UpstreamDef] ->
  IO [(TargetId, (UpstreamDef, Word64, Async ()))]
spawnWorkersSafely dict poolMgr tel stVar workersVar tokVar = go []
  where
    cancelAcc acc = mapM_ (\(_, (_, _, a)) -> uninterruptibleCancel a) acc
    go acc [] = pure (reverse acc)
    go acc (u : rest) = do
      tok <- atomically $ do
        t <- readTVar tokVar
        let t' = t + 1
        writeTVar tokVar t'
        pure t'
      w <-
        async (probeLoop dict poolMgr tel stVar workersVar tok u)
          `onException` cancelAcc acc
      go ((udId u, (u, tok, w)) : acc) rest

-- | Start periodic RFC 5997 @Status-Server@ health-check workers for all upstreams with probes enabled.
startHealthTracker ::
  Dictionary ->
  UpstreamPoolManager ->
  TelemetryHandle ->
  [UpstreamDef] ->
  IO HealthTracker
startHealthTracker dict poolMgr tel upstreams = mask_ $ do
  let initMap = Map.fromList [(udId u, initialHealthState) | u <- upstreams]
      cfgMap = Map.fromList [(udId u, udStatusServerProbe u) | u <- upstreams]
  stVar <- newTVarIO initMap
  drainedVar <- newTVarIO Set.empty
  cfgVar <- newTVarIO cfgMap
  workersVar <- newTVarIO Map.empty
  tokVar <- newTVarIO 0
  stoppedVar <- newTVarIO False
  lock <- newMVar ()
  workerPairs <-
    spawnWorkersSafely
      dict
      poolMgr
      tel
      stVar
      workersVar
      tokVar
      [u | u <- upstreams, hcEnabled (udStatusServerProbe u)]
  atomically (writeTVar workersVar (Map.fromList workerPairs))
  pure
    HealthTracker
      { htDict = dict
      , htPoolMgr = poolMgr
      , htTelemetry = tel
      , htStates = stVar
      , htDrained = drainedVar
      , htConfigs = cfgVar
      , htWorkers = workersVar
      , htNextToken = tokVar
      , htStopped = stoppedVar
      , htLock = lock
      }

-- | Reconcile running @Status-Server@ health-probe workers and passive circuit
-- breaker configs against a reloaded upstream list, preserving administrative
-- drain state for surviving targets.
syncHealthTracker :: HealthTracker -> [UpstreamDef] -> IO ()
syncHealthTracker ht newUpstreams =
  withMVar (htLock ht) $ \_ -> mask_ $ do
    stopped <- readTVarIO (htStopped ht)
    unless stopped $ do
      oldWorkers <- readTVarIO (htWorkers ht)
      let newDefMap = Map.fromList [(udId u, u) | u <- newUpstreams]
          newCfgMap = Map.fromList [(udId u, udStatusServerProbe u) | u <- newUpstreams]
          removedOrChanged =
            [ w
            | (tid, (oldU, _, w)) <- Map.toList oldWorkers
            , case Map.lookup tid newDefMap of
                Nothing -> True
                Just newU -> oldU /= newU || not (hcEnabled (udStatusServerProbe newU))
            ]
          keptWorkers =
            Map.fromList
              [ (tid, entry)
              | (tid, entry@(oldU, _, _)) <- Map.toList oldWorkers
              , Just newU <- [Map.lookup tid newDefMap]
              , oldU == newU && hcEnabled (udStatusServerProbe newU)
              ]
          toSpawn =
            [ newU
            | newU <- newUpstreams
            , hcEnabled (udStatusServerProbe newU)
            , not (Map.member (udId newU) keptWorkers)
            ]
      spawnedPairs <-
        spawnWorkersSafely
          (htDict ht)
          (htPoolMgr ht)
          (htTelemetry ht)
          (htStates ht)
          (htWorkers ht)
          (htNextToken ht)
          toSpawn
      let nextWorkers = Map.union keptWorkers (Map.fromList spawnedPairs)
          unchangedIds = Map.keysSet keptWorkers
      atomically $ do
        writeTVar (htWorkers ht) nextWorkers
        writeTVar (htConfigs ht) newCfgMap
        oldStates <- readTVar (htStates ht)
        let nextStates =
              Map.fromList
                [ ( udId u
                  , if udId u `elem` unchangedIds
                      then Map.findWithDefault initialHealthState (udId u) oldStates
                      else initialHealthState
                  )
                | u <- newUpstreams
                ]
        writeTVar (htStates ht) nextStates
        modifyTVar' (htDrained ht) (Set.intersection (Map.keysSet nextStates))
      mapM_ uninterruptibleCancel removedOrChanged

-- | Cancel all background health-probe workers.
stopHealthTracker :: HealthTracker -> IO ()
stopHealthTracker ht =
  withMVar (htLock ht) $ \_ -> mask_ $ do
    ws <- atomically $ do
      writeTVar (htStopped ht) True
      m <- readTVar (htWorkers ht)
      writeTVar (htWorkers ht) Map.empty
      pure [w | (_, _, w) <- Map.elems m]
    mapM_ uninterruptibleCancel ws

-- | Read the current 'TargetHealth' for an upstream 't:TargetId' (defaults to 'TargetHealthy' if untracked).
-- Administratively drained targets always report 'TargetDead' so routing and load
-- balancers exclude them while already-in-flight requests finish cleanly.
-- When a passively tripped circuit's cooldown window (@hcCircuitOpenMs@) has elapsed,
-- transitions the target into half-open recovery ('TargetZombie') so a trial request
-- can verify whether the upstream has recovered.
getTargetHealth :: HealthTracker -> TargetId -> IO TargetHealth
getTargetHealth ht tid = do
  nowNs <- getMonotonicTimeNSec
  atomically $ do
    drained <- readTVar (htDrained ht)
    if Set.member tid drained
      then pure TargetDead
      else do
        m <- readTVar (htStates ht)
        case Map.lookup tid m of
          Nothing -> pure TargetHealthy
          Just st
            | thsHealth st == TargetDead
                && thsCircuitOpenUntilNs st > 0
                && nowNs >= thsCircuitOpenUntilNs st -> do
                cfgs <- readTVar (htConfigs ht)
                let hc = Map.findWithDefault defaultHealthCheckConfig tid cfgs
                    nextCooldownNs = fromIntegral (max 100 (hcCircuitOpenMs hc)) * 1_000_000
                    halfOpenSt =
                      st
                        { thsHealth = TargetZombie 1
                        , thsCircuitOpenUntilNs = nowNs + nextCooldownNs
                        }
                writeTVar (htStates ht) (Map.insert tid halfOpenSt m)
                pure (TargetZombie 1)
            | otherwise -> pure (thsHealth st)

-- | Read a snapshot of underlying probe/circuit 'TargetHealth' across all tracked upstreams.
getAllTargetHealth :: HealthTracker -> IO (Map TargetId TargetHealth)
getAllTargetHealth ht = Map.map thsHealth <$> readTVarIO (htStates ht)

-- | Administratively drain (quarantine) an upstream 't:TargetId' so new requests
-- are excluded from routing while in-flight requests complete. Returns @True@ if
-- the target is configured in this 't:HealthTracker', or @False@ if unknown.
drainTarget :: HealthTracker -> TargetId -> IO Bool
drainTarget ht tid = do
  existed <- atomically $ do
    m <- readTVar (htStates ht)
    if Map.member tid m
      then do
        modifyTVar' (htDrained ht) (Set.insert tid)
        pure True
      else pure False
  when existed $
    recordGauge (htTelemetry ht) "airdash.upstream.drained" 1.0 [("target", unTargetId tid)]
  pure existed

-- | Clear administrative drain state on an upstream 't:TargetId', restoring its
-- underlying health status for routing. Returns @True@ if the target exists.
undrainTarget :: HealthTracker -> TargetId -> IO Bool
undrainTarget ht tid = do
  existed <- atomically $ do
    m <- readTVar (htStates ht)
    if Map.member tid m
      then do
        modifyTVar' (htDrained ht) (Set.delete tid)
        pure True
      else pure False
  when existed $
    recordGauge (htTelemetry ht) "airdash.upstream.drained" 0.0 [("target", unTargetId tid)]
  pure existed

-- | Return @True@ if the given upstream 't:TargetId' is administratively drained.
isTargetDrained :: HealthTracker -> TargetId -> IO Bool
isTargetDrained ht tid = Set.member tid <$> readTVarIO (htDrained ht)

-- | Return the set of all currently administratively drained upstream 't:TargetId's.
getDrainedTargets :: HealthTracker -> IO (Set TargetId)
getDrainedTargets ht = readTVarIO (htDrained ht)

-- | Record the outcome of a live upstream traffic exchange for passive outlier
-- detection / circuit breaking when 'hcPassiveFailureThreshold' @> 0@.
recordTargetOutcome :: HealthTracker -> TargetId -> Bool -> IO ()
recordTargetOutcome ht tid ok = do
  nowNs <- getMonotonicTimeNSec
  mChanged <- atomically $ do
    cfgs <- readTVar (htConfigs ht)
    m <- readTVar (htStates ht)
    case (Map.lookup tid cfgs, Map.lookup tid m) of
      (Just hc, Just cur) | hcPassiveFailureThreshold hc > 0 ->
        let thresh = hcPassiveFailureThreshold hc
            openNs = fromIntegral (max 100 (hcCircuitOpenMs hc)) * 1_000_000
         in if ok
              then
                let next =
                      cur
                        { thsHealth = TargetHealthy
                        , thsConsecTrafficFail = 0
                        , thsCircuitOpenUntilNs = 0
                        }
                 in do
                      writeTVar (htStates ht) (Map.insert tid next m)
                      pure (if thsHealth cur /= TargetHealthy then Just (TargetHealthy, False) else Nothing)
              else
                let nextFails = thsConsecTrafficFail cur + 1
                    tripped = nextFails >= thresh
                    next =
                      if tripped
                        then
                          cur
                            { thsHealth = TargetDead
                            , thsConsecTrafficFail = nextFails
                            , thsCircuitOpenUntilNs = nowNs + openNs
                            }
                        else
                          cur
                            { thsConsecTrafficFail = nextFails
                            }
                 in do
                      writeTVar (htStates ht) (Map.insert tid next m)
                      pure (if tripped && thsHealth cur /= TargetDead then Just (TargetDead, True) else Nothing)
      _ -> pure Nothing
  case mChanged of
    Just (newH, tripped) -> do
      let gaugeVal =
            case newH of
              TargetHealthy -> 1.0
              TargetZombie _ -> 0.5
              TargetDead -> 0.0
      recordGauge (htTelemetry ht) "airdash.upstream.health" gaugeVal [("target", unTargetId tid)]
      if tripped
        then recordCounter (htTelemetry ht) "airdash.upstream.circuit_tripped" 1 [("target", unTargetId tid)]
        else pure ()
    Nothing -> pure ()

probeLoop ::
  Dictionary ->
  UpstreamPoolManager ->
  TelemetryHandle ->
  TVar (Map TargetId TargetHealthState) ->
  TVar (Map TargetId (UpstreamDef, Word64, Async ())) ->
  Word64 ->
  UpstreamDef ->
  IO ()
probeLoop dict poolMgr tel stVar workersVar workerTok ud = go
  where
    hc = udStatusServerProbe ud
    go = do
      threadDelay (max 50 (hcIntervalMs hc) * 1000)
      ok <-
        probeTargetOnce dict poolMgr ud
          `catch` ( \(ex :: SomeException) ->
                      case fromException @SomeAsyncException ex of
                        Just _ -> throwIO ex
                        Nothing -> pure False
                  )
      mNewH <- atomically $ updateHealthState stVar workersVar workerTok (udId ud) hc ok
      case mNewH of
        Nothing -> pure ()
        Just newH -> do
          let gaugeVal =
                case newH of
                  TargetHealthy -> 1.0
                  TargetZombie _ -> 0.5
                  TargetDead -> 0.0
          recordGauge tel "airdash.upstream.health" gaugeVal [("target", unTargetId (udId ud))]
          go

-- | Send a single RFC 5997 @Status-Server@ probe to an upstream and verify its
-- response code (and Response Authenticator / @Message-Authenticator@ on RADIUS/1.0,
-- or MD5-free 16-byte Token match on RFC 9765 RADIUS/1.1).
probeTargetOnce :: Dictionary -> UpstreamPoolManager -> UpstreamDef -> IO Bool
probeTargetOnce dict poolMgr ud = do
  reqAuth <- generateRequestAuthenticator
  let secret = upstreamSecret ud
      timeoutMs = hcTimeoutMs (udStatusServerProbe ud)
  eResp <- sendToUpstreamVersioned poolMgr (udId ud) timeoutMs $ \ver pid mTok ->
    case ver of
      Radius11 ->
        pure (Packet StatusServer 0 (maybe reqAuth id mTok) [])
      Radius10 ->
        pure (buildStatusServerProbe dict secret pid reqAuth)
  case eResp of
    Left _ -> pure False
    Right (Radius11, resp) ->
      pure (pktCode resp == AccessAccept || pktCode resp == AccountingResponse)
    Right (Radius10, resp) ->
      let codeOk = pktCode resp == AccessAccept || pktCode resp == AccountingResponse
          authOk = verifyResponseAuth secret reqAuth resp
          maOk = verifyMessageAuthenticator dict secret reqAuth resp
       in pure (codeOk && authOk && maOk)

updateHealthState ::
  TVar (Map TargetId TargetHealthState) ->
  TVar (Map TargetId (UpstreamDef, Word64, Async ())) ->
  Word64 ->
  TargetId ->
  HealthCheckConfig ->
  Bool ->
  STM (Maybe TargetHealth)
updateHealthState stVar workersVar workerTok tid hc ok = do
  workers <- readTVar workersVar
  case Map.lookup tid workers of
    Just (_, curTok, _) | curTok == workerTok -> do
      m <- readTVar stVar
      case Map.lookup tid m of
        Nothing -> pure Nothing
        Just cur -> do
          let next =
                if ok
                  then
                    let okCount = thsConsecOk cur + 1
                        newH =
                          case thsHealth cur of
                            TargetDead
                              | okCount >= max 1 (hcRevivalCount hc) -> TargetHealthy
                              | otherwise -> TargetDead
                            _ -> TargetHealthy
                     in cur
                          { thsHealth = newH
                          , thsConsecFail = 0
                          , thsConsecOk = okCount
                          , thsConsecTrafficFail = 0
                          , thsCircuitOpenUntilNs = if newH == TargetHealthy then 0 else thsCircuitOpenUntilNs cur
                          }
                  else
                    let failCount = thsConsecFail cur + 1
                        newH =
                          if failCount >= max 1 (hcUnhealthyThreshold hc)
                            then TargetDead
                            else TargetZombie failCount
                     in cur
                          { thsHealth = newH
                          , thsConsecFail = failCount
                          , thsConsecOk = 0
                          }
          writeTVar stVar (Map.insert tid next m)
          pure (Just (thsHealth next))
    _ -> pure Nothing
