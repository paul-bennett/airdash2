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

    -- * Outbound RFC 5997 Health & Revival Prober
  , HealthTracker
  , startHealthTracker
  , stopHealthTracker
  , getTargetHealth
  , getAllTargetHealth
  , probeTargetOnce
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async, cancel)
import Control.Concurrent.STM
import Control.Exception (SomeException, catch)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Crypto
import Network.Radius'.Types
import Airdash.Telemetry (TelemetryHandle, recordGauge)
import Airdash.Transport (UpstreamPoolManager, sendToUpstream)
import Airdash.Types

-- | Inbound RFC 5997 hop-by-hop @Status-Server@ handler.
-- Enforces mandatory @Message-Authenticator@ (RFC 5997 §3.2); never proxies.
-- Replies with 'AccessAccept' on Auth/TCP/RadSec, 'AccountingResponse' on Acct,
-- and silently discards on 'RoleCoA' by default per RFC 5997.
handleStatusServer :: Dictionary -> RequestContext -> Packet -> Maybe Packet
handleStatusServer dict ctx req
  | pktCode req /= StatusServer = Nothing
  | rcRole ctx == RoleCoA = Nothing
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

-- Outbound periodic Status-Server health & revival prober (Healthy | Zombie | Dead)

data TargetHealthState = TargetHealthState
  { thsHealth :: !TargetHealth
  , thsConsecFail :: !Int
  , thsConsecOk :: !Int
  }
  deriving stock (Eq, Show)

-- | Opaque handle to background RFC 5997 health-probing workers and live upstream health state.
data HealthTracker = HealthTracker
  { htStates :: !(TVar (Map TargetId TargetHealthState))
  , htWorkers :: ![Async ()]
  }

-- | Start periodic RFC 5997 @Status-Server@ health-check workers for all upstreams with probes enabled.
startHealthTracker ::
  Dictionary ->
  UpstreamPoolManager ->
  TelemetryHandle ->
  [UpstreamDef] ->
  IO HealthTracker
startHealthTracker dict poolMgr tel upstreams = do
  let initMap = Map.fromList [(udId u, TargetHealthState TargetHealthy 0 0) | u <- upstreams]
  stVar <- newTVarIO initMap
  workers <-
    traverse
      ( \u ->
          async $
            if hcEnabled (udStatusServerProbe u)
              then probeLoop dict poolMgr tel stVar u
              else pure ()
      )
      upstreams
  pure HealthTracker {htStates = stVar, htWorkers = workers}

-- | Cancel all background health-probe workers.
stopHealthTracker :: HealthTracker -> IO ()
stopHealthTracker ht = mapM_ cancel (htWorkers ht)

-- | Read the current 'TargetHealth' for an upstream 't:TargetId' (defaults to 'TargetHealthy' if untracked).
getTargetHealth :: HealthTracker -> TargetId -> IO TargetHealth
getTargetHealth ht tid = do
  m <- readTVarIO (htStates ht)
  pure (maybe TargetHealthy thsHealth (Map.lookup tid m))

-- | Read a snapshot of 'TargetHealth' across all tracked upstreams.
getAllTargetHealth :: HealthTracker -> IO (Map TargetId TargetHealth)
getAllTargetHealth ht = Map.map thsHealth <$> readTVarIO (htStates ht)

probeLoop ::
  Dictionary ->
  UpstreamPoolManager ->
  TelemetryHandle ->
  TVar (Map TargetId TargetHealthState) ->
  UpstreamDef ->
  IO ()
probeLoop dict poolMgr tel stVar ud = go
  where
    hc = udStatusServerProbe ud
    go = do
      threadDelay (max 50 (hcIntervalMs hc) * 1000)
      ok <- probeTargetOnce dict poolMgr ud `catch` (\(_ :: SomeException) -> pure False)
      newH <- atomically $ updateHealthState stVar (udId ud) hc ok
      let gaugeVal =
            case newH of
              TargetHealthy -> 1.0
              TargetZombie _ -> 0.5
              TargetDead -> 0.0
      recordGauge tel "airdash.upstream.health" gaugeVal [("target", unTargetId (udId ud))]
      go

-- | Send a single RFC 5997 @Status-Server@ probe to an upstream and verify its
-- response code, Response Authenticator, and @Message-Authenticator@.
probeTargetOnce :: Dictionary -> UpstreamPoolManager -> UpstreamDef -> IO Bool
probeTargetOnce dict poolMgr ud = do
  reqAuth <- generateRequestAuthenticator
  let secret = upstreamSecret ud
      timeoutMs = hcTimeoutMs (udStatusServerProbe ud)
  eResp <- sendToUpstream poolMgr (udId ud) timeoutMs $ \pid ->
    pure (buildStatusServerProbe dict secret pid reqAuth)
  case eResp of
    Left _ -> pure False
    Right resp ->
      let codeOk = pktCode resp == AccessAccept || pktCode resp == AccountingResponse
          authOk = verifyResponseAuth secret reqAuth resp
          maOk = verifyMessageAuthenticator dict secret reqAuth resp
       in pure (codeOk && authOk && maOk)

updateHealthState ::
  TVar (Map TargetId TargetHealthState) ->
  TargetId ->
  HealthCheckConfig ->
  Bool ->
  STM TargetHealth
updateHealthState stVar tid hc ok = do
  m <- readTVar stVar
  let cur = Map.findWithDefault (TargetHealthState TargetHealthy 0 0) tid m
      next =
        if ok
          then
            let okCount = thsConsecOk cur + 1
                newH =
                  case thsHealth cur of
                    TargetDead
                      | okCount >= max 1 (hcRevivalCount hc) -> TargetHealthy
                      | otherwise -> TargetDead
                    _ -> TargetHealthy
             in TargetHealthState newH 0 okCount
          else
            let failCount = thsConsecFail cur + 1
                newH =
                  if failCount >= max 1 (hcUnhealthyThreshold hc)
                    then TargetDead
                    else TargetZombie failCount
             in TargetHealthState newH failCount 0
  writeTVar stVar (Map.insert tid next m)
  pure (thsHealth next)
