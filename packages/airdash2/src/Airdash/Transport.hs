{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Transport
-- Description : Unified UDP, TCP, and RadSec upstream connection pool manager
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Manages the live set of pooled upstream RADIUS transports across UDP, TCP
-- (RFC 6613), and RadSec (RFC 6614), supporting atomic configuration
-- synchronization and zero-downtime RadSec TLS certificate rotation.
module Airdash.Transport
  ( UpstreamPool (..)
  , UpstreamPoolManager
  , newUpstreamPoolManager
  , newUpstreamPoolManagerWithDropHook
  , closeUpstreamPoolManager
  , syncUpstreamPools
  , buildUpstreamTlsMap
  , syncUpstreamPoolsWithTls
  , sendToUpstream
  , sendToUpstreamWithRetransmit
  , upstreamPoolSlotCount
  ) where

import Control.Concurrent.STM
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Network.Radius'.Crypto (verifyResponseAuth)
import Network.Radius'.Types (Packet (..), PacketId)
import Network.TLS qualified as TLS
import Airdash.Retransmit (RetransmitPolicy)
import Airdash.Transport.RadSec (buildClientTlsParams, newRadSecClientPoolDynamicWithDropHook)
import Airdash.Transport.Stream
import Airdash.Transport.TCP (newTcpClientPoolWithDropHook)
import Airdash.Transport.UDP
import Airdash.Types

-- | Transport-tagged upstream connection pool for a single configured target.
data UpstreamPool
  = PoolUDP !UpstreamDef !UdpClientPool
  | PoolTCP !UpstreamDef !StreamClientPool
  | PoolRadSec !UpstreamDef !(TVar (Either Text TLS.ClientParams)) !StreamClientPool

poolDef :: UpstreamPool -> UpstreamDef
poolDef (PoolUDP d _) = d
poolDef (PoolTCP d _) = d
poolDef (PoolRadSec d _ _) = d

-- | Thread-safe registry mapping each upstream 't:TargetId' to its live 'UpstreamPool'.
data UpstreamPoolManager = UpstreamPoolManager
  { upmPools :: !(TVar (Map TargetId UpstreamPool))
  , upmOnDrop :: !(TargetId -> Text -> IO ())
  }

-- | Initialize an 't:UpstreamPoolManager' for the given list of upstream definitions.
newUpstreamPoolManager :: [UpstreamDef] -> IO UpstreamPoolManager
newUpstreamPoolManager = newUpstreamPoolManagerWithDropHook (\_ _ -> pure ())

-- | Initialize an 't:UpstreamPoolManager' invoking @onDrop targetId reason@ whenever
-- an upstream pool reader drops an unsolicited/late (@"unmatched_id"@) or
-- undecodable (@"malformed"@) reply.
newUpstreamPoolManagerWithDropHook :: (TargetId -> Text -> IO ()) -> [UpstreamDef] -> IO UpstreamPoolManager
newUpstreamPoolManagerWithDropHook onDrop defs = do
  pairs <- traverse (\d -> (udId d,) <$> openPoolWithTls onDrop Map.empty d) defs
  var <- newTVarIO (Map.fromList pairs)
  pure UpstreamPoolManager {upmPools = var, upmOnDrop = onDrop}

-- | Eagerly build and validate 'TLS.ClientParams' for all RadSec upstreams.
-- Returns @Left err@ on the first invalid/missing certificate, key, or CA store
-- so hot-reloads fail atomically before mutating live pools.
buildUpstreamTlsMap :: [UpstreamDef] -> IO (Either Text (Map TargetId TLS.ClientParams))
buildUpstreamTlsMap = go Map.empty
  where
    go acc [] = pure (Right acc)
    go acc (ud : rest)
      | udTransport ud /= TransportRadSec = go acc rest
      | otherwise = do
          eParams <- buildClientTlsParams (udHost ud) (udPort ud) (udTls ud)
          case eParams of
            Left err -> pure (Left ("RadSec upstream " <> unTargetId (udId ud) <> ": " <> err))
            Right params -> go (Map.insert (udId ud) params acc) rest

openPoolWithTls :: (TargetId -> Text -> IO ()) -> Map TargetId TLS.ClientParams -> UpstreamDef -> IO UpstreamPool
openPoolWithTls onDrop tlsMap ud =
  let dropFor = onDrop (udId ud)
   in case udTransport ud of
        TransportUDP -> PoolUDP ud <$> newUdpClientPoolWithDropHook (udHost ud) (udPort ud) (udMaxPoolSize ud) dropFor
        TransportTCP -> PoolTCP ud <$> newTcpClientPoolWithDropHook (udHost ud) (udPort ud) (udMaxPoolSize ud) dropFor
        TransportRadSec -> do
          eParams <-
            case Map.lookup (udId ud) tlsMap of
              Just p -> pure (Right p)
              Nothing -> buildClientTlsParams (udHost ud) (udPort ud) (udTls ud)
          tlsVar <- newTVarIO eParams
          pool <- newRadSecClientPoolDynamicWithDropHook (udHost ud) (udPort ud) (udMaxPoolSize ud) tlsVar dropFor
          pure (PoolRadSec ud tlsVar pool)

closePool :: UpstreamPool -> IO ()
closePool (PoolUDP _ p) = closeUdpClientPool p
closePool (PoolTCP _ p) = closeStreamClientPool p
closePool (PoolRadSec _ _ p) = closeStreamClientPool p

-- | Close all managed upstream pools and clear the manager registry.
closeUpstreamPoolManager :: UpstreamPoolManager -> IO ()
closeUpstreamPoolManager mgr = do
  pools <- atomically $ do
    m <- readTVar (upmPools mgr)
    writeTVar (upmPools mgr) Map.empty
    pure (Map.elems m)
  mapM_ closePool pools

-- | Reconcile managed upstream pools against a new list of 't:UpstreamDef' entries.
syncUpstreamPools :: UpstreamPoolManager -> [UpstreamDef] -> IO ()
syncUpstreamPools mgr newDefs = syncUpstreamPoolsWithTls mgr newDefs Map.empty

-- | Synchronize upstream pools with a reloaded configuration and freshly built
-- RadSec 'TLS.ClientParams'. For existing RadSec upstreams at the same endpoint,
-- swaps their 'TVar TLS.ClientParams' in place and gracefully retires existing
-- slots so new connections immediately present rotated client certificates and
-- updated CA stores while in-flight requests drain with zero downtime.
syncUpstreamPoolsWithTls ::
  UpstreamPoolManager ->
  [UpstreamDef] ->
  Map TargetId TLS.ClientParams ->
  IO ()
syncUpstreamPoolsWithTls mgr newDefs tlsMap = do
  let var = upmPools mgr
      onDrop = upmOnDrop mgr
  oldMap <- readTVarIO var
  let newDefMap = Map.fromList [(udId d, d) | d <- newDefs]
      removed = Map.elems (Map.difference oldMap newDefMap)
  rebuiltWithEvicted <-
    traverse
      ( \d ->
          case Map.lookup (udId d) oldMap of
            Just (PoolRadSec oldD tlsVar pool)
              | udTransport d == TransportRadSec
                  && udHost oldD == udHost d
                  && udPort oldD == udPort d
                  && udMaxPoolSize oldD == udMaxPoolSize d -> do
                  case Map.lookup (udId d) tlsMap of
                    Just newParams -> do
                      atomically (writeTVar tlsVar (Right newParams))
                      retireStreamPoolSlots pool
                    Nothing -> pure ()
                  pure ((udId d, PoolRadSec d tlsVar pool), Nothing)
            Just existing | poolDef existing == d -> pure ((udId d, existing), Nothing)
            Just existing -> do
              newPool <- openPoolWithTls onDrop tlsMap d
              pure ((udId d, newPool), Just existing)
            Nothing -> do
              newPool <- openPoolWithTls onDrop tlsMap d
              pure ((udId d, newPool), Nothing)
      )
      newDefs
  let rebuilt = map fst rebuiltWithEvicted
      replaced = [p | (_, Just p) <- rebuiltWithEvicted]
  atomically $ writeTVar var (Map.fromList rebuilt)
  mapM_ closePool (removed <> replaced)

-- | Send a single-shot request to the named upstream target with a millisecond timeout,
-- authenticating each candidate reply against the upstream's shared secret before resolving.
sendToUpstream ::
  UpstreamPoolManager ->
  TargetId ->
  Int ->
  (PacketId -> IO Packet) ->
  IO (Either Text Packet)
sendToUpstream mgr tid timeoutMs buildPkt = do
  mPool <- Map.lookup tid <$> readTVarIO (upmPools mgr)
  let verifyFor ud req resp = verifyResponseAuth (upstreamSecret ud) (pktAuthenticator req) resp
  case mPool of
    Nothing -> pure (Left ("Unknown upstream target: " <> unTargetId tid))
    Just (PoolUDP ud p) -> sendViaUdpPoolVerified p timeoutMs (verifyFor ud) buildPkt
    Just (PoolTCP ud p) -> sendViaStreamPoolVerified p timeoutMs (verifyFor ud) buildPkt
    Just (PoolRadSec ud _ p) -> sendViaStreamPoolVerified p timeoutMs (verifyFor ud) buildPkt

-- | Send a request to an upstream using an RFC 5080 'RetransmitPolicy',
-- authenticating each candidate reply against the upstream's shared secret before resolving.
-- On UDP, preserves the exact 'PacketId' and @Authenticator@ across retransmits
-- on the same socket slot so upstream RFC 5080 dedup caches recognize retries.
-- Returns @(responsePacket, retransmitCount)@.
sendToUpstreamWithRetransmit ::
  UpstreamPoolManager ->
  TargetId ->
  RetransmitPolicy ->
  (Int -> Int -> IO ()) ->
  (PacketId -> Int -> IO Packet) ->
  IO (Either Text (Packet, Int))
sendToUpstreamWithRetransmit mgr tid policy onAttempt buildPkt = do
  mPool <- Map.lookup tid <$> readTVarIO (upmPools mgr)
  let verifyFor ud req resp = verifyResponseAuth (upstreamSecret ud) (pktAuthenticator req) resp
  case mPool of
    Nothing -> pure (Left ("Unknown upstream target: " <> unTargetId tid))
    Just (PoolUDP ud p) -> sendViaUdpPoolWithRetransmitVerified p policy (verifyFor ud) onAttempt buildPkt
    Just (PoolTCP ud p) -> sendViaStreamPoolWithRetransmitVerified p policy (verifyFor ud) onAttempt buildPkt
    Just (PoolRadSec ud _ p) -> sendViaStreamPoolWithRetransmitVerified p policy (verifyFor ud) onAttempt buildPkt

-- | Return the current number of active socket/connection slots for the given upstream target.
upstreamPoolSlotCount :: UpstreamPoolManager -> TargetId -> IO Int
upstreamPoolSlotCount mgr tid = do
  mPool <- Map.lookup tid <$> readTVarIO (upmPools mgr)
  case mPool of
    Nothing -> pure 0
    Just (PoolUDP _ p) -> udpPoolSlotCount p
    Just (PoolTCP _ p) -> streamPoolSlotCount p
    Just (PoolRadSec _ _ p) -> streamPoolSlotCount p
