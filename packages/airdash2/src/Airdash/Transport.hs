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
import Network.Radius'.Types (Packet, PacketId)
import Network.TLS qualified as TLS
import Airdash.Retransmit (RetransmitPolicy)
import Airdash.Transport.RadSec (buildClientTlsParams, newRadSecClientPoolDynamic)
import Airdash.Transport.Stream
import Airdash.Transport.TCP (newTcpClientPool)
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
newtype UpstreamPoolManager = UpstreamPoolManager (TVar (Map TargetId UpstreamPool))

-- | Initialize an 't:UpstreamPoolManager' for the given list of upstream definitions.
newUpstreamPoolManager :: [UpstreamDef] -> IO UpstreamPoolManager
newUpstreamPoolManager defs = do
  pairs <- traverse (\d -> (udId d,) <$> openPoolWithTls Map.empty d) defs
  UpstreamPoolManager <$> newTVarIO (Map.fromList pairs)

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

openPoolWithTls :: Map TargetId TLS.ClientParams -> UpstreamDef -> IO UpstreamPool
openPoolWithTls tlsMap ud =
  case udTransport ud of
    TransportUDP -> PoolUDP ud <$> newUdpClientPool (udHost ud) (udPort ud) (udMaxPoolSize ud)
    TransportTCP -> PoolTCP ud <$> newTcpClientPool (udHost ud) (udPort ud) (udMaxPoolSize ud)
    TransportRadSec -> do
      eParams <-
        case Map.lookup (udId ud) tlsMap of
          Just p -> pure (Right p)
          Nothing -> buildClientTlsParams (udHost ud) (udPort ud) (udTls ud)
      tlsVar <- newTVarIO eParams
      pool <- newRadSecClientPoolDynamic (udHost ud) (udPort ud) (udMaxPoolSize ud) tlsVar
      pure (PoolRadSec ud tlsVar pool)

closePool :: UpstreamPool -> IO ()
closePool (PoolUDP _ p) = closeUdpClientPool p
closePool (PoolTCP _ p) = closeStreamClientPool p
closePool (PoolRadSec _ _ p) = closeStreamClientPool p

-- | Close all managed upstream pools and clear the manager registry.
closeUpstreamPoolManager :: UpstreamPoolManager -> IO ()
closeUpstreamPoolManager (UpstreamPoolManager var) = do
  pools <- atomically $ do
    m <- readTVar var
    writeTVar var Map.empty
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
syncUpstreamPoolsWithTls (UpstreamPoolManager var) newDefs tlsMap = do
  oldMap <- readTVarIO var
  let newDefMap = Map.fromList [(udId d, d) | d <- newDefs]
      removed = Map.elems (Map.difference oldMap newDefMap)
  rebuilt <-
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
                  pure (udId d, PoolRadSec d tlsVar pool)
            Just existing | poolDef existing == d -> pure (udId d, existing)
            Just existing -> do
              closePool existing
              (udId d,) <$> openPoolWithTls tlsMap d
            Nothing -> (udId d,) <$> openPoolWithTls tlsMap d
      )
      newDefs
  atomically $ writeTVar var (Map.fromList rebuilt)
  mapM_ closePool removed

-- | Send a single-shot request to the named upstream target with a millisecond timeout.
sendToUpstream ::
  UpstreamPoolManager ->
  TargetId ->
  Int ->
  (PacketId -> IO Packet) ->
  IO (Either Text Packet)
sendToUpstream (UpstreamPoolManager var) tid timeoutMs buildPkt = do
  mPool <- Map.lookup tid <$> readTVarIO var
  case mPool of
    Nothing -> pure (Left ("Unknown upstream target: " <> unTargetId tid))
    Just (PoolUDP _ p) -> sendViaUdpPool p timeoutMs buildPkt
    Just (PoolTCP _ p) -> sendViaStreamPool p timeoutMs buildPkt
    Just (PoolRadSec _ _ p) -> sendViaStreamPool p timeoutMs buildPkt

-- | Send a request to an upstream using an RFC 5080 'RetransmitPolicy'.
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
sendToUpstreamWithRetransmit (UpstreamPoolManager var) tid policy onAttempt buildPkt = do
  mPool <- Map.lookup tid <$> readTVarIO var
  case mPool of
    Nothing -> pure (Left ("Unknown upstream target: " <> unTargetId tid))
    Just (PoolUDP _ p) -> sendViaUdpPoolWithRetransmit p policy onAttempt buildPkt
    Just (PoolTCP _ p) -> sendViaStreamPoolWithRetransmit p policy onAttempt buildPkt
    Just (PoolRadSec _ _ p) -> sendViaStreamPoolWithRetransmit p policy onAttempt buildPkt

-- | Return the current number of active socket/connection slots for the given upstream target.
upstreamPoolSlotCount :: UpstreamPoolManager -> TargetId -> IO Int
upstreamPoolSlotCount (UpstreamPoolManager var) tid = do
  mPool <- Map.lookup tid <$> readTVarIO var
  case mPool of
    Nothing -> pure 0
    Just (PoolUDP _ p) -> udpPoolSlotCount p
    Just (PoolTCP _ p) -> streamPoolSlotCount p
    Just (PoolRadSec _ _ p) -> streamPoolSlotCount p
