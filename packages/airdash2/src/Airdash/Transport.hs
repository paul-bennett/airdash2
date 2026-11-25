{-# LANGUAGE OverloadedStrings #-}

module Airdash.Transport
  ( UpstreamPool (..)
  , UpstreamPoolManager
  , newUpstreamPoolManager
  , closeUpstreamPoolManager
  , syncUpstreamPools
  , sendToUpstream
  , sendToUpstreamWithRetransmit
  , upstreamPoolSlotCount
  ) where

import Control.Concurrent.STM
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Network.Radius'.Types (Packet, PacketId)
import Airdash.Retransmit (RetransmitPolicy)
import Airdash.Transport.RadSec (newRadSecClientPool)
import Airdash.Transport.Stream
import Airdash.Transport.TCP (newTcpClientPool)
import Airdash.Transport.UDP
import Airdash.Types

data UpstreamPool
  = PoolUDP !UpstreamDef !UdpClientPool
  | PoolTCP !UpstreamDef !StreamClientPool
  | PoolRadSec !UpstreamDef !StreamClientPool

poolDef :: UpstreamPool -> UpstreamDef
poolDef (PoolUDP d _) = d
poolDef (PoolTCP d _) = d
poolDef (PoolRadSec d _) = d

newtype UpstreamPoolManager = UpstreamPoolManager (TVar (Map TargetId UpstreamPool))

newUpstreamPoolManager :: [UpstreamDef] -> IO UpstreamPoolManager
newUpstreamPoolManager defs = do
  pairs <- traverse (\d -> (udId d,) <$> openPool d) defs
  UpstreamPoolManager <$> newTVarIO (Map.fromList pairs)

openPool :: UpstreamDef -> IO UpstreamPool
openPool ud =
  case udTransport ud of
    TransportUDP -> PoolUDP ud <$> newUdpClientPool (udHost ud) (udPort ud) (udMaxPoolSize ud)
    TransportTCP -> PoolTCP ud <$> newTcpClientPool (udHost ud) (udPort ud) (udMaxPoolSize ud)
    TransportRadSec -> PoolRadSec ud <$> newRadSecClientPool (udHost ud) (udPort ud) (udMaxPoolSize ud) (udTls ud)

closePool :: UpstreamPool -> IO ()
closePool (PoolUDP _ p) = closeUdpClientPool p
closePool (PoolTCP _ p) = closeStreamClientPool p
closePool (PoolRadSec _ p) = closeStreamClientPool p

closeUpstreamPoolManager :: UpstreamPoolManager -> IO ()
closeUpstreamPoolManager (UpstreamPoolManager var) = do
  pools <- atomically $ do
    m <- readTVar var
    writeTVar var Map.empty
    pure (Map.elems m)
  mapM_ closePool pools

syncUpstreamPools :: UpstreamPoolManager -> [UpstreamDef] -> IO ()
syncUpstreamPools (UpstreamPoolManager var) newDefs = do
  oldMap <- readTVarIO var
  let newDefMap = Map.fromList [(udId d, d) | d <- newDefs]
      removed = Map.elems (Map.difference oldMap newDefMap)
  rebuilt <-
    traverse
      ( \d ->
          case Map.lookup (udId d) oldMap of
            Just existing | poolDef existing == d -> pure (udId d, existing)
            Just existing -> do
              closePool existing
              (udId d,) <$> openPool d
            Nothing -> (udId d,) <$> openPool d
      )
      newDefs
  atomically $ writeTVar var (Map.fromList rebuilt)
  mapM_ closePool removed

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
    Just (PoolRadSec _ p) -> sendViaStreamPool p timeoutMs buildPkt

-- | Send a request to an upstream using an RFC 5080 'RetransmitPolicy'.
-- On UDP, preserves the exact 'PacketId' and 'Authenticator' across retransmits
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
    Just (PoolRadSec _ p) -> sendViaStreamPoolWithRetransmit p policy onAttempt buildPkt

upstreamPoolSlotCount :: UpstreamPoolManager -> TargetId -> IO Int
upstreamPoolSlotCount (UpstreamPoolManager var) tid = do
  mPool <- Map.lookup tid <$> readTVarIO var
  case mPool of
    Nothing -> pure 0
    Just (PoolUDP _ p) -> udpPoolSlotCount p
    Just (PoolTCP _ p) -> streamPoolSlotCount p
    Just (PoolRadSec _ p) -> streamPoolSlotCount p
