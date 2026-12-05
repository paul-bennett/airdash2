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
  , newUpstreamPoolManagerWithConfig
  , setUpstreamReverseCoaHandler
  , closeUpstreamPoolManager
  , syncUpstreamPools
  , buildUpstreamTlsMap
  , syncUpstreamPoolsWithTls
  , syncUpstreamPoolsWithConfig
  , sendToUpstream
  , sendToUpstreamVersioned
  , sendToUpstreamWithRetransmit
  , sendToUpstreamWithRetransmitVersioned
  , upstreamPoolSlotCount
  ) where

import Control.Concurrent (MVar, newMVar, withMVar)
import Control.Concurrent.STM
import Control.Exception (mask_, onException)
import Control.Monad (unless)
import Data.ByteString (ByteString)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Network.Radius'.Crypto (verifyResponseAuth)
import Network.Radius'.Types (Packet (..), PacketId, RadiusProtocolVersion (..), RadiusToken)
import Airdash.Retransmit (RetransmitPolicy)
import Airdash.Transport.RadSec (RadSecClientContext, buildClientRadSecContext, newRadSecClientPoolDynamicWithReverseCoa)
import Airdash.Transport.Stream
import Airdash.Transport.TCP (newTcpClientPoolWithMaxLen)
import Airdash.Transport.UDP
import Airdash.Types

-- | Transport-tagged upstream connection pool for a single configured target.
data UpstreamPool
  = PoolUDP !UpstreamDef !UdpClientPool
  | PoolTCP !UpstreamDef !StreamClientPool
  | PoolRadSec !UpstreamDef !(TVar (Either Text RadSecClientContext)) !StreamClientPool

poolDef :: UpstreamPool -> UpstreamDef
poolDef (PoolUDP d _) = d
poolDef (PoolTCP d _) = d
poolDef (PoolRadSec d _ _) = d

-- | Thread-safe registry mapping each upstream 't:TargetId' to its live 'UpstreamPool'.
data UpstreamPoolManager = UpstreamPoolManager
  { upmPools :: !(TVar (Map TargetId UpstreamPool))
  , upmOnDrop :: !(TargetId -> Text -> IO ())
  , upmOnReverseCoa :: !(TVar (Maybe (UpstreamDef -> ByteString -> IO (Maybe ByteString))))
  , upmSecurity :: !(TVar SecurityConfig)
  , upmClosed :: !(TVar Bool)
  , upmLock :: !(MVar ())
  }

-- | Initialize an 't:UpstreamPoolManager' for the given list of upstream definitions.
newUpstreamPoolManager :: [UpstreamDef] -> IO UpstreamPoolManager
newUpstreamPoolManager = newUpstreamPoolManagerWithDropHook (\_ _ -> pure ())

-- | Initialize an 't:UpstreamPoolManager' invoking @onDrop targetId reason@ whenever
-- an upstream pool reader drops an unsolicited/late (@"unmatched_id"@) or
-- undecodable (@"malformed"@) reply.
newUpstreamPoolManagerWithDropHook :: (TargetId -> Text -> IO ()) -> [UpstreamDef] -> IO UpstreamPoolManager
newUpstreamPoolManagerWithDropHook onDrop =
  newUpstreamPoolManagerWithConfig defaultSecurityConfig onDrop

-- | Like 'newUpstreamPoolManagerWithDropHook', applying the given 't:SecurityConfig'
-- (such as @secMaxStreamPacketLength@) when opening TCP and RadSec pools.
newUpstreamPoolManagerWithConfig :: SecurityConfig -> (TargetId -> Text -> IO ()) -> [UpstreamDef] -> IO UpstreamPoolManager
newUpstreamPoolManagerWithConfig secCfg onDrop defs = mask_ $ do
  revVar <- newTVarIO Nothing
  pairs <- openAll revVar [] defs
  var <- newTVarIO (Map.fromList pairs)
  secVar <- newTVarIO secCfg
  closedVar <- newTVarIO False
  lock <- newMVar ()
  pure UpstreamPoolManager {upmPools = var, upmOnDrop = onDrop, upmOnReverseCoa = revVar, upmSecurity = secVar, upmClosed = closedVar, upmLock = lock}
  where
    openAll _ acc [] = pure (reverse acc)
    openAll revVar acc (d : rest) = do
      p <- openPoolWithTls revVar secCfg onDrop Map.empty d `onException` mapM_ (closePool . snd) acc
      openAll revVar ((udId d, p) : acc) rest

-- | Register an inbound reverse-CoA handler invoked whenever an upstream RadSec
-- target configured with @udReverseCoa = True@ sends a server-initiated
-- @CoA-Request@ or @Disconnect-Request@ down an existing client pool connection.
setUpstreamReverseCoaHandler ::
  UpstreamPoolManager ->
  (UpstreamDef -> ByteString -> IO (Maybe ByteString)) ->
  IO ()
setUpstreamReverseCoaHandler mgr handler =
  atomically (writeTVar (upmOnReverseCoa mgr) (Just handler))

-- | Eagerly build and validate 't:RadSecClientContext' for all RadSec upstreams.
-- Returns @Left err@ on the first invalid/missing certificate, key, CA store, or CRL
-- so hot-reloads fail atomically before mutating live pools.
buildUpstreamTlsMap :: [UpstreamDef] -> IO (Either Text (Map TargetId RadSecClientContext))
buildUpstreamTlsMap = go Map.empty
  where
    go acc [] = pure (Right acc)
    go acc (ud : rest)
      | udTransport ud /= TransportRadSec = go acc rest
      | otherwise = do
          eCtx <- buildClientRadSecContext (udHost ud) (udPort ud) (udTls ud)
          case eCtx of
            Left err -> pure (Left ("RadSec upstream " <> unTargetId (udId ud) <> ": " <> err))
            Right ctx -> go (Map.insert (udId ud) ctx acc) rest

openPoolWithTls ::
  TVar (Maybe (UpstreamDef -> ByteString -> IO (Maybe ByteString))) ->
  SecurityConfig ->
  (TargetId -> Text -> IO ()) ->
  Map TargetId RadSecClientContext ->
  UpstreamDef ->
  IO UpstreamPool
openPoolWithTls revVar secCfg onDrop tlsMap ud =
  let dropFor = onDrop (udId ud)
      maxLen = effectiveUpstreamMaxPacketLen secCfg ud
      mRevHandler =
        if udReverseCoa ud
          then Just $ \raw -> do
            mFn <- readTVarIO revVar
            case mFn of
              Nothing -> pure Nothing
              Just fn -> fn ud raw
          else Nothing
   in case udTransport ud of
        TransportUDP -> PoolUDP ud <$> newUdpClientPoolWithDropHook (udHost ud) (udPort ud) (udMaxPoolSize ud) dropFor
        TransportTCP -> PoolTCP ud <$> newTcpClientPoolWithMaxLen (udHost ud) (udPort ud) (udMaxPoolSize ud) maxLen dropFor
        TransportRadSec -> do
          eCtx <-
            case Map.lookup (udId ud) tlsMap of
              Just c -> pure (Right c)
              Nothing -> buildClientRadSecContext (udHost ud) (udPort ud) (udTls ud)
          tlsVar <- newTVarIO eCtx
          pool <- newRadSecClientPoolDynamicWithReverseCoa (udHost ud) (udPort ud) (udMaxPoolSize ud) maxLen tlsVar dropFor mRevHandler
          pure (PoolRadSec ud tlsVar pool)

closePool :: UpstreamPool -> IO ()
closePool (PoolUDP _ p) = closeUdpClientPool p
closePool (PoolTCP _ p) = closeStreamClientPool p
closePool (PoolRadSec _ _ p) = closeStreamClientPool p

-- | Close all managed upstream pools and clear the manager registry.
closeUpstreamPoolManager :: UpstreamPoolManager -> IO ()
closeUpstreamPoolManager mgr =
  withMVar (upmLock mgr) $ \_ -> mask_ $ do
    pools <- atomically $ do
      writeTVar (upmClosed mgr) True
      m <- readTVar (upmPools mgr)
      writeTVar (upmPools mgr) Map.empty
      pure (Map.elems m)
    mapM_ closePool pools

-- | Reconcile managed upstream pools against a new list of 't:UpstreamDef' entries.
syncUpstreamPools :: UpstreamPoolManager -> [UpstreamDef] -> IO ()
syncUpstreamPools mgr newDefs = syncUpstreamPoolsWithTls mgr newDefs Map.empty

-- | Synchronize upstream pools with a reloaded configuration and freshly built
-- RadSec 't:RadSecClientContext' values. For existing RadSec upstreams at the same endpoint,
-- swaps their 'TVar' in place and gracefully retires existing
-- slots so new connections immediately present rotated client certificates,
-- updated CA stores, CRLs, and ALPN settings while in-flight requests drain with zero downtime.
syncUpstreamPoolsWithTls ::
  UpstreamPoolManager ->
  [UpstreamDef] ->
  Map TargetId RadSecClientContext ->
  IO ()
syncUpstreamPoolsWithTls mgr newDefs tlsMap = do
  secCfg <- readTVarIO (upmSecurity mgr)
  syncUpstreamPoolsWithConfig mgr secCfg newDefs tlsMap

-- | Like 'syncUpstreamPoolsWithTls', also updating the 't:SecurityConfig' used
-- to compute effective RFC 7930 stream packet length caps on TCP/RadSec pools.
syncUpstreamPoolsWithConfig ::
  UpstreamPoolManager ->
  SecurityConfig ->
  [UpstreamDef] ->
  Map TargetId RadSecClientContext ->
  IO ()
syncUpstreamPoolsWithConfig mgr newSecCfg newDefs tlsMap =
  withMVar (upmLock mgr) $ \_ -> mask_ $ do
    closed <- readTVarIO (upmClosed mgr)
    unless closed $ do
      let var = upmPools mgr
          onDrop = upmOnDrop mgr
          revVar = upmOnReverseCoa mgr
      oldMap <- readTVarIO var
      oldSecCfg <- readTVarIO (upmSecurity mgr)
      let newDefMap = Map.fromList [(udId d, d) | d <- newDefs]
          removed = Map.elems (Map.difference oldMap newDefMap)
          sameMaxLen oldD d =
            effectiveUpstreamMaxPacketLen oldSecCfg oldD == effectiveUpstreamMaxPacketLen newSecCfg d
          reconcile _ accRebuilt accReplaced [] =
            pure (reverse accRebuilt, reverse accReplaced)
          reconcile accOpened accRebuilt accReplaced (d : rest) =
            case Map.lookup (udId d) oldMap of
              Just (PoolRadSec oldD tlsVar pool)
                | udTransport d == TransportRadSec
                    && udHost oldD == udHost d
                    && udPort oldD == udPort d
                    && udMaxPoolSize oldD == udMaxPoolSize d
                    && udReverseCoa oldD == udReverseCoa d
                    && sameMaxLen oldD d -> do
                    case Map.lookup (udId d) tlsMap of
                      Just newCtx -> do
                        atomically (writeTVar tlsVar (Right newCtx))
                        retireStreamPoolSlots pool
                      Nothing -> pure ()
                    reconcile accOpened ((udId d, PoolRadSec d tlsVar pool) : accRebuilt) accReplaced rest
              Just existing | poolDef existing == d && sameMaxLen (poolDef existing) d ->
                reconcile accOpened ((udId d, existing) : accRebuilt) accReplaced rest
              Just existing -> do
                newPool <- openPoolWithTls revVar newSecCfg onDrop tlsMap d `onException` mapM_ closePool accOpened
                reconcile (newPool : accOpened) ((udId d, newPool) : accRebuilt) (existing : accReplaced) rest
              Nothing -> do
                newPool <- openPoolWithTls revVar newSecCfg onDrop tlsMap d `onException` mapM_ closePool accOpened
                reconcile (newPool : accOpened) ((udId d, newPool) : accRebuilt) accReplaced rest
      (rebuilt, replaced) <- reconcile [] [] [] newDefs
      atomically $ do
        writeTVar (upmSecurity mgr) newSecCfg
        writeTVar var (Map.fromList rebuilt)
      mapM_ closePool (removed <> replaced)

-- | Send a single-shot request to the named upstream target with a millisecond timeout,
-- authenticating each candidate reply against the upstream's shared secret before resolving.
sendToUpstream ::
  UpstreamPoolManager ->
  TargetId ->
  Int ->
  (PacketId -> IO Packet) ->
  IO (Either Text Packet)
sendToUpstream mgr tid timeoutMs buildPkt =
  fmap snd <$> sendToUpstreamVersioned mgr tid timeoutMs (\_ pid _ -> buildPkt pid)

-- | Version-aware variant of 'sendToUpstream', passing the upstream connection's
-- negotiated 'RadiusProtocolVersion' and allocated 'PacketId' or 16-byte 'RadiusToken'.
-- On RFC 9765 'Radius11' RadSec connections, skips MD5 response verification and
-- validates exact 16-byte Token correlation instead.
sendToUpstreamVersioned ::
  UpstreamPoolManager ->
  TargetId ->
  Int ->
  (RadiusProtocolVersion -> PacketId -> Maybe RadiusToken -> IO Packet) ->
  IO (Either Text (RadiusProtocolVersion, Packet))
sendToUpstreamVersioned mgr tid timeoutMs buildPkt = do
  mPool <- Map.lookup tid <$> readTVarIO (upmPools mgr)
  let verifyFor ud Radius10 req resp = verifyResponseAuth (upstreamSecret ud) (pktAuthenticator req) resp
      verifyFor _ Radius11 req resp = pktAuthenticator req == pktAuthenticator resp
  case mPool of
    Nothing -> pure (Left ("Unknown upstream target: " <> unTargetId tid))
    Just (PoolUDP ud p) ->
      fmap (Radius10,) <$> sendViaUdpPoolVerified p timeoutMs (verifyFor ud Radius10) (\pid -> buildPkt Radius10 pid Nothing)
    Just (PoolTCP ud p) ->
      sendViaStreamPoolVersioned p timeoutMs (verifyFor ud) buildPkt
    Just (PoolRadSec ud _ p) ->
      sendViaStreamPoolVersioned p timeoutMs (verifyFor ud) buildPkt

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
sendToUpstreamWithRetransmit mgr tid policy onAttempt buildPkt =
  fmap (\(_, p, n) -> (p, n))
    <$> sendToUpstreamWithRetransmitVersioned mgr tid policy onAttempt (\_ pid _ elapsed -> buildPkt pid elapsed)

-- | Version-aware variant of 'sendToUpstreamWithRetransmit' returning
-- @(negotiatedVersion, responsePacket, retransmitCount)@.
sendToUpstreamWithRetransmitVersioned ::
  UpstreamPoolManager ->
  TargetId ->
  RetransmitPolicy ->
  (Int -> Int -> IO ()) ->
  (RadiusProtocolVersion -> PacketId -> Maybe RadiusToken -> Int -> IO Packet) ->
  IO (Either Text (RadiusProtocolVersion, Packet, Int))
sendToUpstreamWithRetransmitVersioned mgr tid policy onAttempt buildPkt = do
  mPool <- Map.lookup tid <$> readTVarIO (upmPools mgr)
  let verifyFor ud Radius10 req resp = verifyResponseAuth (upstreamSecret ud) (pktAuthenticator req) resp
      verifyFor _ Radius11 req resp = pktAuthenticator req == pktAuthenticator resp
  case mPool of
    Nothing -> pure (Left ("Unknown upstream target: " <> unTargetId tid))
    Just (PoolUDP ud p) ->
      fmap (\(resp, n) -> (Radius10, resp, n))
        <$> sendViaUdpPoolWithRetransmitVerified p policy (verifyFor ud Radius10) onAttempt (\pid elapsed -> buildPkt Radius10 pid Nothing elapsed)
    Just (PoolTCP ud p) ->
      sendViaStreamPoolWithRetransmitVersioned p policy (verifyFor ud) onAttempt buildPkt
    Just (PoolRadSec ud _ p) ->
      sendViaStreamPoolWithRetransmitVersioned p policy (verifyFor ud) onAttempt buildPkt

-- | Return the current number of active socket/connection slots for the given upstream target.
upstreamPoolSlotCount :: UpstreamPoolManager -> TargetId -> IO Int
upstreamPoolSlotCount mgr tid = do
  mPool <- Map.lookup tid <$> readTVarIO (upmPools mgr)
  case mPool of
    Nothing -> pure 0
    Just (PoolUDP _ p) -> udpPoolSlotCount p
    Just (PoolTCP _ p) -> streamPoolSlotCount p
    Just (PoolRadSec _ _ p) -> streamPoolSlotCount p
