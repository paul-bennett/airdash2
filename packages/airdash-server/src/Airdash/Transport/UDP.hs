{-# LANGUAGE OverloadedStrings #-}
{-# OPTIONS_GHC -O2 #-}

-- |
-- Module      : Airdash.Transport.UDP
-- Description : Tuned UDP RADIUS listener and auto-scaling multi-socket upstream client pool
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Implements the high-throughput UDP listener with tuned socket buffers and
-- bounded concurrency, plus an auto-scaling multi-socket upstream UDP client
-- pool supporting >256 concurrent in-flight requests and RFC 5080 §2.2.1
-- same-socket retransmissions.
module Airdash.Transport.UDP
  ( -- * UDP Listener (with SO_REUSEADDR & tuned SO_RCVBUF/SO_SNDBUF)
    startUdpListener
  , startUdpListenerWithOptions
  , startUdpListenerWithFilter
  , startUdpListenerWithCounter
  , startUdpListenerReusePort
  , startUdpListenerReusePortResolved
  , ShardedCounter
  , newShardedCounter
  , shardedTryAcquire
  , shardedTryAcquireOn
  , shardedRelease
  , shardedReadTotal
  , sockAddrToPeer

    -- * Auto-Scaling Multi-Socket UDP Upstream Pool (>256 concurrent IDs)
  , UdpClientPool
  , newUdpClientPool
  , newUdpClientPoolWithDropHook
  , closeUdpClientPool
  , sendViaUdpPool
  , sendViaUdpPoolVerified
  , sendViaUdpPoolWithRetransmit
  , sendViaUdpPoolWithRetransmitVerified
  , udpPoolSlotCount
  ) where

import Control.Concurrent (forkIOWithUnmask, getNumCapabilities, myThreadId, threadCapability)
import Control.Concurrent.Async (Async, async, asyncOn, asyncThreadId, cancel)
import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, bracket, bracketOnError, catch, finally, fromException, mask, mask_, onException, throwIO, try)
import Control.Monad (unless, when)
import Data.Bits (shiftR, (.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef)
import Data.IntMap.Strict (IntMap)
import Data.IntMap.Strict qualified as IntMap
import Data.Text (Text)
import Data.Text qualified as T
import Data.Vector (Vector)
import Data.Vector qualified as V
import Data.Word (Word64, Word8)
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Ptr (castPtr)
import GHC.Clock (getMonotonicTimeNSec)
import Network.Radius'.Types (Packet (..), PacketCode (..), PacketId)
import Network.Radius'.Wire (decodePacket, encodePacketStrict)
import Network.Socket (AddrInfo (..), SockAddr (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import Numeric (showHex)
import System.Timeout (timeout)
import Airdash.Retransmit
import Airdash.Transport.Dial (dialUdpHappyEyeballs)
import Airdash.Transport.Stream (IdMask256, allocIdFromMaskFrom, applyIpv6OnlyOption, freeIdInMask, fullIdMask)
import Airdash.Types (PeerAddr (..))

-- | Default 4 MiB kernel UDP socket buffer target (silently falls back to OS max).
defaultSocketBufBytes :: Int
defaultSocketBufBytes = 4 * 1024 * 1024

tuneUdpSocket :: Socket -> IO ()
tuneUdpSocket sock = do
  Sock.setSocketOption sock Sock.RecvBuffer defaultSocketBufBytes `catch` (\(_ :: SomeException) -> pure ())
  Sock.setSocketOption sock Sock.SendBuffer defaultSocketBufBytes `catch` (\(_ :: SomeException) -> pure ())

closeUdpSocketQuietly :: Socket -> IO ()
closeUdpSocketQuietly s = Sock.close s `catch` (\(_ :: SomeException) -> pure ())

-- | Bind and start a UDP RADIUS listener with tuned socket buffers and bounded
-- per-datagram concurrency, returning @(boundPort, socket, workerAsync)@.
-- Uses the host OS default for @IPV6_V6ONLY@ on IPv6 binds.
startUdpListener ::
  String ->
  Int ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Int, Socket, Async ())
startUdpListener = startUdpListenerWithOptions Nothing

-- | Like 'startUdpListener', with an optional explicit @IPV6_V6ONLY@ socket
-- option for @AF_INET6@ binds (@Just True@ = IPv6-only, @Just False@ =
-- dual-stack, @Nothing@ = host OS default).
startUdpListenerWithOptions ::
  Maybe Bool ->
  String ->
  Int ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Int, Socket, Async ())
startUdpListenerWithOptions mIpv6Only =
  startUdpListenerWithFilter mIpv6Only (\_ -> pure True)

-- | Like 'startUdpListenerWithOptions', additionally invoking a synchronous
-- peer allowlist predicate @allowPeer peer@ before spawning a per-datagram
-- worker thread so spoofed datagrams from unknown IPs cannot consume thread
-- or in-flight slots.
startUdpListenerWithFilter ::
  Maybe Bool ->
  (PeerAddr -> IO Bool) ->
  String ->
  Int ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Int, Socket, Async ())
startUdpListenerWithFilter mIpv6Only allowPeer host port onDatagram = do
  inFlightVar <- newTVarIO (0 :: Int)
  startUdpListenerWithCounter mIpv6Only allowPeer inFlightVar host port onDatagram

-- | Like 'startUdpListenerWithFilter', using a caller-supplied 'TVar' @Int@
-- to track admitted UDP datagrams synchronously from receipt through reply
-- transmission for race-free graceful shutdown draining.
startUdpListenerWithCounter ::
  Maybe Bool ->
  (PeerAddr -> IO Bool) ->
  TVar Int ->
  String ->
  Int ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Int, Socket, Async ())
startUdpListenerWithCounter mIpv6Only allowPeer inFlightVar host port onDatagram = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
  addrs <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
  case addrs of
    [] -> ioError (userError ("Cannot resolve UDP listener address: " <> host))
    (ai : _) ->
      bracketOnError (Sock.openSocket ai) closeUdpSocketQuietly $ \sock -> do
        Sock.setSocketOption sock Sock.ReuseAddr 1
        applyIpv6OnlyOption sock ai mIpv6Only
        tuneUdpSocket sock
        Sock.bind sock (addrAddress ai)
        boundPort <- fromIntegral <$> Sock.socketPort sock
        worker <- async (loop sock)
        pure (boundPort, sock, worker)
  where
    maxUdpInFlight :: Int
    maxUdpInFlight = 16384

    loop sock = allocaBytes 4096 $ \buf -> go buf
      where
        go buf = do
          (n, peerSa) <- Sock.recvBufFrom sock buf 4096
          let peer = sockAddrToPeer peerSa
          peerOk <- allowPeer peer `catchSync` (\_ -> pure False)
          if not peerOk
            then go buf
            else do
              raw <- BS.packCStringLen (castPtr buf, n)
              mask_ $ do
                admitted <- atomically $ do
                  cur <- readTVar inFlightVar
                  if cur >= maxUdpInFlight
                    then pure False
                    else do
                      writeTVar inFlightVar (cur + 1)
                      pure True
                if not admitted
                  then pure ()
                  else
                    ( do
                        _ <- forkIOWithUnmask $ \restore ->
                          ( restore $ do
                              mReply <- onDatagram peer raw `catchSync` (\_ -> pure Nothing)
                              case mReply of
                                Nothing -> pure ()
                                Just replyBytes ->
                                  SB.sendAllTo sock replyBytes peerSa `catchSync` (\_ -> pure ())
                          )
                            `finally` atomically (modifyTVar' inFlightVar (\c -> max 0 (c - 1)))
                        pure ()
                    )
                      `onException` atomically (modifyTVar' inFlightVar (\c -> max 0 (c - 1)))
              go buf

-- | Multi-core @SO_REUSEPORT@ UDP listener binding @N@ independent receive
-- sockets to the same port and pinning one worker per GHC capability (#170).
--
-- Passing @numWorkers <= 0@ automatically matches 'getNumCapabilities'. Falls
-- back transparently to a single socket if the OS does not support @SO_REUSEPORT@
-- or @effWorkers <= 1@.
startUdpListenerReusePort ::
  Maybe Bool ->
  Int ->
  (PeerAddr -> IO Bool) ->
  TVar Int ->
  String ->
  Int ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Int, [Socket], [Async ()])
startUdpListenerReusePort mIpv6Only reqWorkers allowPeer inFlightVar host port onDatagram = do
  caps <- getNumCapabilities
  let effWorkers = if reqWorkers <= 0 then max 1 caps else reqWorkers
      canReusePort = Sock.isSupportedSocketOption Sock.ReusePort
  if effWorkers <= 1 || not canReusePort
    then do
      (p, s, w) <- startUdpListenerWithCounter mIpv6Only allowPeer inFlightVar host port onDatagram
      pure (p, [s], [w])
    else do
      let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
      addrs <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
      case addrs of
        [] -> ioError (userError ("Cannot resolve UDP listener address: " <> host))
        (ai0 : _) -> do
          let openBound targetAi =
                bracketOnError (Sock.openSocket targetAi) closeUdpSocketQuietly $ \sock -> do
                  Sock.setSocketOption sock Sock.ReuseAddr 1
                  when canReusePort (Sock.setSocketOption sock Sock.ReusePort 1)
                  applyIpv6OnlyOption sock targetAi mIpv6Only
                  tuneUdpSocket sock
                  Sock.bind sock (addrAddress targetAi)
                  pure sock
          s0 <- openBound ai0
          boundPort <- fromIntegral <$> Sock.socketPort s0
          addrsFixed <- Sock.getAddrInfo (Just hints) (Just host) (Just (show boundPort))
          let aiFixed = case addrsFixed of
                (a : _) -> a
                [] -> ai0
              openRest 0 acc = pure (reverse acc)
              openRest k acc = do
                sk <- openBound aiFixed `onException` mapM_ closeUdpSocketQuietly acc
                openRest (k - 1) (sk : acc)
          restSocks <- openRest (effWorkers - 1) [] `onException` closeUdpSocketQuietly s0
          let allSocks = s0 : restSocks
          workers <-
            mapM
              (\(idx, s) -> asyncOn idx (udpLoop s))
              (zip [0 ..] allSocks)
              `onException` mapM_ closeUdpSocketQuietly allSocks
          pure (boundPort, allSocks, workers)
  where
    maxUdpInFlight :: Int
    maxUdpInFlight = 16384

    udpLoop sock = allocaBytes 4096 $ \buf -> go buf
      where
        go buf = do
          (n, peerSa) <- Sock.recvBufFrom sock buf 4096
          let peer = sockAddrToPeer peerSa
          peerOk <- allowPeer peer `catchSync` (\_ -> pure False)
          if not peerOk
            then go buf
            else do
              raw <- BS.packCStringLen (castPtr buf, n)
              mask_ $ do
                admitted <- atomically $ do
                  cur <- readTVar inFlightVar
                  if cur >= maxUdpInFlight
                    then pure False
                    else do
                      writeTVar inFlightVar (cur + 1)
                      pure True
                if not admitted
                  then pure ()
                  else
                    ( do
                        _ <- forkIOWithUnmask $ \restore ->
                          ( restore $ do
                              mReply <- onDatagram peer raw `catchSync` (\_ -> pure Nothing)
                              case mReply of
                                Nothing -> pure ()
                                Just replyBytes ->
                                  SB.sendAllTo sock replyBytes peerSa `catchSync` (\_ -> pure ())
                          )
                            `finally` atomically (modifyTVar' inFlightVar (\c -> max 0 (c - 1)))
                        pure ()
                    )
                      `onException` atomically (modifyTVar' inFlightVar (\c -> max 0 (c - 1)))
              go buf

-- | Cache-line-friendly per-capability sharded in-flight counter eliminating
-- cross-core CAS contention and false sharing under carrier packet rates.
newtype ShardedCounter = ShardedCounter (Vector (IORef Int))

-- | Allocate a 't:ShardedCounter' with one shard per GHC capability.
newShardedCounter :: IO ShardedCounter
newShardedCounter = do
  caps <- max 1 <$> getNumCapabilities
  refs <- V.replicateM caps (newIORef (0 :: Int))
  pure (ShardedCounter refs)

-- | Sum all shards to obtain the current total in-flight count.
shardedReadTotal :: ShardedCounter -> IO Int
shardedReadTotal (ShardedCounter refs) =
  V.foldM' (\ !acc r -> (+ acc) <$> readIORef r) 0 refs

-- | Attempt to increment shard @idx@ without exceeding @maxLimit@ (when
-- @maxLimit > 0@). Returns @Just shardIdx@ on admission or @Nothing@ if over cap.
shardedTryAcquireOn :: ShardedCounter -> Int -> Int -> IO (Maybe Int)
shardedTryAcquireOn sc@(ShardedCounter refs) rawIdx maxLimit = do
  let n = V.length refs
      idx = rawIdx `rem` n
      ref = V.unsafeIndex refs idx
  cur <- atomicModifyIORef' ref (\ !c -> let !c' = c + 1 in (c', c'))
  if maxLimit <= 0 || cur <= (maxLimit `div` n)
    then pure (Just idx)
    else do
      total <- shardedReadTotal sc
      if total <= maxLimit
        then pure (Just idx)
        else do
          atomicModifyIORef' ref (\ !c -> (max 0 (c - 1), ()))
          pure Nothing

-- | Attempt to increment the current capability's shard without exceeding @maxLimit@.
shardedTryAcquire :: ShardedCounter -> Int -> IO (Maybe Int)
shardedTryAcquire sc maxLimit = do
  (cap, _) <- myThreadId >>= threadCapability
  shardedTryAcquireOn sc cap maxLimit

-- | Release a previously acquired slot on @shardIdx@.
shardedRelease :: ShardedCounter -> Int -> IO ()
shardedRelease (ShardedCounter refs) idx =
  atomicModifyIORef' (V.unsafeIndex refs idx) (\ !c -> (max 0 (c - 1), ()))

-- | High-throughput @SO_REUSEPORT@ UDP listener that resolves peer context once
-- via @resolvePeer@, tracks in-flight datagrams with a per-capability
-- 't:ShardedCounter' (avoiding STM and cross-core CAS contention on the hot path),
-- reuses a single 4 KiB pinned buffer per receive worker, and dispatches via
-- 'forkIOWithUnmask'.
startUdpListenerReusePortResolved ::
  Maybe Bool ->
  Int ->
  (PeerAddr -> IO (Maybe a)) ->
  ShardedCounter ->
  String ->
  Int ->
  (PeerAddr -> a -> ByteString -> IO (Maybe ByteString)) ->
  IO (Int, [Socket], [Async ()])
startUdpListenerReusePortResolved mIpv6Only reqWorkers resolvePeer inFlightCounter host port onDatagram = do
  caps <- getNumCapabilities
  let effWorkers = if reqWorkers <= 0 then max 1 caps else reqWorkers
      canReusePort = Sock.isSupportedSocketOption Sock.ReusePort
      actualWorkers = if effWorkers <= 1 || not canReusePort then 1 else effWorkers
      hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
  addrs <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
  case addrs of
    [] -> ioError (userError ("Cannot resolve UDP listener address: " <> host))
    (ai0 : _) -> do
      let openBound targetAi =
            bracketOnError (Sock.openSocket targetAi) closeUdpSocketQuietly $ \sock -> do
              Sock.setSocketOption sock Sock.ReuseAddr 1
              when (actualWorkers > 1 && canReusePort) (Sock.setSocketOption sock Sock.ReusePort 1)
              applyIpv6OnlyOption sock targetAi mIpv6Only
              tuneUdpSocket sock
              Sock.bind sock (addrAddress targetAi)
              pure sock
      s0 <- openBound ai0
      boundPort <- fromIntegral <$> Sock.socketPort s0
      allSocks <-
        if actualWorkers <= 1
          then pure [s0]
          else do
            addrsFixed <- Sock.getAddrInfo (Just hints) (Just host) (Just (show boundPort))
            let aiFixed = case addrsFixed of
                  (a : _) -> a
                  [] -> ai0
                openRest 0 acc = pure (reverse acc)
                openRest k acc = do
                  sk <- openBound aiFixed `onException` mapM_ closeUdpSocketQuietly acc
                  openRest (k - 1) (sk : acc)
            restSocks <- openRest (actualWorkers - 1) [] `onException` closeUdpSocketQuietly s0
            pure (s0 : restSocks)
      workers <-
        mapM
          (\(idx, s) -> asyncOn idx (udpLoop idx s))
          (zip [0 ..] allSocks)
          `onException` mapM_ closeUdpSocketQuietly allSocks
      pure (boundPort, allSocks, workers)
  where
    maxUdpInFlight :: Int
    maxUdpInFlight = 16384

    udpLoop workerIdx sock = allocaBytes 4096 $ \buf -> go buf
      where
        go buf = do
          (n, peerSa) <- Sock.recvBufFrom sock buf 4096
          let peer = sockAddrToPeer peerSa
          mResolved <- resolvePeer peer `catchSync` (\_ -> pure Nothing)
          case mResolved of
            Nothing -> go buf
            Just resolved -> do
              raw <- BS.packCStringLen (castPtr buf, n)
              mask_ $ do
                mShard <- shardedTryAcquireOn inFlightCounter workerIdx maxUdpInFlight
                case mShard of
                  Nothing -> pure ()
                  Just shardIdx ->
                    ( do
                        _ <- forkIOWithUnmask $ \restore ->
                          ( restore $ do
                              mReply <- onDatagram peer resolved raw `catchSync` (\_ -> pure Nothing)
                              case mReply of
                                Nothing -> pure ()
                                Just replyBytes ->
                                  SB.sendAllTo sock replyBytes peerSa `catchSync` (\_ -> pure ())
                          )
                            `finally` shardedRelease inFlightCounter shardIdx
                        pure ()
                    )
                      `onException` shardedRelease inFlightCounter shardIdx
              go buf

-- | Convert a 'SockAddr' (IPv4, IPv6, or IPv4-mapped IPv6) into a 't:PeerAddr'.
sockAddrToPeer :: SockAddr -> PeerAddr
sockAddrToPeer (SockAddrInet p hostAddr) =
  let (a, b, c, d) = Sock.hostAddressToTuple hostAddr
   in PeerAddr (T.intercalate "." (map (T.pack . show) [a, b, c, d])) (fromIntegral p)
sockAddrToPeer (SockAddrInet6 p _ hostAddr6 _) =
  let (h0, h1, h2, h3, h4, h5, h6, h7) = Sock.hostAddress6ToTuple hostAddr6
      hostTxt =
        if h0 == 0 && h1 == 0 && h2 == 0 && h3 == 0 && h4 == 0 && h5 == 0xffff
          then
            let a = h6 `shiftR` 8
                b = h6 .&. 0xff
                c = h7 `shiftR` 8
                d = h7 .&. 0xff
             in T.intercalate "." (map (T.pack . show) [a, b, c, d])
          else T.intercalate ":" (map (\h -> T.pack (showHex h "")) [h0, h1, h2, h3, h4, h5, h6, h7])
   in PeerAddr hostTxt (fromIntegral p)
sockAddrToPeer other = PeerAddr (T.pack (show other)) 0

-- Auto-scaling multi-socket UDP upstream pool

data UdpPendingWaiter = UdpPendingWaiter
  { upwValidate :: !(Packet -> Bool)
  , upwSawInvalid :: !(TVar Bool)
  , upwRespVar :: !(TMVar (Either Text Packet))
  }

data UdpSlot = UdpSlot
  { usFreeIds :: !(TVar IdMask256)
  , usNextId :: !(TVar Word8)
  , usPending :: !(TVar (IntMap UdpPendingWaiter))
  , usAlive :: !(TVar Bool)
  , usSock :: !Socket
  , usClose :: IO ()
  , usReader :: !(Async ())
  }

-- | Auto-scaling pool of connected UDP upstream sockets, each multiplexing up to
-- 256 concurrent RADIUS packet IDs.
data UdpClientPool = UdpClientPool
  { ucpHost :: !String
  , ucpPort :: !Int
  , ucpMaxSlots :: !Int
  , ucpSlots :: !(TVar [UdpSlot])
  , ucpPendingDials :: !(TVar Int)
  , ucpGeneration :: !(TVar Word64)
  , ucpAddrRot :: !(TVar Int)
  , ucpClosed :: !(TVar Bool)
  , ucpOnDrop :: !(Text -> IO ())
  }

-- | Create a new 't:UdpClientPool' targeting @(host, port)@ capped at @maxSlots@ sockets.
newUdpClientPool :: String -> Int -> Int -> IO UdpClientPool
newUdpClientPool host port maxSlots =
  newUdpClientPoolWithDropHook host port maxSlots (\_ -> pure ())

-- | Create a new 't:UdpClientPool' invoking @onDrop reason@ whenever an unsolicited/late
-- reply arrives for an unknown 'PacketId' (@"unmatched_id"@), fails authentication
-- (@"invalid_authenticator"@), or fails decoding (@"malformed"@).
newUdpClientPoolWithDropHook :: String -> Int -> Int -> (Text -> IO ()) -> IO UdpClientPool
newUdpClientPoolWithDropHook host port maxSlots onDrop = do
  slotsVar <- newTVarIO []
  pendingVar <- newTVarIO 0
  genVar <- newTVarIO 0
  rotVar <- newTVarIO 0
  closedVar <- newTVarIO False
  pure
    UdpClientPool
      { ucpHost = host
      , ucpPort = port
      , ucpMaxSlots = max 1 maxSlots
      , ucpSlots = slotsVar
      , ucpPendingDials = pendingVar
      , ucpGeneration = genVar
      , ucpAddrRot = rotVar
      , ucpClosed = closedVar
      , ucpOnDrop = onDrop
      }

-- | Close all sockets in a 't:UdpClientPool', cancel reader threads, and fail pending waiters.
closeUdpClientPool :: UdpClientPool -> IO ()
closeUdpClientPool pool = do
  slots <- atomically $ do
    writeTVar (ucpClosed pool) True
    modifyTVar' (ucpGeneration pool) (+ 1)
    ss <- readTVar (ucpSlots pool)
    writeTVar (ucpSlots pool) []
    pure ss
  mapM_ closeUdpSlot slots

-- | Return the current number of active UDP socket slots in the pool.
udpPoolSlotCount :: UdpClientPool -> IO Int
udpPoolSlotCount pool = length <$> readTVarIO (ucpSlots pool)

closeUdpSlot :: UdpSlot -> IO ()
closeUdpSlot slot = do
  atomically $ writeTVar (usAlive slot) False
  ws <- atomically $ do
    m <- readTVar (usPending slot)
    writeTVar (usPending slot) IntMap.empty
    pure (IntMap.elems m)
  mapM_ (\w -> atomically (voidTryPut (upwRespVar w) (Left "UDP slot closed"))) ws
  usClose slot
  selfTid <- myThreadId
  unless (asyncThreadId (usReader slot) == selfTid) $
    cancel (usReader slot) `catch` (\(_ :: SomeException) -> pure ())

voidTryPut :: TMVar a -> a -> STM ()
voidTryPut mv x = do
  _ <- tryPutTMVar mv x
  pure ()

-- | Send a single-shot UDP RADIUS request with a millisecond timeout.
sendViaUdpPool ::
  UdpClientPool ->
  Int ->
  (PacketId -> IO Packet) ->
  IO (Either Text Packet)
sendViaUdpPool pool timeoutMs =
  sendViaUdpPoolVerified pool timeoutMs (\_ _ -> True)

-- | Send a single-shot UDP RADIUS request verifying each candidate reply with
-- @validateResp reqPkt respPkt@ before resolving the wait (preventing spoofed
-- or stale late replies on a reused 'PacketId' from poisoning the request).
sendViaUdpPoolVerified ::
  UdpClientPool ->
  Int ->
  (Packet -> Packet -> Bool) ->
  (PacketId -> IO Packet) ->
  IO (Either Text Packet)
sendViaUdpPoolVerified pool timeoutMs validateResp buildPkt =
  fmap fst <$> sendViaUdpPoolWithRetransmitVerified pool (singleShotPolicy timeoutMs) validateResp (\_ _ -> pure ()) (\pid _ -> buildPkt pid)

-- | Send a request over a pooled UDP socket following an RFC 5080 't:RetransmitPolicy'.
sendViaUdpPoolWithRetransmit ::
  UdpClientPool ->
  RetransmitPolicy ->
  (Int -> Int -> IO ()) ->
  (PacketId -> Int -> IO Packet) ->
  IO (Either Text (Packet, Int))
sendViaUdpPoolWithRetransmit pool policy =
  sendViaUdpPoolWithRetransmitVerified pool policy (\_ _ -> True)

-- | Send a request over a pooled UDP socket following an RFC 5080 't:RetransmitPolicy',
-- authenticating each candidate reply with @validateResp reqPkt respPkt@ inside
-- the reader before resolving the in-flight wait.
--
--   * For @Access-Request@, @Status-Server@, @CoA-Request@, and @Disconnect-Request@
--     (or when @rpUpdateAcctDelayTime@ is @False@), holds a single @(slot, PacketId, respVar)@
--     lease across all retransmissions so every retry carries the exact same 'PacketId'
--     and @Authenticator@ (RFC 5080 §2.2.1), and delayed replies to earlier sends resolve immediately.
--   * For @Accounting-Request@ when @rpUpdateAcctDelayTime@ is @True@ (RFC 2866 §5.41 / RFC 5080 §2.2.1),
--     rebuilds on retries with elapsed seconds and a fresh 'PacketId' + recomputed RFC 2866 authenticator.
--
-- Returns @(responsePacket, retransmitCount)@ where @retransmitCount == 0@ on first-try success.
sendViaUdpPoolWithRetransmitVerified ::
  UdpClientPool ->
  RetransmitPolicy ->
  (Packet -> Packet -> Bool) ->
  (Int -> Int -> IO ()) ->
  (PacketId -> Int -> IO Packet) ->
  IO (Either Text (Packet, Int))
sendViaUdpPoolWithRetransmitVerified pool policy validateResp onAttempt buildPkt = do
  startNs <- getMonotonicTimeNSec
  eFirst <-
    withSlotAndId pool (max 50 (rpInitialTimeoutMs policy)) $ \(slot, pid, sawBadVar, respVar) -> do
      pkt0 <- buildPkt pid 0
      installValidator slot pid (validateResp pkt0) sawBadVar respVar
      if rpUpdateAcctDelayTime policy && pktCode pkt0 == AccountingRequest
        then do
          -- Attempt 1 uses the already-built packet; subsequent retries allocate fresh PacketIds with elapsedSec.
          u <- sampleUnitJitter
          let plannedMs = nextRetransmitDelayMs policy 1 0 u
          case clampToRemainingDuration policy 0 plannedMs of
            Nothing -> pure (Left ("UDP upstream reached MRD" :: Text))
            Just waitMs -> do
              onAttempt 1 waitMs
              case encodePacketStrict pkt0 of
                Left err -> pure (Left ("UDP encode error: " <> T.pack (show err)))
                Right wire0 -> do
                  eSend <- try (SB.sendAll (usSock slot) wire0)
                  case eSend of
                    Left (ex :: SomeException) -> do
                      markUdpSlotDead pool slot
                      pure (Left ("UDP send error: " <> T.pack (show ex)))
                    Right () -> do
                      mResp <- timeout (waitMs * 1000) (atomically (takeTMVar respVar))
                      case mResp of
                        Just (Right resp) -> pure (Right (Left (resp, 0)))
                        Just (Left err) -> pure (Left err)
                        Nothing -> do
                          hadBad <- readTVarIO sawBadVar
                          pure (Right (Right (plannedMs, hadBad)))
        else
          case encodePacketStrict pkt0 of
            Left err -> pure (Left ("UDP encode error: " <> T.pack (show err)))
            Right wire0 -> fmap Left <$> loopSameId slot sawBadVar respVar wire0 startNs 1 0
  case eFirst of
    Left err -> pure (Left err)
    Right (Left ok) -> pure (Right ok)
    Right (Right (prevDelay, hadBad)) -> loopFreshAcct startNs 2 prevDelay hadBad
  where
    withSlotAndId ::
      UdpClientPool ->
      Int ->
      ((UdpSlot, PacketId, TVar Bool, TMVar (Either Text Packet)) -> IO (Either Text a)) ->
      IO (Either Text a)
    withSlotAndId p waitMs action =
      bracket
        (acquireSlotAndId p waitMs)
        (either (const (pure ())) (\(slot, pid, _, _) -> releaseSlotId slot pid))
        (either (pure . Left) action)

    installValidator slot pid checkFn sawBadVar respVar =
      atomically $ do
        alive <- readTVar (usAlive slot)
        unless (not alive) $
          modifyTVar'
            (usPending slot)
            (IntMap.insert (fromIntegral pid) (UdpPendingWaiter checkFn sawBadVar respVar))

    loopSameId slot sawBadVar respVar wire startNs attempt prevDelay = do
      nowNs <- getMonotonicTimeNSec
      let elapsedMs :: Int
          elapsedMs = if nowNs >= startNs then fromIntegral ((nowNs - startNs) `div` 1_000_000) else 0
      if not (shouldContinueRetransmit policy attempt elapsedMs)
        then do
          hadBad <- readTVarIO sawBadVar
          pure $
            Left $
              if hadBad
                then "Invalid upstream response authenticator"
                else "UDP upstream timed out after " <> T.pack (show (attempt - 1)) <> " attempt(s)"
        else do
          u <- sampleUnitJitter
          let plannedMs = nextRetransmitDelayMs policy attempt prevDelay u
          case clampToRemainingDuration policy elapsedMs plannedMs of
            Nothing -> do
              hadBad <- readTVarIO sawBadVar
              pure $
                Left $
                  if hadBad
                    then "Invalid upstream response authenticator"
                    else "UDP upstream reached MRD after " <> T.pack (show (attempt - 1)) <> " attempt(s)"
            Just waitMs -> do
              onAttempt attempt waitMs
              eSend <- try (SB.sendAll (usSock slot) wire)
              case eSend of
                Left (ex :: SomeException) -> do
                  markUdpSlotDead pool slot
                  pure (Left ("UDP send error: " <> T.pack (show ex)))
                Right () -> do
                  mResp <- timeout (waitMs * 1000) (atomically (takeTMVar respVar))
                  case mResp of
                    Just (Right resp) -> pure (Right (resp, attempt - 1))
                    Just (Left err) -> pure (Left err)
                    Nothing -> loopSameId slot sawBadVar respVar wire startNs (attempt + 1) plannedMs

    loopFreshAcct startNs attempt prevDelay anyBadAuth = do
      nowNs <- getMonotonicTimeNSec
      let elapsedMs :: Int
          elapsedMs = if nowNs >= startNs then fromIntegral ((nowNs - startNs) `div` 1_000_000) else 0
          elapsedSec = max 1 (elapsedMs `div` 1000)
      if not (shouldContinueRetransmit policy attempt elapsedMs)
        then
          pure $
            Left $
              if anyBadAuth
                then "Invalid upstream response authenticator"
                else "UDP upstream timed out after " <> T.pack (show (attempt - 1)) <> " attempt(s)"
        else do
          u <- sampleUnitJitter
          let plannedMs = nextRetransmitDelayMs policy attempt prevDelay u
          case clampToRemainingDuration policy elapsedMs plannedMs of
            Nothing ->
              pure $
                Left $
                  if anyBadAuth
                    then "Invalid upstream response authenticator"
                    else "UDP upstream reached MRD after " <> T.pack (show (attempt - 1)) <> " attempt(s)"
            Just waitMs -> do
              onAttempt attempt waitMs
              mOut <-
                withSlotAndId pool (max 50 waitMs) $ \(slot', pid', sawBadVar', respVar') -> do
                  pkt <- buildPkt pid' elapsedSec
                  installValidator slot' pid' (validateResp pkt) sawBadVar' respVar'
                  case encodePacketStrict pkt of
                    Left err -> pure (Left ("UDP encode error: " <> T.pack (show err)))
                    Right wire -> do
                      eSend <- try (SB.sendAll (usSock slot') wire)
                      case eSend of
                        Left (ex :: SomeException) -> do
                          markUdpSlotDead pool slot'
                          pure (Left ("UDP send error: " <> T.pack (show ex)))
                        Right () -> do
                          mResp <- timeout (waitMs * 1000) (atomically (takeTMVar respVar'))
                          case mResp of
                            Just (Right resp) -> pure (Right (Just resp, False))
                            Just (Left err) -> pure (Left err)
                            Nothing -> do
                              hadBad <- readTVarIO sawBadVar'
                              pure (Right (Nothing, hadBad))
              case mOut of
                Left err -> pure (Left err)
                Right (Just resp, _) -> pure (Right (resp, attempt - 1))
                Right (Nothing, hadBad) -> loopFreshAcct startNs (attempt + 1) plannedMs (anyBadAuth || hadBad)

data UdpAcquireStep
  = UdpAcquired !(UdpSlot, PacketId, TVar Bool, TMVar (Either Text Packet)) ![UdpSlot]
  | UdpPoolClosed ![UdpSlot]
  | UdpPoolExhausted ![UdpSlot]
  | UdpDialWaitTimedOut ![UdpSlot]
  | UdpWaitPendingDial ![UdpSlot]
  | UdpShouldOpen !Word64 ![UdpSlot]

acquireSlotAndId ::
  UdpClientPool ->
  Int ->
  IO (Either Text (UdpSlot, PacketId, TVar Bool, TMVar (Either Text Packet)))
acquireSlotAndId pool waitTimeoutMs = mask $ \restore -> do
  let tryStep mTimedOutVar = do
        closed <- readTVar (ucpClosed pool)
        ss <- readTVar (ucpSlots pool)
        (alive, dead) <- partitionMAlive ss
        writeTVar (ucpSlots pool) alive
        if closed
          then pure (UdpPoolClosed dead)
          else do
            mExisting <- tryAllocExisting alive
            case mExisting of
              Just lease -> pure (UdpAcquired lease dead)
              Nothing -> do
                pending <- readTVar (ucpPendingDials pool)
                if length alive + pending >= ucpMaxSlots pool
                  then
                    if pending > 0
                      then case mTimedOutVar of
                        Nothing -> pure (UdpWaitPendingDial dead)
                        Just timedOutVar -> do
                          timedOut <- readTVar timedOutVar
                          if timedOut
                            then pure (UdpDialWaitTimedOut dead)
                            else retry
                      else pure (UdpPoolExhausted dead)
                  else do
                    writeTVar (ucpPendingDials pool) (pending + 1)
                    gen <- readTVar (ucpGeneration pool)
                    pure (UdpShouldOpen gen dead)
  step0 <- atomically (tryStep Nothing)
  step <-
    case step0 of
      UdpWaitPendingDial dead -> do
        mapM_ closeUdpSlot dead
        timedOutVar <- registerDelay (max 50 waitTimeoutMs * 1000)
        atomically (tryStep (Just timedOutVar))
      other -> pure other
  case step of
    UdpAcquired lease dead -> do
      mapM_ closeUdpSlot dead
      pure (Right lease)
    UdpPoolClosed dead -> do
      mapM_ closeUdpSlot dead
      pure (Left "UDP pool closed")
    UdpPoolExhausted dead -> do
      mapM_ closeUdpSlot dead
      pure (Left ("UDP pool exhausted (max=" <> T.pack (show (ucpMaxSlots pool)) <> ")"))
    UdpDialWaitTimedOut dead -> do
      mapM_ closeUdpSlot dead
      pure (Left "UDP socket open timed out")
    UdpWaitPendingDial dead -> do
      mapM_ closeUdpSlot dead
      pure (Left "UDP socket open timed out")
    UdpShouldOpen gen dead -> do
      mapM_ closeUdpSlot dead
      rotOff <- atomically $ do
        r <- readTVar (ucpAddrRot pool)
        writeTVar (ucpAddrRot pool) (r + 1)
        pure r
      ( do
          eSlot <- restore (openUdpSlot (ucpHost pool) (ucpPort pool) rotOff (ucpOnDrop pool))
          case eSlot of
            Left err -> pure (Left err)
            Right slot -> do
              mLease <- atomically $ do
                closed <- readTVar (ucpClosed pool)
                curGen <- readTVar (ucpGeneration pool)
                if closed || curGen /= gen
                  then pure Nothing
                  else do
                    modifyTVar' (ucpSlots pool) (<> [slot])
                    tryAllocOne slot
              case mLease of
                Just lease -> pure (Right lease)
                Nothing -> do
                  closeUdpSlot slot
                  pure (Left "UDP pool closed or rotated while opening slot")
        )
        `finally` atomically (modifyTVar' (ucpPendingDials pool) (\n -> max 0 (n - 1)))

openUdpSlot :: String -> Int -> Int -> (Text -> IO ()) -> IO (Either Text UdpSlot)
openUdpSlot host port rotOff onDrop = do
  eDial <- dialUdpHappyEyeballs host port rotOff
  case eDial of
    Left err -> pure (Left err)
    Right (sock, _) -> do
      eSlot <- try $
        ( do
            tuneUdpSocket sock
            freeVar <- newTVarIO fullIdMask
            nextIdVar <- newTVarIO (0 :: Word8)
            pendVar <- newTVarIO IntMap.empty
            aliveVar <- newTVarIO True
            closedRef <- newIORef False
            let closeOnce = do
                  already <- atomicModifyIORef' closedRef (\c -> (True, c))
                  unless already (closeUdpSocketQuietly sock)
            reader <- async (udpReaderLoop sock pendVar aliveVar closeOnce onDrop)
            pure
              UdpSlot
                { usFreeIds = freeVar
                , usNextId = nextIdVar
                , usPending = pendVar
                , usAlive = aliveVar
                , usSock = sock
                , usClose = closeOnce
                , usReader = reader
                }
          )
          `onException` closeUdpSocketQuietly sock
      case eSlot of
        Left (ex :: SomeException) -> pure (Left ("UDP open failed: " <> T.pack (show ex)))
        Right s -> pure (Right s)

udpReaderLoop ::
  Socket ->
  TVar (IntMap UdpPendingWaiter) ->
  TVar Bool ->
  IO () ->
  (Text -> IO ()) ->
  IO ()
udpReaderLoop sock pendVar aliveVar closeOnce onDrop =
  (go `catchSync` (\_ -> pure ()))
    `finally` do
      atomically $ writeTVar aliveVar False
      ws <- atomically $ do
        m <- readTVar pendVar
        writeTVar pendVar IntMap.empty
        pure (IntMap.elems m)
      mapM_ (\w -> atomically (voidTryPut (upwRespVar w) (Left "UDP socket closed"))) ws
      closeOnce
  where
    go = do
      raw <- SB.recv sock 4096
      if BS.null raw
        then go
        else do
          case decodePacket raw of
            Right pkt -> do
              mWaiter <- atomically $ IntMap.lookup (fromIntegral (pktId pkt)) <$> readTVar pendVar
              case mWaiter of
                Just w
                  | upwValidate w pkt ->
                      atomically (voidTryPut (upwRespVar w) (Right pkt))
                  | otherwise -> do
                      atomically (writeTVar (upwSawInvalid w) True)
                      onDrop "invalid_authenticator" `catchSync` (\_ -> pure ())
                Nothing -> onDrop "unmatched_id" `catchSync` (\_ -> pure ())
            Left _ ->
              onDrop "malformed" `catchSync` (\_ -> pure ())
          go

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

partitionMAlive :: [UdpSlot] -> STM ([UdpSlot], [UdpSlot])
partitionMAlive [] = pure ([], [])
partitionMAlive (s : ss) = do
  ok <- readTVar (usAlive s)
  (alive, dead) <- partitionMAlive ss
  pure (if ok then (s : alive, dead) else (alive, s : dead))

tryAllocExisting :: [UdpSlot] -> STM (Maybe (UdpSlot, PacketId, TVar Bool, TMVar (Either Text Packet)))
tryAllocExisting [] = pure Nothing
tryAllocExisting (s : ss) = do
  ok <- readTVar (usAlive s)
  if not ok
    then tryAllocExisting ss
    else tryAllocOne s >>= maybe (tryAllocExisting ss) (pure . Just)

tryAllocOne :: UdpSlot -> STM (Maybe (UdpSlot, PacketId, TVar Bool, TMVar (Either Text Packet)))
tryAllocOne slot = do
  maskVal <- readTVar (usFreeIds slot)
  cursor <- readTVar (usNextId slot)
  case allocIdFromMaskFrom cursor maskVal of
    Nothing -> pure Nothing
    Just (pid, mask') -> do
      mv <- newEmptyTMVar
      sawBad <- newTVar False
      writeTVar (usFreeIds slot) mask'
      writeTVar (usNextId slot) (pid + 1)
      modifyTVar' (usPending slot) (IntMap.insert (fromIntegral pid) (UdpPendingWaiter (const False) sawBad mv))
      pure (Just (slot, pid, sawBad, mv))

releaseSlotId :: UdpSlot -> PacketId -> IO ()
releaseSlotId slot pid =
  atomically $ do
    modifyTVar' (usPending slot) (IntMap.delete (fromIntegral pid))
    modifyTVar' (usFreeIds slot) (freeIdInMask pid)

markUdpSlotDead :: UdpClientPool -> UdpSlot -> IO ()
markUdpSlotDead pool slot = do
  closeUdpSlot slot
  dead <- atomically $ do
    ss <- readTVar (ucpSlots pool)
    (alive, deadSlots) <- partitionMAlive ss
    writeTVar (ucpSlots pool) alive
    pure deadSlots
  mapM_ closeUdpSlot dead
