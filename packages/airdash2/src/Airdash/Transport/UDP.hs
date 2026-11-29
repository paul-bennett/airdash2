{-# LANGUAGE OverloadedStrings #-}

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
  , sockAddrToPeer

    -- * Auto-Scaling Multi-Socket UDP Upstream Pool (>256 concurrent IDs)
  , UdpClientPool
  , newUdpClientPool
  , newUdpClientPoolWithDropHook
  , closeUdpClientPool
  , sendViaUdpPool
  , sendViaUdpPoolWithRetransmit
  , udpPoolSlotCount
  ) where

import Control.Concurrent.Async (Async, async, cancel)
import Control.Concurrent.STM
import Control.Exception (SomeException, bracket, catch, try)
import Data.Bits (shiftR, (.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.IntMap.Strict (IntMap)
import Data.IntMap.Strict qualified as IntMap
import Data.Text (Text)
import Data.Text qualified as T
import GHC.Clock (getMonotonicTimeNSec)
import Network.Radius'.Types (Packet (..), PacketCode (..), PacketId)
import Network.Radius'.Wire (decodePacket, encodePacket)
import Network.Socket (AddrInfo (..), SockAddr (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import Numeric (showHex)
import System.Timeout (timeout)
import Airdash.Retransmit
import Airdash.Transport.Stream (IdMask256, allocIdFromMask, freeIdInMask, fullIdMask)
import Airdash.Types (PeerAddr (..))

-- | Default 4 MiB kernel UDP socket buffer target (silently falls back to OS max).
defaultSocketBufBytes :: Int
defaultSocketBufBytes = 4 * 1024 * 1024

tuneUdpSocket :: Socket -> IO ()
tuneUdpSocket sock = do
  Sock.setSocketOption sock Sock.RecvBuffer defaultSocketBufBytes `catch` (\(_ :: SomeException) -> pure ())
  Sock.setSocketOption sock Sock.SendBuffer defaultSocketBufBytes `catch` (\(_ :: SomeException) -> pure ())

-- | Bind and start a UDP RADIUS listener with tuned socket buffers and bounded
-- per-datagram concurrency, returning @(boundPort, socket, workerAsync)@.
startUdpListener ::
  String ->
  Int ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Int, Socket, Async ())
startUdpListener host port onDatagram = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
  addrs <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
  case addrs of
    [] -> ioError (userError ("Cannot resolve UDP listener address: " <> host))
    (ai : _) -> do
      sock <- Sock.openSocket ai
      Sock.setSocketOption sock Sock.ReuseAddr 1
      tuneUdpSocket sock
      Sock.bind sock (addrAddress ai)
      boundPort <- fromIntegral <$> Sock.socketPort sock
      inFlightVar <- newTVarIO (0 :: Int)
      worker <- async (loop sock inFlightVar)
      pure (boundPort, sock, worker)
  where
    maxUdpInFlight :: Int
    maxUdpInFlight = 4096

    loop sock inFlightVar = do
      (raw, peerSa) <- SB.recvFrom sock 4096
      admitted <- atomically $ do
        cur <- readTVar inFlightVar
        if cur >= maxUdpInFlight
          then pure False
          else do
            writeTVar inFlightVar (cur + 1)
            pure True
      if not admitted
        then loop sock inFlightVar
        else do
          _ <- async $
            bracket (pure ()) (\_ -> atomically (modifyTVar' inFlightVar (\c -> max 0 (c - 1)))) $ \_ -> do
              let peer = sockAddrToPeer peerSa
              mReply <- onDatagram peer raw `catch` (\(_ :: SomeException) -> pure Nothing)
              case mReply of
                Nothing -> pure ()
                Just replyBytes ->
                  SB.sendAllTo sock replyBytes peerSa `catch` (\(_ :: SomeException) -> pure ())
          loop sock inFlightVar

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

data UdpSlot = UdpSlot
  { usFreeIds :: !(TVar IdMask256)
  , usPending :: !(TVar (IntMap (TMVar (Either Text Packet))))
  , usAlive :: !(TVar Bool)
  , usSock :: !Socket
  , usReader :: !(Async ())
  }

-- | Auto-scaling pool of connected UDP upstream sockets, each multiplexing up to
-- 256 concurrent RADIUS packet IDs.
data UdpClientPool = UdpClientPool
  { ucpHost :: !String
  , ucpPort :: !Int
  , ucpMaxSlots :: !Int
  , ucpSlots :: !(TVar [UdpSlot])
  , ucpOnDrop :: !(Text -> IO ())
  }

-- | Create a new 't:UdpClientPool' targeting @(host, port)@ capped at @maxSlots@ sockets.
newUdpClientPool :: String -> Int -> Int -> IO UdpClientPool
newUdpClientPool host port maxSlots =
  newUdpClientPoolWithDropHook host port maxSlots (\_ -> pure ())

-- | Create a new 't:UdpClientPool' invoking @onDrop reason@ whenever an unsolicited/late
-- reply arrives for an unknown 'PacketId' (@"unmatched_id"@) or fails decoding (@"malformed"@).
newUdpClientPoolWithDropHook :: String -> Int -> Int -> (Text -> IO ()) -> IO UdpClientPool
newUdpClientPoolWithDropHook host port maxSlots onDrop = do
  slotsVar <- newTVarIO []
  pure
    UdpClientPool
      { ucpHost = host
      , ucpPort = port
      , ucpMaxSlots = max 1 maxSlots
      , ucpSlots = slotsVar
      , ucpOnDrop = onDrop
      }

-- | Close all sockets in a 't:UdpClientPool', cancel reader threads, and fail pending waiters.
closeUdpClientPool :: UdpClientPool -> IO ()
closeUdpClientPool pool = do
  slots <- atomically $ do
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
  mapM_ (\mv -> atomically (voidTryPut mv (Left "UDP slot closed"))) ws
  cancel (usReader slot)
  Sock.close (usSock slot) `catch` (\(_ :: SomeException) -> pure ())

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
sendViaUdpPool pool timeoutMs buildPkt =
  fmap fst <$> sendViaUdpPoolWithRetransmit pool (singleShotPolicy timeoutMs) (\_ _ -> pure ()) (\pid _ -> buildPkt pid)

-- | Send a request over a pooled UDP socket following an RFC 5080 't:RetransmitPolicy'.
--
--   * For @Access-Request@, @Status-Server@, @CoA-Request@, and @Disconnect-Request@
--     (or when @rpUpdateAcctDelayTime@ is @False@), holds a single @(slot, PacketId, respVar)@
--     lease across all retransmissions so every retry carries the exact same 'PacketId'
--     and @Authenticator@ (RFC 5080 §2.2.1), and delayed replies to earlier sends resolve immediately.
--   * For @Accounting-Request@ when @rpUpdateAcctDelayTime@ is @True@ (RFC 2866 §5.41 / RFC 5080 §2.2.1),
--     rebuilds on retries with elapsed seconds and a fresh 'PacketId' + recomputed RFC 2866 authenticator.
--
-- Returns @(responsePacket, retransmitCount)@ where @retransmitCount == 0@ on first-try success.
sendViaUdpPoolWithRetransmit ::
  UdpClientPool ->
  RetransmitPolicy ->
  (Int -> Int -> IO ()) ->
  (PacketId -> Int -> IO Packet) ->
  IO (Either Text (Packet, Int))
sendViaUdpPoolWithRetransmit pool policy onAttempt buildPkt = do
  eLease <- acquireSlotAndId pool
  case eLease of
    Left err -> pure (Left err)
    Right (slot, pid, respVar) -> do
      pkt0 <- buildPkt pid 0
      startNs <- getMonotonicTimeNSec
      if rpUpdateAcctDelayTime policy && pktCode pkt0 == AccountingRequest
        then do
          -- Attempt 1 uses the already-built packet; subsequent retries allocate fresh PacketIds with elapsedSec.
          res1 <-
            bracket (pure ()) (\_ -> releaseSlotId slot pid) $ \_ -> do
              u <- sampleUnitJitter
              let plannedMs = nextRetransmitDelayMs policy 1 0 u
              case clampToRemainingDuration policy 0 plannedMs of
                Nothing -> pure (Left ("UDP upstream reached MRD" :: Text))
                Just waitMs -> do
                  onAttempt 1 waitMs
                  eSend <- try (SB.sendAll (usSock slot) (encodePacket pkt0))
                  case eSend of
                    Left (ex :: SomeException) -> do
                      markUdpSlotDead pool slot
                      pure (Left ("UDP send error: " <> T.pack (show ex)))
                    Right () -> do
                      mResp <- timeout (waitMs * 1000) (atomically (takeTMVar respVar))
                      case mResp of
                        Just (Right resp) -> pure (Right (Just resp, plannedMs))
                        Just (Left err) -> pure (Left err)
                        Nothing -> pure (Right (Nothing, plannedMs))
          case res1 of
            Left err -> pure (Left err)
            Right (Just resp, _) -> pure (Right (resp, 0))
            Right (Nothing, prevDelay) -> loopFreshAcct startNs 2 prevDelay
        else
          bracket (pure ()) (\_ -> releaseSlotId slot pid) $ \_ ->
            loopSameId slot respVar (encodePacket pkt0) startNs 1 0
  where
    loopSameId slot respVar wire startNs attempt prevDelay = do
      nowNs <- getMonotonicTimeNSec
      let elapsedMs :: Int
          elapsedMs = if nowNs >= startNs then fromIntegral ((nowNs - startNs) `div` 1_000_000) else 0
      if not (shouldContinueRetransmit policy attempt elapsedMs)
        then pure (Left ("UDP upstream timed out after " <> T.pack (show (attempt - 1)) <> " attempt(s)"))
        else do
          u <- sampleUnitJitter
          let plannedMs = nextRetransmitDelayMs policy attempt prevDelay u
          case clampToRemainingDuration policy elapsedMs plannedMs of
            Nothing ->
              pure (Left ("UDP upstream reached MRD after " <> T.pack (show (attempt - 1)) <> " attempt(s)"))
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
                    Nothing -> loopSameId slot respVar wire startNs (attempt + 1) plannedMs

    loopFreshAcct startNs attempt prevDelay = do
      nowNs <- getMonotonicTimeNSec
      let elapsedMs :: Int
          elapsedMs = if nowNs >= startNs then fromIntegral ((nowNs - startNs) `div` 1_000_000) else 0
          elapsedSec = max 1 (elapsedMs `div` 1000)
      if not (shouldContinueRetransmit policy attempt elapsedMs)
        then pure (Left ("UDP upstream timed out after " <> T.pack (show (attempt - 1)) <> " attempt(s)"))
        else do
          u <- sampleUnitJitter
          let plannedMs = nextRetransmitDelayMs policy attempt prevDelay u
          case clampToRemainingDuration policy elapsedMs plannedMs of
            Nothing ->
              pure (Left ("UDP upstream reached MRD after " <> T.pack (show (attempt - 1)) <> " attempt(s)"))
            Just waitMs -> do
              onAttempt attempt waitMs
              eLease' <- acquireSlotAndId pool
              case eLease' of
                Left err -> pure (Left err)
                Right (slot', pid', respVar') -> do
                  mOut <-
                    bracket (pure ()) (\_ -> releaseSlotId slot' pid') $ \_ -> do
                      pkt <- buildPkt pid' elapsedSec
                      eSend <- try (SB.sendAll (usSock slot') (encodePacket pkt))
                      case eSend of
                        Left (ex :: SomeException) -> do
                          markUdpSlotDead pool slot'
                          pure (Left ("UDP send error: " <> T.pack (show ex)))
                        Right () -> do
                          mResp <- timeout (waitMs * 1000) (atomically (takeTMVar respVar'))
                          case mResp of
                            Just (Right resp) -> pure (Right (Just resp))
                            Just (Left err) -> pure (Left err)
                            Nothing -> pure (Right Nothing)
                  case mOut of
                    Left err -> pure (Left err)
                    Right (Just resp) -> pure (Right (resp, attempt - 1))
                    Right Nothing -> loopFreshAcct startNs (attempt + 1) plannedMs

acquireSlotAndId ::
  UdpClientPool ->
  IO (Either Text (UdpSlot, PacketId, TMVar (Either Text Packet)))
acquireSlotAndId pool = do
  mExisting <- atomically $ readTVar (ucpSlots pool) >>= tryAllocExisting
  case mExisting of
    Just lease -> pure (Right lease)
    Nothing -> do
      aliveCount <- atomically $ do
        ss <- readTVar (ucpSlots pool)
        alive <- filterMAlive ss
        writeTVar (ucpSlots pool) alive
        pure (length alive)
      if aliveCount >= ucpMaxSlots pool
        then pure (Left ("UDP pool exhausted (max=" <> T.pack (show (ucpMaxSlots pool)) <> ")"))
        else do
          eSlot <- openUdpSlot (ucpHost pool) (ucpPort pool) (ucpOnDrop pool)
          case eSlot of
            Left err -> pure (Left err)
            Right slot -> do
              mLease <- atomically $ do
                modifyTVar' (ucpSlots pool) (<> [slot])
                tryAllocOne slot
              case mLease of
                Just lease -> pure (Right lease)
                Nothing -> pure (Left "Failed to allocate ID on new UDP slot")

openUdpSlot :: String -> Int -> (Text -> IO ()) -> IO (Either Text UdpSlot)
openUdpSlot host port onDrop = do
  let hints = Sock.defaultHints {addrSocketType = Datagram}
  eAddrs <- try (Sock.getAddrInfo (Just hints) (Just host) (Just (show port)))
  case eAddrs of
    Left (ex :: SomeException) -> pure (Left ("UDP resolve failed: " <> T.pack (show ex)))
    Right [] -> pure (Left ("No address resolved for " <> T.pack host))
    Right (ai : _) -> do
      eSlot <- try $ do
        sock <- Sock.openSocket ai
        tuneUdpSocket sock
        Sock.connect sock (addrAddress ai)
        freeVar <- newTVarIO fullIdMask
        pendVar <- newTVarIO IntMap.empty
        aliveVar <- newTVarIO True
        reader <- async (udpReaderLoop sock pendVar aliveVar onDrop)
        pure UdpSlot {usFreeIds = freeVar, usPending = pendVar, usAlive = aliveVar, usSock = sock, usReader = reader}
      case eSlot of
        Left (ex :: SomeException) -> pure (Left ("UDP open failed: " <> T.pack (show ex)))
        Right s -> pure (Right s)

udpReaderLoop :: Socket -> TVar (IntMap (TMVar (Either Text Packet))) -> TVar Bool -> (Text -> IO ()) -> IO ()
udpReaderLoop sock pendVar aliveVar onDrop =
  go `catch` (\(_ :: SomeException) -> atomically (writeTVar aliveVar False))
  where
    go = do
      raw <- SB.recv sock 4096
      if BS.null raw
        then go
        else do
          case decodePacket raw of
            Right pkt -> do
              mMv <- atomically $ IntMap.lookup (fromIntegral (pktId pkt)) <$> readTVar pendVar
              case mMv of
                Just mv -> atomically (voidTryPut mv (Right pkt))
                Nothing -> onDrop "unmatched_id" `catch` (\(_ :: SomeException) -> pure ())
            Left _ ->
              onDrop "malformed" `catch` (\(_ :: SomeException) -> pure ())
          go

filterMAlive :: [UdpSlot] -> STM [UdpSlot]
filterMAlive [] = pure []
filterMAlive (s : ss) = do
  ok <- readTVar (usAlive s)
  rest <- filterMAlive ss
  pure (if ok then s : rest else rest)

tryAllocExisting :: [UdpSlot] -> STM (Maybe (UdpSlot, PacketId, TMVar (Either Text Packet)))
tryAllocExisting [] = pure Nothing
tryAllocExisting (s : ss) = do
  ok <- readTVar (usAlive s)
  if not ok
    then tryAllocExisting ss
    else tryAllocOne s >>= maybe (tryAllocExisting ss) (pure . Just)

tryAllocOne :: UdpSlot -> STM (Maybe (UdpSlot, PacketId, TMVar (Either Text Packet)))
tryAllocOne slot = do
  mask <- readTVar (usFreeIds slot)
  case allocIdFromMask mask of
    Nothing -> pure Nothing
    Just (pid, mask') -> do
      mv <- newEmptyTMVar
      writeTVar (usFreeIds slot) mask'
      modifyTVar' (usPending slot) (IntMap.insert (fromIntegral pid) mv)
      pure (Just (slot, pid, mv))

releaseSlotId :: UdpSlot -> PacketId -> IO ()
releaseSlotId slot pid =
  atomically $ do
    modifyTVar' (usPending slot) (IntMap.delete (fromIntegral pid))
    modifyTVar' (usFreeIds slot) (freeIdInMask pid)

markUdpSlotDead :: UdpClientPool -> UdpSlot -> IO ()
markUdpSlotDead pool slot = do
  closeUdpSlot slot
  atomically $ do
    ss <- readTVar (ucpSlots pool)
    alive <- filterMAlive ss
    writeTVar (ucpSlots pool) alive
