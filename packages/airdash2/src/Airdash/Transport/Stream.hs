{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Transport.Stream
-- Description : Shared stream framing, connection tracking, and multiplexed client pool for TCP & RadSec
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Shared RFC 6613 (TCP) and RFC 6614 (RadSec TLS) stream abstractions:
-- buffered 't:ByteStream' framing, Slowloris/back-pressure server loop, tracked
-- connection registry, @O(1)@ 256-slot packet ID bitmask allocator, and an
-- auto-scaling multiplexed upstream client pool with zero-downtime slot retirement.
module Airdash.Transport.Stream
  ( -- * Abstract ByteStream
    ByteStream (..)
  , mkBufferedByteStream
  , socketToByteStream

    -- * Exact 2-Byte RADIUS Stream Framing
  , recvFramedRadius
  , sendFramedRadius

    -- * Full-Duplex Server Loop (shared by RFC 6613 TCP & RFC 6614 RadSec)
  , StreamListenerLimits (..)
  , defaultStreamListenerLimits
  , ConnRegistry
  , newConnRegistry
  , spawnTrackedConn
  , closeAllTrackedConns
  , runStreamServerLoop
  , runStreamServerLoopWithTimeout
  , runStreamServerLoopWithTimeouts

    -- * Auto-Scaling Multiplexed Stream Client Pool
  , IdMask256 (..)
  , fullIdMask
  , allocIdFromMask
  , freeIdInMask
  , StreamClientPool
  , newStreamClientPool
  , newStreamClientPoolWithDropHook
  , closeStreamClientPool
  , retireStreamPoolSlots
  , sendViaStreamPool
  , sendViaStreamPoolWithRetransmit
  , streamPoolSlotCount
  ) where

import Control.Concurrent.Async (Async, async, cancel, withAsync)
import Control.Concurrent.STM
import Control.Exception (SomeException, bracket, catch, finally, try)
import Data.Bits (clearBit, countTrailingZeros, setBit)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.IORef
import Data.IntMap.Strict (IntMap)
import Data.IntMap.Strict qualified as IntMap
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64, Word8)
import GHC.Clock (getMonotonicTimeNSec)
import Network.Radius'.Types (Packet (..), PacketId)
import Network.Radius'.Wire (decodePacket, encodePacket, maxPacketLength, minPacketLength, peekPacketLength)
import Network.Socket (Socket)
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import System.Timeout (timeout)
import Airdash.Retransmit
import Airdash.Types (PeerAddr)

-- | Abstract stream transport for RFC 6613 (TCP) and RFC 6614 (RadSec TLS).
data ByteStream = ByteStream
  { bsReadExact :: Int -> IO (Either Text ByteString)
  , bsWriteAll :: ByteString -> IO ()
  , bsClose :: IO ()
  , bsPeer :: !Text
  }

-- | Build a 't:ByteStream' with an internal leftover buffer so arbitrary-sized
-- TCP/TLS record reads return exact byte slices in @O(N)@ time and memory even
-- under 1-byte trickled segments.
mkBufferedByteStream ::
  IO ByteString ->
  (ByteString -> IO ()) ->
  IO () ->
  Text ->
  IO ByteStream
mkBufferedByteStream recvChunk sendBytes closeAct peer = do
  bufRef <- newIORef BS.empty
  let readExact needed
        | needed <= 0 = pure (Right BS.empty)
        | otherwise = do
            leftover <- readIORef bufRef
            if BS.length leftover >= needed
              then do
                let (takePart, restPart) = BS.splitAt needed leftover
                writeIORef bufRef restPart
                pure (Right takePart)
              else do
                writeIORef bufRef BS.empty
                let initChunks = if BS.null leftover then [] else [leftover]
                go initChunks (needed - BS.length leftover)
      go chunksRev remBytes = do
        chunk <- recvChunk
        if BS.null chunk
          then pure (Left "EOF")
          else
            if BS.length chunk >= remBytes
              then do
                let (takePart, restPart) = BS.splitAt remBytes chunk
                writeIORef bufRef restPart
                pure (Right (BS.concat (reverse (takePart : chunksRev))))
              else go (chunk : chunksRev) (remBytes - BS.length chunk)
  pure
    ByteStream
      { bsReadExact = readExact
      , bsWriteAll = sendBytes
      , bsClose = closeAct
      , bsPeer = peer
      }

-- | Wrap a connected TCP 'Socket' as a buffered 't:ByteStream'.
socketToByteStream :: Socket -> Text -> IO ByteStream
socketToByteStream sock peer =
  mkBufferedByteStream
    (SB.recv sock 4096)
    (SB.sendAll sock)
    (Sock.close sock `catch` (\(_ :: SomeException) -> pure ()))
    peer

-- | Read one exact length-framed RADIUS packet per RFC 6613 §2.5 / RFC 6614 §3.4.
recvFramedRadius :: ByteStream -> IO (Either Text ByteString)
recvFramedRadius bs = do
  eHdr <- bsReadExact bs 4
  case eHdr of
    Left err -> pure (Left err)
    Right hdr ->
      case peekPacketLength hdr of
        Nothing -> pure (Left "Incomplete RADIUS header")
        Just totalLen
          | totalLen < minPacketLength || totalLen > maxPacketLength ->
              pure (Left ("Invalid RADIUS stream packet length: " <> T.pack (show totalLen)))
          | otherwise -> do
              eBody <- bsReadExact bs (totalLen - 4)
              case eBody of
                Left err -> pure (Left err)
                Right body -> pure (Right (hdr <> body))

-- | Write a complete wire-encoded RADIUS packet onto a 't:ByteStream'.
sendFramedRadius :: ByteStream -> ByteString -> IO ()
sendFramedRadius = bsWriteAll

-- | Resource & DoS limits for TCP (RFC 6613) and RadSec (RFC 6614) listeners.
data StreamListenerLimits = StreamListenerLimits
  { sllMaxConnections :: !Int
  , sllReadTimeoutMs :: !Int
  , sllWriteTimeoutMs :: !Int
  , sllTlsHandshakeTimeoutMs :: !Int
  , sllAllowPeer :: PeerAddr -> IO Bool
  , sllOnConnOpen :: IO ()
  , sllOnConnClose :: IO ()
  , sllOnConnRejected :: Text -> IO ()
  }

-- | Default 't:StreamListenerLimits' (512 connections, 30 s read timeout, 10 s write timeout, 10 s TLS handshake timeout, allow all peers).
defaultStreamListenerLimits :: StreamListenerLimits
defaultStreamListenerLimits =
  StreamListenerLimits
    { sllMaxConnections = 512
    , sllReadTimeoutMs = 30000
    , sllWriteTimeoutMs = 10000
    , sllTlsHandshakeTimeoutMs = 10000
    , sllAllowPeer = \_ -> pure True
    , sllOnConnOpen = pure ()
    , sllOnConnClose = pure ()
    , sllOnConnRejected = \_ -> pure ()
    }

-- | Registry of accepted client stream sockets and worker asyncs so listener
-- shutdown (@stopServer@) cleanly closes every active peer connection.
data ConnRegistry = ConnRegistry
  { crNextId :: !(TVar Int)
  , crActive :: !(TVar (IntMap (Socket, Async ())))
  }

-- | Create an empty 't:ConnRegistry' for tracking accepted stream connections.
newConnRegistry :: IO ConnRegistry
newConnRegistry = ConnRegistry <$> newTVarIO 0 <*> newTVarIO IntMap.empty

-- | Spawn an async connection handler registered in 't:ConnRegistry', ensuring the
-- socket is always closed and deregistered when the handler terminates.
spawnTrackedConn :: ConnRegistry -> Socket -> IO () -> IO ()
spawnTrackedConn reg sock action = do
  cid <- atomically $ do
    i <- readTVar (crNextId reg)
    writeTVar (crNextId reg) (i + 1)
    pure i
  doneVar <- newTVarIO False
  a <-
    async $
      action `finally` do
        atomically $ do
          writeTVar doneVar True
          modifyTVar' (crActive reg) (IntMap.delete cid)
        Sock.close sock `catch` (\(_ :: SomeException) -> pure ())
  atomically $ do
    finished <- readTVar doneVar
    if finished
      then pure ()
      else modifyTVar' (crActive reg) (IntMap.insert cid (sock, a))

-- | Close all tracked peer sockets and cancel their handler asyncs during listener shutdown.
closeAllTrackedConns :: ConnRegistry -> IO ()
closeAllTrackedConns reg = do
  conns <- atomically $ do
    m <- readTVar (crActive reg)
    writeTVar (crActive reg) IntMap.empty
    pure (IntMap.elems m)
  mapM_
    ( \(s, a) -> do
        Sock.close s `catch` (\(_ :: SomeException) -> pure ())
        cancel a `catch` (\(_ :: SomeException) -> pure ())
    )
    conns

-- | Maximum concurrent in-flight RADIUS requests per TCP / RadSec connection
-- (matches the 256-slot RADIUS PacketId space per RFC 6613/6614).
maxStreamInFlightPerConn :: Int
maxStreamInFlightPerConn = 256

-- | Full-duplex server loop shared by TCP (RFC 6613) and RadSec (RFC 6614) listeners.
-- Uses a 30-second default frame read timeout and 10-second write timeout.
runStreamServerLoop :: ByteStream -> (ByteString -> IO (Maybe ByteString)) -> IO ()
runStreamServerLoop = runStreamServerLoopWithTimeouts 30000 10000

-- | Full-duplex server loop with an explicit per-frame read timeout (in ms; @0@ = disabled),
-- using the same timeout bound for outbound frame writes.
runStreamServerLoopWithTimeout :: Int -> ByteStream -> (ByteString -> IO (Maybe ByteString)) -> IO ()
runStreamServerLoopWithTimeout readTimeoutMs = runStreamServerLoopWithTimeouts readTimeoutMs readTimeoutMs

-- | Full-duplex server loop with explicit per-frame read and write timeouts (in ms; @0@ = disabled).
-- Bounds per-connection in-flight handlers (applying bounded TCP back-pressure above 256),
-- caps outbound queueing to 256 frames, disconnects Slowloris peers on read timeout,
-- disconnects stalled slow-reading peers on write timeout or queue saturation, and
-- tracks/cancels all in-flight per-packet handler asyncs on disconnect.
runStreamServerLoopWithTimeouts :: Int -> Int -> ByteStream -> (ByteString -> IO (Maybe ByteString)) -> IO ()
runStreamServerLoopWithTimeouts readTimeoutMs writeTimeoutMs stream handlePacket = do
  writeQ <- newTBQueueIO 256
  inFlightVar <- newTVarIO (0 :: Int)
  stalledVar <- newTVarIO False
  nextHandlerId <- newTVarIO (0 :: Int)
  handlersVar <- newTVarIO (IntMap.empty :: IntMap (Async ()))
  withAsync (writerLoop writeQ stalledVar) $ \writerAsync ->
    readerLoop writeQ inFlightVar stalledVar nextHandlerId handlersVar `finally` do
      atomically (writeTVar stalledVar True)
      cancel writerAsync `catch` (\(_ :: SomeException) -> pure ())
      bsClose stream `catch` (\(_ :: SomeException) -> pure ())
      activeHandlers <- atomically $ do
        m <- readTVar handlersVar
        writeTVar handlersVar IntMap.empty
        pure (IntMap.elems m)
      mapM_ (\a -> cancel a `catch` (\(_ :: SomeException) -> pure ())) activeHandlers
  where
    writeOneFrame bytes =
      let act = sendFramedRadius stream bytes
       in if writeTimeoutMs <= 0
            then Right <$> act
            else do
              mRes <- timeout (writeTimeoutMs * 1000) act
              pure (maybe (Left ("Stream frame write timeout" :: Text)) Right mRes)

    writerLoop writeQ stalledVar = do
      bytes <- atomically (readTBQueue writeQ)
      eWrite <- try @SomeException (writeOneFrame bytes)
      case eWrite of
        Right (Right ()) -> do
          stalled <- readTVarIO stalledVar
          if stalled then pure () else writerLoop writeQ stalledVar
        _ -> do
          atomically (writeTVar stalledVar True)
          bsClose stream `catch` (\(_ :: SomeException) -> pure ())

    readOneFrame =
      let act = recvFramedRadius stream `catch` (\(ex :: SomeException) -> pure (Left (T.pack (show ex))))
       in if readTimeoutMs <= 0
            then act
            else do
              mRes <- timeout (readTimeoutMs * 1000) act
              pure (maybe (Left "Stream frame read timeout") id mRes)

    waitForSlot inFlightVar stalledVar =
      let waitAct = atomically $ do
            isStalled <- readTVar stalledVar
            if isStalled
              then pure False
              else do
                cur <- readTVar inFlightVar
                if cur >= maxStreamInFlightPerConn
                  then retry
                  else do
                    writeTVar inFlightVar (cur + 1)
                    pure True
       in if readTimeoutMs <= 0
            then waitAct
            else do
              mAdmitted <- timeout (readTimeoutMs * 1000) waitAct
              pure (maybe False id mAdmitted)

    readerLoop writeQ inFlightVar stalledVar nextHandlerId handlersVar = do
      stalled <- readTVarIO stalledVar
      if stalled
        then pure ()
        else do
          ePkt <- readOneFrame
          case ePkt of
            Left _ -> pure ()
            Right raw -> do
              admitted <- waitForSlot inFlightVar stalledVar
              if not admitted
                then pure ()
                else do
                  hid <- atomically $ do
                    i <- readTVar nextHandlerId
                    writeTVar nextHandlerId (i + 1)
                    pure i
                  doneVar <- newTVarIO False
                  a <-
                    async $
                      ( do
                          mReply <- handlePacket raw `catch` (\(_ :: SomeException) -> pure Nothing)
                          case mReply of
                            Nothing -> pure ()
                            Just replyBytes -> do
                              enqueued <- atomically $ do
                                isStalled <- readTVar stalledVar
                                if isStalled
                                  then pure False
                                  else do
                                    full <- isFullTBQueue writeQ
                                    if full
                                      then do
                                        writeTVar stalledVar True
                                        pure False
                                      else do
                                        writeTBQueue writeQ replyBytes
                                        pure True
                              if enqueued
                                then pure ()
                                else bsClose stream `catch` (\(_ :: SomeException) -> pure ())
                      )
                        `finally` atomically
                          ( do
                              writeTVar doneVar True
                              modifyTVar' handlersVar (IntMap.delete hid)
                              modifyTVar' inFlightVar (\c -> max 0 (c - 1))
                          )
                  shouldCancel <- atomically $ do
                    finished <- readTVar doneVar
                    isStalled <- readTVar stalledVar
                    if finished
                      then pure False
                      else
                        if isStalled
                          then pure True
                          else do
                            modifyTVar' handlersVar (IntMap.insert hid a)
                            pure False
                  if shouldCancel
                    then cancel a `catch` (\(_ :: SomeException) -> pure ())
                    else readerLoop writeQ inFlightVar stalledVar nextHandlerId handlersVar

-- O(1) 256-slot Packet ID bitmask allocator (bit=1 free, bit=0 in-use)

-- | 256-bit free-ID bitmask (@1@ = free, @0@ = in-use) for @O(1)@ RADIUS 'PacketId' allocation.
data IdMask256 = IdMask256 !Word64 !Word64 !Word64 !Word64
  deriving stock (Eq, Show)

-- | Initial 't:IdMask256' with all 256 RADIUS packet IDs (@0..255@) marked free.
fullIdMask :: IdMask256
fullIdMask = IdMask256 maxBound maxBound maxBound maxBound

-- | Allocate the lowest free 'PacketId' from an 't:IdMask256' in @O(1)@ via 'countTrailingZeros'.
allocIdFromMask :: IdMask256 -> Maybe (Word8, IdMask256)
allocIdFromMask (IdMask256 w0 w1 w2 w3)
  | w0 /= 0 =
      let i = countTrailingZeros w0
       in Just (fromIntegral i, IdMask256 (clearBit w0 i) w1 w2 w3)
  | w1 /= 0 =
      let i = countTrailingZeros w1
       in Just (fromIntegral (64 + i), IdMask256 w0 (clearBit w1 i) w2 w3)
  | w2 /= 0 =
      let i = countTrailingZeros w2
       in Just (fromIntegral (128 + i), IdMask256 w0 w1 (clearBit w2 i) w3)
  | w3 /= 0 =
      let i = countTrailingZeros w3
       in Just (fromIntegral (192 + i), IdMask256 w0 w1 w2 (clearBit w3 i))
  | otherwise = Nothing

-- | Return a previously allocated 'PacketId' to an 't:IdMask256'.
freeIdInMask :: Word8 -> IdMask256 -> IdMask256
freeIdInMask pid (IdMask256 w0 w1 w2 w3)
  | i < 64 = IdMask256 (setBit w0 i) w1 w2 w3
  | i < 128 = IdMask256 w0 (setBit w1 (i - 64)) w2 w3
  | i < 192 = IdMask256 w0 w1 (setBit w2 (i - 128)) w3
  | otherwise = IdMask256 w0 w1 w2 (setBit w3 (i - 192))
  where
    i = fromIntegral pid :: Int

-- Auto-scaling multiplexed stream client pool (>256 concurrent in-flight IDs)

data StreamSlot = StreamSlot
  { ssFreeIds :: !(TVar IdMask256)
  , ssPending :: !(TVar (IntMap (TMVar (Either Text Packet))))
  , ssAlive :: !(TVar Bool)
  , ssWriteQ :: !(TBQueue ByteString)
  , ssClose :: IO ()
  , ssWorkers :: ![Async ()]
  }

-- | Auto-scaling multiplexed pool of TCP / RadSec upstream connections supporting
-- more than 256 concurrent in-flight requests per target.
data StreamClientPool = StreamClientPool
  { scpOpenStream :: IO (Either Text ByteStream)
  , scpMaxSlots :: !Int
  , scpSlots :: !(TVar [StreamSlot])
  , scpOnDrop :: !(Text -> IO ())
  }

-- | Create a new 't:StreamClientPool' capped at @maxSlots@ concurrent connections using the given dial action.
newStreamClientPool :: Int -> IO (Either Text ByteStream) -> IO StreamClientPool
newStreamClientPool maxSlots openAct =
  newStreamClientPoolWithDropHook maxSlots (\_ -> pure ()) openAct

-- | Create a new 't:StreamClientPool' invoking @onDrop reason@ whenever an unsolicited/late
-- reply arrives for an unknown 'PacketId' (@"unmatched_id"@) or fails wire decoding (@"malformed"@).
newStreamClientPoolWithDropHook :: Int -> (Text -> IO ()) -> IO (Either Text ByteStream) -> IO StreamClientPool
newStreamClientPoolWithDropHook maxSlots onDrop openAct = do
  slotsVar <- newTVarIO []
  pure
    StreamClientPool
      { scpOpenStream = openAct
      , scpMaxSlots = max 1 maxSlots
      , scpSlots = slotsVar
      , scpOnDrop = onDrop
      }

-- | Immediately close all active slots in a 't:StreamClientPool' and fail any pending requests.
closeStreamClientPool :: StreamClientPool -> IO ()
closeStreamClientPool pool = do
  slots <- atomically $ do
    ss <- readTVar (scpSlots pool)
    writeTVar (scpSlots pool) []
    pure ss
  mapM_ closeStreamSlot slots

-- | Gracefully retire all currently open slots so subsequent requests dial
-- fresh connections (e.g. after rotating RadSec 'TLS.ClientParams').
-- Idle slots close immediately; slots with in-flight requests drain for up to
-- 5 seconds before closing so active traffic experiences zero downtime.
retireStreamPoolSlots :: StreamClientPool -> IO ()
retireStreamPoolSlots pool = do
  slots <- atomically $ do
    ss <- readTVar (scpSlots pool)
    writeTVar (scpSlots pool) []
    pure ss
  mapM_ retireOne slots
  where
    retireOne slot = do
      idle <- atomically (IntMap.null <$> readTVar (ssPending slot))
      if idle
        then closeStreamSlot slot
        else do
          _ <- async $ do
            _ <-
              timeout 5_000_000 $
                atomically $ do
                  p <- readTVar (ssPending slot)
                  if IntMap.null p then pure () else retry
            closeStreamSlot slot
          pure ()

-- | Return the current number of open upstream connection slots in the pool.
streamPoolSlotCount :: StreamClientPool -> IO Int
streamPoolSlotCount pool = length <$> readTVarIO (scpSlots pool)

closeStreamSlot :: StreamSlot -> IO ()
closeStreamSlot slot = do
  atomically $ writeTVar (ssAlive slot) False
  failAllPending slot "stream slot closed"
  mapM_ cancel (ssWorkers slot)
  ssClose slot `catch` (\(_ :: SomeException) -> pure ())

failAllPending :: StreamSlot -> Text -> IO ()
failAllPending slot reason = do
  waiters <- atomically $ do
    m <- readTVar (ssPending slot)
    writeTVar (ssPending slot) IntMap.empty
    pure (IntMap.elems m)
  mapM_ (\mv -> atomically (voidTryPut mv (Left reason))) waiters

voidTryPut :: TMVar a -> a -> STM ()
voidTryPut mv x = do
  _ <- tryPutTMVar mv x
  pure ()

-- | Send a single RADIUS request over a 't:StreamClientPool' with a millisecond response timeout.
sendViaStreamPool ::
  StreamClientPool ->
  Int ->
  (PacketId -> IO Packet) ->
  IO (Either Text Packet)
sendViaStreamPool pool timeoutMs buildPkt = do
  eLease <- acquireSlotAndId pool
  case eLease of
    Left err -> pure (Left err)
    Right (slot, pid, respVar) ->
      bracket (pure ()) (\_ -> releaseSlotId slot pid) $ \_ -> do
        pkt <- buildPkt pid
        let wire = encodePacket pkt
        eSend <- try $ do
          ok <- readTVarIO (ssAlive slot)
          if ok
            then atomically (writeTBQueue (ssWriteQ slot) wire)
            else ioError (userError "stream slot disconnected")
        case eSend of
          Left (ex :: SomeException) -> do
            markSlotDead pool slot ("Stream send failed: " <> T.pack (show ex))
            pure (Left ("Stream send failed: " <> T.pack (show ex)))
          Right () -> do
            mResp <- timeout (max 50 timeoutMs * 1000) (atomically (takeTMVar respVar))
            case mResp of
              Nothing -> pure (Left "Stream upstream timed out")
              Just res -> pure res

-- | Send a request over a pooled TCP / RadSec stream following 't:RetransmitPolicy'.
-- On reliable stream transports (RFC 6613 / RFC 6614), TCP handles segment loss;
-- retries occur only on connection failure or response timeout within @MRC@/@MRD@.
sendViaStreamPoolWithRetransmit ::
  StreamClientPool ->
  RetransmitPolicy ->
  (Int -> Int -> IO ()) ->
  (PacketId -> Int -> IO Packet) ->
  IO (Either Text (Packet, Int))
sendViaStreamPoolWithRetransmit pool policy onAttempt buildPkt = do
  startNs <- getMonotonicTimeNSec
  loop startNs 1 0 Nothing
  where
    loop startNs attempt prevDelay mLastErr = do
      nowNs <- getMonotonicTimeNSec
      let elapsedMs :: Int
          elapsedMs = if nowNs >= startNs then fromIntegral ((nowNs - startNs) `div` 1_000_000) else 0
          elapsedSec = if attempt <= 1 then 0 else max 1 (elapsedMs `div` 1000)
      if not (shouldContinueRetransmit policy attempt elapsedMs)
        then pure (Left (maybe "Stream upstream timed out" id mLastErr))
        else do
          u <- sampleUnitJitter
          let plannedMs = nextRetransmitDelayMs policy attempt prevDelay u
          case clampToRemainingDuration policy elapsedMs plannedMs of
            Nothing -> pure (Left (maybe "Stream upstream reached MRD" id mLastErr))
            Just waitMs -> do
              onAttempt attempt waitMs
              eRes <- sendViaStreamPool pool waitMs (\pid -> buildPkt pid elapsedSec)
              case eRes of
                Right pkt -> pure (Right (pkt, attempt - 1))
                Left err -> loop startNs (attempt + 1) plannedMs (Just err)

acquireSlotAndId ::
  StreamClientPool ->
  IO (Either Text (StreamSlot, PacketId, TMVar (Either Text Packet)))
acquireSlotAndId pool = do
  mExisting <- atomically $ readTVar (scpSlots pool) >>= tryAllocExisting
  case mExisting of
    Just lease -> pure (Right lease)
    Nothing -> do
      aliveCount <- atomically $ do
        ss <- readTVar (scpSlots pool)
        alive <- filterMAlive ss
        writeTVar (scpSlots pool) alive
        pure (length alive)
      if aliveCount >= scpMaxSlots pool
        then pure (Left ("Stream pool exhausted (max=" <> T.pack (show (scpMaxSlots pool)) <> ")"))
        else do
          eStream <- scpOpenStream pool
          case eStream of
            Left err -> pure (Left err)
            Right bs -> do
              slot <- buildStreamSlot bs (scpOnDrop pool)
              mLease <- atomically $ do
                modifyTVar' (scpSlots pool) (<> [slot])
                tryAllocOne slot
              case mLease of
                Just lease -> pure (Right lease)
                Nothing -> pure (Left "Failed to allocate ID on new stream slot")

buildStreamSlot :: ByteStream -> (Text -> IO ()) -> IO StreamSlot
buildStreamSlot bs onDrop = do
  freeVar <- newTVarIO fullIdMask
  pendVar <- newTVarIO IntMap.empty
  aliveVar <- newTVarIO True
  writeQ <- newTBQueueIO 1024
  writer <- async (writerLoop bs writeQ aliveVar)
  reader <- async (readerLoop bs pendVar aliveVar)
  pure
    StreamSlot
      { ssFreeIds = freeVar
      , ssPending = pendVar
      , ssAlive = aliveVar
      , ssWriteQ = writeQ
      , ssClose = bsClose bs
      , ssWorkers = [writer, reader]
      }
  where
    writerLoop s q alive =
      go `catch` (\(_ :: SomeException) -> atomically (writeTVar alive False))
      where
        go = do
          chunk <- atomically (readTBQueue q)
          sendFramedRadius s chunk
          go

    readerLoop s pend alive = go
      where
        go = do
          eRaw <- recvFramedRadius s `catch` (\(ex :: SomeException) -> pure (Left (T.pack (show ex))))
          case eRaw of
            Left err -> do
              atomically $ writeTVar alive False
              ws <- atomically $ do
                m <- readTVar pend
                writeTVar pend IntMap.empty
                pure (IntMap.elems m)
              mapM_ (\mv -> atomically (voidTryPut mv (Left ("Stream closed: " <> err)))) ws
            Right raw -> do
              case decodePacket raw of
                Right pkt -> do
                  mMv <- atomically $ IntMap.lookup (fromIntegral (pktId pkt)) <$> readTVar pend
                  case mMv of
                    Just mv -> atomically (voidTryPut mv (Right pkt))
                    Nothing -> onDrop "unmatched_id" `catch` (\(_ :: SomeException) -> pure ())
                Left _ ->
                  onDrop "malformed" `catch` (\(_ :: SomeException) -> pure ())
              go

filterMAlive :: [StreamSlot] -> STM [StreamSlot]
filterMAlive [] = pure []
filterMAlive (s : ss) = do
  ok <- readTVar (ssAlive s)
  rest <- filterMAlive ss
  pure (if ok then s : rest else rest)

tryAllocExisting :: [StreamSlot] -> STM (Maybe (StreamSlot, PacketId, TMVar (Either Text Packet)))
tryAllocExisting [] = pure Nothing
tryAllocExisting (s : ss) = do
  ok <- readTVar (ssAlive s)
  if not ok
    then tryAllocExisting ss
    else do
      mLease <- tryAllocOne s
      maybe (tryAllocExisting ss) (pure . Just) mLease

tryAllocOne :: StreamSlot -> STM (Maybe (StreamSlot, PacketId, TMVar (Either Text Packet)))
tryAllocOne slot = do
  mask <- readTVar (ssFreeIds slot)
  case allocIdFromMask mask of
    Nothing -> pure Nothing
    Just (pid, mask') -> do
      mv <- newEmptyTMVar
      writeTVar (ssFreeIds slot) mask'
      modifyTVar' (ssPending slot) (IntMap.insert (fromIntegral pid) mv)
      pure (Just (slot, pid, mv))

releaseSlotId :: StreamSlot -> PacketId -> IO ()
releaseSlotId slot pid =
  atomically $ do
    modifyTVar' (ssPending slot) (IntMap.delete (fromIntegral pid))
    modifyTVar' (ssFreeIds slot) (freeIdInMask pid)

markSlotDead :: StreamClientPool -> StreamSlot -> Text -> IO ()
markSlotDead pool slot reason = do
  atomically $ writeTVar (ssAlive slot) False
  failAllPending slot reason
  closeStreamSlot slot
  atomically $ do
    ss <- readTVar (scpSlots pool)
    alive <- filterMAlive ss
    writeTVar (scpSlots pool) alive
