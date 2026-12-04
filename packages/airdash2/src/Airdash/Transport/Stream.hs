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
  , recvFramedRadiusWithMaxLen
  , sendFramedRadius

    -- * Full-Duplex & Bidirectional Server Loop (shared by RFC 6613 TCP & RFC 6614 RadSec)
  , applyIpv6OnlyOption
  , StreamListenerLimits (..)
  , defaultStreamListenerLimits
  , ConnRegistry
  , newConnRegistry
  , spawnTrackedConn
  , spawnTrackedConnWithUnmask
  , waitAllTrackedConnsOrForce
  , closeAllTrackedConns
  , BidirectionalStreamHandle (..)
  , runStreamServerLoop
  , runStreamServerLoopWithTimeout
  , runStreamServerLoopWithTimeouts
  , runStreamServerLoopWithDrain
  , runStreamServerLoopWithOptions
  , runBidirectionalStreamLoop
  , runBidirectionalStreamLoopWithVersion

    -- * Auto-Scaling Multiplexed Stream Client Pool
  , IdMask256 (..)
  , fullIdMask
  , allocIdFromMask
  , allocIdFromMaskFrom
  , freeIdInMask
  , StreamClientPool
  , newStreamClientPool
  , newStreamClientPoolWithDropHook
  , newStreamClientPoolWithMaxLen
  , newStreamClientPoolWithOptions
  , newStreamClientPoolWithVersion
  , closeStreamClientPool
  , retireStreamPoolSlots
  , sendViaStreamPool
  , sendViaStreamPoolVerified
  , sendViaStreamPoolVersioned
  , sendViaStreamPoolWithRetransmit
  , sendViaStreamPoolWithRetransmitVerified
  , sendViaStreamPoolWithRetransmitVersioned
  , streamPoolSlotCount
  ) where

import Control.Concurrent (myThreadId)
import Control.Concurrent.Async (Async, async, asyncThreadId, asyncWithUnmask, cancel, race, withAsync)
import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, bracket, catch, finally, fromException, mask, mask_, onException, throwIO, try)
import Control.Monad (unless, when)
import Crypto.Random (getRandomBytes)
import Data.Bits (clearBit, countTrailingZeros, setBit, shiftL, (.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.IORef
import Data.IntMap.Strict (IntMap)
import Data.IntMap.Strict qualified as IntMap
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64, Word8)
import GHC.Clock (getMonotonicTimeNSec)
import Network.Radius'.Types
  ( Authenticator (..)
  , Packet (..)
  , PacketCode (..)
  , PacketId
  , RadiusProtocolVersion (..)
  , RadiusToken
  , word8ToCode
  )
import Network.Radius'.Wire
  ( decodePacketWithMaxLen
  , encodePacketWithMaxLen
  , encodeRadius11PacketWithMaxLen
  , generateRadius11Token
  , maxPacketLength
  , maxStreamPacketLength
  , minPacketLength
  , peekPacketLength
  )
import Network.Socket (Socket)
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import System.Timeout (timeout)
import Airdash.Retransmit
import Airdash.Types (PeerAddr (..))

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

-- | Wrap a connected TCP 'Socket' as a buffered 't:ByteStream' with idempotent close.
socketToByteStream :: Socket -> Text -> IO ByteStream
socketToByteStream sock peer = do
  closedRef <- newIORef False
  let closeOnce = do
        already <- atomicModifyIORef' closedRef (\c -> (True, c))
        unless already (Sock.close sock `catch` (\(_ :: SomeException) -> pure ()))
  mkBufferedByteStream
    (SB.recv sock 4096)
    (SB.sendAll sock)
    closeOnce
    peer

-- | Read one exact length-framed RADIUS packet per RFC 6613 §2.5 / RFC 6614 §3.4
-- enforcing the classic 4,096-octet RFC 2865 packet size cap.
recvFramedRadius :: ByteStream -> IO (Either Text ByteString)
recvFramedRadius = recvFramedRadiusWithMaxLen maxPacketLength

-- | Read one exact length-framed RADIUS packet per RFC 7930 §3 enforcing the
-- caller-supplied maximum packet length (clamped to @65535@ octets).
recvFramedRadiusWithMaxLen :: Int -> ByteStream -> IO (Either Text ByteString)
recvFramedRadiusWithMaxLen maxLen bs = do
  let effMax = min maxStreamPacketLength (max minPacketLength maxLen)
  eHdr <- bsReadExact bs 4
  case eHdr of
    Left err -> pure (Left err)
    Right hdr ->
      case peekPacketLength hdr of
        Nothing -> pure (Left "Incomplete RADIUS header")
        Just totalLen
          | totalLen < minPacketLength || totalLen > effMax ->
              pure (Left ("Invalid RADIUS stream packet length: " <> T.pack (show totalLen)))
          | otherwise -> do
              eBody <- bsReadExact bs (totalLen - 4)
              case eBody of
                Left err -> pure (Left err)
                Right body -> pure (Right (hdr <> body))

-- | Write a complete wire-encoded RADIUS packet onto a 't:ByteStream'.
sendFramedRadius :: ByteStream -> ByteString -> IO ()
sendFramedRadius = bsWriteAll

-- | Apply an explicit @IPV6_V6ONLY@ socket option when binding an @AF_INET6@
-- socket. Leaves non-IPv6 sockets and @Nothing@ (host OS default) untouched.
applyIpv6OnlyOption :: Socket -> Sock.AddrInfo -> Maybe Bool -> IO ()
applyIpv6OnlyOption sock ai mIpv6Only =
  case (Sock.addrFamily ai, mIpv6Only) of
    (Sock.AF_INET6, Just v6Only) ->
      Sock.setSocketOption sock Sock.IPv6Only (if v6Only then 1 else 0)
    _ -> pure ()

-- | Resource & DoS limits for TCP (RFC 6613) and RadSec (RFC 6614) listeners.
data StreamListenerLimits = StreamListenerLimits
  { sllMaxConnections :: !Int
  , sllMaxConnectionsPerIp :: !Int
  -- ^ Maximum concurrent TCP / RadSec connections per peer IP address (@0@ = unlimited).
  , sllReadTimeoutMs :: !Int
  , sllWriteTimeoutMs :: !Int
  , sllTlsHandshakeTimeoutMs :: !Int
  , sllMaxPacketLength :: !Int
  -- ^ Maximum inbound RADIUS stream frame length in octets (RFC 7930, @4096..65535@; default @65535@).
  , sllIpv6Only :: !(Maybe Bool)
  -- ^ Optional explicit @IPV6_V6ONLY@ socket option for @AF_INET6@ binds (@Nothing@ = OS default).
  , sllShutdown :: !(Maybe (TVar Bool, TVar Bool))
  -- ^ Optional @(drainingVar, forceCloseVar)@ pair coordinating graceful shutdown draining.
  , sllAllowPeer :: PeerAddr -> IO Bool
  , sllOnConnOpen :: IO ()
  , sllOnConnClose :: IO ()
  , sllOnConnRejected :: Text -> IO ()
  }

-- | Default 't:StreamListenerLimits' (512 connections, unlimited per-IP, 30 s read timeout, 10 s write timeout, 10 s TLS handshake timeout, 65,535 B RFC 7930 max frame length, OS-default @IPV6_V6ONLY@, allow all peers).
defaultStreamListenerLimits :: StreamListenerLimits
defaultStreamListenerLimits =
  StreamListenerLimits
    { sllMaxConnections = 512
    , sllMaxConnectionsPerIp = 0
    , sllReadTimeoutMs = 30000
    , sllWriteTimeoutMs = 10000
    , sllTlsHandshakeTimeoutMs = 10000
    , sllMaxPacketLength = maxStreamPacketLength
    , sllIpv6Only = Nothing
    , sllShutdown = Nothing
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
  , crClosed :: !(TVar Bool)
  }

-- | Create an empty 't:ConnRegistry' for tracking accepted stream connections.
newConnRegistry :: IO ConnRegistry
newConnRegistry = ConnRegistry <$> newTVarIO 0 <*> newTVarIO IntMap.empty <*> newTVarIO False

-- | Spawn an async connection handler registered in 't:ConnRegistry', ensuring the
-- socket is always closed and deregistered when the handler terminates, even under
-- asynchronous exceptions or concurrent registry shutdown.
spawnTrackedConn :: ConnRegistry -> Socket -> IO () -> IO ()
spawnTrackedConn reg sock action =
  spawnTrackedConnWithUnmask reg sock (\restore -> restore action)

-- | Like 'spawnTrackedConn', passing the child thread's unmask action so callers
-- can install per-connection counter/metric 'finally' handlers while masked before
-- unmasking the connection body.
spawnTrackedConnWithUnmask ::
  ConnRegistry ->
  Socket ->
  ((forall a. IO a -> IO a) -> IO ()) ->
  IO ()
spawnTrackedConnWithUnmask reg sock actionWithRestore = mask_ $ do
  cid <- atomically $ do
    i <- readTVar (crNextId reg)
    writeTVar (crNextId reg) (i + 1)
    pure i
  doneVar <- newTVarIO False
  a <-
    asyncWithUnmask $ \restore ->
      actionWithRestore restore `finally` do
        atomically $ do
          writeTVar doneVar True
          modifyTVar' (crActive reg) (IntMap.delete cid)
        Sock.close sock `catch` (\(_ :: SomeException) -> pure ())
  shouldCancel <- atomically $ do
    finished <- readTVar doneVar
    closed <- readTVar (crClosed reg)
    if finished
      then pure False
      else
        if closed
          then pure True
          else do
            modifyTVar' (crActive reg) (IntMap.insert cid (sock, a))
            pure False
  if shouldCancel
    then do
      Sock.close sock `catch` (\(_ :: SomeException) -> pure ())
      cancel a `catch` (\(_ :: SomeException) -> pure ())
    else pure ()

-- | Block until either all tracked connections in 't:ConnRegistry' have exited
-- gracefully or @forceCloseVar@ flips @True@.
waitAllTrackedConnsOrForce :: ConnRegistry -> TVar Bool -> IO ()
waitAllTrackedConnsOrForce reg forceCloseVar =
  atomically $ do
    forced <- readTVar forceCloseVar
    active <- readTVar (crActive reg)
    unless (forced || IntMap.null active) retry

-- | Close all tracked peer sockets and cancel their handler asyncs during listener shutdown.
closeAllTrackedConns :: ConnRegistry -> IO ()
closeAllTrackedConns reg = do
  conns <- atomically $ do
    writeTVar (crClosed reg) True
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
runStreamServerLoopWithTimeouts :: Int -> Int -> ByteStream -> (ByteString -> IO (Maybe ByteString)) -> IO ()
runStreamServerLoopWithTimeouts readTimeoutMs writeTimeoutMs =
  runStreamServerLoopWithDrain readTimeoutMs writeTimeoutMs Nothing

-- | Full-duplex server loop with explicit per-frame read/write timeouts and optional
-- graceful shutdown coordination @(drainingVar, forceCloseVar)@.
-- Uses the RFC 7930 65,535-octet stream frame cap; see 'runStreamServerLoopWithOptions'
-- to specify a custom maximum packet length.
runStreamServerLoopWithDrain ::
  Int ->
  Int ->
  Maybe (TVar Bool, TVar Bool) ->
  ByteStream ->
  (ByteString -> IO (Maybe ByteString)) ->
  IO ()
runStreamServerLoopWithDrain = runStreamServerLoopWithOptions maxStreamPacketLength

-- | Handle to an active bidirectional RadSec stream allowing the server to
-- originate reverse @CoA-Request@ / @Disconnect-Request@ packets down an
-- already-established peer-initiated TLS connection (@draft-ietf-radext-reverse-coa-08@).
data BidirectionalStreamHandle = BidirectionalStreamHandle
  { bshSendRequest ::
      Int ->
      (PacketId -> IO Packet) ->
      (Packet -> Packet -> Bool) ->
      IO (Either Text Packet)
  , bshIsAlive :: IO Bool
  , bshPeer :: !PeerAddr
  }

-- | Full-duplex server loop with an explicit RFC 7930 maximum inbound frame
-- length, per-frame read/write timeouts, and optional graceful shutdown
-- coordination @(drainingVar, forceCloseVar)@.
-- When @drainingVar@ becomes @True@, stops admitting new inbound frames, waits for
-- already-running per-packet handlers to finish and flush their outbound responses
-- (until drained or @forceCloseVar@ becomes @True@), and then closes the stream cleanly
-- (sending bounded @TLS.bye@ on RadSec).
runStreamServerLoopWithOptions ::
  Int ->
  Int ->
  Int ->
  Maybe (TVar Bool, TVar Bool) ->
  ByteStream ->
  (ByteString -> IO (Maybe ByteString)) ->
  IO ()
runStreamServerLoopWithOptions maxPktLen readTimeoutMs writeTimeoutMs mShutdown stream handlePacket =
  runBidirectionalStreamLoop
    maxPktLen
    readTimeoutMs
    writeTimeoutMs
    mShutdown
    (PeerAddr (bsPeer stream) 0)
    stream
    (\_ -> pure (pure ()))
    handlePacket

-- | Bidirectional full-duplex stream loop supporting both standard inbound
-- client-initiated RADIUS requests AND server-originated reverse
-- @CoA-Request@/@Disconnect-Request@ exchanges over the same serialized
-- outbound write queue (@draft-ietf-radext-reverse-coa-08@).
--
-- Calls @onReady handle@ once the loop is ready (returning a cleanup action
-- invoked on disconnect), and routes inbound @CoA-ACK@/@CoA-NAK@/@Disconnect-ACK@/
-- @Disconnect-NAK@ frames directly to matching outbound reverse-CoA waiters.
runBidirectionalStreamLoop ::
  Int ->
  Int ->
  Int ->
  Maybe (TVar Bool, TVar Bool) ->
  PeerAddr ->
  ByteStream ->
  (BidirectionalStreamHandle -> IO (IO ())) ->
  (ByteString -> IO (Maybe ByteString)) ->
  IO ()
runBidirectionalStreamLoop = runBidirectionalStreamLoopWithVersion Radius10

-- | Like 'runBidirectionalStreamLoop', parameterized by negotiated
-- 'RadiusProtocolVersion'. On RFC 9765 'Radius11' streams, raises per-connection
-- concurrency to 4,096 in-flight packets (lifting the 8-bit 256-ID ceiling).
runBidirectionalStreamLoopWithVersion ::
  RadiusProtocolVersion ->
  Int ->
  Int ->
  Int ->
  Maybe (TVar Bool, TVar Bool) ->
  PeerAddr ->
  ByteStream ->
  (BidirectionalStreamHandle -> IO (IO ())) ->
  (ByteString -> IO (Maybe ByteString)) ->
  IO ()
runBidirectionalStreamLoopWithVersion protoVer maxPktLen readTimeoutMs writeTimeoutMs mShutdown peerAddr stream onReady handlePacket = do
  let maxInFlight = if protoVer == Radius11 then 4096 else maxStreamInFlightPerConn
      writeQCap = if protoVer == Radius11 then 4096 else 256
  writeQ <- newTBQueueIO writeQCap
  inFlightVar <- newTVarIO (0 :: Int)
  stalledVar <- newTVarIO False
  writerIdleVar <- newTVarIO True
  nextHandlerId <- newTVarIO (0 :: Int)
  handlersVar <- newTVarIO (IntMap.empty :: IntMap (Async ()))
  revFreeVar <- newTVarIO fullIdMask
  revNextIdVar <- newTVarIO (0 :: Word8)
  revPendingVar <- newTVarIO (IntMap.empty :: IntMap StreamPendingWaiter)
  let effMaxLen = min maxStreamPacketLength (max maxPacketLength maxPktLen)
      failAllRevPending reason = do
        ws <- atomically $ do
          m <- readTVar revPendingVar
          writeTVar revPendingVar IntMap.empty
          pure (IntMap.elems m)
        mapM_ (\w -> atomically (voidTryPut (spwRespVar w) (Left reason))) ws
      sendReverseReq timeoutMs buildPkt validateResp = mask $ \restore -> do
        mLease <- atomically $ do
          stalled <- readTVar stalledVar
          draining <- maybe (pure False) (\(dv, _) -> readTVar dv) mShutdown
          if stalled || draining
            then pure Nothing
            else do
              maskVal <- readTVar revFreeVar
              cursor <- readTVar revNextIdVar
              case allocIdFromMaskFrom cursor maskVal of
                Nothing -> pure Nothing
                Just (pid, mask') -> do
                  mv <- newEmptyTMVar
                  sawBad <- newTVar False
                  writeTVar revFreeVar mask'
                  writeTVar revNextIdVar (pid + 1)
                  modifyTVar' revPendingVar (IntMap.insert (fromIntegral pid) (StreamPendingWaiter (const False) sawBad mv))
                  pure (Just (pid, sawBad, mv))
        case mLease of
          Nothing -> pure (Left "Reverse CoA stream closed or packet ID space exhausted")
          Just (pid, sawBad, mv) ->
            let releasePid = atomically $ do
                  modifyTVar' revPendingVar (IntMap.delete (fromIntegral pid))
                  modifyTVar' revFreeVar (freeIdInMask pid)
             in ( do
                    pkt <- restore (buildPkt pid)
                    case encodePacketWithMaxLen effMaxLen pkt of
                      Left err -> pure (Left ("Failed to encode reverse CoA packet: " <> T.pack (show err)))
                      Right wire -> do
                        enqueued <- atomically $ do
                          stalled <- readTVar stalledVar
                          if stalled
                            then pure False
                            else do
                              full <- isFullTBQueue writeQ
                              if full
                                then pure False
                                else do
                                  modifyTVar' revPendingVar (IntMap.insert (fromIntegral pid) (StreamPendingWaiter (validateResp pkt) sawBad mv))
                                  writeTBQueue writeQ wire
                                  pure True
                        if not enqueued
                          then pure (Left "Reverse CoA stream write queue full or closed")
                          else do
                            mResp <- restore (timeout (max 50 timeoutMs * 1000) (atomically (readTMVar mv)))
                            case mResp of
                              Nothing -> do
                                hadInvalid <- readTVarIO sawBad
                                pure $
                                  Left $
                                    if hadInvalid
                                      then "Reverse CoA reply failed authenticator verification"
                                      else "Reverse CoA request timed out"
                              Just res -> pure res
                )
                  `finally` releasePid
      handle =
        BidirectionalStreamHandle
          { bshSendRequest = sendReverseReq
          , bshIsAlive = do
              stalled <- readTVarIO stalledVar
              draining <- maybe (pure False) (\(dv, _) -> readTVarIO dv) mShutdown
              pure (not stalled && not draining)
          , bshPeer = peerAddr
          }
  withAsync (writerLoop writeQ stalledVar writerIdleVar) $ \writerAsync ->
    bracket
      (onReady handle)
      (\cleanup -> cleanup `catchSync` (\_ -> pure ()))
      ( \_ ->
          ( do
              readerLoop maxInFlight writeQ inFlightVar stalledVar nextHandlerId handlersVar revPendingVar
              case mShutdown of
                Nothing -> pure ()
                Just (drainingVar, forceCloseVar) -> do
                  draining <- readTVarIO drainingVar
                  when draining $
                    atomically $ do
                      forced <- readTVar forceCloseVar
                      stalled <- readTVar stalledVar
                      inFl <- readTVar inFlightVar
                      qEmpty <- isEmptyTBQueue writeQ
                      wIdle <- readTVar writerIdleVar
                      unless (forced || stalled || (inFl == 0 && qEmpty && wIdle)) retry
          )
            `finally` do
              atomically (writeTVar stalledVar True)
              failAllRevPending "Reverse CoA stream closed"
              cancel writerAsync `catch` (\(_ :: SomeException) -> pure ())
              bsClose stream `catch` (\(_ :: SomeException) -> pure ())
              activeHandlers <- atomically $ do
                m <- readTVar handlersVar
                writeTVar handlersVar IntMap.empty
                pure (IntMap.elems m)
              mapM_ (\a -> cancel a `catch` (\(_ :: SomeException) -> pure ())) activeHandlers
      )
  where
    isReverseCoaResponseCode :: PacketCode -> Bool
    isReverseCoaResponseCode c =
      c == DisconnectAck || c == DisconnectNak || c == CoAAck || c == CoANak

    writeOneFrame bytes =
      let act = sendFramedRadius stream bytes
       in if writeTimeoutMs <= 0
            then Right <$> act
            else do
              mRes <- timeout (writeTimeoutMs * 1000) act
              pure (maybe (Left ("Stream frame write timeout" :: Text)) Right mRes)

    writerLoop writeQ stalledVar writerIdleVar = do
      bytes <- atomically $ do
        b <- readTBQueue writeQ
        writeTVar writerIdleVar False
        pure b
      eWrite <- trySync (writeOneFrame bytes)
      atomically (writeTVar writerIdleVar True)
      case eWrite of
        Right (Right ()) -> do
          stalled <- readTVarIO stalledVar
          if stalled then pure () else writerLoop writeQ stalledVar writerIdleVar
        _ -> do
          atomically (writeTVar stalledVar True)
          bsClose stream `catchSync` (\_ -> pure ())

    readOneFrame =
      let act = recvFramedRadiusWithMaxLen maxPktLen stream `catchSync` (\ex -> pure (Left (T.pack (show ex))))
          timed =
            if readTimeoutMs <= 0
              then act
              else do
                mRes <- timeout (readTimeoutMs * 1000) act
                pure (maybe (Left "Stream frame read timeout") id mRes)
       in case mShutdown of
            Nothing -> timed
            Just (drainingVar, _) -> do
              r <- race (atomically (readTVar drainingVar >>= \d -> unless d retry)) timed
              pure $ case r of
                Left () -> Left "Listener draining"
                Right res -> res

    waitForSlot maxInFlight inFlightVar stalledVar = do
      mFast <- atomically $ do
        isStalled <- readTVar stalledVar
        if isStalled
          then pure (Just False)
          else do
            cur <- readTVar inFlightVar
            if cur >= maxInFlight
              then pure Nothing
              else do
                writeTVar inFlightVar (cur + 1)
                pure (Just True)
      case mFast of
        Just ok -> pure ok
        Nothing ->
          if readTimeoutMs <= 0
            then atomically $ do
              isStalled <- readTVar stalledVar
              if isStalled
                then pure False
                else do
                  cur <- readTVar inFlightVar
                  if cur >= maxInFlight
                    then retry
                    else do
                      writeTVar inFlightVar (cur + 1)
                      pure True
            else do
              timedOutVar <- registerDelay (readTimeoutMs * 1000)
              atomically $ do
                isStalled <- readTVar stalledVar
                if isStalled
                  then pure False
                  else do
                    cur <- readTVar inFlightVar
                    if cur < maxInFlight
                      then do
                        writeTVar inFlightVar (cur + 1)
                        pure True
                      else do
                        timedOut <- readTVar timedOutVar
                        if timedOut then pure False else retry

    readerLoop maxInFlight writeQ inFlightVar stalledVar nextHandlerId handlersVar revPendingVar = do
      stalled <- readTVarIO stalledVar
      draining <- maybe (pure False) (\(dv, _) -> readTVarIO dv) mShutdown
      if stalled || draining
        then pure ()
        else do
          ePkt <- readOneFrame
          case ePkt of
            Left _ -> pure ()
            Right raw ->
              let frameCode = if BS.null raw then UnknownCode 0 else word8ToCode (BS.index raw 0)
               in if isReverseCoaResponseCode frameCode
                    then do
                      case decodePacketWithMaxLen maxPktLen raw of
                        Right respPkt -> do
                          mWaiter <- atomically $ IntMap.lookup (fromIntegral (pktId respPkt)) <$> readTVar revPendingVar
                          case mWaiter of
                            Just w
                              | spwValidate w respPkt ->
                                  atomically (voidTryPut (spwRespVar w) (Right respPkt))
                              | otherwise ->
                                  atomically (writeTVar (spwSawInvalid w) True)
                            Nothing -> pure ()
                        Left _ -> pure ()
                      readerLoop maxInFlight writeQ inFlightVar stalledVar nextHandlerId handlersVar revPendingVar
                    else do
                      mSpawned <- mask_ $ do
                        admitted <- waitForSlot maxInFlight inFlightVar stalledVar
                        if not admitted
                          then pure Nothing
                          else
                            ( do
                                hid <- atomically $ do
                                  i <- readTVar nextHandlerId
                                  writeTVar nextHandlerId (i + 1)
                                  pure i
                                doneVar <- newTVarIO False
                                a <-
                                  asyncWithUnmask $ \restoreChild ->
                                    ( restoreChild $ do
                                        mReply <- handlePacket raw `catchSync` (\_ -> pure Nothing)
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
                                              else bsClose stream `catchSync` (\_ -> pure ())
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
                                  then do
                                    cancel a `catch` (\(_ :: SomeException) -> pure ())
                                    pure Nothing
                                  else pure (Just ())
                            )
                              `onException` atomically (modifyTVar' inFlightVar (\c -> max 0 (c - 1)))
                      case mSpawned of
                        Nothing -> pure ()
                        Just () -> readerLoop maxInFlight writeQ inFlightVar stalledVar nextHandlerId handlersVar revPendingVar

-- O(1) 256-slot Packet ID bitmask allocator (bit=1 free, bit=0 in-use)

-- | 256-bit free-ID bitmask (@1@ = free, @0@ = in-use) for @O(1)@ RADIUS 'PacketId' allocation.
data IdMask256 = IdMask256 !Word64 !Word64 !Word64 !Word64
  deriving stock (Eq, Show)

-- | Initial 't:IdMask256' with all 256 RADIUS packet IDs (@0..255@) marked free.
fullIdMask :: IdMask256
fullIdMask = IdMask256 maxBound maxBound maxBound maxBound

-- | Allocate the lowest free 'PacketId' from an 't:IdMask256' in @O(1)@ via 'countTrailingZeros'.
allocIdFromMask :: IdMask256 -> Maybe (Word8, IdMask256)
allocIdFromMask = allocIdFromMaskFrom 0

-- | Allocate the next free 'PacketId' from an 't:IdMask256' starting at @startPid@
-- (wrapping modulo 256) in @O(1)@ via masked 'countTrailingZeros', maximizing reuse delay.
allocIdFromMaskFrom :: Word8 -> IdMask256 -> Maybe (Word8, IdMask256)
allocIdFromMaskFrom startPid (IdMask256 w0 w1 w2 w3)
  | w0 == 0 && w1 == 0 && w2 == 0 && w3 == 0 = Nothing
  | otherwise =
      let s = fromIntegral startPid :: Int
          limb = s `div` 64
          bitOff = s `mod` 64
          hiMask :: Word64
          hiMask = maxBound `shiftL` bitOff
          pickFrom :: Int -> Word64 -> Maybe (Word8, IdMask256)
          pickFrom 0 w
            | w /= 0 =
                let i = countTrailingZeros w
                 in Just (fromIntegral i, IdMask256 (clearBit w0 i) w1 w2 w3)
            | otherwise = Nothing
          pickFrom 1 w
            | w /= 0 =
                let i = countTrailingZeros w
                 in Just (fromIntegral (64 + i), IdMask256 w0 (clearBit w1 i) w2 w3)
            | otherwise = Nothing
          pickFrom 2 w
            | w /= 0 =
                let i = countTrailingZeros w
                 in Just (fromIntegral (128 + i), IdMask256 w0 w1 (clearBit w2 i) w3)
            | otherwise = Nothing
          pickFrom _ w
            | w /= 0 =
                let i = countTrailingZeros w
                 in Just (fromIntegral (192 + i), IdMask256 w0 w1 w2 (clearBit w3 i))
            | otherwise = Nothing
       in case limb of
            0 ->
              firstJust
                [ pickFrom 0 (w0 .&. hiMask)
                , pickFrom 1 w1
                , pickFrom 2 w2
                , pickFrom 3 w3
                , pickFrom 0 w0
                ]
            1 ->
              firstJust
                [ pickFrom 1 (w1 .&. hiMask)
                , pickFrom 2 w2
                , pickFrom 3 w3
                , pickFrom 0 w0
                , pickFrom 1 w1
                ]
            2 ->
              firstJust
                [ pickFrom 2 (w2 .&. hiMask)
                , pickFrom 3 w3
                , pickFrom 0 w0
                , pickFrom 1 w1
                , pickFrom 2 w2
                ]
            _ ->
              firstJust
                [ pickFrom 3 (w3 .&. hiMask)
                , pickFrom 0 w0
                , pickFrom 1 w1
                , pickFrom 2 w2
                , pickFrom 3 w3
                ]
  where
    firstJust [] = Nothing
    firstJust (Just x : _) = Just x
    firstJust (Nothing : xs) = firstJust xs

-- | Return a previously allocated 'PacketId' to an 't:IdMask256'.
freeIdInMask :: Word8 -> IdMask256 -> IdMask256
freeIdInMask pid (IdMask256 w0 w1 w2 w3)
  | i < 64 = IdMask256 (setBit w0 i) w1 w2 w3
  | i < 128 = IdMask256 w0 (setBit w1 (i - 64)) w2 w3
  | i < 192 = IdMask256 w0 w1 (setBit w2 (i - 128)) w3
  | otherwise = IdMask256 w0 w1 w2 (setBit w3 (i - 192))
  where
    i = fromIntegral pid :: Int

-- Auto-scaling multiplexed stream client pool (>256 concurrent in-flight IDs on 1.0, unlimited Token mux on 1.1)

data StreamPendingWaiter = StreamPendingWaiter
  { spwValidate :: !(Packet -> Bool)
  , spwSawInvalid :: !(TVar Bool)
  , spwRespVar :: !(TMVar (Either Text Packet))
  }

data SlotMode
  = SlotMode10 !(TVar IdMask256) !(TVar Word8) !(TVar (IntMap StreamPendingWaiter))
  | SlotMode11 !ByteString !(TVar Word64) !(TVar (Map ByteString StreamPendingWaiter))

data SlotLease
  = Lease10 !PacketId
  | Lease11 !RadiusToken

data StreamSlot = StreamSlot
  { ssMode :: !SlotMode
  , ssVersion :: !RadiusProtocolVersion
  , ssAlive :: !(TVar Bool)
  , ssWriteQ :: !(TBQueue ByteString)
  , ssClose :: IO ()
  , ssWorkers :: ![Async ()]
  }

-- | Auto-scaling multiplexed pool of TCP / RadSec upstream connections supporting
-- more than 256 concurrent in-flight requests per target (and unlimited
-- single-connection 16-byte Token multiplexing on RFC 9765 RADIUS/1.1).
data StreamClientPool = StreamClientPool
  { scpOpenStream :: IO (Either Text (ByteStream, RadiusProtocolVersion))
  , scpMaxSlots :: !Int
  , scpMaxPacketLength :: !Int
  , scpSlots :: !(TVar [StreamSlot])
  , scpPendingDials :: !(TVar Int)
  , scpGeneration :: !(TVar Word64)
  , scpClosed :: !(TVar Bool)
  , scpOnDrop :: !(Text -> IO ())
  , scpOnReverseRequest :: !(Maybe (ByteString -> IO (Maybe ByteString)))
  }

-- | Create a new 't:StreamClientPool' capped at @maxSlots@ concurrent connections using the given dial action.
newStreamClientPool :: Int -> IO (Either Text ByteStream) -> IO StreamClientPool
newStreamClientPool maxSlots openAct =
  newStreamClientPoolWithDropHook maxSlots (\_ -> pure ()) openAct

-- | Create a new 't:StreamClientPool' invoking @onDrop reason@ whenever an unsolicited/late
-- reply arrives for an unknown 'PacketId' (@"unmatched_id"@), fails authentication
-- (@"invalid_authenticator"@), or fails wire decoding (@"malformed"@).
-- Uses the RFC 7930 65,535-octet maximum stream packet length; see
-- 'newStreamClientPoolWithMaxLen' to override.
newStreamClientPoolWithDropHook :: Int -> (Text -> IO ()) -> IO (Either Text ByteStream) -> IO StreamClientPool
newStreamClientPoolWithDropHook maxSlots =
  newStreamClientPoolWithMaxLen maxSlots maxStreamPacketLength

-- | Like 'newStreamClientPoolWithDropHook', enforcing an explicit RFC 7930
-- maximum packet length (clamped to @[4096..65535]@) for outbound encodes and
-- inbound stream framing.
newStreamClientPoolWithMaxLen :: Int -> Int -> (Text -> IO ()) -> IO (Either Text ByteStream) -> IO StreamClientPool
newStreamClientPoolWithMaxLen maxSlots maxPktLen onDrop openAct =
  newStreamClientPoolWithOptions maxSlots maxPktLen onDrop Nothing openAct

-- | Like 'newStreamClientPoolWithMaxLen', additionally supporting an optional
-- @draft-ietf-radext-reverse-coa-08@ inbound @CoA-Request@/@Disconnect-Request@
-- handler on RadSec client connections.
newStreamClientPoolWithOptions ::
  Int ->
  Int ->
  (Text -> IO ()) ->
  Maybe (ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text ByteStream) ->
  IO StreamClientPool
newStreamClientPoolWithOptions maxSlots maxPktLen onDrop mOnRevReq openAct =
  newStreamClientPoolWithVersion maxSlots maxPktLen onDrop mOnRevReq (fmap (fmap (,Radius10)) openAct)

-- | Create a protocol-version-aware 't:StreamClientPool' whose dialer returns
-- the negotiated 'RadiusProtocolVersion' ('Radius10' or RFC 9765 'Radius11').
-- 'Radius11' slots multiplex arbitrary numbers of concurrent in-flight packets
-- over a single TLS 1.3 connection via unique 16-byte Tokens.
newStreamClientPoolWithVersion ::
  Int ->
  Int ->
  (Text -> IO ()) ->
  Maybe (ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text (ByteStream, RadiusProtocolVersion)) ->
  IO StreamClientPool
newStreamClientPoolWithVersion maxSlots maxPktLen onDrop mOnRevReq openAct = do
  slotsVar <- newTVarIO []
  pendingVar <- newTVarIO 0
  genVar <- newTVarIO 0
  closedVar <- newTVarIO False
  pure
    StreamClientPool
      { scpOpenStream = openAct
      , scpMaxSlots = max 1 maxSlots
      , scpMaxPacketLength = min maxStreamPacketLength (max maxPacketLength maxPktLen)
      , scpSlots = slotsVar
      , scpPendingDials = pendingVar
      , scpGeneration = genVar
      , scpClosed = closedVar
      , scpOnDrop = onDrop
      , scpOnReverseRequest = mOnRevReq
      }

slotPendingNullSTM :: StreamSlot -> STM Bool
slotPendingNullSTM slot =
  case ssMode slot of
    SlotMode10 _ _ pendVar -> IntMap.null <$> readTVar pendVar
    SlotMode11 _ _ pendVar -> Map.null <$> readTVar pendVar

-- | Immediately close all active slots in a 't:StreamClientPool' and fail any pending requests.
closeStreamClientPool :: StreamClientPool -> IO ()
closeStreamClientPool pool = do
  slots <- atomically $ do
    writeTVar (scpClosed pool) True
    modifyTVar' (scpGeneration pool) (+ 1)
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
    modifyTVar' (scpGeneration pool) (+ 1)
    ss <- readTVar (scpSlots pool)
    writeTVar (scpSlots pool) []
    pure ss
  mapM_ retireOne slots
  where
    retireOne slot = do
      idle <- atomically (slotPendingNullSTM slot)
      if idle
        then closeStreamSlot slot
        else do
          _ <- async $ do
            _ <-
              timeout 5_000_000 $
                atomically $ do
                  done <- slotPendingNullSTM slot
                  if done then pure () else retry
            closeStreamSlot slot
          pure ()

-- | Return the current number of open upstream connection slots in the pool.
streamPoolSlotCount :: StreamClientPool -> IO Int
streamPoolSlotCount pool = length <$> readTVarIO (scpSlots pool)

closeStreamSlot :: StreamSlot -> IO ()
closeStreamSlot slot = do
  atomically $ writeTVar (ssAlive slot) False
  failAllPending slot "stream slot closed"
  ssClose slot `catch` (\(_ :: SomeException) -> pure ())
  selfTid <- myThreadId
  mapM_
    (\w -> unless (asyncThreadId w == selfTid) (cancel w `catch` (\(_ :: SomeException) -> pure ())))
    (ssWorkers slot)

failAllPendingMode :: SlotMode -> Text -> IO ()
failAllPendingMode mode reason = do
  waiters <- atomically $
    case mode of
      SlotMode10 _ _ pendVar -> do
        m <- readTVar pendVar
        writeTVar pendVar IntMap.empty
        pure (IntMap.elems m)
      SlotMode11 _ _ pendVar -> do
        m <- readTVar pendVar
        writeTVar pendVar Map.empty
        pure (Map.elems m)
  mapM_ (\w -> atomically (voidTryPut (spwRespVar w) (Left reason))) waiters

failAllPending :: StreamSlot -> Text -> IO ()
failAllPending slot = failAllPendingMode (ssMode slot)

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
sendViaStreamPool pool timeoutMs =
  sendViaStreamPoolVerified pool timeoutMs (\_ _ -> True)

-- | Send a single RADIUS request over a 't:StreamClientPool' with a millisecond response timeout,
-- authenticating each candidate reply via @validateResp reqPkt respPkt@ before resolving the wait.
sendViaStreamPoolVerified ::
  StreamClientPool ->
  Int ->
  (Packet -> Packet -> Bool) ->
  (PacketId -> IO Packet) ->
  IO (Either Text Packet)
sendViaStreamPoolVerified pool timeoutMs validateResp buildPkt =
  fmap snd <$> sendViaStreamPoolVersioned pool timeoutMs (\_ -> validateResp) (\_ pid _ -> buildPkt pid)

-- | Send a single RADIUS request over a 't:StreamClientPool', passing the
-- connection's negotiated 'RadiusProtocolVersion', allocated 'PacketId' (for
-- 'Radius10'), and allocated 16-byte 'RadiusToken' (for 'Radius11') into @buildPkt@.
sendViaStreamPoolVersioned ::
  StreamClientPool ->
  Int ->
  (RadiusProtocolVersion -> Packet -> Packet -> Bool) ->
  (RadiusProtocolVersion -> PacketId -> Maybe RadiusToken -> IO Packet) ->
  IO (Either Text (RadiusProtocolVersion, Packet))
sendViaStreamPoolVersioned pool timeoutMs validateResp buildPkt = do
  let boundedMs = max 50 timeoutMs
  bracket
    (acquireSlotAndLeaseWithTimeout pool boundedMs 1)
    (either (const (pure ())) (\(slot, lease, _, _) -> releaseSlotLease slot lease))
    $ \eLease ->
      case eLease of
        Left err -> pure (Left err)
        Right (slot, lease, sawBadVar, respVar) -> do
          let ver = ssVersion slot
          pkt <-
            case lease of
              Lease10 pid -> buildPkt Radius10 pid Nothing
              Lease11 tok -> buildPkt Radius11 0 (Just tok)
          atomically $ do
            alive <- readTVar (ssAlive slot)
            unless (not alive) $
              case (ssMode slot, lease) of
                (SlotMode10 _ _ pendVar, Lease10 pid) ->
                  modifyTVar'
                    pendVar
                    (IntMap.insert (fromIntegral pid) (StreamPendingWaiter (validateResp ver pkt) sawBadVar respVar))
                (SlotMode11 _ _ pendVar, Lease11 tok) ->
                  modifyTVar'
                    pendVar
                    (Map.insert (unAuthenticator tok) (StreamPendingWaiter (validateResp ver pkt) sawBadVar respVar))
                _ -> pure ()
          let eWire =
                case ver of
                  Radius11 -> encodeRadius11PacketWithMaxLen (scpMaxPacketLength pool) pkt
                  Radius10 -> encodePacketWithMaxLen (scpMaxPacketLength pool) pkt
          case eWire of
            Left err -> pure (Left ("Stream encode error: " <> T.pack (show err)))
            Right wire -> do
              mQueued <-
                timeout (boundedMs * 1000) $
                  atomically $ do
                    ok <- readTVar (ssAlive slot)
                    if not ok
                      then pure False
                      else do
                        writeTBQueue (ssWriteQ slot) wire
                        pure True
              case mQueued of
                Nothing -> do
                  markSlotDead pool slot "Stream write queue timed out"
                  pure (Left "Stream send timed out (write queue full)")
                Just False -> do
                  markSlotDead pool slot "stream slot disconnected"
                  pure (Left "Stream send failed: stream slot disconnected")
                Just True -> do
                  mResp <- timeout (boundedMs * 1000) (atomically (takeTMVar respVar))
                  case mResp of
                    Nothing -> do
                      hadBad <- readTVarIO sawBadVar
                      pure $
                        Left $
                          if hadBad
                            then "Invalid upstream response authenticator"
                            else "Stream upstream timed out"
                    Just (Left err) -> pure (Left err)
                    Just (Right resp) -> pure (Right (ver, resp))

-- | Send a request over a pooled TCP / RadSec stream following 't:RetransmitPolicy'.
-- On reliable stream transports (RFC 6613 / RFC 6614), TCP handles segment loss;
-- retries occur only on connection failure or response timeout within @MRC@/@MRD@.
sendViaStreamPoolWithRetransmit ::
  StreamClientPool ->
  RetransmitPolicy ->
  (Int -> Int -> IO ()) ->
  (PacketId -> Int -> IO Packet) ->
  IO (Either Text (Packet, Int))
sendViaStreamPoolWithRetransmit pool policy =
  sendViaStreamPoolWithRetransmitVerified pool policy (\_ _ -> True)

-- | Send a request over a pooled TCP / RadSec stream following 't:RetransmitPolicy',
-- authenticating each candidate reply via @validateResp reqPkt respPkt@ before resolving.
sendViaStreamPoolWithRetransmitVerified ::
  StreamClientPool ->
  RetransmitPolicy ->
  (Packet -> Packet -> Bool) ->
  (Int -> Int -> IO ()) ->
  (PacketId -> Int -> IO Packet) ->
  IO (Either Text (Packet, Int))
sendViaStreamPoolWithRetransmitVerified pool policy validateResp onAttempt buildPkt =
  fmap (\(_, p, n) -> (p, n))
    <$> sendViaStreamPoolWithRetransmitVersioned
      pool
      policy
      (\_ -> validateResp)
      onAttempt
      (\_ pid _ elapsedSec -> buildPkt pid elapsedSec)

-- | Version-aware retransmit helper returning @(negotiatedVersion, responsePacket, retransmits)@.
sendViaStreamPoolWithRetransmitVersioned ::
  StreamClientPool ->
  RetransmitPolicy ->
  (RadiusProtocolVersion -> Packet -> Packet -> Bool) ->
  (Int -> Int -> IO ()) ->
  (RadiusProtocolVersion -> PacketId -> Maybe RadiusToken -> Int -> IO Packet) ->
  IO (Either Text (RadiusProtocolVersion, Packet, Int))
sendViaStreamPoolWithRetransmitVersioned pool policy validateResp onAttempt buildPkt = do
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
              eRes <- sendViaStreamPoolVersioned pool waitMs validateResp (\ver pid mTok -> buildPkt ver pid mTok elapsedSec)
              case eRes of
                Right (ver, pkt) -> pure (Right (ver, pkt, attempt - 1))
                Left err -> loop startNs (attempt + 1) plannedMs (Just err)

data StreamAcquireStep
  = StreamAcquired !(StreamSlot, SlotLease, TVar Bool, TMVar (Either Text Packet)) ![StreamSlot]
  | StreamPoolClosed ![StreamSlot]
  | StreamPoolExhausted ![StreamSlot]
  | StreamDialWaitTimedOut ![StreamSlot]
  | StreamWaitPendingDial ![StreamSlot]
  | StreamShouldDial !Word64 ![StreamSlot]

acquireSlotAndLeaseWithTimeout ::
  StreamClientPool ->
  Int ->
  Int ->
  IO (Either Text (StreamSlot, SlotLease, TVar Bool, TMVar (Either Text Packet)))
acquireSlotAndLeaseWithTimeout pool dialTimeoutMs retriesLeft = mask $ \restore -> do
  let tryStep mTimedOutVar = do
        closed <- readTVar (scpClosed pool)
        ss <- readTVar (scpSlots pool)
        (alive, dead) <- partitionMAlive ss
        writeTVar (scpSlots pool) alive
        if closed
          then pure (StreamPoolClosed dead)
          else do
            mExisting <- tryAllocExisting alive
            case mExisting of
              Just lease -> pure (StreamAcquired lease dead)
              Nothing -> do
                pending <- readTVar (scpPendingDials pool)
                if length alive + pending >= scpMaxSlots pool
                  then
                    if pending > 0
                      then case mTimedOutVar of
                        Nothing -> pure (StreamWaitPendingDial dead)
                        Just timedOutVar -> do
                          timedOut <- readTVar timedOutVar
                          if timedOut
                            then pure (StreamDialWaitTimedOut dead)
                            else retry
                      else pure (StreamPoolExhausted dead)
                  else do
                    writeTVar (scpPendingDials pool) (pending + 1)
                    gen <- readTVar (scpGeneration pool)
                    pure (StreamShouldDial gen dead)
  step0 <- atomically (tryStep Nothing)
  step <-
    case step0 of
      StreamWaitPendingDial dead -> do
        mapM_ closeStreamSlot dead
        timedOutVar <- registerDelay (max 50 dialTimeoutMs * 1000)
        atomically (tryStep (Just timedOutVar))
      other -> pure other
  case step of
    StreamAcquired lease dead -> do
      mapM_ closeStreamSlot dead
      pure (Right lease)
    StreamPoolClosed dead -> do
      mapM_ closeStreamSlot dead
      pure (Left "Stream pool closed")
    StreamPoolExhausted dead -> do
      mapM_ closeStreamSlot dead
      pure (Left ("Stream pool exhausted (max=" <> T.pack (show (scpMaxSlots pool)) <> ")"))
    StreamDialWaitTimedOut dead -> do
      mapM_ closeStreamSlot dead
      pure (Left "Stream dial timed out")
    StreamWaitPendingDial dead -> do
      mapM_ closeStreamSlot dead
      pure (Left "Stream dial timed out")
    StreamShouldDial gen dead -> do
      mapM_ closeStreamSlot dead
      eDialOutcome <-
        ( do
            eStreamRes <-
              trySync $
                timeout (max 50 dialTimeoutMs * 1000) (restore (scpOpenStream pool))
            case eStreamRes of
              Left ex -> pure (Left ("Stream dial failed: " <> T.pack (show ex)))
              Right Nothing -> pure (Left "Stream dial timed out")
              Right (Just (Left err)) -> pure (Left err)
              Right (Just (Right (bs, ver))) -> do
                slot <- buildStreamSlot (scpMaxPacketLength pool) ver bs (scpOnDrop pool) (scpOnReverseRequest pool)
                mInsert <- atomically $ do
                  closed <- readTVar (scpClosed pool)
                  curGen <- readTVar (scpGeneration pool)
                  if closed
                    then pure (Left True)
                    else
                      if curGen /= gen
                        then pure (Left False)
                        else do
                          modifyTVar' (scpSlots pool) (<> [slot])
                          mLease <- tryAllocOne slot
                          pure (Right mLease)
                case mInsert of
                  Right (Just lease) -> pure (Right (Just lease))
                  Right Nothing -> do
                    closeStreamSlot slot
                    pure (Left "Failed to allocate ID on new stream slot")
                  Left True -> do
                    closeStreamSlot slot
                    pure (Left "Stream pool closed during dial")
                  Left False -> do
                    closeStreamSlot slot
                    pure (Right Nothing)
          )
          `finally` atomically (modifyTVar' (scpPendingDials pool) (\n -> max 0 (n - 1)))
      case eDialOutcome of
        Left err -> pure (Left err)
        Right (Just lease) -> pure (Right lease)
        Right Nothing ->
          if retriesLeft > 0
            then restore (acquireSlotAndLeaseWithTimeout pool dialTimeoutMs (retriesLeft - 1))
            else pure (Left "Stream pool rotated during dial")

defaultUpstreamSlotWriteTimeoutMs :: Int
defaultUpstreamSlotWriteTimeoutMs = 10000

buildStreamSlot ::
  Int ->
  RadiusProtocolVersion ->
  ByteStream ->
  (Text -> IO ()) ->
  Maybe (ByteString -> IO (Maybe ByteString)) ->
  IO StreamSlot
buildStreamSlot maxPktLen ver bs onDrop mOnRevReq = do
  mode <-
    case ver of
      Radius10 ->
        SlotMode10 <$> newTVarIO fullIdMask <*> newTVarIO (0 :: Word8) <*> newTVarIO IntMap.empty
      Radius11 -> do
        prefix8 <- getRandomBytes 8
        SlotMode11 prefix8 <$> newTVarIO (1 :: Word64) <*> newTVarIO Map.empty
  aliveVar <- newTVarIO True
  writeQ <- newTBQueueIO (if ver == Radius11 then 4096 else 1024)
  closedRef <- newIORef False
  let closeOnce = do
        already <- atomicModifyIORef' closedRef (\c -> (True, c))
        unless already (bsClose bs `catchSync` (\_ -> pure ()))
  writer <- async (writerLoop bs writeQ mode aliveVar closeOnce)
  reader <- async (readerLoop bs writeQ mode aliveVar closeOnce)
  pure
    StreamSlot
      { ssMode = mode
      , ssVersion = ver
      , ssAlive = aliveVar
      , ssWriteQ = writeQ
      , ssClose = closeOnce
      , ssWorkers = [writer, reader]
      }
  where
    writerLoop s q mode alive closeOnce =
      (go `catchSync` (\_ -> pure ()))
        `finally` do
          atomically (writeTVar alive False)
          failAllPendingMode mode "Stream writer closed"
          closeOnce
      where
        go = do
          mChunk <- atomically $ do
            ok <- readTVar alive
            if not ok
              then pure Nothing
              else Just <$> readTBQueue q
          case mChunk of
            Nothing -> pure ()
            Just chunk -> do
              mSent <- timeout (defaultUpstreamSlotWriteTimeoutMs * 1000) (sendFramedRadius s chunk)
              case mSent of
                Nothing -> pure ()
                Just () -> go

    readerLoop s writeQ mode alive closeOnce =
      go
        `finally` do
          atomically (writeTVar alive False)
          failAllPendingMode mode "Stream reader closed"
          closeOnce
      where
        go = do
          eRaw <- recvFramedRadiusWithMaxLen maxPktLen s `catchSync` (\ex -> pure (Left (T.pack (show ex))))
          case eRaw of
            Left err -> do
              atomically (writeTVar alive False)
              failAllPendingMode mode ("Stream closed: " <> err)
            Right raw -> do
              case decodePacketWithMaxLen maxPktLen raw of
                Right pkt
                  | pktCode pkt == CoARequest || pktCode pkt == DisconnectRequest ->
                      case mOnRevReq of
                        Nothing ->
                          -- draft-ietf-radext-reverse-coa-08 §6.1: silently discard unexpected reverse CoA
                          onDrop "unexpected_reverse_coa" `catchSync` (\_ -> pure ())
                        Just revHandler -> do
                          _ <- async $ do
                            mReply <- revHandler raw `catchSync` (\_ -> pure Nothing)
                            case mReply of
                              Nothing -> pure ()
                              Just replyWire ->
                                atomically $ do
                                  ok <- readTVar alive
                                  full <- isFullTBQueue writeQ
                                  when (ok && not full) (writeTBQueue writeQ replyWire)
                          pure ()
                  | otherwise -> do
                      mWaiter <- atomically $
                        case mode of
                          SlotMode10 _ _ pendVar -> IntMap.lookup (fromIntegral (pktId pkt)) <$> readTVar pendVar
                          SlotMode11 _ _ pendVar -> Map.lookup (unAuthenticator (pktAuthenticator pkt)) <$> readTVar pendVar
                      case mWaiter of
                        Just w
                          | spwValidate w pkt ->
                              atomically (voidTryPut (spwRespVar w) (Right pkt))
                          | otherwise -> do
                              atomically (writeTVar (spwSawInvalid w) True)
                              onDrop "invalid_authenticator" `catchSync` (\_ -> pure ())
                        Nothing -> onDrop "unmatched_id" `catchSync` (\_ -> pure ())
                Left _ ->
                  onDrop "malformed" `catchSync` (\_ -> pure ())
              go

trySync :: IO a -> IO (Either SomeException a)
trySync act = do
  eRes <- try act
  case eRes of
    Left ex ->
      case fromException @SomeAsyncException ex of
        Just _ -> throwIO ex
        Nothing -> pure (Left ex)
    Right x -> pure (Right x)

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

partitionMAlive :: [StreamSlot] -> STM ([StreamSlot], [StreamSlot])
partitionMAlive [] = pure ([], [])
partitionMAlive (s : ss) = do
  ok <- readTVar (ssAlive s)
  (alive, dead) <- partitionMAlive ss
  pure (if ok then (s : alive, dead) else (alive, s : dead))

tryAllocExisting :: [StreamSlot] -> STM (Maybe (StreamSlot, SlotLease, TVar Bool, TMVar (Either Text Packet)))
tryAllocExisting [] = pure Nothing
tryAllocExisting (s : ss) = do
  ok <- readTVar (ssAlive s)
  if not ok
    then tryAllocExisting ss
    else do
      mLease <- tryAllocOne s
      maybe (tryAllocExisting ss) (pure . Just) mLease

tryAllocOne :: StreamSlot -> STM (Maybe (StreamSlot, SlotLease, TVar Bool, TMVar (Either Text Packet)))
tryAllocOne slot =
  case ssMode slot of
    SlotMode10 freeVar nextVar pendVar -> do
      maskVal <- readTVar freeVar
      cursor <- readTVar nextVar
      case allocIdFromMaskFrom cursor maskVal of
        Nothing -> pure Nothing
        Just (pid, mask') -> do
          mv <- newEmptyTMVar
          sawBad <- newTVar False
          writeTVar freeVar mask'
          writeTVar nextVar (pid + 1)
          modifyTVar' pendVar (IntMap.insert (fromIntegral pid) (StreamPendingWaiter (const False) sawBad mv))
          pure (Just (slot, Lease10 pid, sawBad, mv))
    SlotMode11 prefix8 seqVar pendVar -> do
      seqNo <- readTVar seqVar
      writeTVar seqVar (seqNo + 1)
      let tok = generateRadius11Token prefix8 seqNo
      mv <- newEmptyTMVar
      sawBad <- newTVar False
      modifyTVar' pendVar (Map.insert (unAuthenticator tok) (StreamPendingWaiter (const False) sawBad mv))
      pure (Just (slot, Lease11 tok, sawBad, mv))

releaseSlotLease :: StreamSlot -> SlotLease -> IO ()
releaseSlotLease slot lease =
  atomically $
    case (ssMode slot, lease) of
      (SlotMode10 freeVar _ pendVar, Lease10 pid) -> do
        modifyTVar' pendVar (IntMap.delete (fromIntegral pid))
        modifyTVar' freeVar (freeIdInMask pid)
      (SlotMode11 _ _ pendVar, Lease11 tok) ->
        modifyTVar' pendVar (Map.delete (unAuthenticator tok))
      _ -> pure ()

markSlotDead :: StreamClientPool -> StreamSlot -> Text -> IO ()
markSlotDead pool slot reason = do
  atomically $ writeTVar (ssAlive slot) False
  failAllPending slot reason
  closeStreamSlot slot
  dead <- atomically $ do
    ss <- readTVar (scpSlots pool)
    (alive, deadSlots) <- partitionMAlive ss
    writeTVar (scpSlots pool) alive
    pure deadSlots
  mapM_ closeStreamSlot dead
