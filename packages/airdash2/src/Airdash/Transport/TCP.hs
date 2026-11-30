{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Transport.TCP
-- Description : RFC 6613 RADIUS-over-TCP listener and pooled upstream dialer
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Implements RFC 6613 RADIUS-over-TCP server listeners (with dynamic peer
-- allowlisting, connection limits, and Slowloris timeouts) and auto-scaling
-- TCP upstream client pools.
module Airdash.Transport.TCP
  ( startTcpListener
  , startTcpListenerWithLimits
  , openTcpByteStream
  , openTcpByteStreamWithTimeout
  , newTcpClientPool
  , newTcpClientPoolWithDropHook
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async)
import Control.Concurrent.STM (TVar, atomically, modifyTVar', newTVarIO, readTVar, readTVarIO, writeTVar)
import Control.Exception (IOException, SomeException, bracketOnError, catch, finally, mask_, onException, try)
import Data.ByteString (ByteString)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Airdash.Transport.Dial (dialTcpHappyEyeballs)
import Airdash.Transport.Stream
import Airdash.Transport.UDP (sockAddrToPeer)
import Airdash.Types (PeerAddr (..))

-- | Default TCP upstream connect timeout in milliseconds (10 seconds).
defaultTcpConnectTimeoutMs :: Int
defaultTcpConnectTimeoutMs = 10000

-- | Start an RFC 6613 RADIUS-over-TCP listener using 'defaultStreamListenerLimits'.
startTcpListener ::
  String ->
  Int ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Int, Socket, Async ())
startTcpListener host port =
  startTcpListenerWithLimits host port (pure defaultStreamListenerLimits)

-- | Start an RFC 6613 RADIUS-over-TCP listener enforcing dynamic 't:StreamListenerLimits'
-- (pre-read peer allowlist, max total & per-IP concurrent connections, per-frame
-- Slowloris timeout, and resilient accept error recovery).
startTcpListenerWithLimits ::
  String ->
  Int ->
  IO StreamListenerLimits ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Int, Socket, Async ())
startTcpListenerWithLimits host port getLimits onPacket = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  addrs <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
  case addrs of
    [] -> ioError (userError ("Cannot resolve TCP listener address: " <> host))
    (ai : _) ->
      bracketOnError (Sock.openSocket ai) closeQuietly $ \sock -> do
        initLimits <- getLimits
        Sock.setSocketOption sock Sock.ReuseAddr 1
        applyIpv6OnlyOption sock ai (sllIpv6Only initLimits)
        Sock.bind sock (addrAddress ai)
        Sock.listen sock 128
        boundPort <- fromIntegral <$> Sock.socketPort sock
        activeConns <- newTVarIO (0 :: Int)
        activePerIp <- newTVarIO (Map.empty :: Map Text Int)
        connReg <- newConnRegistry
        let drainThenClose =
              case sllShutdown initLimits of
                Nothing -> pure ()
                Just (_, forceCloseVar) -> waitAllTrackedConnsOrForce connReg forceCloseVar
        worker <- async ((acceptLoop sock activeConns activePerIp connReg >> drainThenClose) `finally` closeAllTrackedConns connReg)
        pure (boundPort, sock, worker)
  where
    closeQuietly s = Sock.close s `catch` (\(_ :: SomeException) -> pure ())

    decPeerIp activePerIp peerIp =
      modifyTVar' activePerIp $ \m ->
        case Map.lookup peerIp m of
          Nothing -> m
          Just n
            | n <= 1 -> Map.delete peerIp m
            | otherwise -> Map.insert peerIp (n - 1) m

    acceptLoop :: Socket -> TVar Int -> TVar (Map Text Int) -> ConnRegistry -> IO ()
    acceptLoop sock activeConns activePerIp connReg = do
      eConn <- try (Sock.accept sock)
      case eConn of
        Left (_ :: IOException) -> do
          limits <- getLimits
          draining <- maybe (pure False) (\(dv, _) -> readTVarIO dv) (sllShutdown limits)
          if draining
            then pure ()
            else do
              threadDelay 50_000
              acceptLoop sock activeConns activePerIp connReg
        Right (connSock, peerSa) -> do
          limits <- getLimits
          draining <- maybe (pure False) (\(dv, _) -> readTVarIO dv) (sllShutdown limits)
          if draining
            then closeQuietly connSock
            else do
              let peer = sockAddrToPeer peerSa
                  peerIp = paHost peer
              allowed <- sllAllowPeer limits peer `catch` (\(_ :: SomeException) -> pure False)
              if not allowed
                then do
                  sllOnConnRejected limits "unauthorized" `catch` (\(_ :: SomeException) -> pure ())
                  closeQuietly connSock
                else mask_ $ do
                  let maxConns = sllMaxConnections limits
                      maxPerIp = sllMaxConnectionsPerIp limits
                  admitRes <- atomically $ do
                    cur <- readTVar activeConns
                    ipMap <- readTVar activePerIp
                    let curIp = Map.findWithDefault 0 peerIp ipMap
                    if maxConns > 0 && cur >= maxConns
                      then pure (Left "max_connections")
                      else
                        if maxPerIp > 0 && curIp >= maxPerIp
                          then pure (Left "max_connections_per_ip")
                          else do
                            writeTVar activeConns (cur + 1)
                            writeTVar activePerIp (Map.insert peerIp (curIp + 1) ipMap)
                            pure (Right ())
                  case admitRes of
                    Left reason -> do
                      sllOnConnRejected limits reason `catch` (\(_ :: SomeException) -> pure ())
                      closeQuietly connSock
                    Right () ->
                      ( do
                          sllOnConnOpen limits `catch` (\(_ :: SomeException) -> pure ())
                          spawnTrackedConn connReg connSock $
                            ( do
                                Sock.setSocketOption connSock Sock.NoDelay 1
                                bs <- socketToByteStream connSock (paHost peer <> ":" <> T.pack (show (paPort peer)))
                                runStreamServerLoopWithDrain (sllReadTimeoutMs limits) (sllWriteTimeoutMs limits) (sllShutdown limits) bs (onPacket peer)
                            )
                              `catch` (\(_ :: SomeException) -> closeQuietly connSock)
                              `finally` do
                                sllOnConnClose limits `catch` (\(_ :: SomeException) -> pure ())
                                atomically $ do
                                  modifyTVar' activeConns (\c -> max 0 (c - 1))
                                  decPeerIp activePerIp peerIp
                      )
                        `onException` do
                          atomically $ do
                            modifyTVar' activeConns (\c -> max 0 (c - 1))
                            decPeerIp activePerIp peerIp
                          closeQuietly connSock
              acceptLoop sock activeConns activePerIp connReg

-- | Open a connected TCP 't:ByteStream' with @TCP_NODELAY@ and a 10-second connect timeout for RFC 6613 upstreams.
openTcpByteStream :: String -> Int -> IO (Either Text ByteStream)
openTcpByteStream = openTcpByteStreamWithTimeout defaultTcpConnectTimeoutMs

-- | Open a connected TCP 't:ByteStream' with @TCP_NODELAY@ and an explicit connect
-- timeout in milliseconds (@0@ = disabled) using RFC 8305 Happy Eyeballs dialing.
openTcpByteStreamWithTimeout :: Int -> String -> Int -> IO (Either Text ByteStream)
openTcpByteStreamWithTimeout connectTimeoutMs host port = do
  eSock <- dialTcpHappyEyeballs connectTimeoutMs host port
  case eSock of
    Left err -> pure (Left err)
    Right (sock, _) -> do
      eBs <- try (socketToByteStream sock (T.pack host <> ":" <> T.pack (show port)))
      case eBs of
        Left (ex :: SomeException) -> do
          Sock.close sock `catch` (\(_ :: SomeException) -> pure ())
          pure (Left ("TCP stream setup failed: " <> T.pack (show ex)))
        Right bs -> pure (Right bs)

-- | Create an auto-scaling RFC 6613 TCP upstream pool.
newTcpClientPool :: String -> Int -> Int -> IO StreamClientPool
newTcpClientPool host port maxSlots =
  newTcpClientPoolWithDropHook host port maxSlots (\_ -> pure ())

-- | Create an auto-scaling RFC 6613 TCP upstream pool with a dropped-reply callback.
newTcpClientPoolWithDropHook :: String -> Int -> Int -> (Text -> IO ()) -> IO StreamClientPool
newTcpClientPoolWithDropHook host port maxSlots onDrop =
  newStreamClientPoolWithDropHook maxSlots onDrop (openTcpByteStream host port)
