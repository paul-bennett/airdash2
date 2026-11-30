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
import Control.Concurrent.STM (TVar, atomically, modifyTVar', newTVarIO, readTVar, writeTVar)
import Control.Exception (IOException, SomeException, bracketOnError, catch, finally, mask_, onException, try)
import Data.ByteString (ByteString)
import Data.Text (Text)
import Data.Text qualified as T
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import System.Timeout (timeout)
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
-- (pre-read peer allowlist, max concurrent connections, per-frame Slowloris timeout,
-- and resilient accept error recovery).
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
        connReg <- newConnRegistry
        worker <- async (acceptLoop sock activeConns connReg `finally` closeAllTrackedConns connReg)
        pure (boundPort, sock, worker)
  where
    closeQuietly s = Sock.close s `catch` (\(_ :: SomeException) -> pure ())

    acceptLoop :: Socket -> TVar Int -> ConnRegistry -> IO ()
    acceptLoop sock activeConns connReg = do
      eConn <- try (Sock.accept sock)
      case eConn of
        Left (_ :: IOException) -> do
          threadDelay 50_000
          acceptLoop sock activeConns connReg
        Right (connSock, peerSa) -> do
          limits <- getLimits
          let peer = sockAddrToPeer peerSa
          allowed <- sllAllowPeer limits peer `catch` (\(_ :: SomeException) -> pure False)
          if not allowed
            then do
              sllOnConnRejected limits "unauthorized" `catch` (\(_ :: SomeException) -> pure ())
              closeQuietly connSock
            else mask_ $ do
              let maxConns = sllMaxConnections limits
              admitted <- atomically $ do
                cur <- readTVar activeConns
                if maxConns > 0 && cur >= maxConns
                  then pure False
                  else do
                    writeTVar activeConns (cur + 1)
                    pure True
              if not admitted
                then do
                  sllOnConnRejected limits "max_connections" `catch` (\(_ :: SomeException) -> pure ())
                  closeQuietly connSock
                else
                  ( do
                      sllOnConnOpen limits `catch` (\(_ :: SomeException) -> pure ())
                      spawnTrackedConn connReg connSock $
                        ( do
                            Sock.setSocketOption connSock Sock.NoDelay 1
                            bs <- socketToByteStream connSock (paHost peer <> ":" <> T.pack (show (paPort peer)))
                            runStreamServerLoopWithTimeouts (sllReadTimeoutMs limits) (sllWriteTimeoutMs limits) bs (onPacket peer)
                        )
                          `catch` (\(_ :: SomeException) -> closeQuietly connSock)
                          `finally` do
                            sllOnConnClose limits `catch` (\(_ :: SomeException) -> pure ())
                            atomically (modifyTVar' activeConns (\c -> max 0 (c - 1)))
                  )
                    `onException` do
                      atomically (modifyTVar' activeConns (\c -> max 0 (c - 1)))
                      closeQuietly connSock
          acceptLoop sock activeConns connReg

-- | Open a connected TCP 't:ByteStream' with @TCP_NODELAY@ and a 10-second connect timeout for RFC 6613 upstreams.
openTcpByteStream :: String -> Int -> IO (Either Text ByteStream)
openTcpByteStream = openTcpByteStreamWithTimeout defaultTcpConnectTimeoutMs

-- | Open a connected TCP 't:ByteStream' with @TCP_NODELAY@ and an explicit connect timeout in milliseconds (@0@ = disabled).
openTcpByteStreamWithTimeout :: Int -> String -> Int -> IO (Either Text ByteStream)
openTcpByteStreamWithTimeout connectTimeoutMs host port = do
  let hints = Sock.defaultHints {addrSocketType = Stream}
      closeQuietly s = Sock.close s `catch` (\(_ :: SomeException) -> pure ())
  eAddrs <- try (Sock.getAddrInfo (Just hints) (Just host) (Just (show port)))
  case eAddrs of
    Left (ex :: SomeException) -> pure (Left ("TCP resolve failed: " <> T.pack (show ex)))
    Right [] -> pure (Left ("No address resolved for " <> T.pack host))
    Right (ai : _) -> do
      eConn <- try $
        bracketOnError (Sock.openSocket ai) closeQuietly $ \sock -> do
          Sock.setSocketOption sock Sock.NoDelay 1
          if connectTimeoutMs <= 0
            then Sock.connect sock (addrAddress ai)
            else do
              mDone <- timeout (connectTimeoutMs * 1000) (Sock.connect sock (addrAddress ai))
              case mDone of
                Just () -> pure ()
                Nothing -> ioError (userError "TCP connect timed out")
          socketToByteStream sock (T.pack host <> ":" <> T.pack (show port))
      case eConn of
        Left (ex :: SomeException) -> pure (Left ("TCP connect failed: " <> T.pack (show ex)))
        Right bs -> pure (Right bs)

-- | Create an auto-scaling RFC 6613 TCP upstream pool.
newTcpClientPool :: String -> Int -> Int -> IO StreamClientPool
newTcpClientPool host port maxSlots =
  newTcpClientPoolWithDropHook host port maxSlots (\_ -> pure ())

-- | Create an auto-scaling RFC 6613 TCP upstream pool with a dropped-reply callback.
newTcpClientPoolWithDropHook :: String -> Int -> Int -> (Text -> IO ()) -> IO StreamClientPool
newTcpClientPoolWithDropHook host port maxSlots onDrop =
  newStreamClientPoolWithDropHook maxSlots onDrop (openTcpByteStream host port)
