{-# LANGUAGE OverloadedStrings #-}

module Airdash.Transport.TCP
  ( startTcpListener
  , openTcpByteStream
  , newTcpClientPool
  ) where

import Control.Concurrent.Async (Async, async)
import Control.Exception (SomeException, catch, try)
import Data.ByteString (ByteString)
import Data.Text (Text)
import Data.Text qualified as T
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Airdash.Transport.Stream
import Airdash.Transport.UDP (sockAddrToPeer)
import Airdash.Types (PeerAddr (..))

-- | Start an RFC 6613 RADIUS-over-TCP listener sharing 'runStreamServerLoop'.
startTcpListener ::
  String ->
  Int ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Int, Socket, Async ())
startTcpListener host port onPacket = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  addrs <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
  case addrs of
    [] -> ioError (userError ("Cannot resolve TCP listener address: " <> host))
    (ai : _) -> do
      sock <- Sock.openSocket ai
      Sock.setSocketOption sock Sock.ReuseAddr 1
      Sock.bind sock (addrAddress ai)
      Sock.listen sock 128
      boundPort <- fromIntegral <$> Sock.socketPort sock
      worker <- async (acceptLoop sock)
      pure (boundPort, sock, worker)
  where
    acceptLoop sock = do
      (connSock, peerSa) <- Sock.accept sock
      _ <- async $
        ( do
            Sock.setSocketOption connSock Sock.NoDelay 1
            let peer = sockAddrToPeer peerSa
            bs <- socketToByteStream connSock (paHost peer <> ":" <> T.pack (show (paPort peer)))
            runStreamServerLoop bs (onPacket peer)
        )
          `catch` (\(_ :: SomeException) -> Sock.close connSock `catch` (\(_ :: SomeException) -> pure ()))
      acceptLoop sock

-- | Open a connected TCP 'ByteStream' with @TCP_NODELAY@ for RFC 6613 upstreams.
openTcpByteStream :: String -> Int -> IO (Either Text ByteStream)
openTcpByteStream host port = do
  let hints = Sock.defaultHints {addrSocketType = Stream}
  eAddrs <- try (Sock.getAddrInfo (Just hints) (Just host) (Just (show port)))
  case eAddrs of
    Left (ex :: SomeException) -> pure (Left ("TCP resolve failed: " <> T.pack (show ex)))
    Right [] -> pure (Left ("No address resolved for " <> T.pack host))
    Right (ai : _) -> do
      eConn <- try $ do
        sock <- Sock.openSocket ai
        Sock.setSocketOption sock Sock.NoDelay 1
        Sock.connect sock (addrAddress ai)
        socketToByteStream sock (T.pack host <> ":" <> T.pack (show port))
      case eConn of
        Left (ex :: SomeException) -> pure (Left ("TCP connect failed: " <> T.pack (show ex)))
        Right bs -> pure (Right bs)

-- | Create an auto-scaling RFC 6613 TCP upstream pool.
newTcpClientPool :: String -> Int -> Int -> IO StreamClientPool
newTcpClientPool host port maxSlots =
  newStreamClientPool maxSlots (openTcpByteStream host port)
