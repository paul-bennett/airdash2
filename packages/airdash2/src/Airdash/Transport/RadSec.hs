{-# LANGUAGE OverloadedStrings #-}

module Airdash.Transport.RadSec
  ( buildServerTlsParams
  , buildClientTlsParams
  , acceptRadSec
  , acceptRadSecWithTimeout
  , connectRadSec
  , startRadSecListener
  , startRadSecListenerWithLimits
  , newRadSecClientPool
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async)
import Control.Concurrent.STM (TVar, atomically, modifyTVar', newTVarIO, readTVar, writeTVar)
import Control.Exception (IOException, SomeException, catch, finally, try)
import Control.Monad (when)
import Data.ByteString (ByteString)
import Data.ByteString.Lazy qualified as BL
import Data.Default (def)
import Data.Text (Text)
import Data.Text qualified as T
import Data.X509.CertificateStore (readCertificateStore)
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Network.TLS qualified as TLS
import Network.TLS.Extra.Cipher qualified as TLSCipher
import System.Timeout (timeout)
import Airdash.Transport.Stream
import Airdash.Transport.UDP (sockAddrToPeer)
import Airdash.Types (PeerAddr (..), TlsConfig (..))

buildServerTlsParams :: TlsConfig -> IO (Either Text TLS.ServerParams)
buildServerTlsParams cfg =
  case (tlsCertFile cfg, tlsKeyFile cfg) of
    (Just certPath, Just keyPath) -> do
      eCred <- TLS.credentialLoadX509 certPath keyPath
      case eCred of
        Left err -> pure (Left ("Failed to load RadSec server cert/key: " <> T.pack err))
        Right cred -> do
          mCaStore <- maybe (pure Nothing) readCertificateStore (tlsCaFile cfg)
          let shared =
                def
                  { TLS.sharedCredentials = TLS.Credentials [cred]
                  , TLS.sharedCAStore = maybe mempty id mCaStore
                  }
              supported =
                def
                  { TLS.supportedCiphers = TLSCipher.ciphersuite_default
                  , TLS.supportedVersions = [TLS.TLS13, TLS.TLS12]
                  }
              hooks =
                def
                  { TLS.onClientCertificate = \_ -> pure TLS.CertificateUsageAccept
                  }
              params =
                def
                  { TLS.serverWantClientCert = tlsRequireClientCert cfg
                  , TLS.serverShared = shared
                  , TLS.serverSupported = supported
                  , TLS.serverHooks = hooks
                  }
          pure (Right params)
    _ -> pure (Left "RadSec listener requires tls.cert_file and tls.key_file")

buildClientTlsParams :: String -> Int -> Maybe TlsConfig -> IO (Either Text TLS.ClientParams)
buildClientTlsParams host _port mCfg = do
  let cfg = maybe (TlsConfig Nothing Nothing Nothing False False Nothing) id mCfg
      sni = maybe host id (tlsServerName cfg)
  eCred <-
    case (tlsCertFile cfg, tlsKeyFile cfg) of
      (Just certPath, Just keyPath) ->
        either (Left . ("Failed to load RadSec client cert/key: " <>) . T.pack) (Right . Just)
          <$> TLS.credentialLoadX509 certPath keyPath
      _ -> pure (Right Nothing)
  case eCred of
    Left err -> pure (Left err)
    Right clientCred -> do
      mCaStore <- maybe (pure Nothing) readCertificateStore (tlsCaFile cfg)
      let baseParams = TLS.defaultParamsClient sni ""
          shared =
            (TLS.clientShared baseParams)
              { TLS.sharedCAStore = maybe (TLS.sharedCAStore (TLS.clientShared baseParams)) id mCaStore
              , TLS.sharedCredentials = maybe mempty (\c -> TLS.Credentials [c]) clientCred
              }
          supported =
            (TLS.clientSupported baseParams)
              { TLS.supportedCiphers = TLSCipher.ciphersuite_default
              , TLS.supportedVersions = [TLS.TLS13, TLS.TLS12]
              }
          hooks =
            (TLS.clientHooks baseParams)
              { TLS.onServerCertificate =
                  if tlsInsecureSkipVerify cfg
                    then \_ _ _ _ -> pure []
                    else TLS.onServerCertificate (TLS.clientHooks baseParams)
              , TLS.onCertificateRequest = \_ -> pure clientCred
              }
      pure $
        Right
          baseParams
            { TLS.clientShared = shared
            , TLS.clientSupported = supported
            , TLS.clientHooks = hooks
            }

acceptRadSec :: TLS.ServerParams -> Socket -> Text -> IO ByteStream
acceptRadSec = acceptRadSecWithTimeout 10000

acceptRadSecWithTimeout :: Int -> TLS.ServerParams -> Socket -> Text -> IO ByteStream
acceptRadSecWithTimeout hsTimeoutMs params sock peer = do
  ctx <- TLS.contextNew sock params
  if hsTimeoutMs <= 0
    then TLS.handshake ctx
    else do
      mDone <- timeout (hsTimeoutMs * 1000) (TLS.handshake ctx)
      case mDone of
        Just () -> pure ()
        Nothing -> do
          TLS.contextClose ctx `catch` (\(_ :: SomeException) -> pure ())
          Sock.close sock `catch` (\(_ :: SomeException) -> pure ())
          ioError (userError "RadSec TLS handshake timed out")
  tlsToByteStream ctx sock peer

connectRadSec :: TLS.ClientParams -> Socket -> Text -> IO ByteStream
connectRadSec params sock peer = do
  ctx <- TLS.contextNew sock params
  TLS.handshake ctx
  tlsToByteStream ctx sock peer

tlsToByteStream :: TLS.Context -> Socket -> Text -> IO ByteStream
tlsToByteStream ctx sock peer =
  mkBufferedByteStream
    (TLS.recvData ctx)
    (\bs -> TLS.sendData ctx (BL.fromStrict bs))
    ( (TLS.bye ctx `catch` (\(_ :: SomeException) -> pure ()))
        >> (TLS.contextClose ctx `catch` (\(_ :: SomeException) -> pure ()))
        >> (Sock.close sock `catch` (\(_ :: SomeException) -> pure ()))
    )
    peer

-- | Start an RFC 6614 RadSec (TLS over TCP) listener using 'defaultStreamListenerLimits'.
startRadSecListener ::
  String ->
  Int ->
  TlsConfig ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text (Int, Socket, Async ()))
startRadSecListener host port tlsCfg =
  startRadSecListenerWithLimits host port tlsCfg (pure defaultStreamListenerLimits)

-- | Start an RFC 6614 RadSec (TLS over TCP) listener enforcing dynamic 'StreamListenerLimits'
-- (pre-TLS peer IP allowlist check, max concurrent connections, TLS handshake timeout,
-- Slowloris per-frame read timeout, and resilient accept error recovery).
startRadSecListenerWithLimits ::
  String ->
  Int ->
  TlsConfig ->
  IO StreamListenerLimits ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text (Int, Socket, Async ()))
startRadSecListenerWithLimits host port tlsCfg getLimits onPacket = do
  eParams <- buildServerTlsParams tlsCfg
  case eParams of
    Left err -> pure (Left err)
    Right tlsParams -> do
      let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
      addrs <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
      case addrs of
        [] -> pure (Left ("Cannot resolve RadSec listener address: " <> T.pack host))
        (ai : _) -> do
          sock <- Sock.openSocket ai
          Sock.setSocketOption sock Sock.ReuseAddr 1
          Sock.bind sock (addrAddress ai)
          Sock.listen sock 128
          boundPort <- fromIntegral <$> Sock.socketPort sock
          activeConns <- newTVarIO (0 :: Int)
          connReg <- newConnRegistry
          worker <- async (acceptLoop sock tlsParams activeConns connReg `finally` closeAllTrackedConns connReg)
          pure (Right (boundPort, sock, worker))
  where
    closeQuietly s = Sock.close s `catch` (\(_ :: SomeException) -> pure ())

    acceptLoop :: Socket -> TLS.ServerParams -> TVar Int -> ConnRegistry -> IO ()
    acceptLoop sock tlsParams activeConns connReg = do
      eConn <- try (Sock.accept sock)
      case eConn of
        Left (_ :: IOException) -> do
          threadDelay 50_000
          acceptLoop sock tlsParams activeConns connReg
        Right (connSock, peerSa) -> do
          limits <- getLimits
          let peer = sockAddrToPeer peerSa
          allowed <- sllAllowPeer limits peer `catch` (\(_ :: SomeException) -> pure False)
          if not allowed
            then closeQuietly connSock
            else do
              let maxConns = sllMaxConnections limits
              (admitted, didCount) <-
                if maxConns <= 0
                  then pure (True, False)
                  else atomically $ do
                    cur <- readTVar activeConns
                    if cur >= maxConns
                      then pure (False, False)
                      else do
                        writeTVar activeConns (cur + 1)
                        pure (True, True)
              if not admitted
                then closeQuietly connSock
                else
                  spawnTrackedConn connReg connSock $
                    ( do
                        Sock.setSocketOption connSock Sock.NoDelay 1
                        bs <-
                          acceptRadSecWithTimeout
                            (sllTlsHandshakeTimeoutMs limits)
                            tlsParams
                            connSock
                            (paHost peer <> ":" <> T.pack (show (paPort peer)))
                        runStreamServerLoopWithTimeout (sllReadTimeoutMs limits) bs (onPacket peer)
                    )
                      `catch` (\(_ :: SomeException) -> closeQuietly connSock)
                      `finally` when didCount (atomically (modifyTVar' activeConns (\c -> max 0 (c - 1))))
          acceptLoop sock tlsParams activeConns connReg

-- | Create an auto-scaling RFC 6614 RadSec TLS/TCP upstream client pool.
newRadSecClientPool :: String -> Int -> Int -> Maybe TlsConfig -> IO StreamClientPool
newRadSecClientPool host port maxSlots mTls =
  newStreamClientPool maxSlots $ do
    eParams <- buildClientTlsParams host port mTls
    case eParams of
      Left err -> pure (Left err)
      Right tlsParams -> do
        let hints = Sock.defaultHints {addrSocketType = Stream}
        eAddrs <- try (Sock.getAddrInfo (Just hints) (Just host) (Just (show port)))
        case eAddrs of
          Left (ex :: SomeException) -> pure (Left ("RadSec resolve failed: " <> T.pack (show ex)))
          Right [] -> pure (Left ("No address resolved for " <> T.pack host))
          Right (ai : _) -> do
            eBs <- try $ do
              sock <- Sock.openSocket ai
              Sock.setSocketOption sock Sock.NoDelay 1
              Sock.connect sock (addrAddress ai)
              connectRadSec tlsParams sock (T.pack host <> ":" <> T.pack (show port))
            case eBs of
              Left (ex :: SomeException) -> pure (Left ("RadSec connect failed: " <> T.pack (show ex)))
              Right bs -> pure (Right bs)
