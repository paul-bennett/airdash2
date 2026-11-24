{-# LANGUAGE OverloadedStrings #-}

module Airdash.Transport.RadSec
  ( buildServerTlsParams
  , buildClientTlsParams
  , acceptRadSec
  , connectRadSec
  , startRadSecListener
  , newRadSecClientPool
  ) where

import Control.Concurrent.Async (Async, async)
import Control.Exception (SomeException, catch, try)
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
            { TLS.clientUseMaxFragmentLength = Nothing
            , TLS.clientShared = shared
            , TLS.clientSupported = supported
            , TLS.clientHooks = hooks
            }

acceptRadSec :: TLS.ServerParams -> Socket -> Text -> IO ByteStream
acceptRadSec params sock peer = do
  ctx <- TLS.contextNew sock params
  TLS.handshake ctx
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

-- | Start an RFC 6614 RadSec (TLS over TCP) listener sharing 'runStreamServerLoop'.
startRadSecListener ::
  String ->
  Int ->
  TlsConfig ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text (Int, Socket, Async ()))
startRadSecListener host port tlsCfg onPacket = do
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
          worker <- async (acceptLoop sock tlsParams)
          pure (Right (boundPort, sock, worker))
  where
    acceptLoop sock tlsParams = do
      (connSock, peerSa) <- Sock.accept sock
      _ <- async $
        ( do
            Sock.setSocketOption connSock Sock.NoDelay 1
            let peer = sockAddrToPeer peerSa
            bs <- acceptRadSec tlsParams connSock (paHost peer <> ":" <> T.pack (show (paPort peer)))
            runStreamServerLoop bs (onPacket peer)
        )
          `catch` (\(_ :: SomeException) -> Sock.close connSock `catch` (\(_ :: SomeException) -> pure ()))
      acceptLoop sock tlsParams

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
