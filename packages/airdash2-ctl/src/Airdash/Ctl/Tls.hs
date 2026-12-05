{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Ctl.Tls
-- Description : Audited TLS 1.2/1.3 & mTLS HTTP client manager for airdash2-ctl
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Builds a 'Network.HTTP.Client.Manager' backed directly by the pure Haskell
-- @tls@ library and @crypton-x509-store@, supporting custom CA bundles, mutual
-- TLS client certificates, SNI \/ hostname overrides, TLS 1.3-only enforcement,
-- explicit @--insecure@ lab mode, and bounded connect\/handshake\/response timeouts.
module Airdash.Ctl.Tls
  ( CtlTlsConfig (..)
  , defaultCtlTlsConfig
  , newCtlHttpManager
  ) where

import Control.Exception (SomeAsyncException, SomeException, bracketOnError, catch, finally, fromException, mask, onException, throwIO, try)
import Control.Monad (unless)
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BL
import Data.IORef (atomicModifyIORef', newIORef)
import Data.Text (Text)
import Data.Text qualified as T
import Data.X509.CertificateStore (CertificateStore, readCertificateStore)
import Data.X509.Validation qualified as X509V
import Network.HTTP.Client
  ( Manager
  , ManagerSettings (..)
  , defaultManagerSettings
  , newManager
  , responseTimeoutMicro
  )
import Network.HTTP.Client.Internal (Connection, makeConnection)
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Network.TLS qualified as TLS
import Network.TLS.Extra.Cipher qualified as TLSCipher
import System.Timeout (timeout)

-- | Client-side TLS and timeout configuration for @airdash2-ctl@.
data CtlTlsConfig = CtlTlsConfig
  { ctlCaFile :: !(Maybe FilePath)
  -- ^ Optional PEM CA bundle overriding system trust stores.
  , ctlCertFile :: !(Maybe FilePath)
  -- ^ Optional PEM client certificate chain for mutual TLS (mTLS).
  , ctlKeyFile :: !(Maybe FilePath)
  -- ^ Optional PEM client private key paired with 'ctlCertFile'.
  , ctlServerName :: !(Maybe Text)
  -- ^ Optional TLS SNI & X.509 hostname override (e.g., @\"localhost\"@ when dialing an IP).
  , ctlInsecure :: !Bool
  -- ^ When @True@, skip server certificate verification (lab\/self-signed use only).
  , ctlTls13Only :: !Bool
  -- ^ When @True@, permit only TLS 1.3 (disabling TLS 1.2 fallback).
  , ctlTimeoutMs :: !Int
  -- ^ Per-request connect, handshake, and response timeout in milliseconds.
  }
  deriving stock (Eq, Show)

-- | Sensible default TLS configuration (system CA store, TLS 1.2\/1.3, 10-second timeout).
defaultCtlTlsConfig :: CtlTlsConfig
defaultCtlTlsConfig =
  CtlTlsConfig
    { ctlCaFile = Nothing
    , ctlCertFile = Nothing
    , ctlKeyFile = Nothing
    , ctlServerName = Nothing
    , ctlInsecure = False
    , ctlTls13Only = False
    , ctlTimeoutMs = 10000
    }

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

loadSystemCaStore :: IO CertificateStore
loadSystemCaStore =
  go
    [ "/etc/ssl/certs/ca-certificates.crt"
    , "/etc/pki/tls/certs/ca-bundle.crt"
    , "/etc/ssl/cert.pem"
    , "/etc/ssl/ca-bundle.pem"
    ]
  where
    go [] = pure mempty
    go (p : ps) = do
      eStore <- try @SomeException (readCertificateStore p)
      case eStore of
        Right (Just store) -> pure store
        _ -> go ps

loadCaStore :: Maybe FilePath -> IO (Either Text CertificateStore)
loadCaStore Nothing = Right <$> loadSystemCaStore
loadCaStore (Just fp) = do
  eStore <- try @SomeException (readCertificateStore fp)
  pure $ case eStore of
    Left ex -> Left ("Failed to read --ca-file " <> T.pack fp <> ": " <> T.pack (show ex))
    Right Nothing -> Left ("No valid CA certificates found in --ca-file " <> T.pack fp)
    Right (Just store) -> Right store

loadClientCredential :: Maybe FilePath -> Maybe FilePath -> IO (Either Text (Maybe TLS.Credential))
loadClientCredential Nothing Nothing = pure (Right Nothing)
loadClientCredential (Just _) Nothing = pure (Left "--cert-file requires --key-file")
loadClientCredential Nothing (Just _) = pure (Left "--key-file requires --cert-file")
loadClientCredential (Just certFp) (Just keyFp) = do
  eCred <- try @SomeException (TLS.credentialLoadX509 certFp keyFp)
  pure $ case eCred of
    Left ex -> Left ("Failed to load client certificate/key: " <> T.pack (show ex))
    Right (Left err) -> Left ("Invalid client certificate/key: " <> T.pack err)
    Right (Right cred) -> Right (Just cred)

-- | Build an HTTP\/HTTPS 'Manager' configured with the supplied 't:CtlTlsConfig'.
newCtlHttpManager :: CtlTlsConfig -> IO (Either Text Manager)
newCtlHttpManager cfg = do
  eCa <-
    if ctlInsecure cfg
      then pure (Right mempty)
      else loadCaStore (ctlCaFile cfg)
  case eCa of
    Left err -> pure (Left err)
    Right caStore -> do
      eCred <- loadClientCredential (ctlCertFile cfg) (ctlKeyFile cfg)
      case eCred of
        Left err -> pure (Left err)
        Right mCred -> do
          let timeoutUs = max 250 (ctlTimeoutMs cfg) * 1000
              versions = if ctlTls13Only cfg then [TLS.TLS13] else [TLS.TLS13, TLS.TLS12]
              settings =
                defaultManagerSettings
                  { managerResponseTimeout = responseTimeoutMicro timeoutUs
                  , managerTlsConnection = pure (openTlsConnection timeoutUs versions caStore mCred cfg)
                  }
          Right <$> newManager settings

openTlsConnection ::
  Int ->
  [TLS.Version] ->
  CertificateStore ->
  Maybe TLS.Credential ->
  CtlTlsConfig ->
  Maybe Sock.HostAddress ->
  String ->
  Int ->
  IO Connection
openTlsConnection timeoutUs versions caStore mCred cfg _mHostAddr host port = do
  let sniHost = maybe host T.unpack (ctlServerName cfg)
      baseParams = TLS.defaultParamsClient sniHost (BS.pack (map (fromIntegral . fromEnum) (show port)))
      clientHooks =
        (TLS.clientHooks baseParams)
          { TLS.onCertificateRequest = \_ -> pure mCred
          , TLS.onServerCertificate =
              if ctlInsecure cfg
                then \_ _ _ _ -> pure []
                else TLS.onServerCertificate (TLS.clientHooks baseParams)
          }
      shared =
        (TLS.clientShared baseParams)
          { TLS.sharedCAStore = caStore
          , TLS.sharedValidationCache = X509V.defaultValidationCache
          }
      supported =
        (TLS.clientSupported baseParams)
          { TLS.supportedVersions = versions
          , TLS.supportedCiphers = TLSCipher.ciphersuite_strong
          }
      tlsParams =
        baseParams
          { TLS.clientUseServerNameIndication = True
          , TLS.clientHooks = clientHooks
          , TLS.clientShared = shared
          , TLS.clientSupported = supported
          }
  sock <- dialTcp timeoutUs host port
  mask $ \restore -> do
    ctx <- TLS.contextNew sock tlsParams `onException` (Sock.close sock `catchSync` (\_ -> pure ()))
    ( do
        mDone <- restore (timeout timeoutUs (TLS.handshake ctx))
        case mDone of
          Just () -> pure ()
          Nothing -> ioError (userError ("TLS handshake timed out after " <> show (timeoutUs `div` 1000) <> "ms"))
      )
      `onException` ( (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
                        `finally` (Sock.close sock `catchSync` (\_ -> pure ()))
                    )
    closedRef <- newIORef False
    let closeConn = do
          already <- atomicModifyIORef' closedRef (\c -> (True, c))
          unless already $
            ( do
                _ <- timeout 150_000 (TLS.bye ctx `catchSync` (\_ -> pure ()))
                pure ()
            )
              `finally` ( (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
                            `finally` (Sock.close sock `catchSync` (\_ -> pure ()))
                        )
        recvChunk =
          TLS.recvData ctx `catchSync` (\_ -> pure BS.empty)
        sendChunk bs =
          TLS.sendData ctx (BL.fromStrict bs)
    makeConnection recvChunk sendChunk closeConn

dialTcp :: Int -> String -> Int -> IO Socket
dialTcp timeoutUs host port = do
  let hints = Sock.defaultHints {addrSocketType = Stream}
  ais <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
  ai <-
    case ais of
      (a : _) -> pure a
      [] -> ioError (userError ("Unable to resolve host: " <> host))
  bracketOnError (Sock.openSocket ai) Sock.close $ \sock -> do
    mConn <- timeout timeoutUs (Sock.connect sock (addrAddress ai))
    case mConn of
      Just () -> pure sock
      Nothing -> ioError (userError ("TCP connect timed out to " <> host <> ":" <> show port))
