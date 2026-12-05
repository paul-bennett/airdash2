{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Ctl.Tls
-- Description : Audited TLS 1.2/1.3 & mTLS HTTP client manager for airdash2-ctl
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Builds a 'Network.HTTP.Client.Manager' backed by @airdash2-common@'s RFC 8305
-- Happy Eyeballs TCP dialer and audited RFC 9325 TLS\/mTLS client builder,
-- supporting custom CA bundles, mutual TLS client certificates, SNI \/ hostname
-- overrides, TLS 1.3-only enforcement, explicit @--insecure@ lab mode, and
-- bounded connect\/handshake\/response timeouts.
module Airdash.Ctl.Tls
  ( CtlTlsConfig (..)
  , defaultCtlTlsConfig
  , newCtlHttpManager
  ) where

import Control.Exception (finally, mask, onException)
import Control.Monad (unless)
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BL
import Data.IORef (atomicModifyIORef', newIORef)
import Data.Text (Text)
import Data.Text qualified as T
import Network.HTTP.Client
  ( Manager
  , ManagerSettings (..)
  , defaultManagerSettings
  , newManager
  , responseTimeoutMicro
  )
import Network.HTTP.Client.Internal (Connection, makeConnection)
import Network.Socket qualified as Sock
import Network.TLS qualified as TLS
import System.Timeout (timeout)
import Airdash.Common.Dial (dialTcpHappyEyeballs)
import Airdash.Common.Net (catchSync)
import Airdash.Common.Tls (buildBasicClientTlsParams)
import Airdash.Common.Types (TlsConfig (..), TlsMinVersion (..), defaultTlsConfig)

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

toCommonTlsConfig :: CtlTlsConfig -> TlsConfig
toCommonTlsConfig cfg =
  defaultTlsConfig
    { tlsCertFile = ctlCertFile cfg
    , tlsKeyFile = ctlKeyFile cfg
    , tlsCaFile = ctlCaFile cfg
    , tlsRequireClientCert = False
    , tlsInsecureSkipVerify = ctlInsecure cfg
    , tlsServerName = T.unpack <$> ctlServerName cfg
    , tlsAlpnProtocols = []
    , tlsRequireAlpn = False
    , tlsMinVersion = if ctlTls13Only cfg then TlsMin13 else TlsMin12
    }

-- | Build an HTTP\/HTTPS 'Manager' configured with the supplied 't:CtlTlsConfig'.
newCtlHttpManager :: CtlTlsConfig -> IO (Either Text Manager)
newCtlHttpManager cfg = do
  let commonCfg = toCommonTlsConfig cfg
  -- Eagerly validate CA/cert/key files before returning the Manager
  eCheck <- buildBasicClientTlsParams "localhost" 443 (Just commonCfg)
  case eCheck of
    Left err -> pure (Left err)
    Right _ -> do
      let timeoutMs = max 250 (ctlTimeoutMs cfg)
          timeoutUs = timeoutMs * 1000
          settings =
            defaultManagerSettings
              { managerResponseTimeout = responseTimeoutMicro timeoutUs
              , managerTlsConnection = pure (openTlsConnection timeoutMs timeoutUs commonCfg)
              }
      Right <$> newManager settings

openTlsConnection ::
  Int ->
  Int ->
  TlsConfig ->
  Maybe Sock.HostAddress ->
  String ->
  Int ->
  IO Connection
openTlsConnection timeoutMs timeoutUs commonCfg _mHostAddr host port = do
  eParams <- buildBasicClientTlsParams host port (Just commonCfg)
  (tlsParams, _, _) <-
    case eParams of
      Left err -> ioError (userError (T.unpack err))
      Right ok -> pure ok
  eDial <- dialTcpHappyEyeballs timeoutMs host port
  (sock, _) <-
    case eDial of
      Left err -> ioError (userError (T.unpack err))
      Right ok -> pure ok
  mask $ \restore -> do
    ctx <- TLS.contextNew sock tlsParams `onException` (Sock.close sock `catchSync` (\_ -> pure ()))
    ( do
        mDone <- restore (timeout timeoutUs (TLS.handshake ctx))
        case mDone of
          Just () -> pure ()
          Nothing -> ioError (userError ("TLS handshake timed out after " <> show timeoutMs <> "ms"))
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
