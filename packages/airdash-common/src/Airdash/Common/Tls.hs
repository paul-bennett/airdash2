{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Common.Tls
-- Description : Audited RFC 9325 TLS 1.2/1.3 & mTLS client helpers shared across Airdash tools
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Centralises RFC 9325 strong cipher suites, TLS version selection, system and
-- custom CA store loading, PEM client credential loading, ALPN normalisation,
-- and baseline client 'TLS.ClientParams' construction for @airdash@,
-- @airdash-client@, and @airdash-ctl@.
module Airdash.Common.Tls
  ( rfc9325Ciphers
  , supportedTlsVersionsFor
  , normaliseAlpnProtocols
  , normalizeAlpnProtocols
  , loadSystemCaStore
  , loadOptionalCaStore
  , loadClientCredential
  , buildBasicClientTlsParams
  ) where

import Control.Exception (SomeException, try)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Char8 qualified as BS8
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.X509.CertificateStore (CertificateStore, readCertificateStore)
import Data.X509.Validation qualified as X509V
import Network.TLS qualified as TLS
import Network.TLS.Extra.Cipher qualified as TLSCipher
import System.Environment (lookupEnv)
import Airdash.Common.Types (TlsConfig (..), TlsMinVersion (..), defaultTlsConfig)

-- | RFC 9325 (BCP 195) & @draft-ietf-radext-radiusdtls-bis@ audited AEAD + PFS
-- cipher suites for TLS 1.3 and TLS 1.2 (zero CBC, zero static-RSA, zero RC4,
-- zero 3DES, zero NULL, zero SHA-1).
rfc9325Ciphers :: [TLS.Cipher]
rfc9325Ciphers = TLSCipher.ciphersuite_strong

-- | Supported 'TLS.Version' list derived from 't:TlsMinVersion' per RFC 9325.
supportedTlsVersionsFor :: TlsMinVersion -> [TLS.Version]
supportedTlsVersionsFor TlsMin12 = [TLS.TLS13, TLS.TLS12]
supportedTlsVersionsFor TlsMin13 = [TLS.TLS13]

-- | Strip whitespace and drop empty entries when converting ALPN protocol names
-- to wire-format 'ByteString' identifiers.
normaliseAlpnProtocols :: [Text] -> [ByteString]
normaliseAlpnProtocols = filter (not . BS.null) . map (TE.encodeUtf8 . T.strip)

-- | US-spelling alias for 'normaliseAlpnProtocols'.
normalizeAlpnProtocols :: [Text] -> [ByteString]
normalizeAlpnProtocols = normaliseAlpnProtocols

-- | Best-effort loader for the host OS CA certificate bundle (checking
-- @SSL_CERT_FILE@ followed by standard Linux\/BSD\/macOS PEM paths).
loadSystemCaStore :: IO CertificateStore
loadSystemCaStore = do
  mEnv <- lookupEnv "SSL_CERT_FILE"
  let candidates =
        maybe [] (: []) mEnv
          <> [ "/etc/ssl/certs/ca-certificates.crt"
             , "/etc/pki/tls/certs/ca-bundle.crt"
             , "/etc/ssl/ca-bundle.pem"
             , "/etc/ssl/cert.pem"
             , "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
             ]
  go candidates
  where
    go [] = pure mempty
    go (p : ps) = do
      eStore <- try @SomeException (readCertificateStore p)
      case eStore of
        Right (Just store) -> pure store
        _ -> go ps

-- | Load an optional PEM CA bundle from disk, returning @Right Nothing@ when
-- no file path is specified.
loadOptionalCaStore :: Maybe FilePath -> IO (Either Text (Maybe CertificateStore))
loadOptionalCaStore Nothing = pure (Right Nothing)
loadOptionalCaStore (Just caPath) = do
  eStore <- try @SomeException (readCertificateStore caPath)
  pure $ case eStore of
    Left ex -> Left ("Failed to read CA file " <> T.pack caPath <> ": " <> T.pack (show ex))
    Right Nothing -> Left ("Failed to parse CA certificate store: " <> T.pack caPath)
    Right (Just store) -> Right (Just store)

-- | Load an optional PEM client certificate chain and private key pair for mTLS,
-- rejecting mismatched @cert@\/@key@ arguments.
loadClientCredential :: Maybe FilePath -> Maybe FilePath -> IO (Either Text (Maybe TLS.Credential))
loadClientCredential Nothing Nothing = pure (Right Nothing)
loadClientCredential (Just _) Nothing = pure (Left "TLS cert_file requires key_file")
loadClientCredential Nothing (Just _) = pure (Left "TLS key_file requires cert_file")
loadClientCredential (Just certFp) (Just keyFp) = do
  eCred <- try @SomeException (TLS.credentialLoadX509 certFp keyFp)
  pure $ case eCred of
    Left ex -> Left ("Failed to load client certificate/key: " <> T.pack (show ex))
    Right (Left err) -> Left ("Invalid client certificate/key: " <> T.pack err)
    Right (Right cred) -> Right (Just cred)

-- | Build audited RFC 9325 client 'TLS.ClientParams' from an optional 't:TlsConfig',
-- returning @(clientParams, requireAlpn, offeredAlpnProtocols)@.
buildBasicClientTlsParams ::
  String ->
  Int ->
  Maybe TlsConfig ->
  IO (Either Text (TLS.ClientParams, Bool, [ByteString]))
buildBasicClientTlsParams host port mCfg = do
  let cfg = fromMaybe (defaultTlsConfig {tlsRequireClientCert = False}) mCfg
      alpnList = normaliseAlpnProtocols (tlsAlpnProtocols cfg)
      sniHost = fromMaybe host (tlsServerName cfg)
      effMinVer =
        if alpnList == ["radius/1.1"]
          then TlsMin13
          else tlsMinVersion cfg
  eCa <-
    if tlsInsecureSkipVerify cfg
      then pure (Right mempty)
      else do
        eOpt <- loadOptionalCaStore (tlsCaFile cfg)
        case eOpt of
          Left err -> pure (Left err)
          Right (Just store) -> pure (Right store)
          Right Nothing -> Right <$> loadSystemCaStore
  case eCa of
    Left err -> pure (Left err)
    Right caStore -> do
      eCred <- loadClientCredential (tlsCertFile cfg) (tlsKeyFile cfg)
      case eCred of
        Left err -> pure (Left err)
        Right mCred -> do
          let baseParams = TLS.defaultParamsClient sniHost (BS8.pack (show port))
              clientHooks =
                (TLS.clientHooks baseParams)
                  { TLS.onCertificateRequest = \_ -> pure mCred
                  , TLS.onServerCertificate =
                      if tlsInsecureSkipVerify cfg
                        then \_ _ _ _ -> pure []
                        else TLS.onServerCertificate (TLS.clientHooks baseParams)
                  , TLS.onSuggestALPN =
                      if null alpnList
                        then pure Nothing
                        else pure (Just alpnList)
                  }
              shared =
                (TLS.clientShared baseParams)
                  { TLS.sharedCAStore = caStore
                  , TLS.sharedCredentials = maybe mempty (\c -> TLS.Credentials [c]) mCred
                  , TLS.sharedValidationCache = X509V.defaultValidationCache
                  }
              supported =
                (TLS.clientSupported baseParams)
                  { TLS.supportedVersions = supportedTlsVersionsFor effMinVer
                  , TLS.supportedCiphers = rfc9325Ciphers
                  }
              params =
                baseParams
                  { TLS.clientUseServerNameIndication = True
                  , TLS.clientHooks = clientHooks
                  , TLS.clientShared = shared
                  , TLS.clientSupported = supported
                  }
          pure (Right (params, tlsRequireAlpn cfg, alpnList))
