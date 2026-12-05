{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Common.Types
-- Description : Shared transport and TLS configuration types across Airdash2 tools
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Defines transport protocol enums and TLS\/mTLS configuration records shared
-- across @airdash2@, @airdash2-client@, and @airdash2-ctl@ without pulling in
-- any RADIUS wire or server dependencies.
module Airdash.Common.Types
  ( TransportKind (..)
  , OcspFailMode (..)
  , TlsMinVersion (..)
  , defaultRadSecAlpn
  , TlsConfig (..)
  , defaultTlsConfig
  ) where

import Data.Aeson (FromJSON (..), ToJSON (..), withObject, withText, (.!=), (.:?))
import Data.Text (Text)
import Data.Text qualified as T

-- | Transport protocol used by a listener, client, or upstream target.
data TransportKind
  = TransportUDP
  | TransportTCP
  | TransportRadSec
  deriving stock (Eq, Ord, Show)

instance FromJSON TransportKind where
  parseJSON = withText "TransportKind" $ \t ->
    case T.toLower t of
      "udp" -> pure TransportUDP
      "tcp" -> pure TransportTCP
      "radsec" -> pure TransportRadSec
      "tls" -> pure TransportRadSec
      other -> fail ("Unknown transport kind: " <> T.unpack other)

instance ToJSON TransportKind where
  toJSON TransportUDP = toJSON ("udp" :: Text)
  toJSON TransportTCP = toJSON ("tcp" :: Text)
  toJSON TransportRadSec = toJSON ("radsec" :: Text)

-- | Failure policy when an active HTTP OCSP responder query fails due to a
-- network error, timeout, or non-200 HTTP response. An explicit @revoked@
-- OCSP response always rejects the certificate regardless of fail mode.
data OcspFailMode
  = OcspSoftFail
  -- ^ Allow the TLS handshake on OCSP responder network/timeout errors (default).
  | OcspHardFail
  -- ^ Reject the TLS handshake on OCSP responder network/timeout errors.
  deriving stock (Eq, Ord, Show)

instance FromJSON OcspFailMode where
  parseJSON = withText "OcspFailMode" $ \t ->
    case T.toLower (T.strip t) of
      "soft" -> pure OcspSoftFail
      "hard" -> pure OcspHardFail
      other -> fail ("Unknown ocsp_fail_mode (expected 'soft' or 'hard'): " <> T.unpack other)

instance ToJSON OcspFailMode where
  toJSON OcspSoftFail = toJSON ("soft" :: Text)
  toJSON OcspHardFail = toJSON ("hard" :: Text)

-- | Minimum TLS protocol version permitted for RadSec and outbound TLS
-- connections per RFC 9325 (BCP 195) and @draft-ietf-radext-radiusdtls-bis@.
data TlsMinVersion
  = TlsMin12
  -- ^ Allow TLS 1.3 and TLS 1.2 (RFC 9325 baseline; default).
  | TlsMin13
  -- ^ Require TLS 1.3 or later only (strict BCP 195 / RFC 9765 RADIUS/1.1).
  deriving stock (Eq, Ord, Show)

instance FromJSON TlsMinVersion where
  parseJSON = withText "TlsMinVersion" $ \t ->
    case T.toLower (T.strip t) of
      "1.2" -> pure TlsMin12
      "tls1.2" -> pure TlsMin12
      "tls12" -> pure TlsMin12
      "1.3" -> pure TlsMin13
      "tls1.3" -> pure TlsMin13
      "tls13" -> pure TlsMin13
      other -> fail ("Unknown tls min_version (expected '1.2' or '1.3'): " <> T.unpack other)

instance ToJSON TlsMinVersion where
  toJSON TlsMin12 = toJSON ("1.2" :: Text)
  toJSON TlsMin13 = toJSON ("1.3" :: Text)

-- | Default RadSec ALPN protocol list (@[\"radius/1.0\"]@).
defaultRadSecAlpn :: [Text]
defaultRadSecAlpn = ["radius/1.0"]

-- | TLS / mTLS certificate, revocation (CRL/OCSP), ALPN, minimum version, and
-- verification configuration for RadSec (RFC 6614 / @draft-ietf-radext-radiusdtls-bis@)
-- and outbound HTTPS/gRPC clients.
data TlsConfig = TlsConfig
  { tlsCertFile :: !(Maybe FilePath)
  , tlsKeyFile :: !(Maybe FilePath)
  , tlsCaFile :: !(Maybe FilePath)
  , tlsRequireClientCert :: !Bool
  , tlsInsecureSkipVerify :: !Bool
  , tlsServerName :: !(Maybe String)
  , tlsCrlFile :: !(Maybe FilePath)
  -- ^ Optional path to a PEM or DER X.509 CRL bundle checked against peer certificates (reloaded via @reloadTlsCertificates@).
  , tlsAlpnProtocols :: ![Text]
  -- ^ Offered / accepted ALPN protocol identifiers (default @[\"radius/1.0\"]@ on RadSec).
  , tlsRequireAlpn :: !Bool
  -- ^ Reject RadSec peers that fail to negotiate an ALPN protocol from 'tlsAlpnProtocols' (default @False@ for legacy RFC 6614 interoperability).
  , tlsOcspEnabled :: !Bool
  -- ^ Enable active HTTP RFC 6960 OCSP revocation checks against the peer cert's AIA responder URL or 'tlsOcspResponderUrl' (default @False@).
  , tlsOcspResponderUrl :: !(Maybe Text)
  -- ^ Optional explicit HTTP(S) OCSP responder URL overriding the certificate's AuthorityInfoAccess extension.
  , tlsOcspFailMode :: !OcspFailMode
  -- ^ Failure policy on OCSP responder network/timeout errors (default 'OcspSoftFail'; explicit @revoked@ always rejects).
  , tlsOcspTimeoutMs :: !Int
  -- ^ HTTP OCSP responder query timeout in milliseconds (default @3000@).
  , tlsMinVersion :: !TlsMinVersion
  -- ^ Minimum TLS protocol version per RFC 9325 (@\"1.2\"@ default, or @\"1.3\"@ strict).
  }
  deriving stock (Eq, Show)

-- | Default 't:TlsConfig' (mTLS client cert required on servers, strict verification,
-- TLS 1.2+ minimum per RFC 9325, @[\"radius/1.0\"]@ ALPN offered without requiring ALPN,
-- no CRL/OCSP configured).
defaultTlsConfig :: TlsConfig
defaultTlsConfig =
  TlsConfig
    { tlsCertFile = Nothing
    , tlsKeyFile = Nothing
    , tlsCaFile = Nothing
    , tlsRequireClientCert = True
    , tlsInsecureSkipVerify = False
    , tlsServerName = Nothing
    , tlsCrlFile = Nothing
    , tlsAlpnProtocols = defaultRadSecAlpn
    , tlsRequireAlpn = False
    , tlsOcspEnabled = False
    , tlsOcspResponderUrl = Nothing
    , tlsOcspFailMode = OcspSoftFail
    , tlsOcspTimeoutMs = 3000
    , tlsMinVersion = TlsMin12
    }

instance FromJSON TlsConfig where
  parseJSON = withObject "TlsConfig" $ \o ->
    TlsConfig
      <$> o .:? "cert_file"
      <*> o .:? "key_file"
      <*> o .:? "ca_file"
      <*> o .:? "require_client_cert" .!= True
      <*> o .:? "insecure_skip_verify" .!= False
      <*> o .:? "server_name"
      <*> o .:? "crl_file"
      <*> o .:? "alpn_protocols" .!= defaultRadSecAlpn
      <*> o .:? "require_alpn" .!= False
      <*> o .:? "ocsp_enabled" .!= False
      <*> o .:? "ocsp_responder_url"
      <*> o .:? "ocsp_fail_mode" .!= OcspSoftFail
      <*> o .:? "ocsp_timeout_ms" .!= 3000
      <*> o .:? "min_version" .!= TlsMin12
