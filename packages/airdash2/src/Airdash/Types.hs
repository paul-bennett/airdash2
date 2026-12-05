{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Types
-- Description : Core domain types for listeners, clients, upstreams, policies, and auth backends
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Shared configuration and runtime domain types across Airdash2: identifiers,
-- transport and listener role enumerations, TLS and RFC security hardening
-- configs, multiplexing plans, policy decisions, health states, and user records.
module Airdash.Types
  ( TargetId (..)
  , ClientId (..)
  , BackendId (..)
  , PeerAddr (..)
  , TransportKind (..)
  , ListenerRole (..)
  , TlsConfig (..)
  , TlsMinVersion (..)
  , OcspFailMode (..)
  , defaultTlsConfig
  , defaultRadSecAlpn
  , HealthCheckConfig (..)
  , defaultHealthCheckConfig
  , SecurityConfig (..)
  , defaultSecurityConfig
  , strictSecurityConfig
  , ClientDef (..)
  , CertMatchConfig (..)
  , emptyCertMatchConfig
  , isCertMatchEmpty
  , UpstreamDef (..)
  , upstreamSecret
  , effectiveRetransmitPolicy
  , effectiveUpstreamMaxPacketLen
  , UserRecord (..)
  , ExternalAuthCheck (..)
  , AuthOutcome (..)
  , AuthMode (..)
  , IncomingRequest (..)
  , RequestContext (..)
  , UpstreamOutcome (..)
  , LogLevel (..)
  , ResponsePolicy (..)
  , AttrMergePolicy (..)
  , PostDecisionMode (..)
  , FanOutState (..)
  , MuxPlan (..)
  , PacketDecision (..)
  , TargetHealth (..)
  , isPositiveResponse
  , AdminConfig (..)
  , defaultAdminConfig
  , SessionConfig (..)
  , defaultSessionConfig
  ) where

import Data.Aeson (FromJSON (..), ToJSON (..), Value (..), object, withObject, withText, (.!=), (.:), (.:?), (.=))
import Data.Aeson.Types (Parser)
import Data.ByteString (ByteString)
import Data.Hashable (Hashable)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word8)
import Network.Radius'.Types
import Network.Radius'.Wire (maxPacketLength, maxStreamPacketLength)
import Airdash.Retransmit (RetransmitPolicy (..), legacyRetriesPolicy)

-- | Unique logical identifier for a configured upstream RADIUS target.
newtype TargetId = TargetId {unTargetId :: Text}
  deriving stock (Eq, Ord, Show)
  deriving newtype (Hashable, FromJSON, ToJSON)

-- | Unique logical identifier for a configured RADIUS client (NAS).
newtype ClientId = ClientId {unClientId :: Text}
  deriving stock (Eq, Ord, Show)
  deriving newtype (Hashable, FromJSON, ToJSON)

-- | Unique logical identifier for a registered local/external authentication backend.
newtype BackendId = BackendId {unBackendId :: Text}
  deriving stock (Eq, Ord, Show)
  deriving newtype (Hashable, FromJSON, ToJSON)

-- | Remote network peer address (IP literal or hostname and port).
data PeerAddr = PeerAddr
  { paHost :: !Text
  , paPort :: !Int
  }
  deriving stock (Eq, Ord, Show)

-- | Transport protocol used by a listener or upstream target.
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

-- | RADIUS listener role restricting which packet codes are accepted on a bound port.
data ListenerRole
  = RoleAuth
  | RoleAcct
  | RoleCoA
  | RoleRadSec
  deriving stock (Eq, Ord, Show)

instance FromJSON ListenerRole where
  parseJSON = withText "ListenerRole" $ \t ->
    case T.toLower t of
      "auth" -> pure RoleAuth
      "acct" -> pure RoleAcct
      "accounting" -> pure RoleAcct
      "coa" -> pure RoleCoA
      "dyna" -> pure RoleCoA
      "radsec" -> pure RoleRadSec
      other -> fail ("Unknown listener role: " <> T.unpack other)

instance ToJSON ListenerRole where
  toJSON RoleAuth = toJSON ("auth" :: Text)
  toJSON RoleAcct = toJSON ("acct" :: Text)
  toJSON RoleCoA = toJSON ("coa" :: Text)
  toJSON RoleRadSec = toJSON ("radsec" :: Text)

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

-- | RFC 5997 @Status-Server@ active health probe and passive circuit-breaker
-- configuration for an upstream target.
data HealthCheckConfig = HealthCheckConfig
  { hcEnabled :: !Bool
  , hcIntervalMs :: !Int
  , hcTimeoutMs :: !Int
  , hcUnhealthyThreshold :: !Int
  , hcRevivalCount :: !Int
  , hcPassiveFailureThreshold :: !Int
  -- ^ Consecutive live traffic timeouts/errors before tripping the passive circuit breaker (@0@ = disabled).
  , hcCircuitOpenMs :: !Int
  -- ^ Cooldown in milliseconds before a passively tripped circuit enters half-open recovery (default @10000@ ms).
  }
  deriving stock (Eq, Show)

-- | Default 't:HealthCheckConfig' (active probes disabled, 5 s interval, 2 s timeout, 3 failures to mark dead, 2 successes to revive, passive circuit breaker disabled with 10 s open window).
defaultHealthCheckConfig :: HealthCheckConfig
defaultHealthCheckConfig = HealthCheckConfig False 5000 2000 3 2 0 10000

instance FromJSON HealthCheckConfig where
  parseJSON = withObject "HealthCheckConfig" $ \o ->
    HealthCheckConfig
      <$> o .:? "enabled" .!= False
      <*> o .:? "interval_ms" .!= 5000
      <*> o .:? "timeout_ms" .!= 2000
      <*> o .:? "unhealthy_threshold" .!= 3
      <*> o .:? "revival_count" .!= 2
      <*> o .:? "passive_failure_threshold" .!= 0
      <*> o .:? "circuit_open_ms" .!= 10000

-- | RADIUS protocol security & RFC hardening controls (Blast-RADIUS CVE-2024-3596,
-- RFC 5176 §2.3 CoA replay window, RFC 5080 §2.4 Access-Reject throttling, and proxy loop limit).
data SecurityConfig = SecurityConfig
  { secRequireMessageAuthenticator :: !Bool
  -- ^ Require valid @Message-Authenticator@ on all @Access-*@ packets (CVE-2024-3596).
  , secLimitProxyState :: !Bool
  -- ^ Reject @Access-Request@ carrying @Proxy-State@ without @Message-Authenticator@ (CVE-2024-3596; default @True@).
  , secCoaReplayWindowSec :: !Int
  -- ^ RFC 5176 §2.3 @Event-Timestamp@ replay window in seconds for CoA/Disconnect (@0@ = disabled; default @300@).
  , secRejectDelayMs :: !Int
  -- ^ RFC 2865 §4.3 / RFC 5080 §2.4 delay before sending locally generated @Access-Reject@ in ms (default @0@).
  , secMaxProxyHops :: !Int
  -- ^ Maximum @Proxy-State@ attributes permitted on inbound requests before rejecting as a proxy loop (@0@ = unlimited; default @16@).
  , secMaxInFlightRequests :: !Int
  -- ^ Global cap on concurrent in-flight packet handlers across all listeners (@0@ = unlimited; default @2048@).
  , secMaxTcpConnections :: !Int
  -- ^ Maximum concurrent TCP / RadSec client connections per listener (@0@ = unlimited; default @512@).
  , secMaxTcpConnectionsPerIp :: !Int
  -- ^ Maximum concurrent TCP / RadSec connections per individual peer IP address (@0@ = unlimited; default @0@).
  , secStreamReadTimeoutMs :: !Int
  -- ^ Slowloris / idle frame read timeout in milliseconds for TCP and RadSec connections (@0@ = disabled; default @30000@).
  , secStreamWriteTimeoutMs :: !Int
  -- ^ Slow-reader frame write timeout in milliseconds for TCP and RadSec connections (@0@ = disabled; default @10000@).
  , secTlsHandshakeTimeoutMs :: !Int
  -- ^ Maximum time in milliseconds allowed to complete a RadSec TLS handshake (@0@ = disabled; default @10000@).
  , secMaxAvpsPerPacket :: !Int
  -- ^ Maximum number of AVPs permitted per inbound RADIUS packet (@0@ = unlimited; default @256@).
  , secMaxClientPps :: !Int
  -- ^ Per-peer-IP sustained packet rate limit in packets/sec (@0@ = unlimited; default @0@).
  , secClientBurst :: !Int
  -- ^ Per-peer-IP token-bucket burst capacity (@0@ = defaults to @max_client_pps@ when enabled; default @0@).
  , secAuthFailMaxPerMin :: !Int
  -- ^ Non-blocking per-(client, user) authentication failure limit per minute before fast-throttling (@0@ = disabled; default @0@).
  , secRequireMessageAuthenticatorAll :: !Bool
  -- ^ @draft-ietf-radext-deprecating-radius@: require valid @Message-Authenticator@ on **all** packet
  -- types including @Accounting-*@, @CoA-*@, and @Disconnect-*@ (default @False@).
  , secDisableUdp :: !Bool
  -- ^ Reject plaintext UDP listeners and UDP upstreams globally in favor of RadSec/TCP (default @False@).
  , secMinUdpSecretBytes :: !Int
  -- ^ Minimum shared secret length in octets enforced by @validateConfig@ for UDP/TCP peers (@0@ = warn only in audit; @16@ in strict profile).
  , secAllowedRealms :: ![Text]
  -- ^ Optional realm allowlist (exact domain like @\"example.com\"@ or suffix like @\".example.com\"@) enforced before routing/proxying; empty disables filtering.
  , secShutdownDrainTimeoutMs :: !Int
  -- ^ Graceful shutdown drain deadline in milliseconds waiting for in-flight requests to finish before forced teardown (@0@ = immediate stop; default @5000@).
  , secMaxStreamPacketLength :: !Int
  -- ^ Default maximum RADIUS packet length in octets for TCP and RadSec (RFC 7930, range @4096..65535@; default @65535@). UDP is always locked at @4096@.
  , secEnableProtocolError :: !Bool
  -- ^ Emit signed RFC 7930 @Protocol-Error@ (Code 52) replies on TCP and RadSec for authenticated @Response-Too-Big@ (601) and disallowed role packet codes (404) (default @True@).
  , secForbidPlaintextFallback :: !Bool
  -- ^ @draft-ietf-radext-radiusdtls-bis@ anti-downgrade: reject routes that mix RadSec with plaintext UDP/TCP upstreams (default @False@; @True@ in strict profile).
  , secStrictRadSecPorts :: !Bool
  -- ^ @draft-ietf-radext-radiusdtls-bis@ port separation: reject RadSec listeners bound to legacy plaintext ports 1812/1813/3799 (default @False@; @True@ in strict profile).
  , secFipsMode :: !Bool
  -- ^ RFC 9765 zero-MD5 FIPS 140-3 mode: forbids UDP/TCP/RADIUS-1.0, requires TLS 1.3 + @require_alpn: true@ + @alpn_protocols: [\"radius/1.1\"]@ on all listeners and upstreams, and rejects local CHAP-MD5 authentication (default @False@).
  }
  deriving stock (Eq, Show)

-- | Default 't:SecurityConfig' with Blast-RADIUS proxy-state protection, CoA replay window, and DoS caps enabled.
defaultSecurityConfig :: SecurityConfig
defaultSecurityConfig =
  SecurityConfig
    { secRequireMessageAuthenticator = False
    , secLimitProxyState = True
    , secCoaReplayWindowSec = 300
    , secRejectDelayMs = 0
    , secMaxProxyHops = 16
    , secMaxInFlightRequests = 2048
    , secMaxTcpConnections = 512
    , secMaxTcpConnectionsPerIp = 0
    , secStreamReadTimeoutMs = 30000
    , secStreamWriteTimeoutMs = 10000
    , secTlsHandshakeTimeoutMs = 10000
    , secMaxAvpsPerPacket = 256
    , secMaxClientPps = 0
    , secClientBurst = 0
    , secAuthFailMaxPerMin = 0
    , secRequireMessageAuthenticatorAll = False
    , secDisableUdp = False
    , secMinUdpSecretBytes = 0
    , secAllowedRealms = []
    , secShutdownDrainTimeoutMs = 5000
    , secMaxStreamPacketLength = maxStreamPacketLength
    , secEnableProtocolError = True
    , secForbidPlaintextFallback = False
    , secStrictRadSecPorts = False
    , secFipsMode = False
    }

-- | Opt-in strict @draft-ietf-radext-deprecating-radius@ & @draft-ietf-radext-radiusdtls-bis@
-- hardening profile: requires @Message-Authenticator@ on all packet types, disables
-- plaintext UDP, enforces @>= 16@-octet shared secrets, forbids RadSec-to-plaintext
-- route downgrade, enforces RadSec port separation from 1812/1813/3799, and enables
-- Blast-RADIUS proxy-state checks.
strictSecurityConfig :: SecurityConfig
strictSecurityConfig =
  defaultSecurityConfig
    { secRequireMessageAuthenticator = True
    , secRequireMessageAuthenticatorAll = True
    , secDisableUdp = True
    , secMinUdpSecretBytes = 16
    , secForbidPlaintextFallback = True
    , secStrictRadSecPorts = True
    }

instance FromJSON SecurityConfig where
  parseJSON = withObject "SecurityConfig" $ \o -> do
    useStrict <- o .:? "strict_profile" .!= False
    let baseCfg = if useStrict then strictSecurityConfig else defaultSecurityConfig
    SecurityConfig
      <$> o .:? "require_message_authenticator" .!= secRequireMessageAuthenticator baseCfg
      <*> o .:? "limit_proxy_state" .!= secLimitProxyState baseCfg
      <*> o .:? "coa_replay_window_seconds" .!= secCoaReplayWindowSec baseCfg
      <*> o .:? "reject_delay_ms" .!= secRejectDelayMs baseCfg
      <*> o .:? "max_proxy_hops" .!= secMaxProxyHops baseCfg
      <*> o .:? "max_inflight_requests" .!= secMaxInFlightRequests baseCfg
      <*> o .:? "max_tcp_connections" .!= secMaxTcpConnections baseCfg
      <*> o .:? "max_tcp_connections_per_ip" .!= secMaxTcpConnectionsPerIp baseCfg
      <*> o .:? "stream_read_timeout_ms" .!= secStreamReadTimeoutMs baseCfg
      <*> o .:? "stream_write_timeout_ms" .!= secStreamWriteTimeoutMs baseCfg
      <*> o .:? "tls_handshake_timeout_ms" .!= secTlsHandshakeTimeoutMs baseCfg
      <*> o .:? "max_avps_per_packet" .!= secMaxAvpsPerPacket baseCfg
      <*> o .:? "max_client_pps" .!= secMaxClientPps baseCfg
      <*> o .:? "client_burst" .!= secClientBurst baseCfg
      <*> o .:? "auth_fail_max_per_min" .!= secAuthFailMaxPerMin baseCfg
      <*> o .:? "require_message_authenticator_all" .!= secRequireMessageAuthenticatorAll baseCfg
      <*> o .:? "disable_udp" .!= secDisableUdp baseCfg
      <*> o .:? "min_udp_secret_bytes" .!= secMinUdpSecretBytes baseCfg
      <*> o .:? "allowed_realms" .!= secAllowedRealms baseCfg
      <*> o .:? "shutdown_drain_timeout_ms" .!= secShutdownDrainTimeoutMs baseCfg
      <*> o .:? "max_stream_packet_length" .!= secMaxStreamPacketLength baseCfg
      <*> o .:? "enable_protocol_error" .!= secEnableProtocolError baseCfg
      <*> o .:? "forbid_plaintext_fallback" .!= secForbidPlaintextFallback baseCfg
      <*> o .:? "strict_radsec_ports" .!= secStrictRadSecPorts baseCfg
      <*> o .:? "fips_mode" .!= secFipsMode baseCfg

instance ToJSON SecurityConfig where
  toJSON sc =
    object
      [ "require_message_authenticator" .= secRequireMessageAuthenticator sc
      , "limit_proxy_state" .= secLimitProxyState sc
      , "coa_replay_window_seconds" .= secCoaReplayWindowSec sc
      , "reject_delay_ms" .= secRejectDelayMs sc
      , "max_proxy_hops" .= secMaxProxyHops sc
      , "max_inflight_requests" .= secMaxInFlightRequests sc
      , "max_tcp_connections" .= secMaxTcpConnections sc
      , "max_tcp_connections_per_ip" .= secMaxTcpConnectionsPerIp sc
      , "stream_read_timeout_ms" .= secStreamReadTimeoutMs sc
      , "stream_write_timeout_ms" .= secStreamWriteTimeoutMs sc
      , "tls_handshake_timeout_ms" .= secTlsHandshakeTimeoutMs sc
      , "max_avps_per_packet" .= secMaxAvpsPerPacket sc
      , "max_client_pps" .= secMaxClientPps sc
      , "client_burst" .= secClientBurst sc
      , "auth_fail_max_per_min" .= secAuthFailMaxPerMin sc
      , "require_message_authenticator_all" .= secRequireMessageAuthenticatorAll sc
      , "disable_udp" .= secDisableUdp sc
      , "min_udp_secret_bytes" .= secMinUdpSecretBytes sc
      , "allowed_realms" .= secAllowedRealms sc
      , "shutdown_drain_timeout_ms" .= secShutdownDrainTimeoutMs sc
      , "max_stream_packet_length" .= secMaxStreamPacketLength sc
      , "enable_protocol_error" .= secEnableProtocolError sc
      , "forbid_plaintext_fallback" .= secForbidPlaintextFallback sc
      , "strict_radsec_ports" .= secStrictRadSecPorts sc
      , "fips_mode" .= secFipsMode sc
      ]

-- | Pure X.509 peer leaf certificate identity matcher for RadSec 't:ClientDef' entries.
-- Every non-empty list field must match (logical AND across fields, logical OR within each list).
data CertMatchConfig = CertMatchConfig
  { cmSubjectCn :: ![Text]
  -- ^ Exact Subject Common Name (OID @2.5.4.3@) matchers.
  , cmSanDns :: ![Text]
  -- ^ Case-insensitive SubjectAlternativeName @dNSName@ matchers, supporting RFC 6125
  -- single-label leading wildcards (e.g., @\"*.partner.example\"@ matches @\"rad1.partner.example\"@
  -- but not @\"a.b.partner.example\"@).
  , cmSanUri :: ![Text]
  -- ^ Exact SubjectAlternativeName @uniformResourceIdentifier@ matchers.
  , cmSanIp :: ![Text]
  -- ^ Canonical IPv4 or IPv6 SubjectAlternativeName @iPAddress@ matchers.
  , cmSha256 :: ![Text]
  -- ^ SHA-256 fingerprints of the DER-encoded leaf certificate (case-insensitive hex,
  -- optional colons or @\"sha256:\"@ prefix).
  }
  deriving stock (Eq, Show)

-- | Empty 't:CertMatchConfig' with no identity constraints configured.
emptyCertMatchConfig :: CertMatchConfig
emptyCertMatchConfig = CertMatchConfig [] [] [] [] []

-- | Return @True@ if no certificate identity criteria are configured.
isCertMatchEmpty :: CertMatchConfig -> Bool
isCertMatchEmpty cm =
  null (cmSubjectCn cm)
    && null (cmSanDns cm)
    && null (cmSanUri cm)
    && null (cmSanIp cm)
    && null (cmSha256 cm)

parseTextOrList :: Value -> Parser [Text]
parseTextOrList (String s) = pure [s]
parseTextOrList v = parseJSON v

instance FromJSON CertMatchConfig where
  parseJSON = withObject "CertMatchConfig" $ \o -> do
    cn1 <- maybe (pure []) parseTextOrList =<< o .:? "subject_cn"
    cn2 <- maybe (pure []) parseTextOrList =<< o .:? "cn"
    dns <- maybe (pure []) parseTextOrList =<< o .:? "san_dns"
    uri <- maybe (pure []) parseTextOrList =<< o .:? "san_uri"
    ip <- maybe (pure []) parseTextOrList =<< o .:? "san_ip"
    fp <- maybe (pure []) parseTextOrList =<< o .:? "sha256"
    pure
      CertMatchConfig
        { cmSubjectCn = cn1 <> cn2
        , cmSanDns = dns
        , cmSanUri = uri
        , cmSanIp = ip
        , cmSha256 = fp
        }

instance ToJSON CertMatchConfig where
  toJSON cm =
    object
      [ "subject_cn" .= cmSubjectCn cm
      , "san_dns" .= cmSanDns cm
      , "san_uri" .= cmSanUri cm
      , "san_ip" .= cmSanIp cm
      , "sha256" .= cmSha256 cm
      ]

-- | Configured RADIUS client (NAS) definition with IP/CIDR matcher, shared secret,
-- and optional X.509 client-certificate identity matcher for RadSec (RFC 6614).
data ClientDef = ClientDef
  { cdId :: !ClientId
  , cdName :: !Text
  , cdAddress :: !Text
  -- ^ IPv4 or IPv6 address, family-scoped CIDR (e.g., @"10.0.0.0/8"@, @"0.0.0.0/0"@ for IPv4, @"2001:db8::/32"@, @"::/0"@ for IPv6), or @"*"@ wildcard matching both families.
  , cdSecret :: !SharedSecret
  , cdCertMatch :: !(Maybe CertMatchConfig)
  -- ^ Optional X.509 peer leaf certificate identity matcher (RadSec only; @Nothing@ = IP/CIDR matching only).
  , cdReverseCoa :: !Bool
  -- ^ @draft-ietf-radext-reverse-coa-08@: allow sending server-initiated @CoA-Request@ / @Disconnect-Request@ backwards over accepted RadSec TLS connections from this client (default @False@).
  , cdCoaPort :: !(Maybe Int)
  -- ^ Optional RFC 5176 UDP CoA\/Disconnect target port on this NAS (default @3799@ when @Nothing@).
  , cdCoaSecret :: !(Maybe SharedSecret)
  -- ^ Optional RFC 5176 CoA\/Disconnect shared secret override for this NAS (defaults to 'cdSecret' when @Nothing@).
  }
  deriving stock (Eq, Show)

instance FromJSON ClientDef where
  parseJSON = withObject "ClientDef" $ \o -> do
    mNested <- o .:? "cert_match"
    fCn <- maybe (pure []) parseTextOrList =<< o .:? "cert_cn"
    fDns <- maybe (pure []) parseTextOrList =<< o .:? "cert_san_dns"
    fUri <- maybe (pure []) parseTextOrList =<< o .:? "cert_san_uri"
    fIp <- maybe (pure []) parseTextOrList =<< o .:? "cert_san_ip"
    fSha <- maybe (pure []) parseTextOrList =<< o .:? "cert_sha256"
    let flatCm = CertMatchConfig fCn fDns fUri fIp fSha
        hasFlat = not (isCertMatchEmpty flatCm)
    mCertMatch <-
      case (mNested, hasFlat) of
        (Just _, True) ->
          fail "ClientDef cannot combine nested cert_match with flat cert_* fields"
        (Just cm, False) -> pure (Just cm)
        (Nothing, True) -> pure (Just flatCm)
        (Nothing, False) -> pure Nothing
    let hasCert = maybe False (const True) mCertMatch
    mSec <- o .:? "secret"
    mFile <- o .:? "secret_file"
    mEnv <- o .:? "secret_env"
    secTxt <-
      case (mSec, mFile, mEnv) of
        (Just s, Nothing, Nothing) -> pure s
        (Nothing, Just fp, Nothing) -> pure ("file:" <> fp)
        (Nothing, Nothing, Just ev) -> pure ("env:" <> ev)
        (Nothing, Nothing, Nothing)
          | hasCert -> pure "radsec"
          | otherwise -> fail "ClientDef requires one of secret, secret_file, or secret_env"
        _ ->
          fail "ClientDef secret, secret_file, and secret_env are mutually exclusive"
    mCoaSec <- o .:? "coa_secret"
    mCoaFile <- o .:? "coa_secret_file"
    mCoaEnv <- o .:? "coa_secret_env"
    coaSecMaybe <-
      case (mCoaSec, mCoaFile, mCoaEnv) of
        (Nothing, Nothing, Nothing) -> pure Nothing
        (Just s, Nothing, Nothing) -> pure (Just (SharedSecret (TE.encodeUtf8 s)))
        (Nothing, Just fp, Nothing) -> pure (Just (SharedSecret (TE.encodeUtf8 ("file:" <> fp))))
        (Nothing, Nothing, Just ev) -> pure (Just (SharedSecret (TE.encodeUtf8 ("env:" <> ev))))
        _ ->
          fail "ClientDef coa_secret, coa_secret_file, and coa_secret_env are mutually exclusive"
    addr <-
      if hasCert
        then o .:? "address" .!= "*"
        else o .: "address"
    ClientDef
      <$> o .: "id"
      <*> o .:? "name" .!= "unnamed-client"
      <*> pure addr
      <*> pure (SharedSecret (TE.encodeUtf8 secTxt))
      <*> pure mCertMatch
      <*> o .:? "reverse_coa" .!= False
      <*> o .:? "coa_port"
      <*> pure coaSecMaybe

-- | Configured upstream RADIUS server target (UDP, TCP, or RadSec) with pooling,
-- health probing, and RFC 5080 retransmission settings.
data UpstreamDef = UpstreamDef
  { udId :: !TargetId
  , udHost :: !String
  , udPort :: !Int
  , udTransport :: !TransportKind
  , udSecret :: !(Maybe SharedSecret)
  -- ^ Defaults to @"radsec"@ per RFC 6614 §3.4.3 for RadSec.
  , udTimeoutMs :: !Int
  , udRetries :: !Int
  , udMinPoolSize :: !Int
  , udMaxPoolSize :: !Int
  , udTls :: !(Maybe TlsConfig)
  , udStatusServerProbe :: !HealthCheckConfig
  , udRetransmit :: !(Maybe RetransmitPolicy)
  -- ^ Optional explicit RFC 5080 retransmission policy (overrides @timeout_ms@/@retries@ when present).
  , udMaxPacketLength :: !(Maybe Int)
  -- ^ Optional RFC 7930 maximum packet length override in octets for TCP/RadSec upstreams (@4096..65535@; @Nothing@ inherits @security.max_stream_packet_length@). UDP is always locked at @4096@.
  , udReverseCoa :: !Bool
  -- ^ @draft-ietf-radext-reverse-coa-08@: accept upstream-initiated reverse @CoA-Request@ / @Disconnect-Request@ frames arriving over this RadSec client pool (RadSec only; default @False@).
  }
  deriving stock (Eq, Show)

instance FromJSON UpstreamDef where
  parseJSON = withObject "UpstreamDef" $ \o -> do
    mSec <- o .:? "secret"
    mFile <- o .:? "secret_file"
    mEnv <- o .:? "secret_env"
    mSecTxt <-
      case (mSec, mFile, mEnv) of
        (Nothing, Nothing, Nothing) -> pure Nothing
        (Just s, Nothing, Nothing) -> pure (Just s)
        (Nothing, Just fp, Nothing) -> pure (Just ("file:" <> fp))
        (Nothing, Nothing, Just ev) -> pure (Just ("env:" <> ev))
        _ ->
          fail "UpstreamDef secret, secret_file, and secret_env are mutually exclusive"
    mProbe <- o .:? "status_server_probe"
    mHc <- o .:? "health_check"
    let hc = maybe (maybe defaultHealthCheckConfig id mHc) id mProbe
    UpstreamDef
      <$> o .: "id"
      <*> o .: "host"
      <*> o .: "port"
      <*> o .:? "transport" .!= TransportUDP
      <*> pure (SharedSecret . TE.encodeUtf8 <$> mSecTxt)
      <*> o .:? "timeout_ms" .!= 3000
      <*> o .:? "retries" .!= 1
      <*> o .:? "min_pool_size" .!= 1
      <*> o .:? "max_pool_size" .!= 8
      <*> o .:? "tls"
      <*> pure hc
      <*> o .:? "retransmit"
      <*> o .:? "max_packet_length"
      <*> o .:? "reverse_coa" .!= False

-- | Resolve the effective RFC 2865 / RFC 7930 maximum packet length in octets
-- for an upstream target: strictly @4096@ for UDP, and @udMaxPacketLength@
-- (falling back to @secMaxStreamPacketLength@, clamped to @[4096..65535]@) for
-- TCP and RadSec.
effectiveUpstreamMaxPacketLen :: SecurityConfig -> UpstreamDef -> Int
effectiveUpstreamMaxPacketLen sec ud =
  case udTransport ud of
    TransportUDP -> maxPacketLength
    _ -> min maxStreamPacketLength (max maxPacketLength (fromMaybe (secMaxStreamPacketLength sec) (udMaxPacketLength ud)))

-- | Resolve the effective 't:SharedSecret' for an upstream, defaulting to @"radsec"@
-- for 'TransportRadSec' per RFC 6614 §3.4.3.
upstreamSecret :: UpstreamDef -> SharedSecret
upstreamSecret ud =
  case (udSecret ud, udTransport ud) of
    (Just s, _) -> s
    (Nothing, TransportRadSec) -> SharedSecret "radsec"
    (Nothing, _) -> SharedSecret ""

-- | Effective RFC 5080 retransmission policy for an upstream: uses explicit
-- 'udRetransmit' when configured, or derives an RFC 5080 backoff policy from
-- 'udTimeoutMs' and 'udRetries'.
effectiveRetransmitPolicy :: UpstreamDef -> RetransmitPolicy
effectiveRetransmitPolicy ud =
  case udRetransmit ud of
    Just rp -> rp
    Nothing -> legacyRetriesPolicy (udTimeoutMs ud) (udRetries ud)

-- | Inbound decoded RADIUS request tagged with peer address, transport, and listener role.
data IncomingRequest = IncomingRequest
  { irPeer :: !PeerAddr
  , irTransport :: !TransportKind
  , irRole :: !ListenerRole
  , irPacket :: !Packet
  }
  deriving stock (Eq, Show)

-- | Authenticated request metadata exposed to @RadiusM@ policies.
data RequestContext = RequestContext
  { rcClient :: !ClientDef
  , rcPeer :: !PeerAddr
  , rcTransport :: !TransportKind
  , rcRole :: !ListenerRole
  , rcProtocolVersion :: !RadiusProtocolVersion
  -- ^ Negotiated RADIUS wire protocol version ('Radius10' or RFC 9765 'Radius11').
  , rcFipsMode :: !Bool
  -- ^ @True@ when @security.fips_mode@ is active (forbidding local CHAP-MD5).
  }
  deriving stock (Eq, Show)

-- | Result of forwarding a request to a single upstream target (response + latency in ms, or error).
data UpstreamOutcome
  = OutcomeOk !TargetId !Packet !Double
  | OutcomeErr !TargetId !Text
  deriving stock (Eq, Show)

-- | Structured log severity level for telemetry emission.
data LogLevel
  = LogDebug
  | LogInfo
  | LogWarn
  | LogError
  deriving stock (Eq, Ord, Show, Enum, Bounded)

-- | Attribute merging strategy for multi-target responses.
data AttrMergePolicy
  = MergeFromPrimary
  | MergePreferOrder
  | MergeConcatAll
  | MergeCustom ([Packet] -> [RawAvp])

instance Show AttrMergePolicy where
  show MergeFromPrimary = "MergeFromPrimary"
  show MergePreferOrder = "MergePreferOrder"
  show MergeConcatAll = "MergeConcatAll"
  show (MergeCustom _) = "MergeCustom <fn>"

-- | Streaming fan-out response policy (aligned with implementation_plan.md).
data ResponsePolicy
  = PrimaryOnly !TargetId
  | AllAck
  | Quorum !Int !AttrMergePolicy
  | FirstResponse
  | FirstAccept
  | AllAccept !AttrMergePolicy
  | CustomPolicy (FanOutState -> Maybe Packet)

instance Show ResponsePolicy where
  show (PrimaryOnly t) = "PrimaryOnly " <> show t
  show AllAck = "AllAck"
  show (Quorum k m) = "Quorum " <> show k <> " " <> show m
  show FirstResponse = "FirstResponse"
  show FirstAccept = "FirstAccept"
  show (AllAccept m) = "AllAccept " <> show m
  show (CustomPolicy _) = "CustomPolicy <fn>"

-- | Post-decision lifecycle for remaining in-flight upstream legs.
data PostDecisionMode
  = CancelRemaining
  | DrainInBackground !Int
  -- ^ Bounded concurrency limit for background shadow drainers.
  deriving stock (Eq, Show)

-- | Incremental streaming state fed to 'ResponsePolicy'.
data FanOutState = FanOutState
  { fosTargets :: ![TargetId]
  , fosResponses :: ![(TargetId, Packet)]
  , fosErrors :: ![(TargetId, Text)]
  , fosCompleted :: !Bool
  }
  deriving stock (Eq, Show)

-- | Full multiplexing dispatch plan.
data MuxPlan = MuxPlan
  { mpTargets :: ![TargetId]
  , mpResponsePolicy :: !ResponsePolicy
  , mpPostDecision :: !PostDecisionMode
  , mpRequestPacket :: !Packet
  , mpStripDecoration :: !Bool
  , mpUseStatePinning :: !Bool
  , mpAddProxyState :: !Bool
  }
  deriving stock (Show)

-- | Pure policy decision returned by @Policy = Packet -> RadiusM PacketDecision@.
data PacketDecision
  = DecisionAccept ![RawAvp]
  | DecisionReject ![RawAvp]
  | DecisionRespond !Packet
  | DecisionMux !MuxPlan
  | DecisionDrop !Text
  deriving stock (Show)

-- | RFC 5997 upstream health state machine.
data TargetHealth
  = TargetHealthy
  | TargetZombie !Int
  | TargetDead
  deriving stock (Eq, Ord, Show)

-- | Return 'True' for positive RADIUS response codes ('AccessAccept', 'AccountingResponse', 'DisconnectAck', 'CoAAck').
isPositiveResponse :: PacketCode -> Bool
isPositiveResponse AccessAccept = True
isPositiveResponse AccountingResponse = True
isPositiveResponse DisconnectAck = True
isPositiveResponse CoAAck = True
isPositiveResponse _ = False

-- | User record returned by a directory/auth backend (file, SQL, REST, LDAP).
data UserRecord = UserRecord
  { urUsername :: !Text
  , urPassword :: !(Maybe Text)
  -- ^ Optional cleartext secret (needed for CHAP or plain PAP).
  , urPasswordHash :: !(Maybe Text)
  -- ^ Optional hash spec (@plain:...@, @sha256:...@, @salted-sha256:<salt>:<hex>@).
  , urEnabled :: !Bool
  , urGroups :: ![Text]
  , urReplyAttrs :: !(Map Text Text)
  -- ^ Authorization reply attributes (resolved via 't:Network.ProtoDict.Types.Dictionary').
  }
  deriving stock (Eq)

instance Show UserRecord where
  show u =
    "UserRecord {urUsername = "
      <> show (urUsername u)
      <> ", urPassword = "
      <> maybe "Nothing" (const "Just <redacted>") (urPassword u)
      <> ", urPasswordHash = "
      <> maybe "Nothing" (const "Just <redacted>") (urPasswordHash u)
      <> ", urEnabled = "
      <> show (urEnabled u)
      <> ", urGroups = "
      <> show (urGroups u)
      <> ", urReplyAttrs = <"
      <> show (Map.size (urReplyAttrs u))
      <> " attrs>}"

instance FromJSON UserRecord where
  parseJSON = withObject "UserRecord" $ \o ->
    UserRecord
      <$> o .:? "username" .!= ""
      <*> o .:? "password"
      <*> o .:? "password_hash"
      <*> o .:? "enabled" .!= True
      <*> o .:? "groups" .!= []
      <*> o .:? "reply_attrs" .!= Map.empty

instance ToJSON UserRecord where
  toJSON u =
    object
      [ "username" .= urUsername u
      , "password_hash" .= urPasswordHash u
      , "enabled" .= urEnabled u
      , "groups" .= urGroups u
      , "reply_attrs" .= urReplyAttrs u
      ]

-- | Credential verification check delegated to an external verifier (e.g. LDAP bind or REST webhook).
data ExternalAuthCheck
  = CheckPapPassword !Text !ByteString
  | CheckChapChallenge !Text !Word8 !ByteString !ByteString
  -- ^ username, chapId, chapResponse (16 bytes), chapChallenge (16 bytes)
  | CheckCustom !Text ![(Text, Text)]
  deriving stock (Eq)

instance Show ExternalAuthCheck where
  show (CheckPapPassword u _) = "CheckPapPassword " <> show u <> " <redacted>"
  show (CheckChapChallenge u cid _ _) =
    "CheckChapChallenge " <> show u <> " " <> show cid <> " <redacted> <redacted>"
  show (CheckCustom u kvs) =
    "CheckCustom " <> show u <> " <" <> show (length kvs) <> " redacted>"

-- | Result of an external verification call.
data AuthOutcome
  = AuthAccepted !(Map Text Text)
  -- ^ Accepted with optional reply attributes to include in Access-Accept.
  | AuthRejected !(Maybe Text)
  -- ^ Rejected with optional Reply-Message reason.
  deriving stock (Eq, Show)

-- | How a local authentication route verifies credentials against a backend.
data AuthMode
  = AuthModeLookup
  -- ^ Fetch 't:UserRecord' via @LookupUser@ and verify PAP/CHAP purely in Haskell.
  | AuthModeExternalVerify
  -- ^ Delegate verification via @VerifyExternal@ (e.g., LDAP simple bind or REST /verify).
  deriving stock (Eq, Ord, Show)

instance FromJSON AuthMode where
  parseJSON = withText "AuthMode" $ \t ->
    case T.toLower t of
      "lookup" -> pure AuthModeLookup
      "external_verify" -> pure AuthModeExternalVerify
      "external" -> pure AuthModeExternalVerify
      other -> fail ("Unknown auth mode: " <> T.unpack other)

instance ToJSON AuthMode where
  toJSON AuthModeLookup = toJSON ("lookup" :: Text)
  toJSON AuthModeExternalVerify = toJSON ("external_verify" :: Text)

-- | Optional Admin \/ Control HTTP(S) API configuration (#141).
-- Redacts 'acBearerToken' in its 'Show' instance to prevent accidental log exposure.
data AdminConfig = AdminConfig
  { acListen :: !Text
  -- ^ Listen address in @host:port@ or @[ipv6]:port@ format (default @\"127.0.0.1:9091\"@).
  , acBearerToken :: !(Maybe Text)
  -- ^ Optional static bearer token required on @\/v1\/*@ endpoints (mutually exclusive with 'acBearerTokenFile').
  , acBearerTokenFile :: !(Maybe FilePath)
  -- ^ Optional path to a file containing the bearer token (trailing CR\/LF trimmed; mutually exclusive with 'acBearerToken').
  , acTls :: !(Maybe TlsConfig)
  -- ^ Optional TLS\/mTLS settings to serve the Admin API over HTTPS.
  , acMaxConnections :: !Int
  -- ^ Maximum concurrent Admin HTTP(S) connections (default @32@).
  , acReadTimeoutMs :: !Int
  -- ^ Per-request read timeout in milliseconds (default @5000@).
  , acWriteTimeoutMs :: !Int
  -- ^ Per-response write timeout in milliseconds (default @5000@).
  , acIpv6Only :: !(Maybe Bool)
  -- ^ Optional explicit @IPV6_V6ONLY@ socket option for IPv6 bind addresses.
  }
  deriving stock (Eq)

instance Show AdminConfig where
  show ac =
    "AdminConfig {acListen = "
      <> show (acListen ac)
      <> ", acBearerToken = "
      <> maybe "Nothing" (const "Just \"<redacted>\"") (acBearerToken ac)
      <> ", acBearerTokenFile = "
      <> show (acBearerTokenFile ac)
      <> ", acTls = "
      <> show (acTls ac)
      <> ", acMaxConnections = "
      <> show (acMaxConnections ac)
      <> ", acReadTimeoutMs = "
      <> show (acReadTimeoutMs ac)
      <> ", acWriteTimeoutMs = "
      <> show (acWriteTimeoutMs ac)
      <> ", acIpv6Only = "
      <> show (acIpv6Only ac)
      <> "}"

-- | Default 't:AdminConfig' binding loopback @127.0.0.1:9091@ with 32 max connections and 5 s timeouts.
defaultAdminConfig :: AdminConfig
defaultAdminConfig =
  AdminConfig
    { acListen = "127.0.0.1:9091"
    , acBearerToken = Nothing
    , acBearerTokenFile = Nothing
    , acTls = Nothing
    , acMaxConnections = 32
    , acReadTimeoutMs = 5000
    , acWriteTimeoutMs = 5000
    , acIpv6Only = Nothing
    }

instance FromJSON AdminConfig where
  parseJSON = withObject "AdminConfig" $ \o ->
    AdminConfig
      <$> o .:? "listen" .!= acListen defaultAdminConfig
      <*> o .:? "bearer_token"
      <*> o .:? "bearer_token_file"
      <*> o .:? "tls"
      <*> o .:? "max_connections" .!= acMaxConnections defaultAdminConfig
      <*> o .:? "read_timeout_ms" .!= acReadTimeoutMs defaultAdminConfig
      <*> o .:? "write_timeout_ms" .!= acWriteTimeoutMs defaultAdminConfig
      <*> o .:? "ipv6_only"

-- | Optional live RFC 5176 accounting session tracking configuration (#13 \/ #115).
data SessionConfig = SessionConfig
  { scEnabled :: !Bool
  -- ^ Enable live @Accounting-Request@ session ingestion into @SessionTable@ (default @False@).
  , scShards :: !Int
  -- ^ Number of STM shards (default @16@).
  , scTtlSeconds :: !Int
  -- ^ Idle session expiration TTL in seconds (default @86400@ = 24 hours).
  , scMaxEntriesPerShard :: !Int
  -- ^ Maximum active sessions per shard before oldest-entry eviction (default @4096@).
  }
  deriving stock (Eq, Show)

-- | Default 't:SessionConfig' (disabled by default; 16 shards, 24 h TTL, 4096 entries per shard).
defaultSessionConfig :: SessionConfig
defaultSessionConfig =
  SessionConfig
    { scEnabled = False
    , scShards = 16
    , scTtlSeconds = 86400
    , scMaxEntriesPerShard = 4096
    }

instance FromJSON SessionConfig where
  parseJSON = withObject "SessionConfig" $ \o ->
    SessionConfig
      <$> o .:? "enabled" .!= scEnabled defaultSessionConfig
      <*> o .:? "shards" .!= scShards defaultSessionConfig
      <*> o .:? "ttl_seconds" .!= scTtlSeconds defaultSessionConfig
      <*> o .:? "max_entries_per_shard" .!= scMaxEntriesPerShard defaultSessionConfig

