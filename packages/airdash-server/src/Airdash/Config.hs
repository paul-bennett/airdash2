{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Config
-- Description : YAML configuration schema, validation, policy compilation, and hot-reload store
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Parses and validates Airdash YAML configuration files, compiles declarative
-- routes into executable policies, manages an atomic 'TVar'-backed
-- 't:ConfigStore' for zero-downtime reloads, and matches client IPv4/IPv6 CIDR
-- specifications.
module Airdash.Config
  ( AirdashConfig (..)
  , ListenerConfig (..)
  , effectiveListenerMaxPacketLen
  , BackendConfig (..)
  , RouteConfig (..)
  , RouteMatchConfig (..)
  , AttrMutation (..)
  , ForwardActionConfig (..)
  , LoadBalanceStrategyConfig (..)
  , LoadBalanceActionConfig (..)
  , DynAuthProxyActionConfig (..)
  , RouteActionConfig (..)
  , ResponsePolicyConfig (..)
  , AttrMergeConfig (..)
  , PostDecisionConfig (..)
  , DedupConfig (..)
  , StatePinConfig (..)
  , defaultDedupConfig
  , defaultStatePinConfig
  , DetailWalConfig (..)
  , defaultDetailWalConfig
  , DiscoveryConfig (..)
  , defaultDiscoveryConfig
  , ClusterConfig (..)
  , defaultClusterConfig
  , loadConfigFile
  , parseConfigYaml
  , parseConfigYamlWithSecrets
  , resolveConfigSecrets
  , resolveSecretText
  , validateConfig
  , auditConfigWarnings
  , loadConfiguredDictionaries
  , buildConfiguredBackends
  , loadConfiguredBackends
  , compileConfigPolicy

    -- * Atomic TVar Hot-Reload Store & Client Matching
  , RuntimeConfig (..)
  , ConfigStore (..)
  , newConfigStore
  , readConfigStore
  , reloadConfigStore
  , reloadConfigFromFile
  , setCustomPolicy
  , matchClient
  , matchClientCert
  , matchClientCertChain
  , addressMatches
  ) where

import Control.Concurrent.STM
import Control.Exception (IOException, SomeAsyncException, catch, fromException, onException, throwIO, try)
import Control.Exception qualified as Exc (mask)
import Data.Aeson
import Data.Bits (shiftL, (.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, isJust)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word32, Word64)
import Data.X509 qualified as X509
import Data.Yaml qualified as Yaml
import Network.ProtoDict
import Network.Radius'.Types (IPv4 (..), PacketCode (..), SharedSecret (..), ipv6ToWord64Pair, parseIPv4, parseIPv6, word8ToCode)
import Network.Radius'.Wire (maxPacketLength, maxStreamPacketLength)
import System.Environment (lookupEnv)
import Airdash.Accounting.Detail (DetailWalConfig (..), defaultDetailWalConfig)
import Airdash.Admin (isLoopbackHost)
import Airdash.Auth.Backend
import Airdash.Auth.LDAP (LdapBackendConfig (..), newLdapAuthBackend)
import Airdash.Auth.Postgres (PostgresBackendConfig (..), newPostgresAuthBackend)
import Airdash.Cluster.State (ClusterConfig (..), defaultClusterConfig)
import Airdash.EAP.Types (EapConfig (..))
import Airdash.Pipeline
import Airdash.Policy (Policy, WeightedTarget (..), defaultHashAttrs)
import Airdash.Telemetry.Prometheus (parseListenHostPort)
import Airdash.Telemetry.Types (TelemetryConfig (..), defaultTelemetryConfig)
import Airdash.Transport.CertMatch (matchClientCertWith, validateCertMatchConfig)
import Airdash.Transport.Discovery (DiscoveryConfig (..), defaultDiscoveryConfig)
import Airdash.Types

-- | YAML declaration of a local authentication or attribute-lookup backend.
data BackendConfig
  = BackendFile !BackendId !FilePath
  | BackendRest !BackendId !RestBackendConfig
  | BackendLdap !BackendId !LdapBackendConfig
  | BackendPostgres !BackendId !PostgresBackendConfig
  deriving stock (Eq, Show)

backendConfigId :: BackendConfig -> BackendId
backendConfigId (BackendFile bid _) = bid
backendConfigId (BackendRest bid _) = bid
backendConfigId (BackendLdap bid _) = bid
backendConfigId (BackendPostgres bid _) = bid

instance FromJSON BackendConfig where
  parseJSON = withObject "BackendConfig" $ \o -> do
    bid <- o .: "id"
    kind <- o .: "type"
    case T.toLower kind of
      "file" -> BackendFile bid <$> o .: "path"
      "rest" ->
        BackendRest bid
          <$> ( RestBackendConfig
                  <$> o .: "base_url"
                  <*> o .:? "headers" .!= Map.empty
                  <*> o .:? "timeout_ms" .!= 2000
                  <*> o .:? "tls"
              )
      "ldap" -> BackendLdap bid <$> parseJSON (Object o)
      "ldaps" -> BackendLdap bid <$> parseJSON (Object o)
      "postgres" -> BackendPostgres bid <$> parseJSON (Object o)
      "postgresql" -> BackendPostgres bid <$> parseJSON (Object o)
      other -> fail ("Unknown backend type: " <> T.unpack other)

-- | Top-level Airdash server configuration parsed from YAML.
data AirdashConfig = AirdashConfig
  { cfgDictionaries :: ![FilePath]
  -- ^ Optional dictionary paths to load & merge on top of the bundled RADIUS dictionary.
  , cfgListeners :: ![ListenerConfig]
  , cfgClients :: ![ClientDef]
  , cfgUpstreams :: ![UpstreamDef]
  , cfgBackends :: ![BackendConfig]
  -- ^ Optional local auth/directory backends (file, REST).
  , cfgRoutes :: ![RouteConfig]
  , cfgDedup :: !DedupConfig
  , cfgStatePin :: !StatePinConfig
  , cfgSecurity :: !SecurityConfig
  , cfgTelemetry :: !TelemetryConfig
  , cfgAdmin :: !(Maybe AdminConfig)
  -- ^ Optional Admin \/ Control HTTP(S) API listener configuration (#141).
  , cfgSessions :: !SessionConfig
  -- ^ Optional live RFC 5176 accounting session tracking configuration (#13 \/ #115).
  , cfgDetailWal :: !DetailWalConfig
  -- ^ Optional durable disk-backed RFC 2866 accounting WAL configuration (#14).
  , cfgAttrFilters :: !(Map Text AttrFilterProfile)
  -- ^ Optional named RADIUS attribute filter profiles (#144) attachable per client, route, or upstream.
  , cfgDynamicDiscovery :: !DiscoveryConfig
  -- ^ Optional RFC 7585 dynamic peer discovery (DNS NAPTR\/SRV) configuration (#6).
  , cfgCluster :: !ClusterConfig
  -- ^ Optional distributed multi-node Redis\/Valkey shared-state configuration (#169).
  }
  deriving stock (Eq)

instance Show AirdashConfig where
  show cfg =
    "AirdashConfig {cfgDictionaries = "
      <> show (cfgDictionaries cfg)
      <> ", cfgListeners = "
      <> show (cfgListeners cfg)
      <> ", cfgClients = "
      <> show (cfgClients cfg)
      <> ", cfgUpstreams = "
      <> show (cfgUpstreams cfg)
      <> ", cfgBackends = "
      <> show (cfgBackends cfg)
      <> ", cfgRoutes = <"
      <> show (length (cfgRoutes cfg))
      <> " routes>, cfgDedup = "
      <> show (cfgDedup cfg)
      <> ", cfgStatePin = "
      <> show (cfgStatePin cfg)
      <> ", cfgSecurity = "
      <> show (cfgSecurity cfg)
      <> ", cfgTelemetry = "
      <> show (cfgTelemetry cfg)
      <> ", cfgAdmin = "
      <> show (cfgAdmin cfg)
      <> ", cfgSessions = "
      <> show (cfgSessions cfg)
      <> ", cfgDetailWal = "
      <> show (cfgDetailWal cfg)
      <> ", cfgAttrFilters = "
      <> show (cfgAttrFilters cfg)
      <> ", cfgDynamicDiscovery = "
      <> show (cfgDynamicDiscovery cfg)
      <> ", cfgCluster = "
      <> show (cfgCluster cfg)
      <> "}"

instance FromJSON AirdashConfig where
  parseJSON = withObject "AirdashConfig" $ \o -> do
    mDictSingle <- o .:? "dictionary"
    dictsList <- o .:? "dictionaries" .!= []
    let dicts = maybe dictsList (: dictsList) mDictSingle
    ups1 <- o .:? "upstreams"
    ups2 <- o .:? "targets" .!= []
    let ups = maybe ups2 id ups1
    AirdashConfig dicts
      <$> o .:? "listeners" .!= []
      <*> o .:? "clients" .!= []
      <*> pure ups
      <*> o .:? "backends" .!= []
      <*> o .:? "routes" .!= []
      <*> o .:? "dedup" .!= defaultDedupConfig
      <*> o .:? "state_pinning" .!= defaultStatePinConfig
      <*> o .:? "security" .!= defaultSecurityConfig
      <*> o .:? "telemetry" .!= defaultTelemetryConfig
      <*> o .:? "admin"
      <*> o .:? "sessions" .!= defaultSessionConfig
      <*> o .:? "detail_wal" .!= defaultDetailWalConfig
      <*> o .:? "attr_filters" .!= Map.empty
      <*> o .:? "dynamic_discovery" .!= defaultDiscoveryConfig
      <*> o .:? "cluster" .!= defaultClusterConfig

-- | Inbound RADIUS listener binding (UDP, TCP, or RadSec) and protocol role.
--
-- Bind host semantics:
--
--   * @\"0.0.0.0\"@ (default): IPv4 wildcard only.
--   * @\"::\"@ with @lcIpv6Only = Nothing@: IPv6 wildcard using the host OS's
--     @net.ipv6.bindv6only@ default (dual-stack on Linux, IPv6-only on BSD).
--   * @\"::\"@ with @lcIpv6Only = Just True@: explicit @IPV6_V6ONLY = 1@
--     (IPv6-only), allowing separate @0.0.0.0@ and @::@ listeners on the same port.
--   * @\"::\"@ with @lcIpv6Only = Just False@: explicit @IPV6_V6ONLY = 0@ (dual-stack).
data ListenerConfig = ListenerConfig
  { lcName :: !Text
  , lcHost :: !String
  , lcPort :: !Int
  , lcTransport :: !TransportKind
  , lcRole :: !ListenerRole
  , lcTls :: !(Maybe TlsConfig)
  , lcIpv6Only :: !(Maybe Bool)
  -- ^ Optional explicit @IPV6_V6ONLY@ socket option for @AF_INET6@ binds (@Nothing@ = OS default).
  , lcMaxPacketLength :: !(Maybe Int)
  -- ^ Optional RFC 7930 maximum packet length override in octets for TCP/RadSec listeners (@4096..65535@; @Nothing@ inherits @security.max_stream_packet_length@). UDP is always locked at @4096@.
  }
  deriving stock (Eq, Show)

instance FromJSON ListenerConfig where
  parseJSON = withObject "ListenerConfig" $ \o ->
    ListenerConfig
      <$> o .: "name"
      <*> o .:? "host" .!= "0.0.0.0"
      <*> o .: "port"
      <*> o .:? "transport" .!= TransportUDP
      <*> o .:? "role" .!= RoleAuth
      <*> o .:? "tls"
      <*> o .:? "ipv6_only"
      <*> o .:? "max_packet_length"

-- | Resolve the effective RFC 2865 / RFC 7930 maximum packet length in octets
-- for a listener: strictly @4096@ for UDP, and @lcMaxPacketLength@ (falling
-- back to @secMaxStreamPacketLength@, clamped to @[4096..65535]@) for TCP and RadSec.
effectiveListenerMaxPacketLen :: SecurityConfig -> ListenerConfig -> Int
effectiveListenerMaxPacketLen sec lc =
  case lcTransport lc of
    TransportUDP -> maxPacketLength
    _ -> min maxStreamPacketLength (max maxPacketLength (fromMaybe (secMaxStreamPacketLength sec) (lcMaxPacketLength lc)))

-- | Declarative YAML match criteria compiled into a 'Predicate'.
data RouteMatchConfig = RouteMatchConfig
  { rmPacketCodes :: !(Maybe [Text])
  , rmClientIds :: !(Maybe [ClientId])
  , rmRealmExact :: !(Maybe Text)
  , rmRealmSuffix :: !(Maybe Text)
  , rmAttrPresent :: ![Text]
  , rmAttrEquals :: !(Map Text Text)
  }
  deriving stock (Eq, Show)

instance FromJSON RouteMatchConfig where
  parseJSON = withObject "RouteMatchConfig" $ \o ->
    RouteMatchConfig
      <$> o .:? "packet_codes"
      <*> o .:? "client_ids"
      <*> o .:? "realm_exact"
      <*> o .:? "realm_suffix"
      <*> o .:? "attr_present" .!= []
      <*> o .:? "attr_equals" .!= Map.empty

-- | Declarative YAML attribute mutation (@set@, @add@, @delete@, or @strip_decoration@).
data AttrMutation = AttrMutation
  { amOp :: !Text
  , amAttr :: !Text
  , amValue :: !(Maybe Text)
  }
  deriving stock (Eq, Show)

instance FromJSON AttrMutation where
  parseJSON = withObject "AttrMutation" $ \o -> do
    op <- o .: "op"
    case T.toLower op of
      "strip_decoration" ->
        AttrMutation op <$> o .:? "attr" .!= "" <*> pure Nothing
      "delete" ->
        AttrMutation op <$> o .: "attr" <*> pure Nothing
      "set" ->
        AttrMutation op <$> o .: "attr" <*> (Just <$> o .: "value")
      "add" ->
        AttrMutation op <$> o .: "attr" <*> (Just <$> o .: "value")
      other ->
        fail ("Unknown attr mutation op (expected set, add, delete, or strip_decoration): " <> T.unpack other)

-- | YAML representation of a fan-out 'ResponsePolicy'.
data ResponsePolicyConfig
  = RpcPrimaryOnly !(Maybe TargetId)
  | RpcAllAck
  | RpcQuorum !Int
  | RpcFirstResponse
  | RpcFirstAccept
  | RpcAllAccept
  deriving stock (Eq, Show)

instance FromJSON ResponsePolicyConfig where
  parseJSON v =
    case v of
      String s ->
        case T.toLower s of
          "primary_only" -> pure (RpcPrimaryOnly Nothing)
          "all_ack" -> pure RpcAllAck
          "first_response" -> pure RpcFirstResponse
          "first_accept" -> pure RpcFirstAccept
          "all_accept" -> pure RpcAllAccept
          other -> fail ("Unknown response_policy: " <> T.unpack other)
      Object o -> do
        kind <- o .: "type"
        case T.toLower kind of
          "quorum" -> RpcQuorum <$> o .: "quorum"
          "primary_only" -> RpcPrimaryOnly <$> o .:? "primary"
          "all_ack" -> pure RpcAllAck
          "first_response" -> pure RpcFirstResponse
          "first_accept" -> pure RpcFirstAccept
          "all_accept" -> pure RpcAllAccept
          other -> fail ("Unknown response_policy type: " <> T.unpack other)
      _ -> fail "Invalid response_policy"

-- | YAML representation of a reply 'AttrMergePolicy'.
data AttrMergeConfig
  = AmcFromPrimary
  | AmcPreferOrder
  | AmcConcatAll
  deriving stock (Eq, Show)

instance FromJSON AttrMergeConfig where
  parseJSON = withText "AttrMergeConfig" $ \t ->
    case T.toLower t of
      "primary" -> pure AmcFromPrimary
      "from_primary" -> pure AmcFromPrimary
      "prefer_order" -> pure AmcPreferOrder
      "union" -> pure AmcPreferOrder
      "concat_all" -> pure AmcConcatAll
      "append" -> pure AmcConcatAll
      other -> fail ("Unknown attr_merge: " <> T.unpack other)

-- | YAML representation of a 'PostDecisionMode' for remaining upstream legs.
data PostDecisionConfig
  = PdcCancelRemaining
  | PdcDrainInBackground !Int
  deriving stock (Eq, Show)

instance FromJSON PostDecisionConfig where
  parseJSON v =
    case v of
      String s ->
        case T.toLower s of
          "cancel_remaining" -> pure PdcCancelRemaining
          "drain_in_background" -> pure (PdcDrainInBackground 64)
          other -> fail ("Unknown post_decision: " <> T.unpack other)
      Object o -> do
        mode <- o .: "mode"
        case T.toLower mode of
          "cancel_remaining" -> pure PdcCancelRemaining
          "drain_in_background" -> PdcDrainInBackground <$> o .:? "max_concurrent" .!= 64
          other -> fail ("Unknown post_decision mode: " <> T.unpack other)
      _ -> fail "Invalid post_decision"

-- | Configuration for forwarding or multiplexing a matched request to one or more upstream targets.
data ForwardActionConfig = ForwardActionConfig
  { facTargets :: ![TargetId]
  , facResponsePolicy :: !ResponsePolicyConfig
  , facAttrMerge :: !AttrMergeConfig
  , facPostDecision :: !PostDecisionConfig
  , facStripDecoration :: !Bool
  , facUseStatePinning :: !Bool
  , facAddProxyState :: !Bool
  }
  deriving stock (Eq, Show)

-- | YAML load-balancing strategy selector (@consistent_hash@ or @weighted@).
data LoadBalanceStrategyConfig
  = LbsConsistentHash
  | LbsWeighted
  deriving stock (Eq, Show)

instance FromJSON LoadBalanceStrategyConfig where
  parseJSON = withText "LoadBalanceStrategyConfig" $ \t ->
    case T.toLower t of
      "consistent_hash" -> pure LbsConsistentHash
      "consistent-hash" -> pure LbsConsistentHash
      "weighted" -> pure LbsWeighted
      other -> fail ("Unknown load_balance strategy: " <> T.unpack other)

-- | YAML configuration for a @type: load_balance@ route action.
data LoadBalanceActionConfig = LoadBalanceActionConfig
  { lbacStrategy :: !LoadBalanceStrategyConfig
  , lbacTargets :: ![TargetId]
  , lbacWeights :: !(Map Text Int)
  , lbacHashAttrs :: ![Text]
  , lbacHealthAware :: !Bool
  , lbacFailover :: !Bool
  , lbacStripDecoration :: !Bool
  , lbacUseStatePinning :: !Bool
  , lbacAddProxyState :: !Bool
  }
  deriving stock (Eq, Show)

-- | YAML parameters for an RFC 8559 @type: dyn_auth_proxy@ CoA\/Disconnect proxy route action.
data DynAuthProxyActionConfig = DynAuthProxyActionConfig
  { dapacNasTargets :: !(Map Text TargetId)
  -- ^ Map from RFC 8559 §3 NAS routing key (@Operator-NAS-Identifier@, @Operator-Name@,
  -- @NAS-Identifier@, @NAS-IP-Address@, or @NAS-IPv6-Address@) to upstream 't:TargetId'.
  , dapacDefaultTarget :: !(Maybe TargetId)
  -- ^ Optional fallback upstream 't:TargetId' when no NAS routing key matches.
  , dapacHealthAware :: !Bool
  -- ^ When @True@ (default), return RFC 8559 @Error-Cause = 506@ if the target is dead or drained.
  , dapacAddProxyState :: !Bool
  -- ^ When @True@ (default), append a @Proxy-State@ hop tag per RFC 8559.
  }
  deriving stock (Eq, Show)

-- | YAML representation of a terminal route action.
data RouteActionConfig
  = ActionAccept ![AttrMutation]
  | ActionReject ![AttrMutation]
  | ActionDrop !Text
  | ActionAuthenticate !BackendId !AuthMode ![AttrMutation]
  | ActionForward !ForwardActionConfig
  | ActionLoadBalance !LoadBalanceActionConfig
  | ActionReverseCoa !(Maybe ClientId) !Int
  | ActionDynAuthProxy !DynAuthProxyActionConfig
  | ActionAcctSpool !TargetId !AcctSpoolMode !Bool
  | ActionDynamicDiscovery ![Text] !Bool
  | ActionEap !EapConfig
  deriving stock (Eq, Show)

instance FromJSON RouteActionConfig where
  parseJSON = withObject "RouteActionConfig" $ \o -> do
    kind <- o .: "type"
    case T.toLower kind of
      "accept" -> ActionAccept <$> o .:? "reply_attrs" .!= []
      "reject" -> ActionReject <$> o .:? "reply_attrs" .!= []
      "drop" -> ActionDrop <$> o .:? "reason" .!= "dropped by policy"
      "authenticate" ->
        ActionAuthenticate
          <$> o .: "backend"
          <*> o .:? "mode" .!= AuthModeLookup
          <*> o .:? "reply_attrs" .!= []
      "forward" ->
        ActionForward
          <$> ( ForwardActionConfig
                  <$> o .: "targets"
                  <*> o .:? "response_policy" .!= RpcPrimaryOnly Nothing
                  <*> o .:? "attr_merge" .!= AmcFromPrimary
                  <*> o .:? "post_decision" .!= PdcCancelRemaining
                  <*> o .:? "strip_decoration" .!= False
                  <*> o .:? "state_pinning" .!= True
                  <*> o .:? "proxy_state" .!= True
              )
      "mux" ->
        ActionForward
          <$> ( ForwardActionConfig
                  <$> o .: "targets"
                  <*> o .:? "response_policy" .!= RpcPrimaryOnly Nothing
                  <*> o .:? "attr_merge" .!= AmcFromPrimary
                  <*> o .:? "post_decision" .!= PdcCancelRemaining
                  <*> o .:? "strip_decoration" .!= False
                  <*> o .:? "state_pinning" .!= True
                  <*> o .:? "proxy_state" .!= True
              )
      "load_balance" ->
        ActionLoadBalance
          <$> ( LoadBalanceActionConfig
                  <$> o .:? "strategy" .!= LbsConsistentHash
                  <*> o .:? "targets" .!= []
                  <*> o .:? "weights" .!= Map.empty
                  <*> o .:? "hash_attrs" .!= defaultHashAttrs
                  <*> o .:? "health_aware" .!= True
                  <*> o .:? "failover" .!= False
                  <*> o .:? "strip_decoration" .!= False
                  <*> o .:? "state_pinning" .!= True
                  <*> o .:? "proxy_state" .!= True
              )
      "reverse_coa" ->
        ActionReverseCoa
          <$> o .:? "client_id"
          <*> o .:? "timeout_ms" .!= 3000
      "dyn_auth_proxy" ->
        ActionDynAuthProxy
          <$> ( DynAuthProxyActionConfig
                  <$> o .:? "nas_targets" .!= Map.empty
                  <*> o .:? "default_target"
                  <*> o .:? "health_aware" .!= True
                  <*> o .:? "proxy_state" .!= True
              )
      "acct_spool" -> do
        tid <- o .: "target"
        modeTxt <- o .:? "mode" .!= ("fallback" :: Text)
        mode <-
          case T.toLower modeTxt of
            "spool" -> pure SpoolImmediate
            "fallback" -> pure SpoolFallback
            bad -> fail ("Unknown acct_spool mode: " <> T.unpack bad <> " (expected spool or fallback)")
        addPs <- o .:? "proxy_state" .!= True
        pure (ActionAcctSpool tid mode addPs)
      "dynamic_discovery" ->
        ActionDynamicDiscovery
          <$> o .:? "services" .!= []
          <*> o .:? "strip_decoration" .!= False
      "eap" -> ActionEap <$> parseJSON (Object o)
      other -> fail ("Unknown route action type: " <> T.unpack other)

-- | Named YAML route entry pairing match criteria, pre-action transforms, and a route action.
data RouteConfig = RouteConfig
  { rcName :: !Text
  , rcMatch :: !RouteMatchConfig
  , rcTransforms :: ![AttrMutation]
  , rcAction :: !RouteActionConfig
  , rcAttrFilter :: !(Maybe Text)
  -- ^ Optional named 't:AttrFilterProfile' applied to requests matched by and replies returned from this route.
  }
  deriving stock (Eq, Show)

instance FromJSON RouteConfig where
  parseJSON = withObject "RouteConfig" $ \o ->
    RouteConfig
      <$> o .: "name"
      <*> o .:? "match" .!= RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty
      <*> o .:? "transforms" .!= []
      <*> o .: "action"
      <*> o .:? "attr_filter"

-- | Configuration for the sharded RFC 5080 request deduplication cache.
data DedupConfig = DedupConfig
  { dcShards :: !Int
  , dcTtlSeconds :: !Int
  , dcMaxEntriesPerShard :: !Int
  }
  deriving stock (Eq, Show)

-- | Default deduplication cache settings (16 shards, 30s TTL, 4096 entries per shard).
defaultDedupConfig :: DedupConfig
defaultDedupConfig = DedupConfig 16 30 4096

instance FromJSON DedupConfig where
  parseJSON = withObject "DedupConfig" $ \o ->
    DedupConfig
      <$> o .:? "shards" .!= 16
      <*> o .:? "ttl_seconds" .!= 30
      <*> o .:? "max_entries_per_shard" .!= 4096

-- | Configuration for the sharded @Access-Challenge@ @State@ pinning cache.
data StatePinConfig = StatePinConfig
  { spShards :: !Int
  , spTtlSeconds :: !Int
  , spMaxEntriesPerShard :: !Int
  }
  deriving stock (Eq, Show)

-- | Default @State@ pinning cache settings (16 shards, 60s TTL, 4096 entries per shard).
defaultStatePinConfig :: StatePinConfig
defaultStatePinConfig = StatePinConfig 16 60 4096

instance FromJSON StatePinConfig where
  parseJSON = withObject "StatePinConfig" $ \o ->
    StatePinConfig
      <$> o .:? "shards" .!= 16
      <*> o .:? "ttl_seconds" .!= 60
      <*> o .:? "max_entries_per_shard" .!= 4096

-- | Parse and validate an 't:AirdashConfig' from raw YAML bytes without
-- resolving external @file:@ / @env:@ / @${VAR}@ secret references.
parseConfigYaml :: ByteString -> Either Text AirdashConfig
parseConfigYaml bs =
  case Yaml.decodeEither' bs of
    Left err -> Left (T.pack (Yaml.prettyPrintParseException err))
    Right cfg -> do
      validateConfig cfg
      Right cfg

-- | Parse YAML bytes, resolve any @file:@, @env:@, or @${ENV_VAR}@ secret
-- references (client secrets, upstream secrets, REST/OTLP auth headers, and
-- telemetry PII hash keys), and then run 'validateConfig' against the resolved
-- secrets.
parseConfigYamlWithSecrets :: ByteString -> IO (Either Text AirdashConfig)
parseConfigYamlWithSecrets bs =
  case Yaml.decodeEither' bs of
    Left err -> pure (Left (T.pack (Yaml.prettyPrintParseException err)))
    Right cfg0 -> do
      eResolved <- resolveConfigSecrets cfg0
      pure $ case eResolved of
        Left err -> Left err
        Right cfg -> validateConfig cfg >> Right cfg

-- | Resolve a secret string supporting:
--
--   * @file:<path>@ — reads the file and trims trailing CR/LF characters.
--   * @env:<VAR>@ — loads the value of environment variable @VAR@ (fails closed if unset).
--   * Inline @${VAR}@ interpolations (e.g. @"Bearer ${OTLP_TOKEN}"@; fails closed if unset or unclosed).
resolveSecretText :: Text -> IO (Either Text Text)
resolveSecretText raw =
  case T.stripPrefix "file:" raw of
    Just pathTxt ->
      let path = T.unpack (T.strip pathTxt)
       in if null path
            then pure (Left "Empty path in file: secret reference")
            else do
              eBytes <- try @IOException (BS.readFile path)
              case eBytes of
                Left ex -> pure (Left ("Failed to read secret file " <> T.pack path <> ": " <> T.pack (show ex)))
                Right bs ->
                  case TE.decodeUtf8' bs of
                    Left _ -> pure (Left ("Secret file " <> T.pack path <> " is not valid UTF-8"))
                    Right txt -> pure (Right (T.dropWhileEnd (\c -> c == '\r' || c == '\n') txt))
    Nothing ->
      case T.stripPrefix "env:" raw of
        Just varTxt ->
          let var = T.unpack (T.strip varTxt)
           in if null var
                then pure (Left "Empty variable name in env: secret reference")
                else do
                  mVal <- lookupEnv var
                  pure $ case mVal of
                    Nothing -> Left ("Environment variable not set for secret reference: " <> T.pack var)
                    Just val -> Right (T.pack val)
        Nothing -> expandEnvBraces raw
  where
    expandEnvBraces :: Text -> IO (Either Text Text)
    expandEnvBraces txt =
      case T.breakOn "${" txt of
        (prefix, rest)
          | T.null rest -> pure (Right prefix)
          | otherwise ->
              let afterOpen = T.drop 2 rest
               in case T.breakOn "}" afterOpen of
                    (varTxt, closing)
                      | T.null closing -> pure (Left ("Unclosed ${...} secret reference in: " <> txt))
                      | T.null (T.strip varTxt) -> pure (Left "Empty ${} environment variable reference")
                      | otherwise -> do
                          mVal <- lookupEnv (T.unpack (T.strip varTxt))
                          case mVal of
                            Nothing -> pure (Left ("Environment variable not set for secret reference: " <> varTxt))
                            Just val -> do
                              eTail <- expandEnvBraces (T.drop 1 closing)
                              pure (fmap (\tl -> prefix <> T.pack val <> tl) eTail)

-- | Resolve all external secret references (@file:@, @env:@, @${VAR}@) across
-- client shared secrets, upstream shared secrets, REST backend headers, OTLP
-- headers, and telemetry PII hash keys.
resolveConfigSecrets :: AirdashConfig -> IO (Either Text AirdashConfig)
resolveConfigSecrets cfg = do
  eClients <- mapM resolveClient (cfgClients cfg)
  case sequence eClients of
    Left err -> pure (Left err)
    Right clients -> do
      eUps <- mapM resolveUpstream (cfgUpstreams cfg)
      case sequence eUps of
        Left err -> pure (Left err)
        Right ups -> do
          eBackends <- mapM resolveBackend (cfgBackends cfg)
          case sequence eBackends of
            Left err -> pure (Left err)
            Right backends -> do
              eTel <- resolveTelemetry (cfgTelemetry cfg)
              case eTel of
                Left err -> pure (Left err)
                Right tel -> do
                  eAdm <- resolveAdmin (cfgAdmin cfg)
                  pure $ case eAdm of
                    Left err -> Left err
                    Right adm ->
                      Right
                        cfg
                          { cfgClients = clients
                          , cfgUpstreams = ups
                          , cfgBackends = backends
                          , cfgTelemetry = tel
                          , cfgAdmin = adm
                          }
  where
    resolveSharedSecret :: SharedSecret -> IO (Either Text SharedSecret)
    resolveSharedSecret (SharedSecret bs) =
      case TE.decodeUtf8' bs of
        Left _ -> pure (Right (SharedSecret bs))
        Right txt -> fmap (SharedSecret . TE.encodeUtf8) <$> resolveSecretText txt

    resolveClient c = do
      eSec <- resolveSharedSecret (cdSecret c)
      case eSec of
        Left err -> pure (Left err)
        Right s ->
          case cdCoaSecret c of
            Nothing -> pure (Right (c {cdSecret = s}))
            Just cs -> fmap (\cs' -> c {cdSecret = s, cdCoaSecret = Just cs'}) <$> resolveSharedSecret cs

    resolveUpstream u =
      case udSecret u of
        Nothing -> pure (Right u)
        Just sec -> fmap (\s -> u {udSecret = Just s}) <$> resolveSharedSecret sec

    resolveHeaderMap :: Map Text Text -> IO (Either Text (Map Text Text))
    resolveHeaderMap m = do
      hdrPairs <-
        mapM
          (\(k, v) -> fmap (k,) <$> resolveSecretText v)
          (Map.toList m)
      pure (fmap Map.fromList (sequence hdrPairs))

    resolveBackend (BackendRest bid rcfg) = do
      eHdrs <- resolveHeaderMap (rbcHeaders rcfg)
      pure (fmap (\hs -> BackendRest bid (rcfg {rbcHeaders = hs})) eHdrs)
    resolveBackend (BackendLdap bid lcfg) =
      case lbcBindPassword lcfg of
        Nothing -> pure (Right (BackendLdap bid lcfg))
        Just pw -> fmap (\p -> BackendLdap bid (lcfg {lbcBindPassword = Just p})) <$> resolveSecretText pw
    resolveBackend (BackendPostgres bid pcfg) =
      case pbcPassword pcfg of
        Nothing -> pure (Right (BackendPostgres bid pcfg))
        Just pw -> fmap (\p -> BackendPostgres bid (pcfg {pbcPassword = Just p})) <$> resolveSecretText pw
    resolveBackend other = pure (Right other)

    resolveTelemetry tel = do
      eHdrs <- resolveHeaderMap (telOtlpHeaders tel)
      case eHdrs of
        Left err -> pure (Left err)
        Right hdrs ->
          case telPiiHashKey tel of
            Nothing -> pure (Right (tel {telOtlpHeaders = hdrs}))
            Just keyTxt -> do
              eKey <- resolveSecretText keyTxt
              pure (fmap (\k -> tel {telOtlpHeaders = hdrs, telPiiHashKey = Just k}) eKey)

    resolveAdmin Nothing = pure (Right Nothing)
    resolveAdmin (Just ac) =
      case acBearerToken ac of
        Nothing -> pure (Right (Just ac))
        Just tokTxt -> do
          eTok <- resolveSecretText tokTxt
          pure (fmap (\t -> Just (ac {acBearerToken = Just t})) eTok)

-- | Read, parse, resolve file/env secrets, and validate an 't:AirdashConfig' YAML file from disk.
-- Catches filesystem I/O errors (e.g. transiently missing files during atomic edits)
-- and returns @Left err@ instead of throwing an uncaught 'IOException'.
loadConfigFile :: FilePath -> IO (Either Text AirdashConfig)
loadConfigFile path = do
  eBs <- try @IOException (BS.readFile path)
  case eBs of
    Left ex -> pure (Left ("Failed to read config file " <> T.pack path <> ": " <> T.pack (show ex)))
    Right bs -> parseConfigYamlWithSecrets bs

-- | Validate referential integrity, duplicate IDs, port/CIDR/quorum/timeout bounds,
-- explicit non-RadSec upstream secrets, packet codes, attribute mutations, and strict
-- security policy constraints (@disable_udp@, @min_udp_secret_bytes@) of an 't:AirdashConfig'.
validateConfig :: AirdashConfig -> Either Text ()
validateConfig cfg = do
  let knownTargets = map udId (cfgUpstreams cfg)
      knownBackends = map backendConfigId (cfgBackends cfg)
      sec = cfgSecurity cfg
      hasPlaintextListener = any (\l -> lcTransport l == TransportUDP || lcTransport l == TransportTCP) (cfgListeners cfg)
      hasRadSecListener = any (\l -> lcTransport l == TransportRadSec) (cfgListeners cfg)
  checkUnique "listener name" (map lcName (cfgListeners cfg))
  checkUnique "client id" (map (unClientId . cdId) (cfgClients cfg))
  checkUnique "upstream id" (map (unTargetId . udId) (cfgUpstreams cfg))
  checkUnique "backend id" (map (unBackendId . backendConfigId) (cfgBackends cfg))
  mapM_ validateListener (cfgListeners cfg)
  mapM_ validateClient (cfgClients cfg)
  mapM_ validateUpstream (cfgUpstreams cfg)
  mapM_ validateBackend (cfgBackends cfg)
  mapM_ (validateRoute knownTargets knownBackends) (cfgRoutes cfg)
  validateTelemetryTls (cfgTelemetry cfg)
  validateSecurityConfig sec
  whenStrictUdpDisabled sec
  whenFipsModeEnforced sec
  whenShortPlaintextSecrets sec hasPlaintextListener hasRadSecListener
  whenRadSecMissingCa
  validateDedup (cfgDedup cfg)
  validateStatePin (cfgStatePin cfg)
  validateAdmin (cfgAdmin cfg)
  validateSessions (cfgSessions cfg)
  validateDetailWal (cfgDetailWal cfg)
  validateAttrFilters
  validateDiscovery (cfgDynamicDiscovery cfg)
  where
    validateAttrFilters = do
      mapM_ (uncurry validateAttrFilterProfile) (Map.toList (cfgAttrFilters cfg))
      let checkRef owner mName =
            case mName of
              Nothing -> Right ()
              Just pname
                | Map.member pname (cfgAttrFilters cfg) -> Right ()
                | otherwise -> Left (owner <> " references unknown attr_filter: '" <> pname <> "'")
      mapM_ (\c -> checkRef ("Client '" <> unClientId (cdId c) <> "'") (cdAttrFilter c)) (cfgClients cfg)
      mapM_ (\u -> checkRef ("Upstream '" <> unTargetId (udId u) <> "'") (udAttrFilter u)) (cfgUpstreams cfg)
      mapM_ (\r -> checkRef ("Route '" <> rcName r <> "'") (rcAttrFilter r)) (cfgRoutes cfg)
    validateDiscovery d
      | not (ddcEnabled d) = Right ()
      | ddcDnsTimeoutMs d <= 0 = Left "dynamic_discovery.dns_timeout_ms must be > 0"
      | ddcMinTtlSeconds d < 1 = Left "dynamic_discovery.min_ttl_seconds must be >= 1"
      | ddcMaxTtlSeconds d < ddcMinTtlSeconds d = Left "dynamic_discovery.max_ttl_seconds must be >= min_ttl_seconds"
      | ddcNegativeTtlSeconds d < 0 = Left "dynamic_discovery.negative_ttl_seconds must be >= 0"
      | ddcMaxCachedRealms d < 1 = Left "dynamic_discovery.max_cached_realms must be >= 1"
      | ddcMaxDynamicPeers d < 1 = Left "dynamic_discovery.max_dynamic_peers must be >= 1"
      | ddcPeerIdleTimeoutSec d < 1 = Left "dynamic_discovery.peer_idle_timeout_seconds must be >= 1"
      | ddcRequestTimeoutMs d <= 0 = Left "dynamic_discovery.request_timeout_ms must be > 0"
      | otherwise =
          case ddcTls d of
            Nothing ->
              Left "dynamic_discovery.enabled requires dynamic_discovery.tls with ca_file (RFC 7585 PKI trust anchor)"
            Just t
              | tlsInsecureSkipVerify t ->
                  Left "dynamic_discovery.tls.insecure_skip_verify must be false (RFC 7585 requires certificate & SAN validation)"
              | maybe True null (tlsCaFile t) ->
                  Left "dynamic_discovery.tls.ca_file is required when dynamic_discovery.enabled is true"
              | otherwise -> validateTlsConfig "dynamic_discovery" t
    checkUnique :: Text -> [Text] -> Either Text ()
    checkUnique kind = go Set.empty
      where
        go _ [] = Right ()
        go seen (x : xs)
          | Set.member x seen = Left ("Duplicate " <> kind <> ": '" <> x <> "'")
          | otherwise = go (Set.insert x seen) xs

    validateTlsConfig :: Text -> TlsConfig -> Either Text ()
    validateTlsConfig owner t
      | tlsOcspEnabled t && tlsOcspTimeoutMs t <= 0 =
          Left (owner <> ": tls.ocsp_timeout_ms must be > 0 when ocsp_enabled is true")
      | Just url <- tlsOcspResponderUrl t
      , let u = T.toLower (T.strip url)
      , not (T.null u) && not ("http://" `T.isPrefixOf` u || "https://" `T.isPrefixOf` u) =
          Left (owner <> ": tls.ocsp_responder_url must start with http:// or https://")
      | tlsRequireAlpn t && null (filter (not . T.null . T.strip) (tlsAlpnProtocols t)) =
          Left (owner <> ": tls.require_alpn: true requires at least one non-empty entry in tls.alpn_protocols")
      | otherwise = Right ()

    validateListener l
      | lcPort l < 0 || lcPort l > 65535 =
          Left ("Listener '" <> lcName l <> "' has out-of-range port: " <> T.pack (show (lcPort l)))
      | secStrictRadSecPorts (cfgSecurity cfg) && lcTransport l == TransportRadSec && lcPort l `elem` legacyPlaintextRadiusPorts =
          Left
            ( "RadSec listener '"
                <> lcName l
                <> "' cannot bind to legacy plaintext RADIUS port "
                <> T.pack (show (lcPort l))
                <> " when security.strict_radsec_ports is enabled; use port 2083 (draft-ietf-radext-radiusdtls-bis)"
            )
      | Just n <- lcMaxPacketLength l, lcTransport l == TransportUDP && n /= maxPacketLength =
          Left ("UDP listener '" <> lcName l <> "' max_packet_length must be 4096 (RFC 2865); RFC 7930 >4096B packets require TCP or RadSec")
      | Just n <- lcMaxPacketLength l, n < maxPacketLength || n > maxStreamPacketLength =
          Left ("Listener '" <> lcName l <> "' max_packet_length must be between 4096 and 65535")
      | Just t <- lcTls l = do
          validateTlsConfig ("Listener '" <> lcName l <> "'") t
          if lcTransport l == TransportRadSec && isJust (tlsCrlFile t) && maybe True (T.null . T.strip . T.pack) (tlsCaFile t)
            then Left ("RadSec listener '" <> lcName l <> "' has tls.crl_file configured without tls.ca_file")
            else Right ()
      | otherwise = Right ()

    validateClient c
      | not (isValidAddressSpec (cdAddress c)) =
          Left ("Client '" <> unClientId (cdId c) <> "' has invalid address/CIDR: '" <> cdAddress c <> "'")
      | Just p <- cdCoaPort c, p < 1 || p > 65535 =
          Left ("Client '" <> unClientId (cdId c) <> "' has out-of-range coa_port: " <> T.pack (show p))
      | Just cm <- cdCertMatch c =
          either (\e -> Left ("Client '" <> unClientId (cdId c) <> "': " <> e)) Right (validateCertMatchConfig cm)
      | otherwise = Right ()

    validateUpstream u
      | udPort u < 1 || udPort u > 65535 =
          Left ("Upstream '" <> unTargetId (udId u) <> "' has out-of-range port: " <> T.pack (show (udPort u)))
      | udTransport u /= TransportRadSec && maybe True (BS.null . unSharedSecret) (udSecret u) =
          Left
            ( "Upstream '"
                <> unTargetId (udId u)
                <> "' requires an explicit non-empty shared secret for "
                <> T.pack (show (udTransport u))
            )
      | udTimeoutMs u <= 0 =
          Left ("Upstream '" <> unTargetId (udId u) <> "' timeout_ms must be > 0")
      | udRetries u < 0 =
          Left ("Upstream '" <> unTargetId (udId u) <> "' retries must be >= 0")
      | udMinPoolSize u < 0 =
          Left ("Upstream '" <> unTargetId (udId u) <> "' min_pool_size must be >= 0")
      | udMaxPoolSize u < 1 =
          Left ("Upstream '" <> unTargetId (udId u) <> "' max_pool_size must be >= 1")
      | udMinPoolSize u > udMaxPoolSize u =
          Left ("Upstream '" <> unTargetId (udId u) <> "' min_pool_size exceeds max_pool_size")
      | Just n <- udMaxPacketLength u, udTransport u == TransportUDP && n /= maxPacketLength =
          Left ("UDP upstream '" <> unTargetId (udId u) <> "' max_packet_length must be 4096 (RFC 2865); RFC 7930 >4096B packets require TCP or RadSec")
      | Just n <- udMaxPacketLength u, n < maxPacketLength || n > maxStreamPacketLength =
          Left ("Upstream '" <> unTargetId (udId u) <> "' max_packet_length must be between 4096 and 65535")
      | udReverseCoa u && udTransport u /= TransportRadSec =
          Left ("Upstream '" <> unTargetId (udId u) <> "' reverse_coa: true requires transport: radsec (draft-ietf-radext-reverse-coa-08)")
      | Just t <- udTls u =
          validateTlsConfig ("Upstream '" <> unTargetId (udId u) <> "'") t
      | otherwise = Right ()

    validateBackend (BackendRest bid rcfg)
      | Just t <- rbcTls rcfg = validateTlsConfig ("REST backend '" <> unBackendId bid <> "'") t
    validateBackend _ = Right ()

    validateTelemetryTls tel
      | Just t <- telOtlpTls tel = validateTlsConfig "Telemetry OTLP" t
      | otherwise = Right ()

    validateDedup dc
      | dcShards dc < 1 = Left "dedup.shards must be >= 1"
      | dcTtlSeconds dc < 0 = Left "dedup.ttl_seconds must be >= 0"
      | dcMaxEntriesPerShard dc < 1 = Left "dedup.max_entries_per_shard must be >= 1"
      | otherwise = Right ()

    validateStatePin sp
      | spShards sp < 1 = Left "state_pinning.shards must be >= 1"
      | spTtlSeconds sp < 0 = Left "state_pinning.ttl_seconds must be >= 0"
      | spMaxEntriesPerShard sp < 1 = Left "state_pinning.max_entries_per_shard must be >= 1"
      | otherwise = Right ()

    validateAdmin Nothing = Right ()
    validateAdmin (Just ac) =
      case parseListenHostPort (acListen ac) of
        Left err ->
          Left ("admin.listen must be in host:port or [ipv6]:port format (" <> err <> "): " <> acListen ac)
        Right (hostStr, portInt)
          | portInt < 0 || portInt > 65535 ->
              Left "admin.listen port must be in 0..65535"
          | isJust (acBearerToken ac) && isJust (acBearerTokenFile ac) ->
              Left "admin.bearer_token and admin.bearer_token_file are mutually exclusive"
          | maybe False (T.null . T.strip) (acBearerToken ac) ->
              Left "admin.bearer_token must not be empty"
          | acMaxConnections ac < 1 ->
              Left "admin.max_connections must be >= 1"
          | acReadTimeoutMs ac < 100 ->
              Left "admin.read_timeout_ms must be >= 100"
          | acWriteTimeoutMs ac < 100 ->
              Left "admin.write_timeout_ms must be >= 100"
          | otherwise -> do
              case acTls ac of
                Nothing -> pure ()
                Just t -> do
                  validateTlsConfig "Admin API" t
                  case (tlsCertFile t, tlsKeyFile t) of
                    (Just c, Just k) | not (null c) && not (null k) -> pure ()
                    _ -> Left "admin.tls requires both cert_file and key_file"
                  if tlsRequireClientCert t && maybe True (T.null . T.strip . T.pack) (tlsCaFile t)
                    then Left "admin.tls with require_client_cert: true requires ca_file"
                    else Right ()
              let hasBearer = isJust (acBearerToken ac) || isJust (acBearerTokenFile ac)
                  hasMtls = maybe False (\t -> tlsRequireClientCert t && isJust (tlsCaFile t)) (acTls ac)
              if not (isLoopbackHost (T.pack hostStr)) && not hasBearer && not hasMtls
                then
                  Left
                    ( "admin.listen '"
                        <> acListen ac
                        <> "' binds a non-loopback address without authentication (configure bearer_token / bearer_token_file or TLS mTLS with require_client_cert: true)"
                    )
                else Right ()

    validateSessions sc
      | scShards sc < 1 = Left "sessions.shards must be >= 1"
      | scTtlSeconds sc < 1 = Left "sessions.ttl_seconds must be >= 1"
      | scMaxEntriesPerShard sc < 1 = Left "sessions.max_entries_per_shard must be >= 1"
      | otherwise = Right ()

    validateDetailWal dwc
      | not (dwcEnabled dwc) = Right ()
      | null (dwcDir dwc) = Left "detail_wal.dir must not be empty when detail_wal.enabled is true"
      | dwcMaxSegmentBytes dwc <= 0 = Left "detail_wal.max_segment_bytes must be > 0"
      | dwcMaxDiskBytes dwc <= 0 = Left "detail_wal.max_disk_bytes must be > 0"
      | dwcReplayIntervalMs dwc <= 0 = Left "detail_wal.replay_interval_ms must be > 0"
      | otherwise = Right ()

    validateSecurityConfig sc
      | secCoaReplayWindowSec sc < 0 = Left "security.coa_replay_window_seconds must be >= 0"
      | secRejectDelayMs sc < 0 = Left "security.reject_delay_ms must be >= 0"
      | secMaxProxyHops sc < 0 = Left "security.max_proxy_hops must be >= 0"
      | secMaxInFlightRequests sc < 0 = Left "security.max_inflight_requests must be >= 0"
      | secMaxTcpConnections sc < 0 = Left "security.max_tcp_connections must be >= 0"
      | secMaxTcpConnectionsPerIp sc < 0 = Left "security.max_tcp_connections_per_ip must be >= 0"
      | secStreamReadTimeoutMs sc < 0 = Left "security.stream_read_timeout_ms must be >= 0"
      | secStreamWriteTimeoutMs sc < 0 = Left "security.stream_write_timeout_ms must be >= 0"
      | secTlsHandshakeTimeoutMs sc < 0 = Left "security.tls_handshake_timeout_ms must be >= 0"
      | secMaxAvpsPerPacket sc < 0 = Left "security.max_avps_per_packet must be >= 0"
      | secMaxClientPps sc < 0 = Left "security.max_client_pps must be >= 0"
      | secClientBurst sc < 0 = Left "security.client_burst must be >= 0"
      | secAuthFailMaxPerMin sc < 0 = Left "security.auth_fail_max_per_min must be >= 0"
      | secMinUdpSecretBytes sc < 0 = Left "security.min_udp_secret_bytes must be >= 0"
      | secShutdownDrainTimeoutMs sc < 0 = Left "security.shutdown_drain_timeout_ms must be >= 0"
      | secMaxStreamPacketLength sc < maxPacketLength || secMaxStreamPacketLength sc > maxStreamPacketLength =
          Left "security.max_stream_packet_length must be between 4096 and 65535"
      | otherwise = Right ()

    whenRadSecMissingCa =
      case [ lcName l
           | l <- cfgListeners cfg
           , lcTransport l == TransportRadSec
           , Just t <- [lcTls l]
           , tlsRequireClientCert t
           , maybe True (T.null . T.strip . T.pack) (tlsCaFile t)
           ] of
        (lname : _) ->
          Left ("RadSec listener '" <> lname <> "' has require_client_cert enabled but is missing tls.ca_file")
        [] -> Right ()

    whenStrictUdpDisabled sec
      | not (secDisableUdp sec) = Right ()
      | otherwise = do
          case [lcName l | l <- cfgListeners cfg, lcTransport l == TransportUDP] of
            (lname : _) ->
              Left ("Plaintext UDP listener '" <> lname <> "' is forbidden when security.disable_udp is enabled")
            [] -> Right ()
          case [unTargetId (udId u) | u <- cfgUpstreams cfg, udTransport u == TransportUDP] of
            (uname : _) ->
              Left ("Plaintext UDP upstream '" <> uname <> "' is forbidden when security.disable_udp is enabled")
            [] -> Right ()

    whenFipsModeEnforced sec
      | not (secFipsMode sec) = Right ()
      | otherwise = do
          mapM_ validateFipsListener (cfgListeners cfg)
          mapM_ validateFipsUpstream (cfgUpstreams cfg)
      where
        normAlpn = filter (not . T.null) . map T.strip

        validateFipsTls owner mTls =
          case mTls of
            Nothing ->
              Left (owner <> " requires tls configuration with TLS 1.3 + ALPN radius/1.1 when security.fips_mode is enabled")
            Just t
              | tlsMinVersion t /= TlsMin13 ->
                  Left (owner <> " requires tls.min_version: '1.3' when security.fips_mode is enabled (RFC 9765)")
              | not (tlsRequireAlpn t) ->
                  Left (owner <> " requires tls.require_alpn: true when security.fips_mode is enabled (RFC 9765)")
              | normAlpn (tlsAlpnProtocols t) /= ["radius/1.1"] ->
                  Left (owner <> " requires tls.alpn_protocols: ['radius/1.1'] exclusively when security.fips_mode is enabled (zero MD5 / no RADIUS 1.0 fallback)")
              | otherwise -> Right ()

        validateFipsListener l
          | lcTransport l /= TransportRadSec =
              Left ("Listener '" <> lcName l <> "' uses " <> T.pack (show (lcTransport l)) <> ", which is forbidden when security.fips_mode is enabled (requires RadSec TLS 1.3 + radius/1.1)")
          | otherwise =
              validateFipsTls ("RadSec listener '" <> lcName l <> "'") (lcTls l)

        validateFipsUpstream u
          | udTransport u /= TransportRadSec =
              Left ("Upstream '" <> unTargetId (udId u) <> "' uses " <> T.pack (show (udTransport u)) <> ", which is forbidden when security.fips_mode is enabled (requires RadSec TLS 1.3 + radius/1.1)")
          | otherwise =
              validateFipsTls ("RadSec upstream '" <> unTargetId (udId u) <> "'") (udTls u)

    whenShortPlaintextSecrets sec hasPlaintextListener hasRadSecListener
      | secMinUdpSecretBytes sec <= 0 = Right ()
      | otherwise = do
          let minLen = secMinUdpSecretBytes sec
          if hasPlaintextListener
            then
              case [ (unClientId (cdId c), BS.length (unSharedSecret (cdSecret c)))
                   | c <- cfgClients cfg
                   , not (hasRadSecListener && cdSecret c == SharedSecret "radsec")
                   , BS.length (unSharedSecret (cdSecret c)) < minLen
                   ] of
                ((cid, n) : _) ->
                  Left
                    ( "Plaintext UDP/TCP client '"
                        <> cid
                        <> "' shared secret length ("
                        <> T.pack (show n)
                        <> " bytes) is below security.min_udp_secret_bytes ("
                        <> T.pack (show minLen)
                        <> ")"
                    )
                [] -> Right ()
            else Right ()
          case [ (unTargetId (udId u), BS.length (unSharedSecret (upstreamSecret u)))
               | u <- cfgUpstreams cfg
               , udTransport u == TransportUDP || udTransport u == TransportTCP
               , BS.length (unSharedSecret (upstreamSecret u)) < minLen
               ] of
            ((uid, n) : _) ->
              Left
                ( "Plaintext UDP/TCP upstream '"
                    <> uid
                    <> "' shared secret length ("
                    <> T.pack (show n)
                    <> " bytes) is below security.min_udp_secret_bytes ("
                    <> T.pack (show minLen)
                    <> ")"
                )
            [] -> Right ()

    validateMutation rName (AttrMutation op aName mVal) =
      case T.toLower op of
        "strip_decoration" -> Right ()
        "delete"
          | T.null (T.strip aName) -> Left ("Route " <> rName <> " delete mutation requires non-empty attr")
          | otherwise -> Right ()
        "set"
          | T.null (T.strip aName) -> Left ("Route " <> rName <> " set mutation requires non-empty attr")
          | Nothing <- mVal -> Left ("Route " <> rName <> " set mutation for '" <> aName <> "' requires a value")
          | otherwise -> Right ()
        "add"
          | T.null (T.strip aName) -> Left ("Route " <> rName <> " add mutation requires non-empty attr")
          | Nothing <- mVal -> Left ("Route " <> rName <> " add mutation for '" <> aName <> "' requires a value")
          | otherwise -> Right ()
        other ->
          Left ("Route " <> rName <> " has unknown attr mutation op: '" <> other <> "'")

    validateRoute knownTargets knownBackends route = do
      case rmPacketCodes (rcMatch route) of
        Just codes -> mapM_ (\c -> either (\e -> Left ("Route " <> rcName route <> ": " <> e)) (const (Right ())) (parseCodeNameStrict c)) codes
        Nothing -> Right ()
      mapM_ (validateMutation (rcName route)) (rcTransforms route)
      case rcAction route of
        ActionAccept muts -> mapM_ (validateMutation (rcName route)) muts
        ActionReject muts -> mapM_ (validateMutation (rcName route)) muts
        ActionDrop _ -> Right ()
        ActionAuthenticate bid _ muts -> do
          mapM_ (validateMutation (rcName route)) muts
          if bid `elem` knownBackends
            then Right ()
            else Left ("Route " <> rcName route <> " references unknown backend: " <> unBackendId bid)
        ActionForward fac -> do
          if null (facTargets fac)
            then Left ("Route " <> rcName route <> " has empty target list")
            else
              case filter (`notElem` knownTargets) (facTargets fac) of
                (missing : _) ->
                  Left ("Route " <> rcName route <> " references unknown upstream: " <> unTargetId missing)
                [] -> do
                  validateNoPlaintextFallback (rcName route) (facTargets fac)
                  case facResponsePolicy fac of
                    RpcPrimaryOnly (Just p)
                      | p `notElem` facTargets fac ->
                          Left ("Route " <> rcName route <> " primary_only target '" <> unTargetId p <> "' is not in targets")
                    RpcQuorum k
                      | k < 1 || k > length (facTargets fac) ->
                          Left
                            ( "Route "
                                <> rcName route
                                <> " quorum ("
                                <> T.pack (show k)
                                <> ") must be between 1 and "
                                <> T.pack (show (length (facTargets fac)))
                            )
                    _ -> Right ()
                  case facPostDecision fac of
                    PdcDrainInBackground n | n < 1 ->
                      Left ("Route " <> rcName route <> " drain_in_background max_concurrent must be >= 1")
                    _ -> Right ()
        ActionLoadBalance lbac ->
          let weightTargets = map TargetId (Map.keys (lbacWeights lbac))
              allTargets =
                if null (lbacTargets lbac)
                  then weightTargets
                  else lbacTargets lbac <> filter (`notElem` lbacTargets lbac) weightTargets
           in if null allTargets
                then Left ("Route " <> rcName route <> " has empty load_balance target list")
                else
                  case filter (`notElem` knownTargets) allTargets of
                    (missing : _) ->
                      Left ("Route " <> rcName route <> " references unknown upstream: " <> unTargetId missing)
                    [] -> do
                      validateNoPlaintextFallback (rcName route) allTargets
                      case [(k, w) | (k, w) <- Map.toList (lbacWeights lbac), w <= 0] of
                        ((badTarget, badW) : _) ->
                          Left
                            ( "Route "
                                <> rcName route
                                <> " has non-positive load_balance weight ("
                                <> T.pack (show badW)
                                <> ") for upstream: "
                                <> badTarget
                            )
                        [] -> Right ()
        ActionReverseCoa mCid timeoutMs
          | timeoutMs <= 0 ->
              Left ("Route " <> rcName route <> " reverse_coa timeout_ms must be > 0")
          | Just cid <- mCid ->
              case [c | c <- cfgClients cfg, cdId c == cid] of
                [] ->
                  Left ("Route " <> rcName route <> " reverse_coa references unknown client: " <> unClientId cid)
                (c : _)
                  | not (cdReverseCoa c) ->
                      Left ("Route " <> rcName route <> " reverse_coa target client '" <> unClientId cid <> "' does not have reverse_coa: true")
                  | otherwise -> Right ()
          | otherwise -> Right ()
        ActionDynAuthProxy dapac ->
          let allTargets = Map.elems (dapacNasTargets dapac) <> maybe [] (: []) (dapacDefaultTarget dapac)
           in if null allTargets
                then Left ("Route " <> rcName route <> " dyn_auth_proxy must define nas_targets or default_target")
                else case filter (`notElem` knownTargets) allTargets of
                  (bad : _) -> Left ("Route " <> rcName route <> " dyn_auth_proxy references unknown upstream: " <> unTargetId bad)
                  [] -> validateNoPlaintextFallback (rcName route) allTargets
        ActionAcctSpool tid _ _
          | not (dwcEnabled (cfgDetailWal cfg)) ->
              Left ("Route " <> rcName route <> " uses acct_spool but detail_wal.enabled is false")
          | tid `notElem` knownTargets ->
              Left ("Route " <> rcName route <> " acct_spool references unknown upstream: " <> unTargetId tid)
          | otherwise -> Right ()
        ActionDynamicDiscovery _ _
          | not (ddcEnabled (cfgDynamicDiscovery cfg)) ->
              Left ("Route " <> rcName route <> " uses dynamic_discovery but dynamic_discovery.enabled is false")
          | otherwise -> Right ()
        ActionEap ecfg ->
          case ecBackend ecfg of
            Just bid
              | bid `notElem` knownBackends ->
                  Left ("Route " <> rcName route <> " eap references unknown backend: " <> unBackendId bid)
            _ -> Right ()

    validateNoPlaintextFallback rName targetIds
      | not (secForbidPlaintextFallback (cfgSecurity cfg)) = Right ()
      | routeMixesRadSecAndPlaintext upstreamTransportMap targetIds =
          Left
            ( "Route "
                <> rName
                <> " mixes RadSec and plaintext UDP/TCP upstreams, which is forbidden when security.forbid_plaintext_fallback is enabled (draft-ietf-radext-radiusdtls-bis anti-downgrade)"
            )
      | otherwise = Right ()

    upstreamTransportMap = Map.fromList [(udId u, udTransport u) | u <- cfgUpstreams cfg]

legacyPlaintextRadiusPorts :: [Int]
legacyPlaintextRadiusPorts = [1812, 1813, 3799]

routeMixesRadSecAndPlaintext :: Map TargetId TransportKind -> [TargetId] -> Bool
routeMixesRadSecAndPlaintext transportMap tids =
  let kinds = [k | tid <- tids, Just k <- [Map.lookup tid transportMap]]
      hasRadSec = TransportRadSec `elem` kinds
      hasPlain = any (\k -> k == TransportUDP || k == TransportTCP) kinds
   in hasRadSec && hasPlain

isValidAddressSpec :: Text -> Bool
isValidAddressSpec spec
  | spec == "*" = True
  | otherwise =
      case T.splitOn "/" spec of
        [single] ->
          maybe False (const True) (parseIPv4 single)
            || maybe False (const True) (parseIPv6 single)
        [netStr, prefixStr] ->
          case parseStrictNonNegInt prefixStr of
            Just pLen ->
              (pLen <= 32 && maybe False (const True) (parseIPv4 netStr))
                || (pLen <= 128 && maybe False (const True) (parseIPv6 netStr))
            Nothing -> False
        _ -> False

parseStrictNonNegInt :: Text -> Maybe Int
parseStrictNonNegInt t
  | T.null t || not (T.all (\c -> c >= '0' && c <= '9') t) = Nothing
  | otherwise =
      let n = T.foldl' (\acc c -> acc * 10 + fromIntegral (fromEnum c - fromEnum '0')) (0 :: Integer) t
       in if n <= fromIntegral (maxBound :: Int) then Just (fromIntegral n) else Nothing

-- | Produce non-fatal @draft-ietf-radext-deprecating-radius@ and
-- @draft-ietf-radext-radiusdtls-bis@ security audit warnings for an
-- 't:AirdashConfig' (e.g., UDP shared secrets shorter than 16 octets, plaintext
-- REST backends, RadSec listeners without mTLS or on legacy plaintext ports,
-- mixed RadSec/plaintext downgrade routes, wildcard RadSec clients without
-- @cert_match@, or @insecure_skip_verify: true@), suitable for @airdash --check-config@.
auditConfigWarnings :: AirdashConfig -> [Text]
auditConfigWarnings cfg =
  let hasUdpListener = any (\l -> lcTransport l == TransportUDP) (cfgListeners cfg)
      hasMtlsRadSecListener =
        any
          ( \l ->
              lcTransport l == TransportRadSec
                && maybe True tlsRequireClientCert (lcTls l)
          )
          (cfgListeners cfg)
      upstreamTransportMap = Map.fromList [(udId u, udTransport u) | u <- cfgUpstreams cfg]
      clientWarns =
        if hasUdpListener
          then
            [ "Client '"
                <> unClientId (cdId c)
                <> "' uses a weak UDP shared secret ("
                <> T.pack (show len)
                <> " bytes; draft-ietf-radext-deprecating-radius recommends >= 16 octets)"
            | c <- cfgClients cfg
            , let len = BS.length (unSharedSecret (cdSecret c))
            , len < 16
            ]
          else []
      upstreamWarns =
        [ "UDP upstream '"
            <> unTargetId (udId u)
            <> "' uses a weak shared secret ("
            <> T.pack (show len)
            <> " bytes; draft-ietf-radext-deprecating-radius recommends >= 16 octets)"
        | u <- cfgUpstreams cfg
        , udTransport u == TransportUDP
        , let len = BS.length (unSharedSecret (upstreamSecret u))
        , len < 16
        ]
      restWarns =
        [ "REST auth backend '"
            <> unBackendId bid
            <> "' uses plaintext http:// ("
            <> rbcBaseUrl rcfg
            <> "); use https:// with TLS/mTLS in production"
        | BackendRest bid rcfg <- cfgBackends cfg
        , "http://" `T.isPrefixOf` T.toLower (T.strip (rbcBaseUrl rcfg))
        ]
      radsecNoMtlsWarns =
        [ "RadSec listener '"
            <> lcName l
            <> "' has tls.require_client_cert disabled; draft-ietf-radext-radiusdtls-bis requires mutual TLS authentication"
        | l <- cfgListeners cfg
        , lcTransport l == TransportRadSec
        , Just t <- [lcTls l]
        , not (tlsRequireClientCert t)
        ]
      radsecLegacyPortWarns =
        [ "RadSec listener '"
            <> lcName l
            <> "' is bound to legacy plaintext RADIUS port "
            <> T.pack (show (lcPort l))
            <> "; draft-ietf-radext-radiusdtls-bis mandates separating RadSec onto port 2083"
        | l <- cfgListeners cfg
        , lcTransport l == TransportRadSec
        , lcPort l `elem` legacyPlaintextRadiusPorts
        ]
      radsecDowngradeWarns =
        [ "Route '"
            <> rcName r
            <> "' mixes RadSec and plaintext UDP/TCP upstreams; enable security.forbid_plaintext_fallback to prevent TLS downgrade attacks"
        | r <- cfgRoutes cfg
        , let tids =
                case rcAction r of
                  ActionForward fac -> facTargets fac
                  ActionLoadBalance lbac ->
                    lbacTargets lbac <> map TargetId (Map.keys (lbacWeights lbac))
                  _ -> []
        , routeMixesRadSecAndPlaintext upstreamTransportMap tids
        ]
      radsecWildcardNoCertMatchWarns =
        if hasMtlsRadSecListener
          then
            [ "Client '"
                <> unClientId (cdId c)
                <> "' matches wildcard address '*' without cert_match; draft-ietf-radext-radiusdtls-bis / RFC 9525 recommends binding RadSec peers via X.509 subjectAltName (cert_match)"
            | c <- cfgClients cfg
            , cdAddress c == "*"
            , cdCertMatch c == Nothing
            ]
          else []
      insecureTlsWarns =
        [ "Listener '" <> lcName l <> "' has tls.insecure_skip_verify enabled; disable in production"
        | l <- cfgListeners cfg
        , Just t <- [lcTls l]
        , tlsInsecureSkipVerify t
        ]
          <> [ "Upstream '" <> unTargetId (udId u) <> "' has tls.insecure_skip_verify enabled; disable in production"
             | u <- cfgUpstreams cfg
             , Just t <- [udTls u]
             , tlsInsecureSkipVerify t
             ]
          <> [ "REST auth backend '" <> unBackendId bid <> "' has tls.insecure_skip_verify enabled; disable in production"
             | BackendRest bid rcfg <- cfgBackends cfg
             , Just t <- [rbcTls rcfg]
             , tlsInsecureSkipVerify t
             ]
          <> [ "Telemetry OTLP TLS has insecure_skip_verify enabled; disable in production"
             | Just t <- [telOtlpTls (cfgTelemetry cfg)]
             , tlsInsecureSkipVerify t
             ]
   in clientWarns
        <> upstreamWarns
        <> restWarns
        <> radsecNoMtlsWarns
        <> radsecLegacyPortWarns
        <> radsecDowngradeWarns
        <> radsecWildcardNoCertMatchWarns
        <> insecureTlsWarns

-- | Build all YAML-configured auth/directory backend drivers into a fresh 'Map'
-- without mutating any live 'BackendRegistry'. If any backend fails to initialise,
-- all previously initialised drivers in the batch are closed before returning @Left@.
buildConfiguredBackends :: [BackendConfig] -> IO (Either Text (Map BackendId AuthBackendDriver))
buildConfiguredBackends cfgs = Exc.mask $ \restore ->
  let go acc [] = pure (Right acc)
      go acc (bc : rest) =
        case bc of
          BackendFile bid path -> do
            eDrv <- restore (newFileAuthBackend path) `onException` closeAll acc
            case eDrv of
              Left err -> closeAll acc >> pure (Left err)
              Right drv -> go (Map.insert bid drv acc) rest
          BackendRest bid restCfg -> do
            eDrv <- trySync (restore (newRestAuthBackend restCfg)) `onException` closeAll acc
            case eDrv of
              Left ex -> closeAll acc >> pure (Left ("Failed to initialise REST backend " <> unBackendId bid <> ": " <> T.pack (show ex)))
              Right drv -> go (Map.insert bid drv acc) rest
          BackendLdap bid ldapCfg -> do
            drv <- restore (newLdapAuthBackend ldapCfg) `onException` closeAll acc
            go (Map.insert bid drv acc) rest
          BackendPostgres bid pgCfg -> do
            drv <- restore (newPostgresAuthBackend pgCfg) `onException` closeAll acc
            go (Map.insert bid drv acc) rest
   in go Map.empty cfgs
  where
    catchSync act handler =
      act `catch` \ex ->
        case fromException @SomeAsyncException ex of
          Just _ -> throwIO ex
          Nothing -> handler ex

    trySync act = do
      eRes <- try act
      case eRes of
        Left ex ->
          case fromException @SomeAsyncException ex of
            Just _ -> throwIO ex
            Nothing -> pure (Left ex)
        Right x -> pure (Right x)

    closeAll m = mapM_ (\d -> abdClose d `catchSync` (\_ -> pure ())) (Map.elems m)

-- | Build all YAML-configured auth/directory backends and atomically replace
-- the contents of 'BackendRegistry', closing any removed or replaced drivers.
loadConfiguredBackends :: BackendRegistry -> [BackendConfig] -> IO (Either Text ())
loadConfiguredBackends reg cfgs = do
  eBuilt <- buildConfiguredBackends cfgs
  case eBuilt of
    Left err -> pure (Left err)
    Right builtMap -> do
      replaceBackendRegistry reg builtMap
      pure (Right ())

-- | Load the bundled RADIUS dictionary and merge any extra dictionaries configured in YAML.
loadConfiguredDictionaries :: AirdashConfig -> IO (Either Text Dictionary)
loadConfiguredDictionaries cfg = do
  eBase <- loadBundledRadiusDictionary
  case eBase of
    Left err -> pure (Left ("Failed to load bundled RADIUS dictionary: " <> T.pack (show err)))
    Right baseLoaded -> go (ldDictionary baseLoaded) (cfgDictionaries cfg)
  where
    go acc [] = pure (Right acc)
    go acc (fp : rest) = do
      eExtra <- loadDictionary fp
      case eExtra of
        Left err -> pure (Left ("Failed to load dictionary " <> T.pack fp <> ": " <> T.pack (show err)))
        Right extra -> go (mergeDictionaries acc (ldDictionary extra)) rest

-- | Compile YAML routes directly into a pure 'Policy' via 'Airdash.Pipeline.compileRoutesWithFilters'.
compileConfigPolicy :: AirdashConfig -> Policy
compileConfigPolicy cfg =
  compileRoutesWithFilters (cfgAttrFilters cfg) (map (toRoute (cfgAttrFilters cfg)) (cfgRoutes cfg))

toRoute :: Map Text AttrFilterProfile -> RouteConfig -> Route
toRoute filters rc =
  Route
    { routeName = rcName rc
    , routePredicate = toPredicate (rcMatch rc)
    , routeTransforms = map toTransform (rcTransforms rc)
    , routeAction = toRouteAction (rcAction rc)
    , routeAttrFilter = rcAttrFilter rc >>= \pname -> fmap (pname,) (Map.lookup pname filters)
    }

toPredicate :: RouteMatchConfig -> Predicate
toPredicate rm =
  let preds =
        concat
          [ maybe [] (\cs -> [PredPacketCode (map parseCodeName cs)]) (rmPacketCodes rm)
          , maybe [] (\cids -> [PredClientId cids]) (rmClientIds rm)
          , maybe [] (\r -> [PredRealmExact r]) (rmRealmExact rm)
          , maybe [] (\s -> [PredRealmSuffix s]) (rmRealmSuffix rm)
          , map PredAttrPresent (rmAttrPresent rm)
          , [PredAttrEquals k v | (k, v) <- Map.toList (rmAttrEquals rm)]
          ]
   in foldr PredAnd PredAny preds

parseCodeNameStrict :: Text -> Either Text PacketCode
parseCodeNameStrict raw =
  case T.toLower (T.strip raw) of
    "access-request" -> Right AccessRequest
    "access-accept" -> Right AccessAccept
    "access-reject" -> Right AccessReject
    "accounting-request" -> Right AccountingRequest
    "accounting-response" -> Right AccountingResponse
    "access-challenge" -> Right AccessChallenge
    "status-server" -> Right StatusServer
    "disconnect-request" -> Right DisconnectRequest
    "disconnect-ack" -> Right DisconnectAck
    "disconnect-nak" -> Right DisconnectNak
    "coa-request" -> Right CoARequest
    "coa-ack" -> Right CoAAck
    "coa-nak" -> Right CoANak
    "protocol-error" -> Right ProtocolError
    other ->
      case parseStrictNonNegInt other of
        Just n | n >= 1 && n <= 255 -> Right (word8ToCode (fromIntegral n))
        _ -> Left ("Unknown RADIUS packet_code: '" <> raw <> "'")

parseCodeName :: Text -> PacketCode
parseCodeName raw = either (const (UnknownCode 0)) id (parseCodeNameStrict raw)

toTransform :: AttrMutation -> AttrTransform
toTransform (AttrMutation op aName mVal) =
  case T.toLower op of
    "delete" -> TransformDelete aName
    "set" -> maybe (TransformDelete aName) (TransformSet aName) mVal
    "add" -> maybe (TransformDelete aName) (TransformAdd aName) mVal
    "strip_decoration" -> TransformStripNaiDecoration
    _ -> TransformDelete aName

toRouteAction :: RouteActionConfig -> RouteAction
toRouteAction (ActionAccept muts) = RouteAccept (map toTransform muts)
toRouteAction (ActionReject muts) = RouteReject (map toTransform muts)
toRouteAction (ActionDrop reason) = RouteDrop reason
toRouteAction (ActionAuthenticate bid mode muts) = RouteAuthenticate bid mode (map toTransform muts)
toRouteAction (ActionForward fac) =
  let targets = facTargets fac
      mergePol =
        case facAttrMerge fac of
          AmcFromPrimary -> MergeFromPrimary
          AmcPreferOrder -> MergePreferOrder
          AmcConcatAll -> MergeConcatAll
      respPol =
        case facResponsePolicy fac of
          RpcPrimaryOnly (Just p) -> PrimaryOnly p
          RpcPrimaryOnly Nothing ->
            case targets of
              (t : _) -> PrimaryOnly t
              [] -> FirstResponse
          RpcAllAck -> AllAck
          RpcQuorum k -> Quorum k mergePol
          RpcFirstResponse -> FirstResponse
          RpcFirstAccept -> FirstAccept
          RpcAllAccept -> AllAccept mergePol
      postMode =
        case facPostDecision fac of
          PdcCancelRemaining -> CancelRemaining
          PdcDrainInBackground n -> DrainInBackground n
   in RouteMux targets respPol postMode (facStripDecoration fac) (facUseStatePinning fac) (facAddProxyState fac)
toRouteAction (ActionLoadBalance lbac) =
  let mode =
        case lbacStrategy lbac of
          LbsConsistentHash ->
            let ts =
                  if null (lbacTargets lbac)
                    then map TargetId (Map.keys (lbacWeights lbac))
                    else lbacTargets lbac
             in LbConsistentHash ts
          LbsWeighted ->
            let wMap = lbacWeights lbac
                wts =
                  if null (lbacTargets lbac)
                    then [WeightedTarget (TargetId k) w | (k, w) <- Map.toList wMap]
                    else
                      [ WeightedTarget t (Map.findWithDefault 1 (unTargetId t) wMap)
                      | t <- lbacTargets lbac
                      ]
             in LbWeighted wts
   in RouteLoadBalance
        mode
        (lbacHashAttrs lbac)
        (lbacHealthAware lbac)
        (lbacFailover lbac)
        (lbacStripDecoration lbac)
        (lbacUseStatePinning lbac)
        (lbacAddProxyState lbac)
toRouteAction (ActionReverseCoa mCid timeoutMs) = RouteReverseCoa mCid timeoutMs
toRouteAction (ActionDynAuthProxy dapac) =
  RouteDynAuthProxy
    (dapacNasTargets dapac)
    (dapacDefaultTarget dapac)
    (dapacHealthAware dapac)
    (dapacAddProxyState dapac)
toRouteAction (ActionAcctSpool tid mode addPs) = RouteAcctSpool tid mode addPs
toRouteAction (ActionDynamicDiscovery svcs stripDec) = RouteDynamicDiscovery svcs stripDec
toRouteAction (ActionEap ecfg) = RouteEap ecfg

-- Atomic TVar hot-reload ConfigStore

-- | Live runtime snapshot pairing the parsed 't:AirdashConfig' with its loaded
-- 't:Dictionary', active 'Policy', optional pinned custom 'Policy', indexed
-- upstream map, and generation counter.
data RuntimeConfig = RuntimeConfig
  { rcfgRaw :: !AirdashConfig
  , rcfgDictionary :: !Dictionary
  , rcfgPolicy :: !Policy
  , rcfgCustomPolicy :: !(Maybe Policy)
  , rcfgUpstreams :: !(Map TargetId UpstreamDef)
  , rcfgGeneration :: !Int
  }

-- | Atomic 'TVar'-backed container holding the active 't:RuntimeConfig'.
newtype ConfigStore = ConfigStore
  { csVar :: TVar RuntimeConfig
  }

-- | Initialise a 't:ConfigStore' at generation 1 with an optional custom 'Policy'
-- overriding the compiled YAML routes.
newConfigStore :: Dictionary -> AirdashConfig -> Maybe Policy -> IO ConfigStore
newConfigStore dict cfg mCustom = do
  let rcfg = buildRuntimeConfig dict cfg 1 mCustom
  ConfigStore <$> newTVarIO rcfg

-- | Atomically read the current 't:RuntimeConfig' snapshot.
readConfigStore :: ConfigStore -> IO RuntimeConfig
readConfigStore (ConfigStore var) = readTVarIO var

-- | Validate and atomically swap a new 't:AirdashConfig' into the store,
-- preserving any custom Haskell 'Policy' and returning the incremented generation
-- number on success.
reloadConfigStore :: ConfigStore -> AirdashConfig -> IO (Either Text Int)
reloadConfigStore (ConfigStore var) newCfg =
  case validateConfig newCfg of
    Left err -> pure (Left err)
    Right () ->
      atomically $ do
        old <- readTVar var
        let nextGen = rcfgGeneration old + 1
            nextRcfg = buildRuntimeConfig (rcfgDictionary old) newCfg nextGen (rcfgCustomPolicy old)
        writeTVar var nextRcfg
        pure (Right nextGen)

-- | Read a YAML config file from disk and apply it via 'reloadConfigStore'.
reloadConfigFromFile :: ConfigStore -> FilePath -> IO (Either Text Int)
reloadConfigFromFile store path = do
  res <- loadConfigFile path
  case res of
    Left err -> pure (Left err)
    Right cfg -> reloadConfigStore store cfg

-- | Atomically replace the active 'Policy' in the store and return the new generation number.
setCustomPolicy :: ConfigStore -> Policy -> IO Int
setCustomPolicy (ConfigStore var) customPol =
  atomically $ do
    old <- readTVar var
    let nextGen = rcfgGeneration old + 1
    writeTVar var old {rcfgPolicy = customPol, rcfgCustomPolicy = Just customPol, rcfgGeneration = nextGen}
    pure nextGen

buildRuntimeConfig :: Dictionary -> AirdashConfig -> Int -> Maybe Policy -> RuntimeConfig
buildRuntimeConfig dict cfg gen mCustom =
  RuntimeConfig
    { rcfgRaw = cfg
    , rcfgDictionary = dict
    , rcfgPolicy = maybe (compileConfigPolicy cfg) id mCustom
    , rcfgCustomPolicy = mCustom
    , rcfgUpstreams = Map.fromList [(udId u, u) | u <- cfgUpstreams cfg]
    , rcfgGeneration = gen
    }

-- | Match an incoming peer IP address against configured IP-only RADIUS clients
-- (exact IP, CIDR, or @*@). Clients configured with 'cdCertMatch' never match
-- without a verified RadSec client certificate; see 'matchClientCert'.
matchClient :: [ClientDef] -> PeerAddr -> TransportKind -> ListenerRole -> Maybe RequestContext
matchClient clients = matchClientCert clients Nothing

-- | Match an incoming peer IP address and optional verified X.509 leaf
-- certificate against configured 't:ClientDef' entries.
-- On 'TransportRadSec' with a verified leaf certificate, cert-specific clients
-- are checked first (requiring both IP/CIDR and certificate identity match),
-- then IP-only clients in declaration order.
matchClientCert ::
  [ClientDef] ->
  Maybe X509.SignedCertificate ->
  PeerAddr ->
  TransportKind ->
  ListenerRole ->
  Maybe RequestContext
matchClientCert = matchClientCertWith addressMatches

-- | Convenience wrapper around 'matchClientCert' accepting a 'X509.CertificateChain'
-- and extracting its leaf certificate.
matchClientCertChain ::
  [ClientDef] ->
  X509.CertificateChain ->
  PeerAddr ->
  TransportKind ->
  ListenerRole ->
  Maybe RequestContext
matchClientCertChain clients (X509.CertificateChain certs) =
  let mLeaf =
        case certs of
          (leaf : _) -> Just leaf
          [] -> Nothing
   in matchClientCert clients mLeaf

-- | Match an incoming peer IP (IPv4 or IPv6) against a client address specification
-- (@*@ for any family, @0.0.0.0/0@ for IPv4 only, @::/0@ for IPv6 only, exact
-- canonical IPv4/IPv6, IPv4 CIDR, or IPv6 CIDR).
addressMatches :: Text -> Text -> Bool
addressMatches spec peer
  | spec == "*" = True
  | spec == peer = True
  | otherwise =
      case T.splitOn "/" spec of
        [netStr, prefixStr] ->
          case reads (T.unpack prefixStr) of
            [(pLen :: Int, "")] ->
              matchIpv4Cidr netStr pLen peer || matchIpv6Cidr netStr pLen peer
            _ -> False
        _ ->
          case (parseIPv6 spec, parseIPv6 peer) of
            (Just a, Just b) -> a == b
            _ ->
              case (parseIPv4 spec, parseIPv4 peer) of
                (Just a, Just b) -> a == b
                _ -> False
  where
    matchIpv4Cidr netStr pLen peerStr
      | pLen < 0 || pLen > 32 = False
      | otherwise =
          case (parseIPv4 netStr, parseIPv4 peerStr) of
            (Just (IPv4 netIp), Just (IPv4 peerIp)) ->
              let mask :: Word32
                  mask = if pLen == 0 then 0 else maxBound `shiftL` (32 - pLen)
               in (netIp .&. mask) == (peerIp .&. mask)
            _ -> False

    matchIpv6Cidr netStr pLen peerStr
      | pLen < 0 || pLen > 128 = False
      | otherwise =
          case (parseIPv6 netStr, parseIPv6 peerStr) of
            (Just net6, Just peer6) ->
              let (nHi, nLo) = ipv6ToWord64Pair net6
                  (pHi, pLo) = ipv6ToWord64Pair peer6
                  (mHi, mLo) = ipv6PrefixMask pLen
               in (nHi .&. mHi) == (pHi .&. mHi) && (nLo .&. mLo) == (pLo .&. mLo)
            _ -> False

    ipv6PrefixMask :: Int -> (Word64, Word64)
    ipv6PrefixMask n
      | n <= 0 = (0, 0)
      | n < 64 = (maxBound `shiftL` (64 - n), 0)
      | n == 64 = (maxBound, 0)
      | n < 128 = (maxBound, maxBound `shiftL` (128 - n))
      | otherwise = (maxBound, maxBound)
