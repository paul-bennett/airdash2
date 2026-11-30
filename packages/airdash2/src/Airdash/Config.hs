{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Config
-- Description : YAML configuration schema, validation, policy compilation, and hot-reload store
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Parses and validates Airdash2 YAML configuration files, compiles declarative
-- routes into executable policies, manages an atomic 'TVar'-backed
-- 't:ConfigStore' for zero-downtime reloads, and matches client IPv4/IPv6 CIDR
-- specifications.
module Airdash.Config
  ( AirdashConfig (..)
  , ListenerConfig (..)
  , BackendConfig (..)
  , RouteConfig (..)
  , RouteMatchConfig (..)
  , AttrMutation (..)
  , ForwardActionConfig (..)
  , LoadBalanceStrategyConfig (..)
  , LoadBalanceActionConfig (..)
  , RouteActionConfig (..)
  , ResponsePolicyConfig (..)
  , AttrMergeConfig (..)
  , PostDecisionConfig (..)
  , DedupConfig (..)
  , StatePinConfig (..)
  , defaultDedupConfig
  , defaultStatePinConfig
  , loadConfigFile
  , parseConfigYaml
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
  , addressMatches
  ) where

import Control.Concurrent.STM
import Control.Exception (IOException, SomeException, catch, try)
import Data.Aeson
import Data.Bits (shiftL, (.&.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word64)
import Data.Yaml qualified as Yaml
import GHC.Generics (Generic)
import Network.ProtoDict
import Network.Radius'.Types (IPv4 (..), PacketCode (..), SharedSecret (..), ipv6ToWord64Pair, parseIPv4, parseIPv6)
import Airdash.Auth.Backend
import Airdash.Pipeline
import Airdash.Policy (Policy, WeightedTarget (..), defaultHashAttrs)
import Airdash.Telemetry.Types (TelemetryConfig (..), defaultTelemetryConfig)
import Airdash.Types

-- | YAML declaration of a local authentication or attribute-lookup backend.
data BackendConfig
  = BackendFile !BackendId !FilePath
  | BackendRest !BackendId !RestBackendConfig
  deriving stock (Eq, Show, Generic)

backendConfigId :: BackendConfig -> BackendId
backendConfigId (BackendFile bid _) = bid
backendConfigId (BackendRest bid _) = bid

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
      other -> fail ("Unknown backend type: " <> T.unpack other)

-- | Top-level Airdash2 server configuration parsed from YAML.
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
  }
  deriving stock (Eq, Generic)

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

-- | Inbound RADIUS listener binding (UDP, TCP, or RadSec) and protocol role.
data ListenerConfig = ListenerConfig
  { lcName :: !Text
  , lcHost :: !String
  , lcPort :: !Int
  , lcTransport :: !TransportKind
  , lcRole :: !ListenerRole
  , lcTls :: !(Maybe TlsConfig)
  }
  deriving stock (Eq, Show, Generic)

instance FromJSON ListenerConfig where
  parseJSON = withObject "ListenerConfig" $ \o ->
    ListenerConfig
      <$> o .: "name"
      <*> o .:? "host" .!= "0.0.0.0"
      <*> o .: "port"
      <*> o .:? "transport" .!= TransportUDP
      <*> o .:? "role" .!= RoleAuth
      <*> o .:? "tls"

-- | Declarative YAML match criteria compiled into a 'Predicate'.
data RouteMatchConfig = RouteMatchConfig
  { rmPacketCodes :: !(Maybe [Text])
  , rmClientIds :: !(Maybe [ClientId])
  , rmRealmExact :: !(Maybe Text)
  , rmRealmSuffix :: !(Maybe Text)
  , rmAttrPresent :: ![Text]
  , rmAttrEquals :: !(Map Text Text)
  }
  deriving stock (Eq, Show, Generic)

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
  deriving stock (Eq, Show, Generic)

instance FromJSON AttrMutation where
  parseJSON = withObject "AttrMutation" $ \o ->
    AttrMutation <$> o .: "op" <*> o .: "attr" <*> o .:? "value"

-- | YAML representation of a fan-out 'ResponsePolicy'.
data ResponsePolicyConfig
  = RpcPrimaryOnly !(Maybe TargetId)
  | RpcAllAck
  | RpcQuorum !Int
  | RpcFirstResponse
  | RpcFirstAccept
  | RpcAllAccept
  deriving stock (Eq, Show, Generic)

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
  deriving stock (Eq, Show, Generic)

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
  deriving stock (Eq, Show, Generic)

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
  deriving stock (Eq, Show, Generic)

-- | YAML load-balancing strategy selector (@consistent_hash@ or @weighted@).
data LoadBalanceStrategyConfig
  = LbsConsistentHash
  | LbsWeighted
  deriving stock (Eq, Show, Generic)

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
  deriving stock (Eq, Show, Generic)

-- | YAML representation of a terminal route action.
data RouteActionConfig
  = ActionAccept ![AttrMutation]
  | ActionReject ![AttrMutation]
  | ActionDrop !Text
  | ActionAuthenticate !BackendId !AuthMode ![AttrMutation]
  | ActionForward !ForwardActionConfig
  | ActionLoadBalance !LoadBalanceActionConfig
  deriving stock (Eq, Show, Generic)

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
      other -> fail ("Unknown route action type: " <> T.unpack other)

-- | Named YAML route entry pairing match criteria, pre-action transforms, and a route action.
data RouteConfig = RouteConfig
  { rcName :: !Text
  , rcMatch :: !RouteMatchConfig
  , rcTransforms :: ![AttrMutation]
  , rcAction :: !RouteActionConfig
  }
  deriving stock (Eq, Show, Generic)

instance FromJSON RouteConfig where
  parseJSON = withObject "RouteConfig" $ \o ->
    RouteConfig
      <$> o .: "name"
      <*> o .:? "match" .!= RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty
      <*> o .:? "transforms" .!= []
      <*> o .: "action"

-- | Configuration for the sharded RFC 5080 request deduplication cache.
data DedupConfig = DedupConfig
  { dcShards :: !Int
  , dcTtlSeconds :: !Int
  , dcMaxEntriesPerShard :: !Int
  }
  deriving stock (Eq, Show, Generic)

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
  deriving stock (Eq, Show, Generic)

-- | Default @State@ pinning cache settings (16 shards, 60s TTL, 4096 entries per shard).
defaultStatePinConfig :: StatePinConfig
defaultStatePinConfig = StatePinConfig 16 60 4096

instance FromJSON StatePinConfig where
  parseJSON = withObject "StatePinConfig" $ \o ->
    StatePinConfig
      <$> o .:? "shards" .!= 16
      <*> o .:? "ttl_seconds" .!= 60
      <*> o .:? "max_entries_per_shard" .!= 4096

-- | Parse and validate an 't:AirdashConfig' from raw YAML bytes.
parseConfigYaml :: ByteString -> Either Text AirdashConfig
parseConfigYaml bs =
  case Yaml.decodeEither' bs of
    Left err -> Left (T.pack (Yaml.prettyPrintParseException err))
    Right cfg -> do
      validateConfig cfg
      Right cfg

-- | Read, parse, and validate an 't:AirdashConfig' YAML file from disk.
-- Catches filesystem I/O errors (e.g. transiently missing files during atomic edits)
-- and returns @Left err@ instead of throwing an uncaught 'IOException'.
loadConfigFile :: FilePath -> IO (Either Text AirdashConfig)
loadConfigFile path = do
  eBs <- try @IOException (BS.readFile path)
  pure $ case eBs of
    Left ex -> Left ("Failed to read config file " <> T.pack path <> ": " <> T.pack (show ex))
    Right bs -> parseConfigYaml bs

-- | Validate referential integrity, shard bounds, and strict security policy
-- constraints (@disable_udp@, @min_udp_secret_bytes@) of a parsed 't:AirdashConfig'.
validateConfig :: AirdashConfig -> Either Text ()
validateConfig cfg = do
  let knownTargets = map udId (cfgUpstreams cfg)
      knownBackends = map backendConfigId (cfgBackends cfg)
      sec = cfgSecurity cfg
      hasUdpListener = any (\l -> lcTransport l == TransportUDP) (cfgListeners cfg)
  mapM_ (validateRoute knownTargets knownBackends) (cfgRoutes cfg)
  whenStrictUdpDisabled sec
  whenShortUdpSecrets sec hasUdpListener
  whenRadSecMissingCa
  if dcShards (cfgDedup cfg) < 1
    then Left "dedup.shards must be >= 1"
    else
      if spShards (cfgStatePin cfg) < 1
        then Left "state_pinning.shards must be >= 1"
        else Right ()
  where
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

    whenShortUdpSecrets sec hasUdpListener
      | secMinUdpSecretBytes sec <= 0 = Right ()
      | otherwise = do
          let minLen = secMinUdpSecretBytes sec
          if hasUdpListener
            then
              case [ (unClientId (cdId c), BS.length (unSharedSecret (cdSecret c)))
                   | c <- cfgClients cfg
                   , BS.length (unSharedSecret (cdSecret c)) < minLen
                   ] of
                ((cid, n) : _) ->
                  Left
                    ( "UDP client '"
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
               , udTransport u == TransportUDP
               , BS.length (unSharedSecret (upstreamSecret u)) < minLen
               ] of
            ((uid, n) : _) ->
              Left
                ( "UDP upstream '"
                    <> uid
                    <> "' shared secret length ("
                    <> T.pack (show n)
                    <> " bytes) is below security.min_udp_secret_bytes ("
                    <> T.pack (show minLen)
                    <> ")"
                )
            [] -> Right ()

    validateRoute knownTargets knownBackends route =
      case rcAction route of
        ActionForward fac ->
          if null (facTargets fac)
            then Left ("Route " <> rcName route <> " has empty target list")
            else
              case filter (`notElem` knownTargets) (facTargets fac) of
                [] -> Right ()
                (missing : _) ->
                  Left ("Route " <> rcName route <> " references unknown upstream: " <> unTargetId missing)
        ActionAuthenticate bid _ _ ->
          if bid `elem` knownBackends
            then Right ()
            else Left ("Route " <> rcName route <> " references unknown backend: " <> unBackendId bid)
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
                    [] ->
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
        _ -> Right ()

-- | Produce non-fatal @draft-ietf-radext-deprecating-radius@ security audit
-- warnings for an 't:AirdashConfig' (e.g., UDP shared secrets shorter than
-- 16 octets, plaintext REST backends, RadSec listeners without mTLS, or
-- @insecure_skip_verify: true@), suitable for @airdash2 --check-config@.
auditConfigWarnings :: AirdashConfig -> [Text]
auditConfigWarnings cfg =
  let hasUdpListener = any (\l -> lcTransport l == TransportUDP) (cfgListeners cfg)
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
            <> "' has tls.require_client_cert disabled; RFC 6614 requires mutual TLS authentication"
        | l <- cfgListeners cfg
        , lcTransport l == TransportRadSec
        , Just t <- [lcTls l]
        , not (tlsRequireClientCert t)
        ]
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
   in clientWarns <> upstreamWarns <> restWarns <> radsecNoMtlsWarns <> insecureTlsWarns

-- | Build all YAML-configured auth/directory backend drivers into a fresh 'Map'
-- without mutating any live 'BackendRegistry'. If any backend fails to initialize,
-- all previously initialized drivers in the batch are closed before returning @Left@.
buildConfiguredBackends :: [BackendConfig] -> IO (Either Text (Map BackendId AuthBackendDriver))
buildConfiguredBackends = go Map.empty
  where
    closeAll m = mapM_ (\d -> abdClose d `catch` (\(_ :: SomeException) -> pure ())) (Map.elems m)

    go acc [] = pure (Right acc)
    go acc (bc : rest) =
      case bc of
        BackendFile bid path -> do
          eDrv <- newFileAuthBackend path
          case eDrv of
            Left err -> closeAll acc >> pure (Left err)
            Right drv -> go (Map.insert bid drv acc) rest
        BackendRest bid restCfg -> do
          eDrv <- try @SomeException (newRestAuthBackend restCfg)
          case eDrv of
            Left ex -> closeAll acc >> pure (Left ("Failed to initialize REST backend " <> unBackendId bid <> ": " <> T.pack (show ex)))
            Right drv -> go (Map.insert bid drv acc) rest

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

-- | Compile YAML routes directly into a pure 'Policy' via 'Airdash.Pipeline.compileRoutes'.
compileConfigPolicy :: AirdashConfig -> Policy
compileConfigPolicy cfg = compileRoutes (map toRoute (cfgRoutes cfg))

toRoute :: RouteConfig -> Route
toRoute rc =
  Route
    { routeName = rcName rc
    , routePredicate = toPredicate (rcMatch rc)
    , routeTransforms = map toTransform (rcTransforms rc)
    , routeAction = toRouteAction (rcAction rc)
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

parseCodeName :: Text -> PacketCode
parseCodeName raw =
  case T.toLower raw of
    "access-request" -> AccessRequest
    "access-accept" -> AccessAccept
    "access-reject" -> AccessReject
    "accounting-request" -> AccountingRequest
    "accounting-response" -> AccountingResponse
    "access-challenge" -> AccessChallenge
    "status-server" -> StatusServer
    "disconnect-request" -> DisconnectRequest
    "disconnect-ack" -> DisconnectAck
    "disconnect-nak" -> DisconnectNak
    "coa-request" -> CoARequest
    "coa-ack" -> CoAAck
    "coa-nak" -> CoANak
    other ->
      case reads (T.unpack other) of
        [(n, "")] -> UnknownCode n
        _ -> UnknownCode 0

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

-- | Initialize a 't:ConfigStore' at generation 1 with an optional custom 'Policy'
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

-- | Match an incoming peer IP address against configured RADIUS clients (exact IP, CIDR, or @*@).
matchClient :: [ClientDef] -> PeerAddr -> TransportKind -> ListenerRole -> Maybe RequestContext
matchClient clients peer transport role = go clients
  where
    go [] = Nothing
    go (c : cs)
      | addressMatches (cdAddress c) (paHost peer) =
          Just (RequestContext c peer transport role)
      | otherwise = go cs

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
