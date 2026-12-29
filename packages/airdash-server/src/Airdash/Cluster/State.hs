{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Cluster.State
-- Description : Pluggable ClusterStateStore abstraction with fail-open Redis/Valkey driver (#169)
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Defines the pluggable 't:ClusterStateStore' interface for active-active
-- multi-node Airdash clusters behind L4 load balancers (ECMP \/ Anycast \/
-- Kubernetes), pairing:
--
--   * 'localOnlyClusterStore' — zero-overhead default for single-node setups.
--   * 'newRedisClusterStateStore' — pure-Haskell Redis\/Valkey shared-state
--     driver replicating @Access-Challenge@ @State@ pinning, RFC 5176
--     accounting sessions, RFC 5080 dedup claims, and distributed rate limits
--     with circuit-broken fail-open fallback to local STM.
module Airdash.Cluster.State
  ( ClusterConfig (..)
  , defaultClusterConfig
  , ClusterStateStore (..)
  , localOnlyClusterStore
  , newRedisClusterStateStore
  ) where

import Airdash.Accounting.Session (SessionRecord (srAcctSessionId))
import Airdash.Cluster.Redis
import Airdash.Common.Types (TlsConfig)
import Airdash.Types (ClientId (..), TargetId (..))
import Data.Aeson (FromJSON (..), eitherDecodeStrict', encode, withObject, (.!=), (.:?))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Char8 qualified as BS8
import Data.ByteString.Lazy qualified as BL
import Data.Text (Text)
import Data.Text.Encoding qualified as TE
import Text.Printf (printf)

-- | YAML configuration for optional distributed multi-node state sharing (#169).
data ClusterConfig = ClusterConfig
  { ccEnabled :: !Bool
  -- ^ Enable external Redis\/Valkey shared state (default @False@).
  , ccHost :: !String
  -- ^ Redis\/Valkey hostname or IP (default @\"127.0.0.1\"@).
  , ccPort :: !Int
  -- ^ Redis\/Valkey TCP port (default @6379@).
  , ccUsername :: !(Maybe Text)
  -- ^ Optional Redis ACL username.
  , ccPassword :: !(Maybe Text)
  -- ^ Optional Redis password (supports @file:@ / @env:@ resolution via config loader).
  , ccDb :: !Int
  -- ^ Redis database index (default @0@).
  , ccKeyPrefix :: !Text
  -- ^ Key namespace prefix (default @\"airdash\"@).
  , ccTimeoutMs :: !Int
  -- ^ Strict per-operation timeout in milliseconds (default @25@).
  , ccCircuitCooldownMs :: !Int
  -- ^ Circuit-breaker open cooldown in milliseconds (default @5000@).
  , ccTls :: !(Maybe TlsConfig)
  -- ^ Optional TLS\/mTLS configuration for @rediss:\/\/@ connections.
  }
  deriving stock (Eq)

instance Show ClusterConfig where
  show cc =
    "ClusterConfig {ccEnabled = "
      <> show (ccEnabled cc)
      <> ", ccHost = "
      <> show (ccHost cc)
      <> ", ccPort = "
      <> show (ccPort cc)
      <> ", ccUsername = "
      <> show (ccUsername cc)
      <> ", ccPassword = "
      <> maybe "Nothing" (const "Just \"<redacted>\"") (ccPassword cc)
      <> ", ccDb = "
      <> show (ccDb cc)
      <> ", ccKeyPrefix = "
      <> show (ccKeyPrefix cc)
      <> ", ccTimeoutMs = "
      <> show (ccTimeoutMs cc)
      <> ", ccCircuitCooldownMs = "
      <> show (ccCircuitCooldownMs cc)
      <> ", ccTls = "
      <> show (ccTls cc)
      <> "}"

-- | Default 't:ClusterConfig' (disabled; single-node local STM mode).
defaultClusterConfig :: ClusterConfig
defaultClusterConfig =
  ClusterConfig
    { ccEnabled = False
    , ccHost = "127.0.0.1"
    , ccPort = 6379
    , ccUsername = Nothing
    , ccPassword = Nothing
    , ccDb = 0
    , ccKeyPrefix = "airdash"
    , ccTimeoutMs = 25
    , ccCircuitCooldownMs = 5000
    , ccTls = Nothing
    }

instance FromJSON ClusterConfig where
  parseJSON = withObject "ClusterConfig" $ \o ->
    ClusterConfig
      <$> o .:? "enabled" .!= ccEnabled defaultClusterConfig
      <*> o .:? "host" .!= ccHost defaultClusterConfig
      <*> o .:? "port" .!= ccPort defaultClusterConfig
      <*> o .:? "username"
      <*> o .:? "password"
      <*> o .:? "db" .!= ccDb defaultClusterConfig
      <*> o .:? "key_prefix" .!= ccKeyPrefix defaultClusterConfig
      <*> o .:? "timeout_ms" .!= ccTimeoutMs defaultClusterConfig
      <*> o .:? "circuit_cooldown_ms" .!= ccCircuitCooldownMs defaultClusterConfig
      <*> o .:? "tls"

-- | Pluggable cross-node shared-state store interface.
data ClusterStateStore = ClusterStateStore
  { cssPutChallengePin :: ClientId -> ByteString -> TargetId -> Int -> IO (Either Text ())
  , cssLookupChallengePin :: ClientId -> ByteString -> IO (Either Text (Maybe TargetId))
  , cssPutSession :: SessionRecord -> Int -> IO (Either Text ())
  , cssLookupSession :: Text -> IO (Either Text (Maybe SessionRecord))
  , cssDeleteSession :: Text -> IO (Either Text ())
  , cssClaimDedup :: ByteString -> Int -> IO (Either Text Bool)
  , cssIncrementRateLimit :: Text -> Int -> IO (Either Text Int)
  , cssIsHealthy :: IO Bool
  , cssClose :: IO ()
  }

-- | Default zero-overhead single-node 't:ClusterStateStore' (all remote calls are no-ops).
localOnlyClusterStore :: ClusterStateStore
localOnlyClusterStore =
  ClusterStateStore
    { cssPutChallengePin = \_ _ _ _ -> pure (Right ())
    , cssLookupChallengePin = \_ _ -> pure (Right Nothing)
    , cssPutSession = \_ _ -> pure (Right ())
    , cssLookupSession = \_ -> pure (Right Nothing)
    , cssDeleteSession = \_ -> pure (Right ())
    , cssClaimDedup = \_ _ -> pure (Right True)
    , cssIncrementRateLimit = \_ _ -> pure (Right 1)
    , cssIsHealthy = pure True
    , cssClose = pure ()
    }

-- | Create a Redis\/Valkey-backed 't:ClusterStateStore' with strict timeouts
-- and automatic circuit-breaker fail-open behaviour.
newRedisClusterStateStore :: ClusterConfig -> IO ClusterStateStore
newRedisClusterStateStore cfg = do
  pool <-
    newRedisPool
      RedisConfig
        { rcHost = ccHost cfg
        , rcPort = ccPort cfg
        , rcUsername = ccUsername cfg
        , rcPassword = ccPassword cfg
        , rcDb = ccDb cfg
        , rcTimeoutMs = ccTimeoutMs cfg
        , rcCircuitCooldownMs = ccCircuitCooldownMs cfg
        , rcTls = ccTls cfg
        }
  let pfx = TE.encodeUtf8 (ccKeyPrefix cfg)
      pinKey (ClientId cid) st = pfx <> ":pin:" <> TE.encodeUtf8 cid <> ":" <> toHex st
      sessKey sid = pfx <> ":sess:" <> TE.encodeUtf8 sid
      dedupKey k = pfx <> ":dedup:" <> toHex k
      rlKey k = pfx <> ":rl:" <> TE.encodeUtf8 k
  pure
    ClusterStateStore
      { cssPutChallengePin = \cid st (TargetId tid) ttlSec ->
          redisSetEx pool (pinKey cid st) (TE.encodeUtf8 tid) ttlSec
      , cssLookupChallengePin = \cid st ->
          fmap (fmap (TargetId . TE.decodeUtf8With (\_ _ -> Just '?'))) <$> redisGet pool (pinKey cid st)
      , cssPutSession = \rec ttlSec ->
          redisSetEx pool (sessKey (srSid rec)) (BL.toStrict (encode rec)) ttlSec
      , cssLookupSession = \sid -> do
          eRaw <- redisGet pool (sessKey sid)
          pure $ case eRaw of
            Left err -> Left err
            Right Nothing -> Right Nothing
            Right (Just raw) ->
              case eitherDecodeStrict' raw of
                Left decErr -> Left ("Corrupt cluster session JSON: " <> TE.decodeUtf8With (\_ _ -> Just '?') (BS8.pack decErr))
                Right rec -> Right (Just rec)
      , cssDeleteSession = \sid ->
          fmap (const ()) <$> redisDel pool (sessKey sid)
      , cssClaimDedup = \k ttlSec ->
          redisSetNxEx pool (dedupKey k) "1" ttlSec
      , cssIncrementRateLimit = \k ttlSec ->
          redisIncrEx pool (rlKey k) ttlSec
      , cssIsHealthy = redisIsHealthy pool
      , cssClose = closeRedisPool pool
      }
  where
    srSid = srAcctSessionId
    toHex bs = BS8.pack (concatMap (printf "%02x") (BS.unpack bs))
