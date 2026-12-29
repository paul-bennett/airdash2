{-# LANGUAGE OverloadedStrings #-}
{-# OPTIONS_GHC -O2 #-}

-- |
-- Module      : Airdash.ClientStore
-- Description : Pluggable dynamic NAS client store, TTL/negative caching, and dual-secret rotation (#168)
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Abstracts RADIUS client (NAS) lookup and runtime management behind a
-- zero-overhead STM-backed 't:ClientStore' supporting:
--
--   * Static YAML client definitions refreshed atomically on @SIGHUP@ reload.
--   * Runtime CRUD overlay (upsert, dual-secret rotation overlap, and deletion)
--     exposed via the opt-in Admin Control API (@\/v1\/clients@).
--   * Optional external dynamic client resolver with bounded positive TTL and
--     negative-lookup caching to prevent lookup-amplification DoS.
--   * Pure dual-secret verification ('selectClientSecret') and redacted JSON
--     serialisation ('redactManagedClient').
module Airdash.ClientStore
  ( -- * Types
    ClientSource (..)
  , SecondarySecret (..)
  , ManagedClient (..)
  , DynamicClientCacheConfig (..)
  , defaultDynamicClientCacheConfig
  , ClientStoreMetrics (..)
  , ClientStore

    -- * Construction
  , newClientStore
  , newDynamicClientStore

    -- * Runtime Management & Lookups
  , csSetStaticClients
  , csListClients
  , csListClientDefs
  , csGetClient
  , csUpsertClient
  , csDeleteClient
  , csRotateClientSecret
  , csLookupClient
  , csGetMetrics

    -- * Pure Dual-Secret Verification & Redaction
  , isSecondarySecretActive
  , selectClientSecret
  , redactManagedClient
  ) where

import Airdash.Config (matchClientCert)
import Airdash.Types
import Control.Concurrent.STM
import Data.Aeson (Value, object, (.=))
import Data.List (find)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Time.Clock (NominalDiffTime, UTCTime, addUTCTime, getCurrentTime)
import Data.X509 qualified as X509
import Network.ProtoDict (Dictionary)
import Network.Radius'.Crypto
  ( validateStrictMessageAuthenticator
  , verifyRequestAuth
  )
import Network.Radius'.Types (Packet (..), SharedSecret (..), usesZeroAuthRequestHash, zeroAuthenticator)

-- | Origin of a managed NAS client entry.
data ClientSource
  = -- | Loaded from static YAML configuration.
    ClientStatic
  | -- | Created or overridden at runtime via the Admin Control API.
    ClientRuntime
  | -- | Resolved dynamically from an external client source (cached with TTL).
    ClientDynamic
  deriving stock (Eq, Show)

clientSourceText :: ClientSource -> Text
clientSourceText ClientStatic = "static"
clientSourceText ClientRuntime = "runtime"
clientSourceText ClientDynamic = "dynamic"

-- | Secondary shared secret used during zero-downtime secret rotation overlap.
data SecondarySecret = SecondarySecret
  { ssSecret :: !SharedSecret
  , ssExpiresAt :: !(Maybe UTCTime)
  -- ^ Optional UTC expiry timestamp; @Nothing@ means no automatic expiry.
  }
  deriving stock (Eq)

instance Show SecondarySecret where
  show ss =
    "SecondarySecret {ssSecret = <redacted>, ssExpiresAt = "
      <> show (ssExpiresAt ss)
      <> "}"

-- | Managed NAS client entry pairing a 't:ClientDef' with optional rotation
-- secondary secret and provenance.
data ManagedClient = ManagedClient
  { mcClient :: !ClientDef
  , mcSecondary :: !(Maybe SecondarySecret)
  , mcSource :: !ClientSource
  }
  deriving stock (Eq, Show)

-- | Configuration for the bounded positive/negative external dynamic client cache.
data DynamicClientCacheConfig = DynamicClientCacheConfig
  { dccPositiveTtlSec :: !Int
  -- ^ TTL in seconds for positive dynamic client lookups (default @300@).
  , dccNegativeTtlSec :: !Int
  -- ^ TTL in seconds for negative (not-found) lookups to prevent DoS amplification (default @30@).
  , dccMaxEntries :: !Int
  -- ^ Maximum cached IP entries across positive and negative caches (default @4096@).
  }
  deriving stock (Eq, Show)

-- | Default dynamic client cache settings (300 s positive, 30 s negative, 4096 entries).
defaultDynamicClientCacheConfig :: DynamicClientCacheConfig
defaultDynamicClientCacheConfig =
  DynamicClientCacheConfig
    { dccPositiveTtlSec = 300
    , dccNegativeTtlSec = 30
    , dccMaxEntries = 4096
    }

-- | Snapshot counters for 't:ClientStore' observability.
data ClientStoreMetrics = ClientStoreMetrics
  { csmCacheHits :: !Int
  , csmCacheMisses :: !Int
  , csmNegativeHits :: !Int
  , csmDynamicLookups :: !Int
  }
  deriving stock (Eq, Show)

data CacheEntry = CacheEntry
  { ceValue :: !(Maybe ManagedClient)
  , ceExpiresAt :: !UTCTime
  }

data ClientStoreState = ClientStoreState
  { cssStatic :: ![ClientDef]
  , cssOverlay :: !(Map ClientId ManagedClient)
  , cssDeleted :: !(Set ClientId)
  , cssMerged :: ![ManagedClient]
  , cssMergedDefs :: ![ClientDef]
  , cssSecondaryById :: !(Map ClientId SecondarySecret)
  , cssExactByHost :: !(Map Text [ClientDef])
  , cssHasWildcardOrCidr :: !Bool
  }

isExactHostAddr :: Text -> Bool
isExactHostAddr addr =
  addr /= "*" && not (T.isInfixOf "/" addr)

rebuildMerged :: [ClientDef] -> Map ClientId ManagedClient -> Set ClientId -> ClientStoreState
rebuildMerged statics overlay deleted =
  let staticManaged =
        [ ManagedClient c Nothing ClientStatic
        | c <- statics
        , not (Set.member (cdId c) deleted)
        , not (Map.member (cdId c) overlay)
        ]
      runtimeManaged =
        [ mc
        | (cid, mc) <- Map.toList overlay
        , not (Set.member cid deleted)
        ]
      -- Runtime overlay entries take precedence over static entries in match order.
      merged = runtimeManaged <> staticManaged
      mergedDefs = map mcClient merged
      secMap =
        Map.fromList
          [ (cdId (mcClient mc), sec)
          | mc <- merged
          , Just sec <- [mcSecondary mc]
          ]
      hasWildOrCidr = any (not . isExactHostAddr . cdAddress) mergedDefs
      exactMap =
        if hasWildOrCidr
          then Map.empty
          else foldr (\c -> Map.insertWith (<>) (cdAddress c) [c]) Map.empty mergedDefs
   in ClientStoreState
        { cssStatic = statics
        , cssOverlay = overlay
        , cssDeleted = deleted
        , cssMerged = merged
        , cssMergedDefs = mergedDefs
        , cssSecondaryById = secMap
        , cssExactByHost = exactMap
        , cssHasWildcardOrCidr = hasWildOrCidr
        }

-- | Concurrent STM-backed NAS client store supporting static YAML clients,
-- runtime Admin API mutations, dual-secret rotation, and optional external
-- dynamic lookup with bounded positive/negative TTL caching.
data ClientStore = ClientStore
  { csState :: !(TVar ClientStoreState)
  , csCache :: !(TVar (Map Text CacheEntry))
  , csCacheCfg :: !DynamicClientCacheConfig
  , csResolver :: !(Maybe (PeerAddr -> IO (Maybe ManagedClient)))
  , csMetrics :: !(TVar ClientStoreMetrics)
  }

-- | Create a zero-overhead STM 't:ClientStore' initialised from static YAML clients.
newClientStore :: [ClientDef] -> IO ClientStore
newClientStore statics = do
  stVar <- newTVarIO (rebuildMerged statics Map.empty Set.empty)
  cacheVar <- newTVarIO Map.empty
  metVar <- newTVarIO (ClientStoreMetrics 0 0 0 0)
  pure
    ClientStore
      { csState = stVar
      , csCache = cacheVar
      , csCacheCfg = defaultDynamicClientCacheConfig
      , csResolver = Nothing
      , csMetrics = metVar
      }

-- | Create a 't:ClientStore' with an external dynamic client resolver backed
-- by a bounded positive/negative TTL cache.
newDynamicClientStore ::
  [ClientDef] ->
  DynamicClientCacheConfig ->
  (PeerAddr -> IO (Maybe ManagedClient)) ->
  IO ClientStore
newDynamicClientStore statics cfg resolver = do
  stVar <- newTVarIO (rebuildMerged statics Map.empty Set.empty)
  cacheVar <- newTVarIO Map.empty
  metVar <- newTVarIO (ClientStoreMetrics 0 0 0 0)
  pure
    ClientStore
      { csState = stVar
      , csCache = cacheVar
      , csCacheCfg = cfg
      , csResolver = Just resolver
      , csMetrics = metVar
      }

-- | Atomically replace the static YAML base client list (e.g. on @SIGHUP@
-- reload) while preserving runtime overlay mutations.
csSetStaticClients :: ClientStore -> [ClientDef] -> IO ()
csSetStaticClients store newStatics =
  atomically $ modifyTVar' (csState store) $ \st ->
    rebuildMerged newStatics (cssOverlay st) (cssDeleted st)

-- | List all currently active 't:ManagedClient' entries.
csListClients :: ClientStore -> IO [ManagedClient]
csListClients store = cssMerged <$> readTVarIO (csState store)

-- | List all currently active 't:ClientDef' entries (fast single-'TVar' read).
csListClientDefs :: ClientStore -> IO [ClientDef]
csListClientDefs store = cssMergedDefs <$> readTVarIO (csState store)

-- | Look up a single active 't:ManagedClient' by 't:ClientId'.
csGetClient :: ClientStore -> ClientId -> IO (Maybe ManagedClient)
csGetClient store cid = do
  st <- readTVarIO (csState store)
  pure (find (\mc -> cdId (mcClient mc) == cid) (cssMerged st))

-- | Insert or update a NAS client in the runtime overlay. Returns @True@ if an
-- existing active client with the same 't:ClientId' was updated, or @False@ if
-- a new client was created.
csUpsertClient :: ClientStore -> ClientDef -> Maybe SecondarySecret -> IO Bool
csUpsertClient store cdef mSec =
  atomically $ do
    st <- readTVar (csState store)
    let cid = cdId cdef
        existed = any (\existing -> cdId (mcClient existing) == cid) (cssMerged st)
        mc = ManagedClient cdef mSec ClientRuntime
        overlay' = Map.insert cid mc (cssOverlay st)
        deleted' = Set.delete cid (cssDeleted st)
    writeTVar (csState store) (rebuildMerged (cssStatic st) overlay' deleted')
    pure existed

-- | Delete a NAS client by 't:ClientId' (whether static or runtime). Returns
-- @True@ if the client existed and was removed, @False@ otherwise.
csDeleteClient :: ClientStore -> ClientId -> IO Bool
csDeleteClient store cid =
  atomically $ do
    st <- readTVar (csState store)
    let existed = any (\mc -> cdId (mcClient mc) == cid) (cssMerged st)
    if not existed
      then pure False
      else do
        let overlay' = Map.delete cid (cssOverlay st)
            deleted' = Set.insert cid (cssDeleted st)
        writeTVar (csState store) (rebuildMerged (cssStatic st) overlay' deleted')
        pure True

-- | Atomically rotate a client's shared secret: moves the current primary
-- secret into 'mcSecondary' (with optional UTC expiry) and promotes @newSecret@
-- to primary.
csRotateClientSecret ::
  ClientStore ->
  ClientId ->
  SharedSecret ->
  Maybe UTCTime ->
  IO (Either Text ManagedClient)
csRotateClientSecret store cid newSecret mExpiresAt =
  atomically $ do
    st <- readTVar (csState store)
    case find (\mc -> cdId (mcClient mc) == cid) (cssMerged st) of
      Nothing -> pure (Left ("Client not found: " <> unClientId cid))
      Just existing -> do
        let oldDef = mcClient existing
            rotatedDef = oldDef {cdSecret = newSecret}
            secEntry = SecondarySecret (cdSecret oldDef) mExpiresAt
            updated =
              ManagedClient
                { mcClient = rotatedDef
                , mcSecondary = Just secEntry
                , mcSource = ClientRuntime
                }
            overlay' = Map.insert cid updated (cssOverlay st)
            deleted' = Set.delete cid (cssDeleted st)
        writeTVar (csState store) (rebuildMerged (cssStatic st) overlay' deleted')
        pure (Right updated)

-- | Look up a peer against static/runtime clients first, falling back to the
-- optional external dynamic resolver with bounded positive/negative TTL cache.
csLookupClient ::
  ClientStore ->
  Maybe X509.SignedCertificate ->
  PeerAddr ->
  TransportKind ->
  ListenerRole ->
  IO (Maybe (RequestContext, Maybe SecondarySecret))
csLookupClient store mLeaf peer transport role = do
  st <- readTVarIO (csState store)
  let candidates =
        if cssHasWildcardOrCidr st
          then cssMergedDefs st
          else Map.findWithDefault [] (paHost peer) (cssExactByHost st)
  case matchClientCert candidates mLeaf peer transport role of
    Just ctx -> do
      let cid = cdId (rcClient ctx)
      pure (Just (ctx, Map.lookup cid (cssSecondaryById st)))
    Nothing ->
      case csResolver store of
        Nothing -> pure Nothing
        Just resolver -> lookupDynamic store resolver mLeaf peer transport role

lookupDynamic ::
  ClientStore ->
  (PeerAddr -> IO (Maybe ManagedClient)) ->
  Maybe X509.SignedCertificate ->
  PeerAddr ->
  TransportKind ->
  ListenerRole ->
  IO (Maybe (RequestContext, Maybe SecondarySecret))
lookupDynamic store resolver mLeaf peer transport role = do
  now <- getCurrentTime
  let key = paHost peer
  mCached <- atomically $ do
    cm <- readTVar (csCache store)
    case Map.lookup key cm of
      Just ce
        | ceExpiresAt ce > now -> do
            modifyTVar' (csMetrics store) $ \m ->
              case ceValue ce of
                Just _ -> m {csmCacheHits = csmCacheHits m + 1}
                Nothing -> m {csmNegativeHits = csmNegativeHits m + 1}
            pure (Just (ceValue ce))
        | otherwise -> do
            writeTVar (csCache store) (Map.delete key cm)
            modifyTVar' (csMetrics store) $ \m -> m {csmCacheMisses = csmCacheMisses m + 1}
            pure Nothing
      Nothing -> do
        modifyTVar' (csMetrics store) $ \m -> m {csmCacheMisses = csmCacheMisses m + 1}
        pure Nothing
  case mCached of
    Just Nothing -> pure Nothing
    Just (Just mc) -> pure (matchManaged mc)
    Nothing -> do
      atomically $ modifyTVar' (csMetrics store) $ \m -> m {csmDynamicLookups = csmDynamicLookups m + 1}
      mFound <- resolver peer
      let cfg = csCacheCfg store
          ttlSec = maybe (dccNegativeTtlSec cfg) (const (dccPositiveTtlSec cfg)) mFound
          expAt = addUTCTime (fromIntegral (max 1 ttlSec) :: NominalDiffTime) now
          entry = CacheEntry (fmap (\mc -> mc {mcSource = ClientDynamic}) mFound) expAt
      atomically $ modifyTVar' (csCache store) $ \cm ->
        let pruned = Map.filter (\e -> ceExpiresAt e > now) cm
            capped =
              if Map.size pruned >= max 1 (dccMaxEntries cfg)
                then Map.deleteMin pruned
                else pruned
         in Map.insert key entry capped
      pure (mFound >>= matchManaged)
  where
    matchManaged mc =
      case matchClientCert [mcClient mc] mLeaf peer transport role of
        Nothing -> Nothing
        Just ctx -> Just (ctx, mcSecondary mc)

-- | Read current dynamic cache metrics snapshot.
csGetMetrics :: ClientStore -> IO ClientStoreMetrics
csGetMetrics store = readTVarIO (csMetrics store)

-- | Return @True@ if a 't:SecondarySecret' has not expired at @now@.
isSecondarySecretActive :: UTCTime -> SecondarySecret -> Bool
isSecondarySecretActive now ss =
  case ssExpiresAt ss of
    Nothing -> True
    Just expAt -> now < expAt

-- | Pure dual-secret packet authentication selector.
--
-- Tries the client's primary 'cdSecret' first; if that fails and an unexpired
-- 't:SecondarySecret' is present, tries the secondary secret. Returns
-- @Just (matchedSecret, usedSecondary)@ on success or @Nothing@ if neither
-- secret authenticates the packet.
selectClientSecret ::
  Dictionary ->
  SecurityConfig ->
  UTCTime ->
  ClientDef ->
  Maybe SecondarySecret ->
  Packet ->
  Maybe (SharedSecret, Bool)
selectClientSecret dict secCfg now client mSec pkt
  | verifies (cdSecret client) = Just (cdSecret client, False)
  | Just ss <- mSec
  , isSecondarySecretActive now ss
  , verifies (ssSecret ss) =
      Just (ssSecret ss, True)
  | otherwise = Nothing
  where
    verifies sec =
      let authOk = verifyRequestAuth sec pkt
          authForHmac =
            if usesZeroAuthRequestHash (pktCode pkt)
              then zeroAuthenticator
              else pktAuthenticator pkt
          maOk =
            case validateStrictMessageAuthenticator
              dict
              sec
              authForHmac
              (secRequireMessageAuthenticator secCfg)
              (secRequireMessageAuthenticatorAll secCfg)
              (secLimitProxyState secCfg)
              pkt of
              Right () -> True
              Left _ -> False
       in authOk && maOk

-- | Serialise a 't:ManagedClient' to JSON with all shared secrets strictly
-- redacted (safe for Admin API responses and structured audit logs).
redactManagedClient :: ManagedClient -> Value
redactManagedClient mc =
  let c = mcClient mc
   in object
        [ "id" .= unClientId (cdId c)
        , "name" .= cdName c
        , "address" .= cdAddress c
        , "source" .= clientSourceText (mcSource mc)
        , "has_secondary_secret" .= maybe False (const True) (mcSecondary mc)
        , "secondary_secret_expires_at" .= (mcSecondary mc >>= ssExpiresAt)
        , "reverse_coa" .= cdReverseCoa c
        , "coa_port" .= cdCoaPort c
        , "has_coa_secret" .= maybe False (const True) (cdCoaSecret c)
        , "attr_filter" .= cdAttrFilter c
        , "cert_match" .= cdCertMatch c
        ]
