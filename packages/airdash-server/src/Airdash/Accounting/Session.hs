{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Accounting.Session
-- Description : Sharded, TTL- and capacity-bounded RFC 5176 accounting session table
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Maintains active RADIUS accounting sessions in memory using CSPRNG-salted
-- STM shards with @O(log N)@ TTL expiration, oldest-entry capacity eviction,
-- and per-shard secondary indexing by @User-Name@ for lock-free multi-session
-- lookups and targeted RFC 5176 CoA/Disconnect origination.
module Airdash.Accounting.Session
  ( SessionRecord (..)
  , SessionTable
  , defaultMaxSessionsPerShard
  , newSessionTable
  , newSessionTableBounded
  , SessionClusterHooks (..)
  , attachSessionCluster
  , upsertSession
  , deleteSession
  , lookupSession
  , lookupSessionsByUser
  , listSessions
  , sweepSessionTable
  , sessionTableEntryCount
  , ingestAccountingPacket

    -- * RFC 5176 Authorize-Only Validation & State Registry
  , AuthorizeOnlyStore
  , defaultAuthorizeOnlyTtlSec
  , defaultMaxAuthorizeOnlyEntries
  , newAuthorizeOnlyStore
  , issueAuthorizeOnlyState
  , lookupAuthorizeOnlyState
  , consumeAuthorizeOnlyState
  , sweepAuthorizeOnlyStore
  , authorizeOnlyStoreEntryCount
  , isAuthorizeOnlyRequest
  , validateAuthorizeOnlyRequest
  ) where

import Control.Concurrent.STM
import Crypto.Random (getRandomBytes)
import Data.Aeson (FromJSON (..), ToJSON (..), object, withObject, (.:), (.:?), (.=))
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Hashable (hashWithSalt)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (mapMaybe)
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Time (UTCTime)
import Data.Vector (Vector)
import Data.Vector qualified as V
import Data.Word (Word16, Word32, Word64)
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Attribute (getAttrByName, getAttrsByName)
import Network.Radius'.Crypto (hasMessageAuthenticator)
import Network.Radius'.Types
  ( AttrValue (..)
  , IPv4 (..)
  , IPv6 (..)
  , IPv6Prefix (..)
  , Packet (..)
  , PacketCode (..)
  , RadiusProtocolVersion (..)
  , formatIPv4
  )
import Text.Printf (printf)
import Airdash.Types (ClientDef (..), ClientId (..), PeerAddr (..), RequestContext (..))

-- | Active RADIUS accounting session tracked from @Accounting-Request@ packets
-- (Start / Interim-Update) until @Accounting-Stop@ or TTL expiry.
data SessionRecord = SessionRecord
  { srAcctSessionId :: !Text
  -- ^ Primary RFC 2866 @Acct-Session-Id@ (Attr 44) key.
  , srAcctMultiSessionId :: !(Maybe Text)
  -- ^ Optional RFC 2866 @Acct-Multi-Session-Id@ (Attr 50).
  , srClientId :: !ClientId
  -- ^ Logical 't:ClientId' of the NAS that originated the accounting packets.
  , srPeer :: !PeerAddr
  -- ^ Source network peer address of the originating NAS.
  , srUserName :: !(Maybe Text)
  -- ^ Optional @User-Name@ (Attr 1) associated with the session.
  , srNasIdentifier :: !(Maybe Text)
  -- ^ Optional @NAS-Identifier@ (Attr 32).
  , srNasIpAddress :: !(Maybe Text)
  -- ^ Optional @NAS-IP-Address@ (Attr 4) formatted as dotted-quad text.
  , srNasIpv6Address :: !(Maybe Text)
  -- ^ Optional @NAS-IPv6-Address@ (Attr 95) formatted as IPv6 text.
  , srFramedIpAddress :: !(Maybe Text)
  -- ^ Optional @Framed-IP-Address@ (Attr 8) formatted as dotted-quad text.
  , srFramedIpv6Prefix :: !(Maybe Text)
  -- ^ Optional @Framed-IPv6-Prefix@ (Attr 97) formatted as CIDR text.
  , srStartedAt :: !UTCTime
  -- ^ Wall-clock timestamp when the session was first recorded.
  , srLastSeenAt :: !UTCTime
  -- ^ Wall-clock timestamp of the most recent accounting update for this session.
  }
  deriving stock (Eq, Show)

instance ToJSON SessionRecord where
  toJSON sr =
    object
      [ "acct_session_id" .= srAcctSessionId sr
      , "acct_multi_session_id" .= srAcctMultiSessionId sr
      , "client_id" .= unClientId (srClientId sr)
      , "peer_host" .= paHost (srPeer sr)
      , "peer_port" .= paPort (srPeer sr)
      , "user_name" .= srUserName sr
      , "nas_identifier" .= srNasIdentifier sr
      , "nas_ip_address" .= srNasIpAddress sr
      , "nas_ipv6_address" .= srNasIpv6Address sr
      , "framed_ip_address" .= srFramedIpAddress sr
      , "framed_ipv6_prefix" .= srFramedIpv6Prefix sr
      , "started_at" .= srStartedAt sr
      , "last_seen_at" .= srLastSeenAt sr
      ]

instance FromJSON SessionRecord where
  parseJSON = withObject "SessionRecord" $ \o -> do
    pHost <- o .: "peer_host"
    pPort <- o .: "peer_port"
    cidTxt <- o .: "client_id"
    SessionRecord
      <$> o .: "acct_session_id"
      <*> o .:? "acct_multi_session_id"
      <*> pure (ClientId cidTxt)
      <*> pure (PeerAddr pHost pPort)
      <*> o .:? "user_name"
      <*> o .:? "nas_identifier"
      <*> o .:? "nas_ip_address"
      <*> o .:? "nas_ipv6_address"
      <*> o .:? "framed_ip_address"
      <*> o .:? "framed_ipv6_prefix"
      <*> o .: "started_at"
      <*> o .: "last_seen_at"

-- | Optional fail-open distributed cluster hooks for cross-node session sharing (#169).
data SessionClusterHooks = SessionClusterHooks
  { schPut :: SessionRecord -> Int -> IO ()
  , schLookup :: Text -> IO (Maybe SessionRecord)
  , schDelete :: Text -> IO ()
  }

data SessionEntry = SessionEntry
  { seRecord :: !SessionRecord
  , seExpiryNs :: !Word64
  }
  deriving stock (Eq, Show)

data SessionShard = SessionShard
  { ssByKey :: !(Map Text SessionEntry)
  , ssByExpiry :: !(Set (Word64, Text))
  , ssByUser :: !(Map Text (Set Text))
  }

emptySessionShard :: SessionShard
emptySessionShard = SessionShard Map.empty Set.empty Map.empty

-- | Opaque sharded, TTL- and capacity-bounded STM accounting session store.
data SessionTable = SessionTable
  { stShardsVec :: !(Vector (TVar SessionShard))
  , stTtlNs :: !Word64
  , stTtlSec :: !Int
  , stMaxPerShard :: !Int
  , stHashSalt :: !Int
  , stCluster :: !(TVar (Maybe SessionClusterHooks))
  }

-- | Default maximum sessions retained per shard (@4096@ entries).
defaultMaxSessionsPerShard :: Int
defaultMaxSessionsPerShard = 4096

-- | Create a 't:SessionTable' with the given shard count, session TTL (seconds),
-- and 'defaultMaxSessionsPerShard' capacity per shard.
newSessionTable :: Int -> Int -> IO SessionTable
newSessionTable numShards ttlSec =
  newSessionTableBounded numShards ttlSec defaultMaxSessionsPerShard

-- | Create a 't:SessionTable' with explicit shard count, TTL (seconds), and
-- per-shard session capacity cap.
newSessionTableBounded :: Int -> Int -> Int -> IO SessionTable
newSessionTableBounded numShards ttlSec maxPerShard = do
  let n = max 1 numShards
      effTtlSec = max 1 ttlSec
      ttlNs = fromIntegral effTtlSec * 1_000_000_000
      cap = max 1 maxPerShard
  saltBytes <- getRandomBytes 8 :: IO ByteString
  let salt64 = BS.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) (0 :: Word64) saltBytes
      salt = fromIntegral salt64 :: Int
  shards <- V.replicateM n (newTVarIO emptySessionShard)
  clVar <- newTVarIO Nothing
  pure
    SessionTable
      { stShardsVec = shards
      , stTtlNs = ttlNs
      , stTtlSec = effTtlSec
      , stMaxPerShard = cap
      , stHashSalt = salt
      , stCluster = clVar
      }

-- | Attach optional distributed cluster replication hooks to a 't:SessionTable' (#169).
attachSessionCluster :: SessionTable -> Maybe SessionClusterHooks -> IO ()
attachSessionCluster tbl mHooks = atomically (writeTVar (stCluster tbl) mHooks)

shardFor :: SessionTable -> Text -> TVar SessionShard
shardFor tbl sid =
  let h = hashWithSalt (stHashSalt tbl) sid
      n = V.length (stShardsVec tbl)
      idx = ((h `mod` n) + n) `mod` n
   in stShardsVec tbl V.! idx

addUserIndex :: Maybe Text -> Text -> Map Text (Set Text) -> Map Text (Set Text)
addUserIndex Nothing _ m = m
addUserIndex (Just u) sid m = Map.insertWith Set.union u (Set.singleton sid) m

removeUserIndex :: Maybe Text -> Text -> Map Text (Set Text) -> Map Text (Set Text)
removeUserIndex Nothing _ m = m
removeUserIndex (Just u) sid m =
  Map.update
    ( \s ->
        let s' = Set.delete sid s
         in if Set.null s' then Nothing else Just s'
    )
    u
    m

removeEntryFromShard :: Text -> SessionEntry -> SessionShard -> SessionShard
removeEntryFromShard sid old sh =
  SessionShard
    { ssByKey = Map.delete sid (ssByKey sh)
    , ssByExpiry = Set.delete (seExpiryNs old, sid) (ssByExpiry sh)
    , ssByUser = removeUserIndex (srUserName (seRecord old)) sid (ssByUser sh)
    }

upsertSessionLocal :: SessionTable -> SessionRecord -> IO SessionRecord
upsertSessionLocal tbl rec = do
  now <- getMonotonicTimeNSec
  let sid = srAcctSessionId rec
      expAt = now + stTtlNs tbl
      cap = stMaxPerShard tbl
      var = shardFor tbl sid
  atomically $ do
    sh0 <- readTVar var
    let (mergedRec, sh1) =
          case Map.lookup sid (ssByKey sh0) of
            Nothing -> (rec, sh0)
            Just old ->
              let shDel = removeEntryFromShard sid old sh0
                  prev = seRecord old
                  merged =
                    if seExpiryNs old > now
                      then
                        rec
                          { srStartedAt = srStartedAt prev
                          , srAcctMultiSessionId = maybe (srAcctMultiSessionId prev) Just (srAcctMultiSessionId rec)
                          , srUserName = maybe (srUserName prev) Just (srUserName rec)
                          , srNasIdentifier = maybe (srNasIdentifier prev) Just (srNasIdentifier rec)
                          , srNasIpAddress = maybe (srNasIpAddress prev) Just (srNasIpAddress rec)
                          , srNasIpv6Address = maybe (srNasIpv6Address prev) Just (srNasIpv6Address rec)
                          , srFramedIpAddress = maybe (srFramedIpAddress prev) Just (srFramedIpAddress rec)
                          , srFramedIpv6Prefix = maybe (srFramedIpv6Prefix prev) Just (srFramedIpv6Prefix rec)
                          }
                      else rec
               in (merged, shDel)
        sh2 = evictForInsert now cap sh1
        sh3 =
          SessionShard
            { ssByKey = Map.insert sid (SessionEntry mergedRec expAt) (ssByKey sh2)
            , ssByExpiry = Set.insert (expAt, sid) (ssByExpiry sh2)
            , ssByUser = addUserIndex (srUserName mergedRec) sid (ssByUser sh2)
            }
    writeTVar var sh3
    pure mergedRec
  where
    evictForInsert now cap sh
      | Map.size (ssByKey sh) < cap =
          case Set.minView (ssByExpiry sh) of
            Just ((e, k), _) | e <= now ->
              case Map.lookup k (ssByKey sh) of
                Just old -> evictForInsert now cap (removeEntryFromShard k old sh)
                Nothing -> evictForInsert now cap sh {ssByExpiry = Set.delete (e, k) (ssByExpiry sh)}
            _ -> sh
      | otherwise =
          case Set.minView (ssByExpiry sh) of
            Nothing -> sh
            Just ((e, k), _) ->
              case Map.lookup k (ssByKey sh) of
                Just old -> evictForInsert now cap (removeEntryFromShard k old sh)
                Nothing -> evictForInsert now cap sh {ssByExpiry = Set.delete (e, k) (ssByExpiry sh)}

-- | Insert a new session or update an existing session keyed by 'srAcctSessionId'.
-- When updating a non-expired existing session, preserves the original 'srStartedAt'
-- and keeps optional fields when the update omits them; refreshes TTL and evicts
-- expired or oldest sessions if the shard is at capacity.
upsertSession :: SessionTable -> SessionRecord -> IO ()
upsertSession tbl rec = do
  mergedRec <- upsertSessionLocal tbl rec
  mHooks <- readTVarIO (stCluster tbl)
  case mHooks of
    Nothing -> pure ()
    Just hooks -> schPut hooks mergedRec (stTtlSec tbl)

-- | Remove a session by @Acct-Session-Id@ (e.g. on @Accounting-Stop@).
-- Returns @True@ if a matching entry existed and was deleted.
deleteSession :: SessionTable -> Text -> IO Bool
deleteSession tbl sid = do
  existed <- atomically $ do
    let var = shardFor tbl sid
    sh <- readTVar var
    case Map.lookup sid (ssByKey sh) of
      Nothing -> pure False
      Just old -> do
        writeTVar var (removeEntryFromShard sid old sh)
        pure True
  mHooks <- readTVarIO (stCluster tbl)
  case mHooks of
    Nothing -> pure ()
    Just hooks -> schDelete hooks sid
  pure existed

-- | Look up an active session by @Acct-Session-Id@, lazily removing it if expired.
-- Falls back to the optional cluster store on local miss and warms local STM on hit.
lookupSession :: SessionTable -> Text -> IO (Maybe SessionRecord)
lookupSession tbl sid = do
  now <- getMonotonicTimeNSec
  let var = shardFor tbl sid
  mLocal <- atomically $ do
    sh <- readTVar var
    case Map.lookup sid (ssByKey sh) of
      Just entry | seExpiryNs entry > now -> pure (Just (seRecord entry))
      Just old -> do
        writeTVar var (removeEntryFromShard sid old sh)
        pure Nothing
      Nothing -> pure Nothing
  case mLocal of
    Just r -> pure (Just r)
    Nothing -> do
      mHooks <- readTVarIO (stCluster tbl)
      case mHooks of
        Nothing -> pure Nothing
        Just hooks -> do
          mRemote <- schLookup hooks sid
          case mRemote of
            Nothing -> pure Nothing
            Just rec -> do
              _ <- upsertSessionLocal tbl rec
              pure (Just rec)

-- | Look up all active (non-expired) sessions belonging to a @User-Name@ across every shard.
lookupSessionsByUser :: SessionTable -> Text -> IO [SessionRecord]
lookupSessionsByUser tbl uname = do
  now <- getMonotonicTimeNSec
  V.foldM (collectShard now) [] (stShardsVec tbl)
  where
    collectShard now acc var = do
      matches <- atomically $ do
        sh <- readTVar var
        case Map.lookup uname (ssByUser sh) of
          Nothing -> pure []
          Just sids ->
            pure $
              mapMaybe
                ( \sid ->
                    case Map.lookup sid (ssByKey sh) of
                      Just e | seExpiryNs e > now -> Just (seRecord e)
                      _ -> Nothing
                )
                (Set.toList sids)
      pure (acc <> matches)

-- | Return up to @maxResults@ active (non-expired) sessions across all shards
-- (@<= 0@ returns all active sessions).
listSessions :: SessionTable -> Int -> IO [SessionRecord]
listSessions tbl limit = do
  now <- getMonotonicTimeNSec
  let go acc [] = pure (reverse acc)
      go acc (var : rest)
        | limit > 0 && length acc >= limit = pure (take limit (reverse acc))
        | otherwise = do
            live <- atomically $ do
              sh <- readTVar var
              pure [seRecord e | e <- Map.elems (ssByKey sh), seExpiryNs e > now]
            let acc' = foldl' (\a r -> r : a) acc live
            if limit > 0 && length acc' >= limit
              then pure (take limit (reverse acc'))
              else go acc' rest
  go [] (V.toList (stShardsVec tbl))

-- | Evict all expired sessions across every shard and return the total count removed.
sweepSessionTable :: SessionTable -> IO Int
sweepSessionTable tbl = do
  now <- getMonotonicTimeNSec
  V.foldM (sweepShard now) 0 (stShardsVec tbl)
  where
    sweepShard now acc var = do
      removed <- atomically $ do
        sh <- readTVar var
        let (expiredSet, _) = Set.spanAntitone (\(e, _) -> e <= now) (ssByExpiry sh)
        if Set.null expiredSet
          then pure 0
          else do
            let sh' =
                  Set.foldl'
                    ( \cur (_, sid) ->
                        case Map.lookup sid (ssByKey cur) of
                          Just old | seExpiryNs old <= now -> removeEntryFromShard sid old cur
                          _ -> cur
                    )
                    sh
                    expiredSet
            writeTVar var sh'
            pure (Set.size expiredSet)
      pure (acc + removed)

-- | Return the current total number of entries stored across all shards.
sessionTableEntryCount :: SessionTable -> IO Int
sessionTableEntryCount tbl =
  V.foldM
    (\acc var -> (+ acc) . Map.size . ssByKey <$> readTVarIO var)
    0
    (stShardsVec tbl)

-- | Format a 16-octet IPv6 address into colon-separated hex groups.
formatIPv6Bytes :: ByteString -> Text
formatIPv6Bytes bs =
  let padded = BS.take 16 (bs <> BS.replicate 16 0)
      groupAt i =
        let hi = fromIntegral (BS.index padded (2 * i)) :: Word16
            lo = fromIntegral (BS.index padded (2 * i + 1)) :: Word16
         in T.pack (printf "%x" ((hi `shiftL` 8) .|. lo))
   in T.intercalate ":" [groupAt i | i <- [0 .. 7]]

-- | Ingest an authenticated RFC 2866 @Accounting-Request@ packet into the
-- 't:SessionTable'.
--
--   * @Acct-Status-Type = 1@ (Start) -> inserts\/updates session, returns @Just \"start\"@.
--   * @Acct-Status-Type = 3@ (Interim-Update) -> refreshes session & merges attributes, returns @Just \"interim_update\"@.
--   * @Acct-Status-Type = 2@ (Stop) -> removes session, returns @Just \"stop\"@.
--   * Non-accounting packets, packets missing @Acct-Session-Id@, or other status
--     types (e.g., Accounting-On\/Off) leave the table unchanged and return @Nothing@.
ingestAccountingPacket ::
  Dictionary ->
  SessionTable ->
  RequestContext ->
  UTCTime ->
  Packet ->
  IO (Maybe Text)
ingestAccountingPacket dict tbl ctx nowUtc pkt
  | pktCode pkt /= AccountingRequest = pure Nothing
  | otherwise =
      case getAttrByName dict "Acct-Status-Type" pkt of
        Right (Just (ValWord32 statusType)) ->
          case getTextAttr "Acct-Session-Id" of
            Nothing -> pure Nothing
            Just sid
              | T.null sid -> pure Nothing
              | statusType == 1 || statusType == 3 -> do
                  let rec =
                        SessionRecord
                          { srAcctSessionId = sid
                          , srAcctMultiSessionId = getTextAttr "Acct-Multi-Session-Id"
                          , srClientId = cdId (rcClient ctx)
                          , srPeer = rcPeer ctx
                          , srUserName = getTextAttr "User-Name"
                          , srNasIdentifier = getTextAttr "NAS-Identifier"
                          , srNasIpAddress = getIPv4Attr "NAS-IP-Address"
                          , srNasIpv6Address = getIPv6Attr "NAS-IPv6-Address"
                          , srFramedIpAddress = getIPv4Attr "Framed-IP-Address"
                          , srFramedIpv6Prefix = getIPv6PrefixAttr "Framed-IPv6-Prefix"
                          , srStartedAt = nowUtc
                          , srLastSeenAt = nowUtc
                          }
                  upsertSession tbl rec
                  pure (Just (if statusType == 1 then "start" else "interim_update"))
              | statusType == 2 -> do
                  _ <- deleteSession tbl sid
                  pure (Just "stop")
              | otherwise -> pure Nothing
        _ -> pure Nothing
  where
    getTextAttr name =
      case getAttrByName dict name pkt of
        Right (Just (ValText t)) | not (T.null t) -> Just t
        _ -> Nothing

    getIPv4Attr name =
      case getAttrByName dict name pkt of
        Right (Just (ValIPv4 (IPv4 w))) -> Just (formatIPv4 w)
        _ -> Nothing

    getIPv6Attr name =
      case getAttrByName dict name pkt of
        Right (Just (ValIPv6 (IPv6 bs))) -> Just (formatIPv6Bytes bs)
        _ -> Nothing

    getIPv6PrefixAttr name =
      case getAttrByName dict name pkt of
        Right (Just (ValIPv6Prefix (IPv6Prefix pLen pBytes))) ->
          Just (formatIPv6Bytes pBytes <> "/" <> T.pack (show pLen))
        _ -> Nothing

-- | Default TTL (in seconds) for originated RFC 5176 @Authorize-Only@ @State@ tokens (@300s@).
defaultAuthorizeOnlyTtlSec :: Int
defaultAuthorizeOnlyTtlSec = 300

-- | Default maximum number of pending @Authorize-Only@ @State@ tokens retained (@16384@).
defaultMaxAuthorizeOnlyEntries :: Int
defaultMaxAuthorizeOnlyEntries = 16384

data AuthorizeOnlyEntry = AuthorizeOnlyEntry
  { aoeRecord :: !SessionRecord
  , aoeExpiryNs :: !Word64
  }

data AuthorizeOnlyState = AuthorizeOnlyState
  { aosByKey :: !(Map (ClientId, ByteString) AuthorizeOnlyEntry)
  , aosByExpiry :: !(Set (Word64, (ClientId, ByteString)))
  }

-- | Bounded, TTL-expiring STM registry tracking server-originated RFC 5176
-- @Service-Type = Authorize-Only@ (17) @State@ tokens keyed by @(ClientId, State)@.
data AuthorizeOnlyStore = AuthorizeOnlyStore
  { aosVar :: !(TVar AuthorizeOnlyState)
  , aosTtlNs :: !Word64
  , aosMaxEntries :: !Int
  }

-- | Create a bounded 't:AuthorizeOnlyStore' with the given TTL (seconds) and capacity cap.
newAuthorizeOnlyStore :: Int -> Int -> IO AuthorizeOnlyStore
newAuthorizeOnlyStore ttlSec maxEntries = do
  tv <- newTVarIO (AuthorizeOnlyState Map.empty Set.empty)
  pure
    AuthorizeOnlyStore
      { aosVar = tv
      , aosTtlNs = fromIntegral (max 1 ttlSec) * 1_000_000_000
      , aosMaxEntries = max 1 maxEntries
      }

-- | Generate a fresh 16-octet CSPRNG @State@ token, bind it to @(cid, rec)@
-- in the 't:AuthorizeOnlyStore' until expiry, and return the raw token bytes.
issueAuthorizeOnlyState :: AuthorizeOnlyStore -> ClientId -> SessionRecord -> IO ByteString
issueAuthorizeOnlyState store cid rec = do
  tok <- getRandomBytes 16 :: IO ByteString
  now <- getMonotonicTimeNSec
  let key = (cid, tok)
      expAt = now + aosTtlNs store
      cap = aosMaxEntries store
  atomically $ modifyTVar' (aosVar store) $ \st0 ->
    let st1 =
          case Map.lookup key (aosByKey st0) of
            Nothing -> st0
            Just old -> removeAuthzEntry key old st0
        st2 = evictAuthz now cap st1
     in AuthorizeOnlyState
          { aosByKey = Map.insert key (AuthorizeOnlyEntry rec expAt) (aosByKey st2)
          , aosByExpiry = Set.insert (expAt, key) (aosByExpiry st2)
          }
  pure tok
  where
    evictAuthz now cap st
      | Map.size (aosByKey st) < cap =
          case Set.minView (aosByExpiry st) of
            Just ((e, k), _) | e <= now ->
              case Map.lookup k (aosByKey st) of
                Just old -> evictAuthz now cap (removeAuthzEntry k old st)
                Nothing -> evictAuthz now cap st {aosByExpiry = Set.delete (e, k) (aosByExpiry st)}
            _ -> st
      | otherwise =
          case Set.minView (aosByExpiry st) of
            Nothing -> st
            Just ((e, k), _) ->
              case Map.lookup k (aosByKey st) of
                Just old -> evictAuthz now cap (removeAuthzEntry k old st)
                Nothing -> evictAuthz now cap st {aosByExpiry = Set.delete (e, k) (aosByExpiry st)}

removeAuthzEntry :: (ClientId, ByteString) -> AuthorizeOnlyEntry -> AuthorizeOnlyState -> AuthorizeOnlyState
removeAuthzEntry key old st =
  AuthorizeOnlyState
    { aosByKey = Map.delete key (aosByKey st)
    , aosByExpiry = Set.delete (aoeExpiryNs old, key) (aosByExpiry st)
    }

-- | Non-destructively look up an active @Authorize-Only@ @State@ token for @cid@.
lookupAuthorizeOnlyState :: AuthorizeOnlyStore -> ClientId -> ByteString -> IO (Maybe SessionRecord)
lookupAuthorizeOnlyState store cid tok = do
  now <- getMonotonicTimeNSec
  let key = (cid, tok)
  atomically $ do
    st <- readTVar (aosVar store)
    case Map.lookup key (aosByKey st) of
      Just e | aoeExpiryNs e > now -> pure (Just (aoeRecord e))
      Just old -> do
        writeTVar (aosVar store) (removeAuthzEntry key old st)
        pure Nothing
      Nothing -> pure Nothing

-- | Atomically look up and consume (delete) an active one-time @Authorize-Only@
-- @State@ token for @cid@, returning the associated 't:SessionRecord' if valid.
consumeAuthorizeOnlyState :: AuthorizeOnlyStore -> ClientId -> ByteString -> IO (Maybe SessionRecord)
consumeAuthorizeOnlyState store cid tok = do
  now <- getMonotonicTimeNSec
  let key = (cid, tok)
  atomically $ do
    st <- readTVar (aosVar store)
    case Map.lookup key (aosByKey st) of
      Nothing -> pure Nothing
      Just old -> do
        writeTVar (aosVar store) (removeAuthzEntry key old st)
        if aoeExpiryNs old > now
          then pure (Just (aoeRecord old))
          else pure Nothing

-- | Evict all expired entries from the 't:AuthorizeOnlyStore' and return the count removed.
sweepAuthorizeOnlyStore :: AuthorizeOnlyStore -> IO Int
sweepAuthorizeOnlyStore store = do
  now <- getMonotonicTimeNSec
  atomically $ do
    st <- readTVar (aosVar store)
    let (expiredSet, _) = Set.spanAntitone (\(e, _) -> e <= now) (aosByExpiry st)
    if Set.null expiredSet
      then pure 0
      else do
        let st' =
              Set.foldl'
                ( \cur (_, k) ->
                    case Map.lookup k (aosByKey cur) of
                      Just old | aoeExpiryNs old <= now -> removeAuthzEntry k old cur
                      _ -> cur
                )
                st
                expiredSet
        writeTVar (aosVar store) st'
        pure (Set.size expiredSet)

-- | Return the current number of entries stored in the 't:AuthorizeOnlyStore'.
authorizeOnlyStoreEntryCount :: AuthorizeOnlyStore -> IO Int
authorizeOnlyStoreEntryCount store = Map.size . aosByKey <$> readTVarIO (aosVar store)

-- | Return @True@ if the packet is an @Access-Request@ carrying RFC 5176
-- @Service-Type = Authorize-Only@ (integer value @17@).
isAuthorizeOnlyRequest :: Dictionary -> Packet -> Bool
isAuthorizeOnlyRequest dict pkt
  | pktCode pkt /= AccessRequest = False
  | otherwise =
      case getAttrByName dict "Service-Type" pkt of
        Right (Just (ValWord32 17)) -> True
        _ -> False

-- | Enforce RFC 5176 §2.4 \/ §3.2 security invariants on @Access-Request@ packets
-- carrying @Service-Type = Authorize-Only@ (17):
--
--   1. MUST include a non-empty @State@ (Attr 24) attribute; otherwise returns
--      @Left (402, reason)@ (Missing Attribute).
--   2. On RADIUS\/1.0 ('Radius10'), MUST include @Message-Authenticator@ (Attr 80);
--      otherwise returns @Left (402, reason)@. (On RADIUS\/1.1 over TLS 1.3,
--      transport integrity replaces MD5 @Message-Authenticator@ per RFC 9765.)
validateAuthorizeOnlyRequest ::
  Dictionary ->
  RadiusProtocolVersion ->
  Packet ->
  Either (Word32, Text) ()
validateAuthorizeOnlyRequest dict protoVer pkt
  | not (isAuthorizeOnlyRequest dict pkt) = Right ()
  | otherwise =
      case getAttrsByName dict "State" pkt of
        Left err ->
          Left (404, "Malformed State attribute in Service-Type=Authorize-Only Access-Request: " <> T.pack (show err))
        Right [] ->
          Left (402, "RFC 5176 Service-Type=Authorize-Only Access-Request missing mandatory State attribute")
        Right vals ->
          let hasNonEmptyState = any isNonEmptyOctets vals
           in if not hasNonEmptyState
                then Left (402, "RFC 5176 Service-Type=Authorize-Only Access-Request carries empty State attribute")
                else case protoVer of
                  Radius11 -> Right ()
                  Radius10 ->
                    if hasMessageAuthenticator dict pkt
                      then Right ()
                      else Left (402, "RFC 5176 Service-Type=Authorize-Only Access-Request missing mandatory Message-Authenticator")
  where
    isNonEmptyOctets (ValOctets bs) = not (BS.null bs)
    isNonEmptyOctets _ = False
