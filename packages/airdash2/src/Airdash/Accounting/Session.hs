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
  , upsertSession
  , deleteSession
  , lookupSession
  , lookupSessionsByUser
  , listSessions
  , sweepSessionTable
  , sessionTableEntryCount
  ) where

import Control.Concurrent.STM
import Crypto.Random (getRandomBytes)
import Data.Aeson (ToJSON (..), object, (.=))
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
import Data.Time (UTCTime)
import Data.Vector (Vector)
import Data.Vector qualified as V
import Data.Word (Word64)
import GHC.Clock (getMonotonicTimeNSec)
import Airdash.Types (ClientId (..), PeerAddr (..))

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
  , stMaxPerShard :: !Int
  , stHashSalt :: !Int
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
      ttlNs = fromIntegral (max 1 ttlSec) * 1_000_000_000
      cap = max 1 maxPerShard
  saltBytes <- getRandomBytes 8 :: IO ByteString
  let salt64 = BS.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) (0 :: Word64) saltBytes
      salt = fromIntegral salt64 :: Int
  shards <- V.replicateM n (newTVarIO emptySessionShard)
  pure SessionTable {stShardsVec = shards, stTtlNs = ttlNs, stMaxPerShard = cap, stHashSalt = salt}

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

-- | Insert a new session or update an existing session keyed by 'srAcctSessionId'.
-- When updating a non-expired existing session, preserves the original 'srStartedAt'
-- and keeps optional fields when the update omits them; refreshes TTL and evicts
-- expired or oldest sessions if the shard is at capacity.
upsertSession :: SessionTable -> SessionRecord -> IO ()
upsertSession tbl rec = do
  now <- getMonotonicTimeNSec
  let sid = srAcctSessionId rec
      expAt = now + stTtlNs tbl
      cap = stMaxPerShard tbl
      var = shardFor tbl sid
  atomically $ modifyTVar' var $ \sh0 ->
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
     in SessionShard
          { ssByKey = Map.insert sid (SessionEntry mergedRec expAt) (ssByKey sh2)
          , ssByExpiry = Set.insert (expAt, sid) (ssByExpiry sh2)
          , ssByUser = addUserIndex (srUserName mergedRec) sid (ssByUser sh2)
          }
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

-- | Remove a session by @Acct-Session-Id@ (e.g. on @Accounting-Stop@).
-- Returns @True@ if a matching entry existed and was deleted.
deleteSession :: SessionTable -> Text -> IO Bool
deleteSession tbl sid =
  atomically $ do
    let var = shardFor tbl sid
    sh <- readTVar var
    case Map.lookup sid (ssByKey sh) of
      Nothing -> pure False
      Just old -> do
        writeTVar var (removeEntryFromShard sid old sh)
        pure True

-- | Look up an active session by @Acct-Session-Id@, lazily removing it if expired.
lookupSession :: SessionTable -> Text -> IO (Maybe SessionRecord)
lookupSession tbl sid = do
  now <- getMonotonicTimeNSec
  let var = shardFor tbl sid
  atomically $ do
    sh <- readTVar var
    case Map.lookup sid (ssByKey sh) of
      Just entry | seExpiryNs entry > now -> pure (Just (seRecord entry))
      Just old -> do
        writeTVar var (removeEntryFromShard sid old sh)
        pure Nothing
      Nothing -> pure Nothing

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
