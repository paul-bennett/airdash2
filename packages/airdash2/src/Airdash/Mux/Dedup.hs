{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Mux.Dedup
-- Description : RFC 5080 §2.2.2 sharded request deduplication cache
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Sharded, TTL-bounded STM cache keyed by the RFC 5080 §2.2.2 5-tuple to
-- detect in-flight duplicate RADIUS requests and replay cached wire replies
-- without repeating policy execution or upstream forwarding.
module Airdash.Mux.Dedup
  ( DedupKey (..)
  , DedupToken (..)
  , DedupLookup (..)
  , DedupCache
  , newDedupCache
  , checkAndRegister
  , checkAndRegisterWithToken
  , checkAndRegisterWithTokenTtl
  , completeDedup
  , completeDedupWithToken
  , completeDedupWithTokenTtl
  , cancelDedup
  , cancelDedupWithToken
  , sweepDedup
  , flushDedup
  , dedupEntryCount
  ) where

import Control.Concurrent.STM
import Crypto.Random (getRandomBytes)
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Hashable (Hashable (..))
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Vector (Vector)
import Data.Vector qualified as V
import Data.Word (Word64, Word8)
import GHC.Clock (getMonotonicTimeNSec)

-- | RFC 5080 §2.2.2 duplicate-detection 5-tuple:
-- @(source IP, source port, packet code, packet identifier, request authenticator)@.
-- For RFC 5176 CoA/Disconnect replay protection, 'dkClientAddr' carries the
-- logical @ClientId@ and 'dkClientPort' is fixed at @0@ so
-- replays from alternate source ports still match.
data DedupKey = DedupKey
  { dkClientAddr :: !Text
  , dkClientPort :: !Int
  , dkPacketCode :: !Word8
  , dkPacketId :: !Word8
  , dkAuthenticator :: !ByteString
  }
  deriving stock (Eq, Ord, Show)

instance Hashable DedupKey where
  hashWithSalt s (DedupKey addr port code pid auth) =
    s
      `hashWithSalt` addr
      `hashWithSalt` port
      `hashWithSalt` code
      `hashWithSalt` pid
      `hashWithSalt` auth

-- | Unique ownership token returned when registering a new in-flight dedup slot,
-- ensuring late 'cancelDedupWithToken' / 'completeDedupWithToken' calls cannot
-- delete or overwrite a newer retransmit's entry after TTL expiry.
newtype DedupToken = DedupToken {unDedupToken :: Word64}
  deriving stock (Eq, Ord, Show)

data DedupEntry
  = DedupInFlight !Word64 !Word64
  | DedupCompleted !ByteString !Word64
  deriving stock (Eq, Show)

-- | Result of probing the deduplication cache via 'checkAndRegister'.
data DedupLookup
  = DedupNew
  -- ^ First sighting of this request; an in-flight slot has been registered.
  | DedupDuplicateInFlight
  -- ^ An identical request is currently being processed by another worker.
  | DedupCachedReply !ByteString
  -- ^ A cached wire reply for a completed identical request is available for immediate replay.
  deriving stock (Eq, Show)

data DedupShard = DedupShard
  { dsByKey :: !(Map DedupKey DedupEntry)
  , dsByExpiry :: !(Set (Word64, DedupKey))
  }

emptyDedupShard :: DedupShard
emptyDedupShard = DedupShard Map.empty Set.empty

-- | Opaque sharded STM deduplication cache with randomized SipHash-style shard salting.
data DedupCache = DedupCache
  { dcShardsVec :: !(Vector (TVar DedupShard))
  , dcTtlNs :: !Word64
  , dcMaxPerShard :: !Int
  , dcHashSalt :: !Int
  , dcNextToken :: !(TVar Word64)
  }

-- | Create a new sharded 't:DedupCache' with the given shard count, entry TTL (seconds),
-- and maximum entries per shard.
newDedupCache :: Int -> Int -> Int -> IO DedupCache
newDedupCache numShards ttlSec maxPerShard = do
  let n = max 1 numShards
      ttlNs = fromIntegral (max 1 ttlSec) * 1_000_000_000
  saltBytes <- getRandomBytes 8 :: IO ByteString
  let salt64 = BS.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) (0 :: Word64) saltBytes
      salt = fromIntegral salt64 :: Int
  shards <- V.replicateM n (newTVarIO emptyDedupShard)
  nextTok <- newTVarIO 1
  pure
    DedupCache
      { dcShardsVec = shards
      , dcTtlNs = ttlNs
      , dcMaxPerShard = max 16 maxPerShard
      , dcHashSalt = salt
      , dcNextToken = nextTok
      }

shardFor :: DedupCache -> DedupKey -> TVar DedupShard
shardFor cache key =
  let h = hashWithSalt (dcHashSalt cache) key
      n = V.length (dcShardsVec cache)
      idx = ((h `mod` n) + n) `mod` n
   in dcShardsVec cache V.! idx

-- | Atomically look up a 't:DedupKey' and, if unseen or expired, register an in-flight entry.
checkAndRegister :: DedupCache -> DedupKey -> IO DedupLookup
checkAndRegister cache key = fst <$> checkAndRegisterWithToken cache key

-- | Atomically look up a 't:DedupKey' and, if unseen or expired, register an in-flight entry
-- returning both 't:DedupLookup' and a unique ownership 't:DedupToken' when 'DedupNew'.
checkAndRegisterWithToken :: DedupCache -> DedupKey -> IO (DedupLookup, Maybe DedupToken)
checkAndRegisterWithToken cache = checkAndRegisterWithTokenNs cache (dcTtlNs cache)

-- | Like 'checkAndRegisterWithToken', overriding the entry retention TTL in seconds
-- (clamped to at least 1 second). Used for RFC 5176 CoA/Disconnect replay protection
-- so retention always spans at least @2 * coa_replay_window_seconds@.
checkAndRegisterWithTokenTtl :: DedupCache -> Int -> DedupKey -> IO (DedupLookup, Maybe DedupToken)
checkAndRegisterWithTokenTtl cache ttlSec =
  checkAndRegisterWithTokenNs cache (fromIntegral (max 1 ttlSec) * 1_000_000_000)

checkAndRegisterWithTokenNs :: DedupCache -> Word64 -> DedupKey -> IO (DedupLookup, Maybe DedupToken)
checkAndRegisterWithTokenNs cache ttlNs key = do
  now <- getMonotonicTimeNSec
  let expAt = now + ttlNs
      cap = dcMaxPerShard cache
      var = shardFor cache key
  atomically $ do
    sh0 <- readTVar var
    case Map.lookup key (dsByKey sh0) of
      Just (DedupInFlight _ e) | e > now -> pure (DedupDuplicateInFlight, Nothing)
      Just (DedupCompleted reply e) | e > now -> pure (DedupCachedReply reply, Nothing)
      mExpired -> do
        tok <- readTVar (dcNextToken cache)
        writeTVar (dcNextToken cache) (tok + 1)
        let sh1 =
              case mExpired of
                Nothing -> sh0
                Just old ->
                  DedupShard
                    { dsByKey = Map.delete key (dsByKey sh0)
                    , dsByExpiry = Set.delete (entryExpiry old, key) (dsByExpiry sh0)
                    }
            sh2 = evictForInsert now cap sh1
        writeTVar
          var
          DedupShard
            { dsByKey = Map.insert key (DedupInFlight tok expAt) (dsByKey sh2)
            , dsByExpiry = Set.insert (expAt, key) (dsByExpiry sh2)
            }
        pure (DedupNew, Just (DedupToken tok))
  where
    evictForInsert now cap sh
      | Map.size (dsByKey sh) < cap =
          case Set.minView (dsByExpiry sh) of
            Just ((e, k), rest) | e <= now ->
              evictForInsert now cap DedupShard {dsByKey = Map.delete k (dsByKey sh), dsByExpiry = rest}
            _ -> sh
      | otherwise =
          case Set.minView (dsByExpiry sh) of
            Nothing -> sh
            Just ((_, k), rest) ->
              evictForInsert now cap DedupShard {dsByKey = Map.delete k (dsByKey sh), dsByExpiry = rest}

-- | Record the final wire response bytes for an in-flight 't:DedupKey' so future retransmits replay immediately.
completeDedup :: DedupCache -> DedupKey -> ByteString -> IO ()
completeDedup cache key replyBytes = do
  now <- getMonotonicTimeNSec
  let expAt = now + dcTtlNs cache
      cap = dcMaxPerShard cache
  atomically $ modifyTVar' (shardFor cache key) (insertCompleted key replyBytes expAt cap)

-- | Like 'completeDedup', but only updates the entry if it still belongs to the given 't:DedupToken',
-- preventing a stale worker (e.g. after 'flushDedup' on hot-reload or expiry) from re-inserting an obsolete reply.
completeDedupWithToken :: DedupCache -> DedupKey -> DedupToken -> ByteString -> IO ()
completeDedupWithToken cache = completeDedupWithTokenNs cache (dcTtlNs cache)

-- | Like 'completeDedupWithToken', overriding the completed entry's retention TTL in seconds
-- (clamped to at least 1 second).
completeDedupWithTokenTtl :: DedupCache -> Int -> DedupKey -> DedupToken -> ByteString -> IO ()
completeDedupWithTokenTtl cache ttlSec =
  completeDedupWithTokenNs cache (fromIntegral (max 1 ttlSec) * 1_000_000_000)

completeDedupWithTokenNs :: DedupCache -> Word64 -> DedupKey -> DedupToken -> ByteString -> IO ()
completeDedupWithTokenNs cache ttlNs key (DedupToken tok) replyBytes = do
  now <- getMonotonicTimeNSec
  let expAt = now + ttlNs
      cap = dcMaxPerShard cache
  atomically $ modifyTVar' (shardFor cache key) $ \sh0 ->
    case Map.lookup key (dsByKey sh0) of
      Just (DedupInFlight curTok _)
        | curTok == tok -> insertCompleted key replyBytes expAt cap sh0
      _ -> sh0

insertCompleted :: DedupKey -> ByteString -> Word64 -> Int -> DedupShard -> DedupShard
insertCompleted key replyBytes expAt cap sh0 =
  let sh1 =
        case Map.lookup key (dsByKey sh0) of
          Nothing -> sh0
          Just old ->
            DedupShard
              { dsByKey = Map.delete key (dsByKey sh0)
              , dsByExpiry = Set.delete (entryExpiry old, key) (dsByExpiry sh0)
              }
      sh2 =
        if Map.size (dsByKey sh1) >= cap
          then case Set.minView (dsByExpiry sh1) of
            Nothing -> sh1
            Just ((_, k), rest) -> DedupShard {dsByKey = Map.delete k (dsByKey sh1), dsByExpiry = rest}
          else sh1
   in DedupShard
        { dsByKey = Map.insert key (DedupCompleted replyBytes expAt) (dsByKey sh2)
        , dsByExpiry = Set.insert (expAt, key) (dsByExpiry sh2)
        }

-- | Remove an in-flight entry on error or drop so subsequent retries are not suppressed.
-- Never removes a @DedupCompleted@ cached reply.
cancelDedup :: DedupCache -> DedupKey -> IO ()
cancelDedup cache key =
  atomically $ modifyTVar' (shardFor cache key) $ \sh ->
    case Map.lookup key (dsByKey sh) of
      Just old@(DedupInFlight _ _) ->
        DedupShard
          { dsByKey = Map.delete key (dsByKey sh)
          , dsByExpiry = Set.delete (entryExpiry old, key) (dsByExpiry sh)
          }
      _ -> sh

-- | Remove an in-flight entry only if it matches the caller's 't:DedupToken', preventing
-- a slow timed-out request from deleting a newer retransmit's in-flight or completed entry.
cancelDedupWithToken :: DedupCache -> DedupKey -> DedupToken -> IO ()
cancelDedupWithToken cache key (DedupToken tok) =
  atomically $ modifyTVar' (shardFor cache key) $ \sh ->
    case Map.lookup key (dsByKey sh) of
      Just old@(DedupInFlight curTok _)
        | curTok == tok ->
            DedupShard
              { dsByKey = Map.delete key (dsByKey sh)
              , dsByExpiry = Set.delete (entryExpiry old, key) (dsByExpiry sh)
              }
      _ -> sh

-- | Evict all expired entries across every shard and return the total number of entries removed.
sweepDedup :: DedupCache -> IO Int
sweepDedup cache = do
  now <- getMonotonicTimeNSec
  V.foldM (sweepShard now) 0 (dcShardsVec cache)
  where
    sweepShard now acc var = do
      removed <- atomically $ do
        sh <- readTVar var
        let (expiredSet, liveSet) = Set.spanAntitone (\(e, _) -> e <= now) (dsByExpiry sh)
            liveMap = foldl' (\m (_, k) -> Map.delete k m) (dsByKey sh) expiredSet
        writeTVar var DedupShard {dsByKey = liveMap, dsByExpiry = liveSet}
        pure (Set.size expiredSet)
      pure (acc + removed)

-- | Atomically clear all entries across every shard (e.g. on configuration hot-reload
-- so cached replies cannot be replayed after secret or policy rotation).
flushDedup :: DedupCache -> IO ()
flushDedup cache =
  atomically $ V.mapM_ (`writeTVar` emptyDedupShard) (dcShardsVec cache)

-- | Return the current total number of entries stored across all shards.
dedupEntryCount :: DedupCache -> IO Int
dedupEntryCount cache =
  V.foldM (\acc var -> (+ acc) . Map.size . dsByKey <$> readTVarIO var) 0 (dcShardsVec cache)

entryExpiry :: DedupEntry -> Word64
entryExpiry (DedupInFlight _ e) = e
entryExpiry (DedupCompleted _ e) = e
