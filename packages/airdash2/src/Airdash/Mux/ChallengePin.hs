{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Mux.ChallengePin
-- Description : Sharded Access-Challenge State-to-upstream pinning cache
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Sharded, TTL- and capacity-bounded STM cache mapping RADIUS @State@ (Attr 24)
-- octets returned in an @Access-Challenge@ back to the originating upstream
-- 't:TargetId' so multi-round EAP / MFA exchanges remain sticky to the same server.
module Airdash.Mux.ChallengePin
  ( ChallengePinCache
  , newChallengePinCache
  , newChallengePinCacheBounded
  , lookupChallengePinCache
  , insertChallengePinCache
  , sweepChallengePinCache
  , challengePinEntryCount
  ) where

import Control.Concurrent.STM
import Crypto.Random (getRandomBytes)
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Hashable (hashWithSalt)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Vector (Vector)
import Data.Vector qualified as V
import Data.Word (Word64)
import GHC.Clock (getMonotonicTimeNSec)
import Airdash.Types (TargetId)

data PinEntry = PinEntry
  { peTarget :: !TargetId
  , peExpiryNs :: !Word64
  }
  deriving stock (Eq, Show)

data PinShard = PinShard
  { psByKey :: !(Map ByteString PinEntry)
  , psByExpiry :: !(Set (Word64, ByteString))
  }

emptyPinShard :: PinShard
emptyPinShard = PinShard Map.empty Set.empty

-- | Opaque sharded STM cache pinning @State@ tokens to their originating upstream 't:TargetId'.
data ChallengePinCache = ChallengePinCache
  { cpShardsVec :: !(Vector (TVar PinShard))
  , cpTtlNs :: !Word64
  , cpMaxPerShard :: !Int
  , cpHashSalt :: !Int
  }

defaultMaxPinEntriesPerShard :: Int
defaultMaxPinEntriesPerShard = 4096

-- | Create a 't:ChallengePinCache' with the given shard count, TTL (seconds), and
-- default per-shard capacity (@4096@ entries).
newChallengePinCache :: Int -> Int -> IO ChallengePinCache
newChallengePinCache numShards ttlSec =
  newChallengePinCacheBounded numShards ttlSec defaultMaxPinEntriesPerShard

-- | Create a 't:ChallengePinCache' with explicit shard count, TTL (seconds), and per-shard entry cap.
newChallengePinCacheBounded :: Int -> Int -> Int -> IO ChallengePinCache
newChallengePinCacheBounded numShards ttlSec maxPerShard = do
  let n = max 1 numShards
      ttlNs = fromIntegral (max 1 ttlSec) * 1_000_000_000
      cap = max 1 maxPerShard
  saltBytes <- getRandomBytes 8 :: IO ByteString
  let salt64 = BS.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) (0 :: Word64) saltBytes
      salt = fromIntegral salt64 :: Int
  shards <- V.replicateM n (newTVarIO emptyPinShard)
  pure ChallengePinCache {cpShardsVec = shards, cpTtlNs = ttlNs, cpMaxPerShard = cap, cpHashSalt = salt}

shardFor :: ChallengePinCache -> ByteString -> TVar PinShard
shardFor cache st =
  let h = hashWithSalt (cpHashSalt cache) st
      idx = (h `mod` V.length (cpShardsVec cache) + V.length (cpShardsVec cache)) `mod` V.length (cpShardsVec cache)
   in cpShardsVec cache V.! idx

-- | Look up the pinned 't:TargetId' for a @State@ token, lazily removing it if expired.
lookupChallengePinCache :: ChallengePinCache -> ByteString -> IO (Maybe TargetId)
lookupChallengePinCache cache st = do
  now <- getMonotonicTimeNSec
  let var = shardFor cache st
  atomically $ do
    sh <- readTVar var
    case Map.lookup st (psByKey sh) of
      Just (PinEntry tid e) | e > now -> pure (Just tid)
      Just (PinEntry _ e) -> do
        writeTVar var PinShard {psByKey = Map.delete st (psByKey sh), psByExpiry = Set.delete (e, st) (psByExpiry sh)}
        pure Nothing
      Nothing -> pure Nothing

-- | Pin a @State@ token to a 't:TargetId', evicting expired or oldest entries when the shard is at capacity.
insertChallengePinCache :: ChallengePinCache -> ByteString -> TargetId -> IO ()
insertChallengePinCache cache st tid = do
  now <- getMonotonicTimeNSec
  let expAt = now + cpTtlNs cache
      cap = cpMaxPerShard cache
  atomically $ modifyTVar' (shardFor cache st) $ \sh0 ->
    let -- Remove previous entry + expiry index if updating an existing key
        sh1 =
          case Map.lookup st (psByKey sh0) of
            Nothing -> sh0
            Just old ->
              PinShard
                { psByKey = Map.delete st (psByKey sh0)
                , psByExpiry = Set.delete (peExpiryNs old, st) (psByExpiry sh0)
                }
        -- Drop expired entries at head of expiry queue, then evict oldest if still at cap
        sh2 = evictForInsert now cap sh1
     in PinShard
          { psByKey = Map.insert st (PinEntry tid expAt) (psByKey sh2)
          , psByExpiry = Set.insert (expAt, st) (psByExpiry sh2)
          }
  where
    evictForInsert now cap sh
      | Map.size (psByKey sh) < cap =
          case Set.minView (psByExpiry sh) of
            Just ((e, k), rest) | e <= now ->
              evictForInsert now cap PinShard {psByKey = Map.delete k (psByKey sh), psByExpiry = rest}
            _ -> sh
      | otherwise =
          case Set.minView (psByExpiry sh) of
            Nothing -> sh
            Just ((_, k), rest) ->
              evictForInsert now cap PinShard {psByKey = Map.delete k (psByKey sh), psByExpiry = rest}

-- | Evict all expired @State@ pins across every shard and return the total number removed.
sweepChallengePinCache :: ChallengePinCache -> IO Int
sweepChallengePinCache cache = do
  now <- getMonotonicTimeNSec
  V.foldM (sweepShard now) 0 (cpShardsVec cache)
  where
    sweepShard now acc var = do
      removed <- atomically $ do
        sh <- readTVar var
        let (expiredSet, liveSet) = Set.spanAntitone (\(e, _) -> e <= now) (psByExpiry sh)
            liveMap = foldl' (\m (_, k) -> Map.delete k m) (psByKey sh) expiredSet
        writeTVar var PinShard {psByKey = liveMap, psByExpiry = liveSet}
        pure (Set.size expiredSet)
      pure (acc + removed)

-- | Return the current total number of pinned @State@ entries across all shards.
challengePinEntryCount :: ChallengePinCache -> IO Int
challengePinEntryCount cache =
  V.foldM (\acc var -> (+ acc) . Map.size . psByKey <$> readTVarIO var) 0 (cpShardsVec cache)
