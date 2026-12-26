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
  , ChallengePinClusterHooks (..)
  , newChallengePinCache
  , newChallengePinCacheBounded
  , attachChallengePinCluster
  , lookupChallengePinCache
  , lookupChallengePinForClient
  , insertChallengePinCache
  , insertChallengePinForClient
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
import Airdash.Types (ClientId (..), TargetId)

-- | Optional fail-open distributed cluster hooks for cross-node @State@ pinning (#169).
data ChallengePinClusterHooks = ChallengePinClusterHooks
  { cpchPut :: ClientId -> ByteString -> TargetId -> Int -> IO ()
  , cpchLookup :: ClientId -> ByteString -> IO (Maybe TargetId)
  }

type PinKey = (ClientId, ByteString)

data PinEntry = PinEntry
  { peTarget :: !TargetId
  , peExpiryNs :: !Word64
  }
  deriving stock (Eq, Show)

data PinShard = PinShard
  { psByKey :: !(Map PinKey PinEntry)
  , psByExpiry :: !(Set (Word64, PinKey))
  }

emptyPinShard :: PinShard
emptyPinShard = PinShard Map.empty Set.empty

-- | Opaque sharded STM cache pinning @(ClientId, State)@ tokens to their originating upstream 't:TargetId'.
data ChallengePinCache = ChallengePinCache
  { cpShardsVec :: !(Vector (TVar PinShard))
  , cpTtlNs :: !Word64
  , cpTtlSec :: !Int
  , cpMaxPerShard :: !Int
  , cpHashSalt :: !Int
  , cpCluster :: !(TVar (Maybe ChallengePinClusterHooks))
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
      effTtlSec = max 1 ttlSec
      ttlNs = fromIntegral effTtlSec * 1_000_000_000
      cap = max 1 maxPerShard
  saltBytes <- getRandomBytes 8 :: IO ByteString
  let salt64 = BS.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) (0 :: Word64) saltBytes
      salt = fromIntegral salt64 :: Int
  shards <- V.replicateM n (newTVarIO emptyPinShard)
  clVar <- newTVarIO Nothing
  pure
    ChallengePinCache
      { cpShardsVec = shards
      , cpTtlNs = ttlNs
      , cpTtlSec = effTtlSec
      , cpMaxPerShard = cap
      , cpHashSalt = salt
      , cpCluster = clVar
      }

-- | Attach optional distributed cluster replication hooks to a 't:ChallengePinCache' (#169).
attachChallengePinCluster :: ChallengePinCache -> Maybe ChallengePinClusterHooks -> IO ()
attachChallengePinCluster cache mHooks = atomically (writeTVar (cpCluster cache) mHooks)

shardFor :: ChallengePinCache -> PinKey -> TVar PinShard
shardFor cache (ClientId cid, st) =
  let h = hashWithSalt (hashWithSalt (cpHashSalt cache) cid) st
      n = V.length (cpShardsVec cache)
      idx = ((h `mod` n) + n) `mod` n
   in cpShardsVec cache V.! idx

-- | Look up the pinned 't:TargetId' for a @State@ token in the default (unscoped) client namespace.
lookupChallengePinCache :: ChallengePinCache -> ByteString -> IO (Maybe TargetId)
lookupChallengePinCache cache = lookupChallengePinForClient cache (ClientId "")

-- | Look up the pinned 't:TargetId' for @(clientId, state)@, lazily removing it if expired.
-- Falls back to the optional cluster store on local miss and warms local STM on hit.
lookupChallengePinForClient :: ChallengePinCache -> ClientId -> ByteString -> IO (Maybe TargetId)
lookupChallengePinForClient cache cid st = do
  now <- getMonotonicTimeNSec
  let key = (cid, st)
      var = shardFor cache key
  mLocal <- atomically $ do
    sh <- readTVar var
    case Map.lookup key (psByKey sh) of
      Just (PinEntry tid e) | e > now -> pure (Just tid)
      Just (PinEntry _ e) -> do
        writeTVar var PinShard {psByKey = Map.delete key (psByKey sh), psByExpiry = Set.delete (e, key) (psByExpiry sh)}
        pure Nothing
      Nothing -> pure Nothing
  case mLocal of
    Just tid -> pure (Just tid)
    Nothing -> do
      mHooks <- readTVarIO (cpCluster cache)
      case mHooks of
        Nothing -> pure Nothing
        Just hooks -> do
          mRemote <- cpchLookup hooks cid st
          case mRemote of
            Nothing -> pure Nothing
            Just tid -> do
              insertChallengePinLocal cache cid st tid
              pure (Just tid)

-- | Pin a @State@ token to a 't:TargetId' in the default (unscoped) client namespace.
insertChallengePinCache :: ChallengePinCache -> ByteString -> TargetId -> IO ()
insertChallengePinCache cache = insertChallengePinForClient cache (ClientId "")

insertChallengePinLocal :: ChallengePinCache -> ClientId -> ByteString -> TargetId -> IO ()
insertChallengePinLocal cache cid st tid = do
  now <- getMonotonicTimeNSec
  let key = (cid, st)
      expAt = now + cpTtlNs cache
      cap = cpMaxPerShard cache
  atomically $ modifyTVar' (shardFor cache key) $ \sh0 ->
    let sh1 =
          case Map.lookup key (psByKey sh0) of
            Nothing -> sh0
            Just old ->
              PinShard
                { psByKey = Map.delete key (psByKey sh0)
                , psByExpiry = Set.delete (peExpiryNs old, key) (psByExpiry sh0)
                }
        sh2 = evictForInsert now cap sh1
     in PinShard
          { psByKey = Map.insert key (PinEntry tid expAt) (psByKey sh2)
          , psByExpiry = Set.insert (expAt, key) (psByExpiry sh2)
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

-- | Pin @(clientId, state)@ to a 't:TargetId', evicting expired or oldest entries when the shard is at capacity.
insertChallengePinForClient :: ChallengePinCache -> ClientId -> ByteString -> TargetId -> IO ()
insertChallengePinForClient cache cid st tid = do
  insertChallengePinLocal cache cid st tid
  mHooks <- readTVarIO (cpCluster cache)
  case mHooks of
    Nothing -> pure ()
    Just hooks -> cpchPut hooks cid st tid (cpTtlSec cache)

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
