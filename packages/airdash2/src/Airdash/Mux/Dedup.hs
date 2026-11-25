{-# LANGUAGE OverloadedStrings #-}

module Airdash.Mux.Dedup
  ( DedupKey (..)
  , DedupLookup (..)
  , DedupCache
  , newDedupCache
  , checkAndRegister
  , completeDedup
  , cancelDedup
  , sweepDedup
  , dedupEntryCount
  ) where

import Control.Concurrent.STM
import Data.ByteString (ByteString)
import Data.Hashable (Hashable (..))
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Vector (Vector)
import Data.Vector qualified as V
import Data.Word (Word64, Word8)
import GHC.Clock (getMonotonicTimeNSec)
import GHC.Generics (Generic)

-- | RFC 5080 §2.2.2 duplicate-detection 5-tuple:
-- @(source IP, source port, packet code, packet identifier, request authenticator)@.
data DedupKey = DedupKey
  { dkClientAddr :: !Text
  , dkClientPort :: !Int
  , dkPacketCode :: !Word8
  , dkPacketId :: !Word8
  , dkAuthenticator :: !ByteString
  }
  deriving stock (Eq, Ord, Show, Generic)

instance Hashable DedupKey

data DedupEntry
  = DedupInFlight !Word64
  | DedupCompleted !ByteString !Word64
  deriving stock (Eq, Show)

data DedupLookup
  = DedupNew
  | DedupDuplicateInFlight
  | DedupCachedReply !ByteString
  deriving stock (Eq, Show)

data DedupCache = DedupCache
  { dcShardsVec :: !(Vector (TVar (Map DedupKey DedupEntry)))
  , dcTtlNs :: !Word64
  , dcMaxPerShard :: !Int
  }

newDedupCache :: Int -> Int -> Int -> IO DedupCache
newDedupCache numShards ttlSec maxPerShard = do
  let n = max 1 numShards
      ttlNs = fromIntegral (max 1 ttlSec) * 1_000_000_000
  shards <- V.replicateM n (newTVarIO Map.empty)
  pure DedupCache {dcShardsVec = shards, dcTtlNs = ttlNs, dcMaxPerShard = max 16 maxPerShard}

shardFor :: DedupCache -> DedupKey -> TVar (Map DedupKey DedupEntry)
shardFor cache key =
  dcShardsVec cache V.! (abs (hash key) `mod` V.length (dcShardsVec cache))

checkAndRegister :: DedupCache -> DedupKey -> IO DedupLookup
checkAndRegister cache key = do
  now <- getMonotonicTimeNSec
  let expAt = now + dcTtlNs cache
      var = shardFor cache key
  atomically $ do
    m <- readTVar var
    case Map.lookup key m of
      Just (DedupInFlight e) | e > now -> pure DedupDuplicateInFlight
      Just (DedupCompleted reply e) | e > now -> pure (DedupCachedReply reply)
      _ -> do
        let mPruned =
              if Map.size m >= dcMaxPerShard cache
                then Map.filter (\ent -> entryExpiry ent > now) m
                else m
            mTrimmed =
              if Map.size mPruned >= dcMaxPerShard cache
                then maybe mPruned snd (Map.minView mPruned)
                else mPruned
        writeTVar var (Map.insert key (DedupInFlight expAt) mTrimmed)
        pure DedupNew

completeDedup :: DedupCache -> DedupKey -> ByteString -> IO ()
completeDedup cache key replyBytes = do
  now <- getMonotonicTimeNSec
  let expAt = now + dcTtlNs cache
  atomically $ modifyTVar' (shardFor cache key) (Map.insert key (DedupCompleted replyBytes expAt))

cancelDedup :: DedupCache -> DedupKey -> IO ()
cancelDedup cache key =
  atomically $ modifyTVar' (shardFor cache key) (Map.delete key)

sweepDedup :: DedupCache -> IO Int
sweepDedup cache = do
  now <- getMonotonicTimeNSec
  V.foldM (sweepShard now) 0 (dcShardsVec cache)
  where
    sweepShard now acc var = do
      removed <- atomically $ do
        m <- readTVar var
        let m' = Map.filter (\e -> entryExpiry e > now) m
        writeTVar var m'
        pure (Map.size m - Map.size m')
      pure (acc + removed)

dedupEntryCount :: DedupCache -> IO Int
dedupEntryCount cache =
  V.foldM (\acc var -> (+ acc) . Map.size <$> readTVarIO var) 0 (dcShardsVec cache)

entryExpiry :: DedupEntry -> Word64
entryExpiry (DedupInFlight e) = e
entryExpiry (DedupCompleted _ e) = e
