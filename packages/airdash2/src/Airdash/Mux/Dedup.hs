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

data DedupShard = DedupShard
  { dsByKey :: !(Map DedupKey DedupEntry)
  , dsByExpiry :: !(Set (Word64, DedupKey))
  }

emptyDedupShard :: DedupShard
emptyDedupShard = DedupShard Map.empty Set.empty

data DedupCache = DedupCache
  { dcShardsVec :: !(Vector (TVar DedupShard))
  , dcTtlNs :: !Word64
  , dcMaxPerShard :: !Int
  , dcHashSalt :: !Int
  }

newDedupCache :: Int -> Int -> Int -> IO DedupCache
newDedupCache numShards ttlSec maxPerShard = do
  let n = max 1 numShards
      ttlNs = fromIntegral (max 1 ttlSec) * 1_000_000_000
  saltBytes <- getRandomBytes 8 :: IO ByteString
  let salt64 = BS.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) (0 :: Word64) saltBytes
      salt = fromIntegral salt64 :: Int
  shards <- V.replicateM n (newTVarIO emptyDedupShard)
  pure
    DedupCache
      { dcShardsVec = shards
      , dcTtlNs = ttlNs
      , dcMaxPerShard = max 16 maxPerShard
      , dcHashSalt = salt
      }

shardFor :: DedupCache -> DedupKey -> TVar DedupShard
shardFor cache key =
  let h = hashWithSalt (dcHashSalt cache) key
      n = V.length (dcShardsVec cache)
      idx = ((h `mod` n) + n) `mod` n
   in dcShardsVec cache V.! idx

checkAndRegister :: DedupCache -> DedupKey -> IO DedupLookup
checkAndRegister cache key = do
  now <- getMonotonicTimeNSec
  let expAt = now + dcTtlNs cache
      cap = dcMaxPerShard cache
      var = shardFor cache key
  atomically $ do
    sh0 <- readTVar var
    case Map.lookup key (dsByKey sh0) of
      Just (DedupInFlight e) | e > now -> pure DedupDuplicateInFlight
      Just (DedupCompleted reply e) | e > now -> pure (DedupCachedReply reply)
      mExpired -> do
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
            { dsByKey = Map.insert key (DedupInFlight expAt) (dsByKey sh2)
            , dsByExpiry = Set.insert (expAt, key) (dsByExpiry sh2)
            }
        pure DedupNew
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

completeDedup :: DedupCache -> DedupKey -> ByteString -> IO ()
completeDedup cache key replyBytes = do
  now <- getMonotonicTimeNSec
  let expAt = now + dcTtlNs cache
      cap = dcMaxPerShard cache
  atomically $ modifyTVar' (shardFor cache key) $ \sh0 ->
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

cancelDedup :: DedupCache -> DedupKey -> IO ()
cancelDedup cache key =
  atomically $ modifyTVar' (shardFor cache key) $ \sh ->
    case Map.lookup key (dsByKey sh) of
      Nothing -> sh
      Just old ->
        DedupShard
          { dsByKey = Map.delete key (dsByKey sh)
          , dsByExpiry = Set.delete (entryExpiry old, key) (dsByExpiry sh)
          }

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

dedupEntryCount :: DedupCache -> IO Int
dedupEntryCount cache =
  V.foldM (\acc var -> (+ acc) . Map.size . dsByKey <$> readTVarIO var) 0 (dcShardsVec cache)

entryExpiry :: DedupEntry -> Word64
entryExpiry (DedupInFlight e) = e
entryExpiry (DedupCompleted _ e) = e
