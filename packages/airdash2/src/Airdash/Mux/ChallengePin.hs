{-# LANGUAGE OverloadedStrings #-}

module Airdash.Mux.ChallengePin
  ( ChallengePinCache
  , newChallengePinCache
  , lookupChallengePinCache
  , insertChallengePinCache
  , sweepChallengePinCache
  ) where

import Control.Concurrent.STM
import Data.ByteString (ByteString)
import Data.Hashable (hash)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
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

data ChallengePinCache = ChallengePinCache
  { cpShardsVec :: !(Vector (TVar (Map ByteString PinEntry)))
  , cpTtlNs :: !Word64
  }

newChallengePinCache :: Int -> Int -> IO ChallengePinCache
newChallengePinCache numShards ttlSec = do
  let n = max 1 numShards
      ttlNs = fromIntegral (max 1 ttlSec) * 1_000_000_000
  shards <- V.replicateM n (newTVarIO Map.empty)
  pure ChallengePinCache {cpShardsVec = shards, cpTtlNs = ttlNs}

shardFor :: ChallengePinCache -> ByteString -> TVar (Map ByteString PinEntry)
shardFor cache st =
  cpShardsVec cache V.! (abs (hash st) `mod` V.length (cpShardsVec cache))

lookupChallengePinCache :: ChallengePinCache -> ByteString -> IO (Maybe TargetId)
lookupChallengePinCache cache st = do
  now <- getMonotonicTimeNSec
  let var = shardFor cache st
  atomically $ do
    m <- readTVar var
    case Map.lookup st m of
      Just (PinEntry tid e) | e > now -> pure (Just tid)
      Just _ -> do
        writeTVar var (Map.delete st m)
        pure Nothing
      Nothing -> pure Nothing

insertChallengePinCache :: ChallengePinCache -> ByteString -> TargetId -> IO ()
insertChallengePinCache cache st tid = do
  now <- getMonotonicTimeNSec
  let expAt = now + cpTtlNs cache
  atomically $ modifyTVar' (shardFor cache st) (Map.insert st (PinEntry tid expAt))

sweepChallengePinCache :: ChallengePinCache -> IO Int
sweepChallengePinCache cache = do
  now <- getMonotonicTimeNSec
  V.foldM (sweepShard now) 0 (cpShardsVec cache)
  where
    sweepShard now acc var = do
      removed <- atomically $ do
        m <- readTVar var
        let m' = Map.filter (\e -> peExpiryNs e > now) m
        writeTVar var m'
        pure (Map.size m - Map.size m')
      pure (acc + removed)
