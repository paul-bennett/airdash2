{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Retransmit
-- Description : RFC 5080 §2.2.1 RADIUS retransmission backoff, jitter, and Acct-Delay-Time
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure RFC 5080 §2.2.1 retransmission scheduling (@IRT@, @MRT@, @MRC@, @MRD@,
-- exponential backoff, and jitter) together with RFC 2866 §5.41
-- @Acct-Delay-Time@ updates for accounting retransmissions.
module Airdash.Retransmit
  ( RetransmitPolicy (..)
  , defaultRfc5080Policy
  , defaultClientRetransmitPolicy
  , singleShotPolicy
  , legacyRetriesPolicy
  , nextRetransmitDelayMs
  , clampToRemainingDuration
  , shouldContinueRetransmit
  , retransmitSchedulePure
  , applyAcctDelayTime
  , sampleUnitJitter
  ) where

import Crypto.Random (getRandomBytes)
import Data.Aeson
import Data.Bits (shiftL, (.|.))
import Data.ByteString qualified as BS
import Data.Word (Word32)
import GHC.Generics (Generic)
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Attribute (getAttrByName, setAttrByName)
import Network.Radius'.Types (AttrValue (..), Packet (..), PacketCode (..))

-- | RFC 5080 §2.2.1 RADIUS retransmission policy.
--
-- Governs initial retransmission timeout (@IRT@), maximum retransmission timeout
-- (@MRT@), maximum retransmission count (@MRC@, total transmissions including
-- the initial send; @0@ = unlimited until @MRD@), maximum retransmission duration
-- (@MRD@ in ms; @0@ = unlimited), exponential backoff multiplier (default @2.0@),
-- randomized jitter fraction (default @0.1@ -> @RAND@ in @[-0.1, +0.1]@), and
-- optional RFC 2866 §5.41 @Acct-Delay-Time@ increment on @Accounting-Request@ retries.
data RetransmitPolicy = RetransmitPolicy
  { rpInitialTimeoutMs :: !Int
  -- ^ @IRT@: Initial retransmission timeout in milliseconds (RFC 5080 default: 2000).
  , rpMaxTimeoutMs :: !Int
  -- ^ @MRT@: Upper bound on a single retransmission timeout in ms (@0@ = uncapped; RFC 5080 default: 16000).
  , rpMaxCount :: !Int
  -- ^ @MRC@: Maximum total transmissions including initial send (@0@ = unlimited until @MRD@; RFC 5080 default: 5).
  , rpMaxDurationMs :: !Int
  -- ^ @MRD@: Maximum total elapsed duration in ms before giving up (@0@ = unlimited; RFC 5080 default: 30000).
  , rpBackoffFactor :: !Double
  -- ^ Multiplier per subsequent attempt (RFC 5080 default: @2.0@; set @1.0@ for constant interval).
  , rpJitterFraction :: !Double
  -- ^ Randomized jitter fraction around each interval (RFC 5080 default: @0.1@ -> ±10%).
  , rpUpdateAcctDelayTime :: !Bool
  -- ^ Per RFC 2866 §5.41 / RFC 5080 §2.2.1: when @True@, @Accounting-Request@ retransmits
  -- increment @Acct-Delay-Time@ (Attr 41) by elapsed seconds, allocate a fresh @PacketId@,
  -- and recompute the RFC 2866 Request Authenticator.
  }
  deriving stock (Eq, Show, Generic)

instance FromJSON RetransmitPolicy where
  parseJSON = withObject "RetransmitPolicy" $ \o ->
    RetransmitPolicy
      <$> o .:? "initial_timeout_ms" .!= rpInitialTimeoutMs defaultRfc5080Policy
      <*> o .:? "max_timeout_ms" .!= rpMaxTimeoutMs defaultRfc5080Policy
      <*> o .:? "max_count" .!= rpMaxCount defaultRfc5080Policy
      <*> o .:? "max_duration_ms" .!= rpMaxDurationMs defaultRfc5080Policy
      <*> o .:? "backoff_factor" .!= rpBackoffFactor defaultRfc5080Policy
      <*> o .:? "jitter_fraction" .!= rpJitterFraction defaultRfc5080Policy
      <*> o .:? "update_acct_delay_time" .!= rpUpdateAcctDelayTime defaultRfc5080Policy

instance ToJSON RetransmitPolicy where
  toJSON rp =
    object
      [ "initial_timeout_ms" .= rpInitialTimeoutMs rp
      , "max_timeout_ms" .= rpMaxTimeoutMs rp
      , "max_count" .= rpMaxCount rp
      , "max_duration_ms" .= rpMaxDurationMs rp
      , "backoff_factor" .= rpBackoffFactor rp
      , "jitter_fraction" .= rpJitterFraction rp
      , "update_acct_delay_time" .= rpUpdateAcctDelayTime rp
      ]

-- | Standard RFC 5080 §2.2.1 defaults (@IRT=2s@, @MRT=16s@, @MRC=5@, @MRD=30s@,
-- @backoff=2.0@, @jitter=±10%@).
defaultRfc5080Policy :: RetransmitPolicy
defaultRfc5080Policy =
  RetransmitPolicy
    { rpInitialTimeoutMs = 2000
    , rpMaxTimeoutMs = 16000
    , rpMaxCount = 5
    , rpMaxDurationMs = 30000
    , rpBackoffFactor = 2.0
    , rpJitterFraction = 0.1
    , rpUpdateAcctDelayTime = True
    }

-- | Default policy for interactive CLI client usage (@IRT=2s@, 3 retries = 4 sends, @MRT=16s@, @MRD=30s@).
defaultClientRetransmitPolicy :: RetransmitPolicy
defaultClientRetransmitPolicy =
  defaultRfc5080Policy {rpMaxCount = 4}

-- | Single-attempt timeout with no retransmissions.
singleShotPolicy :: Int -> RetransmitPolicy
singleShotPolicy timeoutMs =
  RetransmitPolicy
    { rpInitialTimeoutMs = max 50 timeoutMs
    , rpMaxTimeoutMs = max 50 timeoutMs
    , rpMaxCount = 1
    , rpMaxDurationMs = 0
    , rpBackoffFactor = 1.0
    , rpJitterFraction = 0.0
    , rpUpdateAcctDelayTime = False
    }

-- | Derive an RFC 5080-compliant backoff policy from legacy @timeout_ms@ + @retries@ fields.
-- When @retries == 0@, uses exact single-shot timeout without jitter; when @retries > 0@,
-- applies RFC 5080 exponential backoff with ±10% jitter.
legacyRetriesPolicy :: Int -> Int -> RetransmitPolicy
legacyRetriesPolicy timeoutMs retries
  | retries <= 0 = singleShotPolicy timeoutMs
  | otherwise =
      let irt = max 50 timeoutMs
       in RetransmitPolicy
            { rpInitialTimeoutMs = irt
            , rpMaxTimeoutMs = max irt (irt * 4)
            , rpMaxCount = 1 + retries
            , rpMaxDurationMs = 0
            , rpBackoffFactor = 2.0
            , rpJitterFraction = 0.1
            , rpUpdateAcctDelayTime = True
            }

-- | Increment @Acct-Delay-Time@ (Attr 41) on an @Accounting-Request@ by @deltaSec@
-- per RFC 2866 §5.41, saturating at 'maxBound' (@2^32 - 1@) instead of wrapping.
-- Leaves non-accounting packets or zero deltas untouched.
applyAcctDelayTime :: Dictionary -> Word32 -> Packet -> Packet
applyAcctDelayTime dict deltaSec pkt
  | pktCode pkt /= AccountingRequest || deltaSec == 0 = pkt
  | otherwise =
      let existing =
            case getAttrByName dict "Acct-Delay-Time" pkt of
              Right (Just (ValWord32 w)) -> w
              _ -> 0
          updated =
            if deltaSec > maxBound - existing
              then maxBound
              else existing + deltaSec
       in either (const pkt) id (setAttrByName dict "Acct-Delay-Time" (ValWord32 updated) pkt)

-- | Hard upper bound on any single retransmission timeout in milliseconds (1 hour)
-- so @waitMs * 1000 :: Int@ can never overflow negative even when @MRT == 0@.
maxSafeTimeoutMs :: Int
maxSafeTimeoutMs = 3_600_000

-- | Compute the timeout in milliseconds for 1-based attempt @attemptNum@ per RFC 5080 §2.2.1:
--
--   * Attempt 1: @RT = IRT + RAND * IRT@
--   * Attempt @n > 1@: @RT = backoff * RTprev + RAND * RTprev@, capped at @MRT@ (with jitter) when @MRT > 0@.
--
-- @unitRand@ must lie in @[-1.0, 1.0]@ (clamped defensively). Always clamped to
-- @[10, 3_600_000]@ ms to prevent microsecond 'Int' overflow.
nextRetransmitDelayMs ::
  RetransmitPolicy ->
  Int ->
  Int ->
  Double ->
  Int
nextRetransmitDelayMs rp attemptNum prevDelayMs unitRand =
  let u = max (-1.0) (min 1.0 unitRand)
      jitter = max 0.0 (min 0.5 (rpJitterFraction rp))
      randFactor = jitter * u
      irt = fromIntegral (min maxSafeTimeoutMs (max 10 (rpInitialTimeoutMs rp))) :: Double
      raw =
        if attemptNum <= 1
          then irt + randFactor * irt
          else
            let prev = fromIntegral (min maxSafeTimeoutMs (max 10 prevDelayMs)) :: Double
                factor = min 10.0 (max 1.0 (rpBackoffFactor rp))
             in factor * prev + randFactor * prev
      capped =
        if rpMaxTimeoutMs rp > 0
          then
            let mrt = fromIntegral (min maxSafeTimeoutMs (max 10 (rpMaxTimeoutMs rp))) :: Double
             in if raw > mrt then mrt + randFactor * mrt else raw
          else raw
      bounded =
        if isNaN capped || isInfinite capped || capped > fromIntegral maxSafeTimeoutMs
          then maxSafeTimeoutMs
          else max 10 (min maxSafeTimeoutMs (round capped))
   in bounded

-- | Clamp a planned timeout to the remaining @MRD@ budget (if @MRD > 0@).
-- Returns 'Nothing' if @MRD@ has already been reached or exceeded.
clampToRemainingDuration :: RetransmitPolicy -> Int -> Int -> Maybe Int
clampToRemainingDuration rp elapsedMs plannedMs
  | rpMaxDurationMs rp <= 0 = Just (min maxSafeTimeoutMs (max 10 plannedMs))
  | elapsedMs >= rpMaxDurationMs rp = Nothing
  | otherwise = Just (min maxSafeTimeoutMs (max 1 (min plannedMs (rpMaxDurationMs rp - elapsedMs))))

-- | Decide whether another transmission (1-based @nextAttempt@) is permitted
-- given @elapsedMs@ since the first send.
-- When both @MRC <= 0@ and @MRD <= 0@, defaults safely to a single attempt
-- (@nextAttempt <= 1@) to prevent infinite retry loops.
shouldContinueRetransmit :: RetransmitPolicy -> Int -> Int -> Bool
shouldContinueRetransmit rp nextAttempt elapsedMs
  | rpMaxCount rp <= 0 && rpMaxDurationMs rp <= 0 = nextAttempt <= 1
  | otherwise =
      let underCount = rpMaxCount rp <= 0 || nextAttempt <= rpMaxCount rp
          underDur = rpMaxDurationMs rp <= 0 || elapsedMs < rpMaxDurationMs rp
       in underCount && underDur

-- | Pure deterministic expansion of the full timeout schedule (in ms) for testing
-- and diagnostics, given a stream of jitter samples in @[-1.0, 1.0]@.
retransmitSchedulePure :: RetransmitPolicy -> [Double] -> [Int]
retransmitSchedulePure rp rands = go 1 0 0 (rands <> repeat 0.0)
  where
    maxSafetyAttempts = 64
    go attempt prevDelay elapsed rs
      | attempt > maxSafetyAttempts = []
      | not (shouldContinueRetransmit rp attempt elapsed) = []
      | otherwise =
          case rs of
            [] -> []
            (u : rest) ->
              let planned = nextRetransmitDelayMs rp attempt prevDelay u
               in case clampToRemainingDuration rp elapsed planned of
                    Nothing -> []
                    Just actual -> actual : go (attempt + 1) planned (elapsed + actual) rest

-- | Sample a CSPRNG uniform jitter value in @[-1.0, 1.0]@.
sampleUnitJitter :: IO Double
sampleUnitJitter = do
  bs <- getRandomBytes 4
  let w :: Word32
      w =
        (fromIntegral (BS.index bs 0) `shiftL` 24)
          .|. (fromIntegral (BS.index bs 1) `shiftL` 16)
          .|. (fromIntegral (BS.index bs 2) `shiftL` 8)
          .|. fromIntegral (BS.index bs 3)
      frac = fromIntegral w / fromIntegral (maxBound :: Word32)
   in pure (frac * 2.0 - 1.0)
