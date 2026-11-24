{-# LANGUAGE OverloadedStrings #-}

module Airdash.Telemetry.Types
  ( TraceId (..)
  , SpanId (..)
  , SpanContext (..)
  , SpanKind (..)
  , SpanStatus (..)
  , Span (..)
  , MetricKind (..)
  , MetricPoint (..)
  , LogRecord (..)
  , Sampler (..)
  , TelemetryConfig (..)
  , defaultTelemetryConfig
  , shouldSample
  , newTraceId
  , newSpanId
  , currentEpochNanos
  , bytesToHex
  ) where

import Crypto.Random (getRandomBytes)
import Data.Aeson (FromJSON (..), withObject, (.!=), (.:?))
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word64, Word8)
import GHC.Generics (Generic)
import Numeric (showHex)
import Airdash.Types (LogLevel)

newtype TraceId = TraceId {unTraceId :: Text}
  deriving stock (Eq, Ord, Show, Generic)

newtype SpanId = SpanId {unSpanId :: Text}
  deriving stock (Eq, Ord, Show, Generic)

data SpanContext = SpanContext
  { scTraceId :: !TraceId
  , scSpanId :: !SpanId
  , scSampled :: !Bool
  }
  deriving stock (Eq, Show, Generic)

data SpanKind
  = SpanKindInternal
  | SpanKindServer
  | SpanKindClient
  deriving stock (Eq, Ord, Show, Generic)

data SpanStatus
  = SpanStatusUnset
  | SpanStatusOk
  | SpanStatusError !Text
  deriving stock (Eq, Show, Generic)

data Span = Span
  { spanTraceId :: !TraceId
  , spanSpanId :: !SpanId
  , spanParentSpanId :: !(Maybe SpanId)
  , spanName :: !Text
  , spanKind :: !SpanKind
  , spanStartNanos :: !Word64
  , spanEndNanos :: !Word64
  , spanAttributes :: ![(Text, Text)]
  , spanStatus :: !SpanStatus
  }
  deriving stock (Eq, Show, Generic)

data MetricKind
  = MetricCounter
  | MetricUpDownCounter
  | MetricGauge
  | MetricHistogram
  deriving stock (Eq, Ord, Show, Generic)

data MetricPoint = MetricPoint
  { mpName :: !Text
  , mpKind :: !MetricKind
  , mpValue :: !Double
  , mpTimestampNanos :: !Word64
  , mpAttributes :: ![(Text, Text)]
  }
  deriving stock (Eq, Show, Generic)

data LogRecord = LogRecord
  { lrTimestampNanos :: !Word64
  , lrLevel :: !LogLevel
  , lrBody :: !Text
  , lrAttributes :: ![(Text, Text)]
  , lrTraceId :: !(Maybe TraceId)
  , lrSpanId :: !(Maybe SpanId)
  }
  deriving stock (Eq, Show, Generic)

data Sampler
  = SampleAlwaysOn
  | SampleAlwaysOff
  | SampleTraceIdRatio !Double
  deriving stock (Eq, Show, Generic)

data TelemetryConfig = TelemetryConfig
  { telServiceName :: !Text
  , telOtlpEndpoint :: !(Maybe Text)
  , telOtlpHeaders :: !(Map Text Text)
  , telSampleRatio :: !Double
  , telQueueCapacity :: !Int
  , telBatchSize :: !Int
  , telFlushIntervalMs :: !Int
  , telEnableConsole :: !Bool
  , telEnableInMemory :: !Bool
  }
  deriving stock (Eq, Show, Generic)

defaultTelemetryConfig :: TelemetryConfig
defaultTelemetryConfig =
  TelemetryConfig
    { telServiceName = "airdash2"
    , telOtlpEndpoint = Nothing
    , telOtlpHeaders = Map.empty
    , telSampleRatio = 1.0
    , telQueueCapacity = 4096
    , telBatchSize = 128
    , telFlushIntervalMs = 1000
    , telEnableConsole = False
    , telEnableInMemory = False
    }

instance FromJSON TelemetryConfig where
  parseJSON = withObject "TelemetryConfig" $ \o -> do
    mRatio1 <- o .:? "sampling_ratio"
    mRatio2 <- o .:? "sample_ratio"
    let ratio = maybe (maybe 1.0 id mRatio2) id mRatio1
    TelemetryConfig
      <$> o .:? "service_name" .!= "airdash2"
      <*> o .:? "otlp_endpoint"
      <*> o .:? "otlp_headers" .!= Map.empty
      <*> pure ratio
      <*> o .:? "queue_capacity" .!= 4096
      <*> o .:? "batch_size" .!= 128
      <*> o .:? "flush_interval_ms" .!= 1000
      <*> o .:? "enable_console" .!= False
      <*> o .:? "enable_in_memory" .!= False

shouldSample :: Sampler -> ByteString -> Bool
shouldSample SampleAlwaysOn _ = True
shouldSample SampleAlwaysOff _ = False
shouldSample (SampleTraceIdRatio r) traceBytes
  | r <= 0.0 = False
  | r >= 1.0 = True
  | BS.length traceBytes < 8 = True
  | otherwise =
      let w :: Word64
          w = BS.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) 0 (BS.take 8 traceBytes)
          ratio = fromIntegral w / fromIntegral (maxBound :: Word64)
       in ratio < r

newTraceId :: IO (TraceId, ByteString)
newTraceId = do
  bs <- getRandomBytes 16
  pure (TraceId (bytesToHex bs), bs)

newSpanId :: IO SpanId
newSpanId = do
  bs <- getRandomBytes 8
  pure (SpanId (bytesToHex bs))

currentEpochNanos :: IO Word64
currentEpochNanos = do
  t <- getPOSIXTime
  pure (round (t * 1_000_000_000))

bytesToHex :: ByteString -> Text
bytesToHex = T.pack . concatMap toHex2 . BS.unpack
  where
    toHex2 :: Word8 -> String
    toHex2 w =
      let s = showHex w ""
       in if length s == 1 then '0' : s else s
