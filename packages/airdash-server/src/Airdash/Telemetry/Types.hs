{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Telemetry.Types
-- Description : OpenTelemetry span, metric, log, sampler, and configuration types
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Core data types and pure helpers for OpenTelemetry distributed tracing,
-- metrics, structured logging, trace-ID ratio sampling, and OTLP exporter
-- configuration.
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
  , PiiMode (..)
  , TelemetryConfig (..)
  , defaultTelemetryConfig
  , sanitisePii
  , sanitizePii
  , sanitiseTelemetryAttrs
  , sanitizeTelemetryAttrs
  , shouldSample
  , newTraceId
  , newSpanId
  , currentEpochNanos
  , bytesToHex
  ) where

import Crypto.Random (getRandomBytes)
import Data.Aeson (FromJSON (..), withObject, withText, (.!=), (.:?))
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word64, Word8)
import Network.Radius'.Auth (sha256Hex)
import Numeric (showHex)
import Airdash.Types (LogLevel, TlsConfig)

-- | 32-character lowercase hexadecimal OpenTelemetry trace identifier (16 random bytes).
newtype TraceId = TraceId {unTraceId :: Text}
  deriving stock (Eq, Ord, Show)

-- | 16-character lowercase hexadecimal OpenTelemetry span identifier (8 random bytes).
newtype SpanId = SpanId {unSpanId :: Text}
  deriving stock (Eq, Ord, Show)

-- | Propagated span context carrying trace/span IDs and the sampling decision.
data SpanContext = SpanContext
  { scTraceId :: !TraceId
  , scSpanId :: !SpanId
  , scSampled :: !Bool
  }
  deriving stock (Eq, Show)

-- | OpenTelemetry span role classification.
data SpanKind
  = SpanKindInternal
  | SpanKindServer
  | SpanKindClient
  deriving stock (Eq, Ord, Show)

-- | Final execution status attached to a completed 't:Span'.
data SpanStatus
  = SpanStatusUnset
  | SpanStatusOk
  | SpanStatusError !Text
  deriving stock (Eq, Show)

-- | Completed OpenTelemetry span record queued for OTLP / console / in-memory export.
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
  deriving stock (Eq, Show)

-- | OpenTelemetry metric instrument kind.
data MetricKind
  = MetricCounter
  | MetricUpDownCounter
  | MetricGauge
  | MetricHistogram
  deriving stock (Eq, Ord, Show)

-- | Single timestamped metric measurement with key/value attributes.
data MetricPoint = MetricPoint
  { mpName :: !Text
  , mpKind :: !MetricKind
  , mpValue :: !Double
  , mpTimestampNanos :: !Word64
  , mpAttributes :: ![(Text, Text)]
  }
  deriving stock (Eq, Show)

-- | Structured log event optionally correlated with an active trace and span.
data LogRecord = LogRecord
  { lrTimestampNanos :: !Word64
  , lrLevel :: !LogLevel
  , lrBody :: !Text
  , lrAttributes :: ![(Text, Text)]
  , lrTraceId :: !(Maybe TraceId)
  , lrSpanId :: !(Maybe SpanId)
  }
  deriving stock (Eq, Show)

-- | Head-based trace sampling strategy.
data Sampler
  = SampleAlwaysOn
  | SampleAlwaysOff
  | SampleTraceIdRatio !Double
  deriving stock (Eq, Show)

-- | Privacy control for emitting PII (@User-Name@, peer IP:port) in telemetry
-- spans and structured access logs.
data PiiMode
  = PiiRaw
  -- ^ Emit raw @User-Name@ and peer address values (default for backward compatibility).
  | PiiHash
  -- ^ Replace PII values with deterministic truncated SHA-256 hashes (@sha256:<16-hex>@), optionally keyed by 'telPiiHashKey'.
  | PiiRedact
  -- ^ Replace PII values with @"[redacted]"@.
  deriving stock (Eq, Show)

instance FromJSON PiiMode where
  parseJSON = withText "PiiMode" $ \t ->
    case T.toLower (T.strip t) of
      "raw" -> pure PiiRaw
      "hash" -> pure PiiHash
      "redact" -> pure PiiRedact
      other -> fail ("Unknown telemetry pii_mode (expected raw, hash, or redact): " <> T.unpack other)

-- | Sanitise a single PII value according to 't:PiiMode' and optional hash key.
sanitisePii :: PiiMode -> Maybe Text -> Text -> Text
sanitisePii PiiRaw _ val = val
sanitisePii PiiRedact _ _ = "[redacted]"
sanitisePii PiiHash mKey val =
  let material = maybe val (\k -> k <> ":" <> val) mKey
   in "sha256:" <> T.take 16 (sha256Hex (TE.encodeUtf8 material))

-- | US-spelling alias for 'sanitisePii'.
sanitizePii :: PiiMode -> Maybe Text -> Text -> Text
sanitizePii = sanitisePii

-- | Sanitise known PII attribute keys (@radius.user@, @airdash.auth.user@,
-- @radius.peer@) in a span or log attribute list.
sanitiseTelemetryAttrs :: PiiMode -> Maybe Text -> [(Text, Text)] -> [(Text, Text)]
sanitiseTelemetryAttrs PiiRaw _ attrs = attrs
sanitiseTelemetryAttrs mode mKey attrs =
  map
    ( \(k, v) ->
        if k `elem` piiAttrKeys
          then (k, sanitisePii mode mKey v)
          else (k, v)
    )
    attrs
  where
    piiAttrKeys :: [Text]
    piiAttrKeys = ["radius.user", "airdash.auth.user", "radius.peer"]

-- | US-spelling alias for 'sanitiseTelemetryAttrs'.
sanitizeTelemetryAttrs :: PiiMode -> Maybe Text -> [(Text, Text)] -> [(Text, Text)]
sanitizeTelemetryAttrs = sanitiseTelemetryAttrs

-- | Configuration for OpenTelemetry tracing, metrics, and log export.
data TelemetryConfig = TelemetryConfig
  { telServiceName :: !Text
  , telOtlpEndpoint :: !(Maybe Text)
  , telOtlpGrpcEndpoint :: !(Maybe Text)
  -- ^ Optional OTLP/gRPC (protobuf over HTTP/2) collector endpoint (e.g. @"http://127.0.0.1:4317"@).
  , telOtlpHeaders :: !(Map Text Text)
  , telSampleRatio :: !Double
  , telQueueCapacity :: !Int
  , telBatchSize :: !Int
  , telFlushIntervalMs :: !Int
  , telEnableConsole :: !Bool
  , telEnableInMemory :: !Bool
  , telLogRequests :: !Bool
  -- ^ Emit structured, trace-correlated @INFO@ access logs for normal handled packets (default @True@).
  , telPrometheusListen :: !(Maybe Text)
  -- ^ Optional @host:port@ bind address for the Prometheus @/metrics@ HTTP scrape listener (e.g. @"127.0.0.1:9464"@).
  , telOtlpTls :: !(Maybe TlsConfig)
  -- ^ Optional TLS/mTLS configuration (custom CA, client certificate, SNI override) for @https://@ OTLP HTTP/gRPC endpoints.
  , telPiiMode :: !PiiMode
  -- ^ Privacy mode for @User-Name@ and peer address emission in spans/logs (@raw@, @hash@, or @redact@; default @raw@).
  , telPiiHashKey :: !(Maybe Text)
  -- ^ Optional secret key/salt mixed into SHA-256 PII hashes when @pii_mode: hash@.
  }
  deriving stock (Eq)

instance Show TelemetryConfig where
  show tc =
    "TelemetryConfig {telServiceName = "
      <> show (telServiceName tc)
      <> ", telOtlpEndpoint = "
      <> show (telOtlpEndpoint tc)
      <> ", telOtlpGrpcEndpoint = "
      <> show (telOtlpGrpcEndpoint tc)
      <> ", telOtlpHeaders = <"
      <> show (Map.size (telOtlpHeaders tc))
      <> " redacted>, telSampleRatio = "
      <> show (telSampleRatio tc)
      <> ", telQueueCapacity = "
      <> show (telQueueCapacity tc)
      <> ", telBatchSize = "
      <> show (telBatchSize tc)
      <> ", telFlushIntervalMs = "
      <> show (telFlushIntervalMs tc)
      <> ", telEnableConsole = "
      <> show (telEnableConsole tc)
      <> ", telEnableInMemory = "
      <> show (telEnableInMemory tc)
      <> ", telLogRequests = "
      <> show (telLogRequests tc)
      <> ", telPrometheusListen = "
      <> show (telPrometheusListen tc)
      <> ", telOtlpTls = "
      <> show (telOtlpTls tc)
      <> ", telPiiMode = "
      <> show (telPiiMode tc)
      <> ", telPiiHashKey = "
      <> maybe "Nothing" (const "Just <redacted>") (telPiiHashKey tc)
      <> "}"

-- | Default 't:TelemetryConfig' (service @"airdash"@, 100% sample ratio, request access logs enabled, all sinks disabled).
defaultTelemetryConfig :: TelemetryConfig
defaultTelemetryConfig =
  TelemetryConfig
    { telServiceName = "airdash"
    , telOtlpEndpoint = Nothing
    , telOtlpGrpcEndpoint = Nothing
    , telOtlpHeaders = Map.empty
    , telSampleRatio = 1.0
    , telQueueCapacity = 4096
    , telBatchSize = 128
    , telFlushIntervalMs = 1000
    , telEnableConsole = False
    , telEnableInMemory = False
    , telLogRequests = True
    , telPrometheusListen = Nothing
    , telOtlpTls = Nothing
    , telPiiMode = PiiRaw
    , telPiiHashKey = Nothing
    }

instance FromJSON TelemetryConfig where
  parseJSON = withObject "TelemetryConfig" $ \o -> do
    mRatio1 <- o .:? "sampling_ratio"
    mRatio2 <- o .:? "sample_ratio"
    let ratio = maybe (maybe 1.0 id mRatio2) id mRatio1
    TelemetryConfig
      <$> o .:? "service_name" .!= "airdash"
      <*> o .:? "otlp_endpoint"
      <*> o .:? "otlp_grpc_endpoint"
      <*> o .:? "otlp_headers" .!= Map.empty
      <*> pure ratio
      <*> o .:? "queue_capacity" .!= 4096
      <*> o .:? "batch_size" .!= 128
      <*> o .:? "flush_interval_ms" .!= 1000
      <*> o .:? "enable_console" .!= False
      <*> o .:? "enable_in_memory" .!= False
      <*> o .:? "log_requests" .!= True
      <*> o .:? "prometheus_listen"
      <*> o .:? "otlp_tls"
      <*> o .:? "pii_mode" .!= PiiRaw
      <*> o .:? "pii_hash_key"

-- | Evaluate a 'Sampler' deterministically against raw trace-ID bytes.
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

-- | Generate a cryptographically random 16-byte 't:TraceId' and return both its hex form and raw bytes.
newTraceId :: IO (TraceId, ByteString)
newTraceId = do
  bs <- getRandomBytes 16
  pure (TraceId (bytesToHex bs), bs)

-- | Generate a cryptographically random 8-byte 't:SpanId'.
newSpanId :: IO SpanId
newSpanId = do
  bs <- getRandomBytes 8
  pure (SpanId (bytesToHex bs))

-- | Return the current POSIX wall-clock timestamp in nanoseconds since the Unix epoch.
currentEpochNanos :: IO Word64
currentEpochNanos = do
  t <- getPOSIXTime
  pure (round (t * 1_000_000_000))

-- | Encode a strict 'ByteString' as lowercase hexadecimal 'Text'.
bytesToHex :: ByteString -> Text
bytesToHex = T.pack . concatMap toHex2 . BS.unpack
  where
    toHex2 :: Word8 -> String
    toHex2 w =
      let s = showHex w ""
       in if length s == 1 then '0' : s else s
