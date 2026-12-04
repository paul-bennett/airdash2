{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Telemetry.OTLP
-- Description : OTLP/HTTP JSON encoders and HTTP exporter for traces, metrics, and logs
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Serializes OpenTelemetry span, metric, and log batches into OTLP/HTTP JSON
-- payloads (@ExportTraceServiceRequest@, @ExportMetricsServiceRequest@,
-- @ExportLogsServiceRequest@) and posts them to an OTLP collector endpoint.
module Airdash.Telemetry.OTLP
  ( encodeOtlpTraces
  , encodeOtlpMetrics
  , encodeOtlpLogs
  , postOtlpJson
  ) where

import Control.Exception (SomeAsyncException, SomeException, fromException, throwIO, try)
import Data.Aeson (Value, encode, object, (.=))
import Data.ByteString qualified as BS
import Data.CaseInsensitive qualified as CI
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Network.HTTP.Client
import Network.HTTP.Types.Header (hContentType)
import Network.HTTP.Types.Status (statusCode)
import Airdash.Telemetry.Types
import Airdash.Types (LogLevel (..))

-- | Standard explicit latency histogram boundaries in milliseconds.
defaultHistogramBounds :: [Double]
defaultHistogramBounds = [0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0]

-- | Encode a batch of spans into OTLP/HTTP JSON (@ExportTraceServiceRequest@).
encodeOtlpTraces :: Text -> [Span] -> Value
encodeOtlpTraces serviceName spans =
  object
    [ "resourceSpans"
        .= [ object
               [ "resource" .= resourceObj serviceName
               , "scopeSpans"
                   .= [ object
                          [ "scope" .= scopeObj
                          , "spans" .= map encodeSpan spans
                          ]
                      ]
               ]
           ]
    ]
  where
    encodeSpan s =
      object $
        [ "traceId" .= unTraceId (spanTraceId s)
        , "spanId" .= unSpanId (spanSpanId s)
        , "name" .= spanName s
        , "kind" .= spanKindInt (spanKind s)
        , "startTimeUnixNano" .= T.pack (show (spanStartNanos s))
        , "endTimeUnixNano" .= T.pack (show (spanEndNanos s))
        , "attributes" .= map encodeAttr (spanAttributes s)
        , "status" .= encodeStatus (spanStatus s)
        ]
          <> maybe [] (\pid -> ["parentSpanId" .= unSpanId pid]) (spanParentSpanId s)

    spanKindInt :: SpanKind -> Int
    spanKindInt SpanKindInternal = 1
    spanKindInt SpanKindServer = 2
    spanKindInt SpanKindClient = 3

    encodeStatus SpanStatusUnset = object ["code" .= (0 :: Int)]
    encodeStatus SpanStatusOk = object ["code" .= (1 :: Int)]
    encodeStatus (SpanStatusError msg) = object ["code" .= (2 :: Int), "message" .= msg]

-- | Encode a batch of metrics into OTLP/HTTP JSON (@ExportMetricsServiceRequest@)
-- with counters, up-down counters, gauges, and explicit-bucket histograms.
encodeOtlpMetrics :: Text -> [MetricPoint] -> Value
encodeOtlpMetrics serviceName pts =
  object
    [ "resourceMetrics"
        .= [ object
               [ "resource" .= resourceObj serviceName
               , "scopeMetrics"
                   .= [ object
                          [ "scope" .= scopeObj
                          , "metrics" .= map encodeMetric pts
                          ]
                      ]
               ]
           ]
    ]
  where
    encodeMetric m =
      let dp =
            object
              [ "timeUnixNano" .= T.pack (show (mpTimestampNanos m))
              , "asDouble" .= mpValue m
              , "attributes" .= map encodeAttr (mpAttributes m)
              ]
       in case mpKind m of
            MetricCounter ->
              object
                [ "name" .= mpName m
                , "sum"
                    .= object
                      [ "dataPoints" .= [dp]
                      , "aggregationTemporality" .= (1 :: Int)
                      , "isMonotonic" .= True
                      ]
                ]
            MetricUpDownCounter ->
              object
                [ "name" .= mpName m
                , "sum"
                    .= object
                      [ "dataPoints" .= [dp]
                      , "aggregationTemporality" .= (1 :: Int)
                      , "isMonotonic" .= False
                      ]
                ]
            MetricGauge ->
              object
                [ "name" .= mpName m
                , "gauge" .= object ["dataPoints" .= [dp]]
                ]
            MetricHistogram ->
              let counts = computeBucketCounts defaultHistogramBounds (mpValue m)
               in object
                    [ "name" .= mpName m
                    , "histogram"
                        .= object
                          [ "dataPoints"
                              .= [ object
                                     [ "timeUnixNano" .= T.pack (show (mpTimestampNanos m))
                                     , "count" .= ("1" :: Text)
                                     , "sum" .= mpValue m
                                     , "bucketCounts" .= map (T.pack . show) counts
                                     , "explicitBounds" .= defaultHistogramBounds
                                     , "attributes" .= map encodeAttr (mpAttributes m)
                                     ]
                                 ]
                          , "aggregationTemporality" .= (1 :: Int)
                          ]
                    ]

computeBucketCounts :: [Double] -> Double -> [Int]
computeBucketCounts bounds v = go False bounds
  where
    go placed [] = [if placed then 0 else 1]
    go placed (b : bs)
      | not placed && v <= b = 1 : go True bs
      | otherwise = 0 : go placed bs

-- | Encode a batch of trace-correlated logs into OTLP/HTTP JSON (@ExportLogsServiceRequest@).
encodeOtlpLogs :: Text -> [LogRecord] -> Value
encodeOtlpLogs serviceName recs =
  object
    [ "resourceLogs"
        .= [ object
               [ "resource" .= resourceObj serviceName
               , "scopeLogs"
                   .= [ object
                          [ "scope" .= scopeObj
                          , "logRecords" .= map encodeLog recs
                          ]
                      ]
               ]
           ]
    ]
  where
    encodeLog r =
      object $
        [ "timeUnixNano" .= T.pack (show (lrTimestampNanos r))
        , "severityNumber" .= severityNum (lrLevel r)
        , "severityText" .= severityTxt (lrLevel r)
        , "body" .= object ["stringValue" .= lrBody r]
        , "attributes" .= map encodeAttr (lrAttributes r)
        ]
          <> maybe [] (\tid -> ["traceId" .= unTraceId tid]) (lrTraceId r)
          <> maybe [] (\sid -> ["spanId" .= unSpanId sid]) (lrSpanId r)

    severityNum :: LogLevel -> Int
    severityNum LogDebug = 5
    severityNum LogInfo = 9
    severityNum LogWarn = 13
    severityNum LogError = 17

    severityTxt :: LogLevel -> Text
    severityTxt LogDebug = "DEBUG"
    severityTxt LogInfo = "INFO"
    severityTxt LogWarn = "WARN"
    severityTxt LogError = "ERROR"

resourceObj :: Text -> Value
resourceObj serviceName =
  object
    [ "attributes"
        .= [ encodeAttr ("service.name", serviceName)
           , encodeAttr ("telemetry.sdk.name", "airdash2-otlp")
           , encodeAttr ("telemetry.sdk.language", "haskell")
           ]
    ]

scopeObj :: Value
scopeObj =
  object
    [ "name" .= ("airdash2" :: Text)
    , "version" .= ("0.1.0.0" :: Text)
    ]

encodeAttr :: (Text, Text) -> Value
encodeAttr (k, v) =
  object
    [ "key" .= k
    , "value" .= object ["stringValue" .= v]
    ]

-- | Maximum OTLP/HTTP response body size read before failing closed (64 KiB).
maxOtlpResponseBytes :: Int
maxOtlpResponseBytes = 65536

drainBodyBounded :: Int -> BodyReader -> IO (Either Text ())
drainBodyBounded limit reader = go 0
  where
    go total = do
      chunk <- brRead reader
      if BS.null chunk
        then pure (Right ())
        else
          let nextTotal = total + BS.length chunk
           in if nextTotal > limit
                then pure (Left ("OTLP HTTP response body exceeded " <> T.pack (show limit) <> "-byte limit"))
                else go nextTotal

-- | POST an OTLP/HTTP JSON payload to the given endpoint URL with bounded response buffering.
postOtlpJson :: Manager -> Text -> Map Text Text -> Value -> IO (Either Text Int)
postOtlpJson mgr url extraHeaders payload = do
  eRes <- try $ do
    baseReq <- parseRequest (T.unpack url)
    let hdrs =
          (hContentType, "application/json")
            : [(CI.mk (TE.encodeUtf8 k), TE.encodeUtf8 v) | (k, v) <- Map.toList extraHeaders]
        req =
          baseReq
            { method = "POST"
            , requestHeaders = hdrs
            , requestBody = RequestBodyLBS (encode payload)
            , responseTimeout = responseTimeoutMicro 3_000_000
            }
    withResponse req mgr $ \resp -> do
      let code = statusCode (responseStatus resp)
      eDrain <- drainBodyBounded maxOtlpResponseBytes (responseBody resp)
      pure (code, eDrain)
  case eRes of
    Left (ex :: SomeException) ->
      case fromException @SomeAsyncException ex of
        Just _ -> throwIO ex
        Nothing -> pure (Left (T.pack (show ex)))
    Right (_, Left bodyErr) -> pure (Left bodyErr)
    Right (code, Right ())
      | code >= 200 && code < 300 -> pure (Right code)
      | otherwise -> pure (Left ("OTLP HTTP status " <> T.pack (show code) <> " for " <> url))
