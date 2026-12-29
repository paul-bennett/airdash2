{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Telemetry
-- Description : Non-blocking OpenTelemetry span, metric, and log pipeline
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Asynchronous, bounded-queue OpenTelemetry runtime ensuring telemetry
-- recording never blocks the RADIUS packet hot path, with background batching
-- to OTLP/HTTP, console stderr JSON, and in-memory test sinks.
module Airdash.Telemetry
  ( InMemoryTelemetry (..)
  , TelemetryHandle
  , TelemetryStats (..)
  , startTelemetry
  , newNoopTelemetry
  , shutdownTelemetry
  , flushTelemetry
  , getTelemetryStats
  , getInMemoryTelemetry
  , getPrometheusRegistry
  , telemetryPrometheusPort
  , withSpan
  , recordCounter
  , recordUpDownCounter
  , recordGauge
  , recordHistogram
  , emitLog
  , startRootSpanContext
  , startChildSpanContext
  , telemetryPiiSanitiser
  , telemetryPiiSanitizer
  ) where

import Control.Concurrent.Async (Async, async, cancel, waitCatch)
import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, catch, fromException, mask, onException, throwIO, try)
import Control.Monad (unless, void, when)
import Data.Aeson qualified as Aeson
import Data.ByteString (ByteString)
import Data.ByteString.Lazy.Char8 qualified as BL8
import Data.Map.Strict (Map)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64)
import Network.HTTP.Client (Manager)
import Network.Socket (Socket)
import Network.Socket qualified as Sock
import System.IO (hFlush, stderr)
import Airdash.Telemetry.OTLP
import Airdash.Telemetry.OTLPGrpc
import Airdash.Telemetry.Prometheus
import Airdash.Telemetry.Types
import Airdash.Transport.RadSec (newTlsHttpManager)
import Airdash.Types (LogLevel, TlsConfig)

-- | In-memory telemetry capture buffers used in unit/integration tests when
-- 'telEnableInMemory' is enabled.
data InMemoryTelemetry = InMemoryTelemetry
  { imSpans :: !(TVar [Span])
  , imMetrics :: !(TVar [MetricPoint])
  , imLogs :: !(TVar [LogRecord])
  }

-- | Snapshot of dropped telemetry items and OTLP HTTP export failures.
data TelemetryStats = TelemetryStats
  { tsDroppedSpans :: !Word64
  , tsDroppedMetrics :: !Word64
  , tsDroppedLogs :: !Word64
  , tsExportErrors :: !Word64
  }
  deriving stock (Eq, Show)

-- | Opaque handle to a running (or no-op) OpenTelemetry pipeline.
data TelemetryHandle = TelemetryHandle
  { thConfig :: !TelemetryConfig
  , thSampler :: !Sampler
  , thSpanQueue :: !(TBQueue Span)
  , thMetricQueue :: !(TBQueue MetricPoint)
  , thLogQueue :: !(TBQueue LogRecord)
  , thDroppedSpans :: !(TVar Word64)
  , thDroppedMetrics :: !(TVar Word64)
  , thDroppedLogs :: !(TVar Word64)
  , thExportErrors :: !(TVar Word64)
  , thInMemory :: !(Maybe InMemoryTelemetry)
  , thPromRegistry :: !(Maybe PrometheusRegistry)
  , thPromServer :: !(Maybe (Int, Socket, Async ()))
  , thHttpManager :: !(Maybe Manager)
  , thFlusher :: !(Maybe (Async ()))
  , thStopping :: !(TVar Bool)
  , thNoop :: !Bool
  }

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

-- | Create a zero-overhead no-op 't:TelemetryHandle' that spawns no background threads.
newNoopTelemetry :: IO TelemetryHandle
newNoopTelemetry = do
  spanQ <- newTBQueueIO 16
  metricQ <- newTBQueueIO 16
  logQ <- newTBQueueIO 16
  dSpans <- newTVarIO 0
  dMetrics <- newTVarIO 0
  dLogs <- newTVarIO 0
  errCount <- newTVarIO 0
  stoppingVar <- newTVarIO False
  pure
    TelemetryHandle
      { thConfig = defaultTelemetryConfig {telSampleRatio = 0.0}
      , thSampler = SampleAlwaysOff
      , thSpanQueue = spanQ
      , thMetricQueue = metricQ
      , thLogQueue = logQ
      , thDroppedSpans = dSpans
      , thDroppedMetrics = dMetrics
      , thDroppedLogs = dLogs
      , thExportErrors = errCount
      , thInMemory = Nothing
      , thPromRegistry = Nothing
      , thPromServer = Nothing
      , thHttpManager = Nothing
      , thFlusher = Nothing
      , thStopping = stoppingVar
      , thNoop = True
      }

-- | Initialise a 't:TelemetryHandle' from a 't:TelemetryConfig', starting the
-- background flusher and optional Prometheus @/metrics@ HTTP listener when
-- enabled.
startTelemetry :: TelemetryConfig -> IO TelemetryHandle
startTelemetry cfg = do
  let cap = fromIntegral (max 16 (telQueueCapacity cfg))
      sampler =
        if telSampleRatio cfg <= 0
          then SampleAlwaysOff
          else
            if telSampleRatio cfg >= 1
              then SampleAlwaysOn
              else SampleTraceIdRatio (telSampleRatio cfg)
      hasProm = maybe False (const True) (telPrometheusListen cfg)
      hasBatchSink =
        telEnableInMemory cfg
          || telEnableConsole cfg
          || maybe False (const True) (telOtlpEndpoint cfg)
          || maybe False (const True) (telOtlpGrpcEndpoint cfg)
      hasAnySink = hasBatchSink || hasProm
      stopPromSrv Nothing = pure ()
      stopPromSrv (Just (_, sock, worker)) = do
        Sock.close sock `catchSync` (\_ -> pure ())
        cancel worker
  spanQ <- newTBQueueIO cap
  metricQ <- newTBQueueIO cap
  logQ <- newTBQueueIO cap
  dSpans <- newTVarIO 0
  dMetrics <- newTVarIO 0
  dLogs <- newTVarIO 0
  errCount <- newTVarIO 0
  stoppingVar <- newTVarIO False
  mMem <-
    if telEnableInMemory cfg
      then Just <$> (InMemoryTelemetry <$> newTVarIO [] <*> newTVarIO [] <*> newTVarIO [])
      else pure Nothing
  mask $ \restore -> do
    (mPromReg, mPromSrv) <-
      case telPrometheusListen cfg of
        Nothing -> pure (Nothing, Nothing)
        Just listenAddr ->
          case parseListenHostPort listenAddr of
            Left _ -> do
              atomically (modifyTVar' errCount (+ 1))
              pure (Nothing, Nothing)
            Right (host, port) -> do
              reg <- newPrometheusRegistry
              eSrv <- try (restore (startPrometheusServer host port reg))
              case eSrv of
                Left (ex :: SomeException) ->
                  case fromException @SomeAsyncException ex of
                    Just _ -> throwIO ex
                    Nothing -> do
                      atomically (modifyTVar' errCount (+ 1))
                      pure (Just reg, Nothing)
                Right srv -> pure (Just reg, Just srv)
    ( do
        mMgr <-
          case telOtlpEndpoint cfg of
            Just _ -> Just <$> restore (newTlsHttpManager (telOtlpTls cfg))
            Nothing -> pure Nothing
        mFlusher <-
          if hasBatchSink
            then
              Just
                <$> async
                  (loopFlusher stoppingVar (max 50 (telFlushIntervalMs cfg)) (flushQueues cfg spanQ metricQ logQ mMem mMgr errCount))
            else pure Nothing
        pure
          TelemetryHandle
            { thConfig = cfg
            , thSampler = sampler
            , thSpanQueue = spanQ
            , thMetricQueue = metricQ
            , thLogQueue = logQ
            , thDroppedSpans = dSpans
            , thDroppedMetrics = dMetrics
            , thDroppedLogs = dLogs
            , thExportErrors = errCount
            , thInMemory = mMem
            , thPromRegistry = mPromReg
            , thPromServer = mPromSrv
            , thHttpManager = mMgr
            , thFlusher = mFlusher
            , thStopping = stoppingVar
            , thNoop = not hasAnySink
            }
      )
      `onException` stopPromSrv mPromSrv

loopFlusher :: TVar Bool -> Int -> IO () -> IO ()
loopFlusher stopVar intervalMs action = go
  where
    go = do
      delayDone <- registerDelay (intervalMs * 1000)
      stopping <- atomically $ do
        stop <- readTVar stopVar
        if stop
          then pure True
          else do
            done <- readTVar delayDone
            if done then pure False else retry
      unless stopping $ do
        action `catchSync` (\_ -> pure ())
        go

-- | Stop the background flusher cleanly (waiting for any in-flight batch to finish),
-- stop the Prometheus HTTP listener if running, and perform one final synchronous flush.
shutdownTelemetry :: TelemetryHandle -> IO ()
shutdownTelemetry th = do
  atomically (writeTVar (thStopping th) True)
  maybe (pure ()) (\a -> void (waitCatch a)) (thFlusher th)
  case thPromServer th of
    Nothing -> pure ()
    Just (_, sock, worker) -> do
      Sock.close sock `catchSync` (\_ -> pure ())
      cancel worker
  flushTelemetry th

-- | Immediately drain one batch from the span, metric, and log queues to all enabled sinks.
flushTelemetry :: TelemetryHandle -> IO ()
flushTelemetry th
  | thNoop th = pure ()
  | otherwise =
      flushQueues
        (thConfig th)
        (thSpanQueue th)
        (thMetricQueue th)
        (thLogQueue th)
        (thInMemory th)
        (thHttpManager th)
        (thExportErrors th)

flushQueues ::
  TelemetryConfig ->
  TBQueue Span ->
  TBQueue MetricPoint ->
  TBQueue LogRecord ->
  Maybe InMemoryTelemetry ->
  Maybe Manager ->
  TVar Word64 ->
  IO ()
flushQueues cfg spanQ metricQ logQ mMem mMgr errVar = do
  let batchSz = max 1 (telBatchSize cfg)
  spans <- drainUpTo batchSz spanQ
  metrics <- drainUpTo batchSz metricQ
  logs <- drainUpTo batchSz logQ

  case mMem of
    Nothing -> pure ()
    Just mem -> atomically $ do
      unless (null spans) $ modifyTVar' (imSpans mem) (<> spans)
      unless (null metrics) $ modifyTVar' (imMetrics mem) (<> metrics)
      unless (null logs) $ modifyTVar' (imLogs mem) (<> logs)

  when (telEnableConsole cfg) $ do
    let svc = telServiceName cfg
    unless (null spans) $ BL8.hPut stderr (Aeson.encode (encodeOtlpTraces svc spans) <> "\n")
    unless (null metrics) $ BL8.hPut stderr (Aeson.encode (encodeOtlpMetrics svc metrics) <> "\n")
    unless (null logs) $ BL8.hPut stderr (Aeson.encode (encodeOtlpLogs svc logs) <> "\n")
    hFlush stderr

  case (telOtlpEndpoint cfg, mMgr) of
    (Just baseEndpoint, Just mgr) -> do
      let base = T.dropWhileEnd (== '/') baseEndpoint
          svc = telServiceName cfg
          hdrs = telOtlpHeaders cfg
      unless (null spans) $
        sendOtlp mgr (base <> "/v1/traces") hdrs (encodeOtlpTraces svc spans) errVar
      unless (null metrics) $
        sendOtlp mgr (base <> "/v1/metrics") hdrs (encodeOtlpMetrics svc metrics) errVar
      unless (null logs) $
        sendOtlp mgr (base <> "/v1/logs") hdrs (encodeOtlpLogs svc logs) errVar
    _ -> pure ()

  case telOtlpGrpcEndpoint cfg of
    Just grpcEndpoint -> do
      let svc = telServiceName cfg
          hdrs = telOtlpHeaders cfg
          mTls = telOtlpTls cfg
      unless (null spans) $
        sendOtlpGrpc mTls grpcEndpoint otlpTracesGrpcPath hdrs (encodeOtlpTracesProto svc spans) errVar
      unless (null metrics) $
        sendOtlpGrpc mTls grpcEndpoint otlpMetricsGrpcPath hdrs (encodeOtlpMetricsProto svc metrics) errVar
      unless (null logs) $
        sendOtlpGrpc mTls grpcEndpoint otlpLogsGrpcPath hdrs (encodeOtlpLogsProto svc logs) errVar
    Nothing -> pure ()

sendOtlp :: Manager -> Text -> Map Text Text -> Aeson.Value -> TVar Word64 -> IO ()
sendOtlp mgr url hdrs body errVar = do
  res <- postOtlpJson mgr url hdrs body
  case res of
    Right _ -> pure ()
    Left _ -> atomically $ modifyTVar' errVar (+ 1)

sendOtlpGrpc :: Maybe TlsConfig -> Text -> Text -> Map Text Text -> ByteString -> TVar Word64 -> IO ()
sendOtlpGrpc mTls endpoint grpcPath hdrs payload errVar = do
  res <- postOtlpGrpcWithTls mTls endpoint grpcPath hdrs payload
  case res of
    Right _ -> pure ()
    Left _ -> atomically $ modifyTVar' errVar (+ 1)

drainUpTo :: Int -> TBQueue a -> IO [a]
drainUpTo limit q = atomically (go limit [])
  where
    go 0 acc = pure (reverse acc)
    go n acc = do
      mItem <- tryReadTBQueue q
      case mItem of
        Nothing -> pure (reverse acc)
        Just x -> go (n - 1) (x : acc)

tryEnqueue :: TBQueue a -> TVar Word64 -> a -> IO ()
tryEnqueue q dropVar item =
  atomically $ do
    full <- isFullTBQueue q
    if full
      then modifyTVar' dropVar (+ 1)
      else writeTBQueue q item

-- | Create a new root 't:SpanContext' with a fresh 't:TraceId', 't:SpanId', and sampling decision.
startRootSpanContext :: TelemetryHandle -> IO SpanContext
startRootSpanContext th = do
  (tid, rawTid) <- newTraceId
  sid <- newSpanId
  let sampled = shouldSample (thSampler th) rawTid
  pure (SpanContext tid sid sampled)

-- | Derive a child 't:SpanContext' preserving the parent's trace ID and sampling decision with a fresh 't:SpanId'.
startChildSpanContext :: SpanContext -> IO SpanContext
startChildSpanContext parent = do
  sid <- newSpanId
  pure parent {scSpanId = sid}

-- | Return the active PII sanitiser function configured on this 't:TelemetryHandle'.
telemetryPiiSanitiser :: TelemetryHandle -> Text -> Text
telemetryPiiSanitiser th = sanitisePii (telPiiMode (thConfig th)) (telPiiHashKey (thConfig th))

-- | US-spelling alias for 'telemetryPiiSanitiser'.
telemetryPiiSanitizer :: TelemetryHandle -> Text -> Text
telemetryPiiSanitizer = telemetryPiiSanitiser

-- | Execute an action inside an OpenTelemetry span.
-- Supports always-sample-on-error and never blocks the RADIUS hot path.
-- Short-circuits without CSPRNG ID allocation or queue writes when no batch sink is active
-- (e.g., Prometheus-only mode).
withSpan ::
  TelemetryHandle ->
  Maybe SpanContext ->
  Text ->
  SpanKind ->
  [(Text, Text)] ->
  (SpanContext -> TVar [(Text, Text)] -> IO a) ->
  IO a
withSpan th mParent name kind initAttrs action
  | thNoop th || maybe True (const False) (thFlusher th) = do
      let dummyCtx = SpanContext (TraceId "") (SpanId "") False
      attrsVar <- newTVarIO initAttrs
      action dummyCtx attrsVar
  | otherwise = do
      ctx <- maybe (startRootSpanContext th) startChildSpanContext mParent
      attrsVar <- newTVarIO initAttrs
      startNs <- currentEpochNanos
      let parentSid = scSpanId <$> mParent
          piiMode = telPiiMode (thConfig th)
          piiKey = telPiiHashKey (thConfig th)
          emitSpan status = do
            endNs <- currentEpochNanos
            finalAttrs <- sanitiseTelemetryAttrs piiMode piiKey <$> readTVarIO attrsVar
            let sp =
                  Span
                    { spanTraceId = scTraceId ctx
                    , spanSpanId = scSpanId ctx
                    , spanParentSpanId = parentSid
                    , spanName = name
                    , spanKind = kind
                    , spanStartNanos = startNs
                    , spanEndNanos = endNs
                    , spanAttributes = finalAttrs
                    , spanStatus = status
                    }
            tryEnqueue (thSpanQueue th) (thDroppedSpans th) sp
      res <-
        action ctx attrsVar `onException` emitSpan (SpanStatusError "exception")
      when (scSampled ctx) (emitSpan SpanStatusOk)
      pure res

emitMetricPoint :: TelemetryHandle -> MetricPoint -> IO ()
emitMetricPoint th mp = do
  maybe (pure ()) (`observePrometheusMetric` mp) (thPromRegistry th)
  case thFlusher th of
    Just _ -> tryEnqueue (thMetricQueue th) (thDroppedMetrics th) mp
    Nothing -> pure ()

-- | Record a monotonic counter delta metric point without blocking.
recordCounter :: TelemetryHandle -> Text -> Double -> [(Text, Text)] -> IO ()
recordCounter th name val attrs
  | thNoop th = pure ()
  | otherwise = do
      ts <- currentEpochNanos
      emitMetricPoint th (MetricPoint name MetricCounter val ts attrs)

-- | Record a signed up-down counter delta metric point without blocking.
recordUpDownCounter :: TelemetryHandle -> Text -> Double -> [(Text, Text)] -> IO ()
recordUpDownCounter th name val attrs
  | thNoop th = pure ()
  | otherwise = do
      ts <- currentEpochNanos
      emitMetricPoint th (MetricPoint name MetricUpDownCounter val ts attrs)

-- | Record an instantaneous gauge observation without blocking.
recordGauge :: TelemetryHandle -> Text -> Double -> [(Text, Text)] -> IO ()
recordGauge th name val attrs
  | thNoop th = pure ()
  | otherwise = do
      ts <- currentEpochNanos
      emitMetricPoint th (MetricPoint name MetricGauge val ts attrs)

-- | Record a histogram sample (e.g. latency in milliseconds) without blocking.
recordHistogram :: TelemetryHandle -> Text -> Double -> [(Text, Text)] -> IO ()
recordHistogram th name val attrs
  | thNoop th = pure ()
  | otherwise = do
      ts <- currentEpochNanos
      emitMetricPoint th (MetricPoint name MetricHistogram val ts attrs)

-- | Enqueue a structured log record optionally correlated with an active 't:SpanContext'.
-- Short-circuits when no batch sink is active (e.g., Prometheus-only mode).
emitLog :: TelemetryHandle -> Maybe SpanContext -> LogLevel -> Text -> [(Text, Text)] -> IO ()
emitLog th mCtx lvl body attrs
  | thNoop th || maybe True (const False) (thFlusher th) = pure ()
  | otherwise = do
      ts <- currentEpochNanos
      let piiMode = telPiiMode (thConfig th)
          piiKey = telPiiHashKey (thConfig th)
          rec =
            LogRecord
              { lrTimestampNanos = ts
              , lrLevel = lvl
              , lrBody = body
              , lrAttributes = sanitiseTelemetryAttrs piiMode piiKey attrs
              , lrTraceId = scTraceId <$> mCtx
              , lrSpanId = scSpanId <$> mCtx
              }
      tryEnqueue (thLogQueue th) (thDroppedLogs th) rec

-- | Read the current 't:TelemetryStats' drop and export-error counters.
getTelemetryStats :: TelemetryHandle -> IO TelemetryStats
getTelemetryStats th =
  atomically $
    TelemetryStats
      <$> readTVar (thDroppedSpans th)
      <*> readTVar (thDroppedMetrics th)
      <*> readTVar (thDroppedLogs th)
      <*> readTVar (thExportErrors th)

-- | Access the in-memory telemetry sink if 'telEnableInMemory' was enabled.
getInMemoryTelemetry :: TelemetryHandle -> Maybe InMemoryTelemetry
getInMemoryTelemetry = thInMemory

-- | Access the in-process 'PrometheusRegistry' if 'telPrometheusListen' was enabled.
getPrometheusRegistry :: TelemetryHandle -> Maybe PrometheusRegistry
getPrometheusRegistry = thPromRegistry

-- | Return the bound TCP port of the Prometheus @/metrics@ HTTP listener if running.
telemetryPrometheusPort :: TelemetryHandle -> Maybe Int
telemetryPrometheusPort th = (\(p, _, _) -> p) <$> thPromServer th
