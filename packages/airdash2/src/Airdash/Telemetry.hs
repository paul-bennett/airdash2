{-# LANGUAGE OverloadedStrings #-}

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
  , withSpan
  , recordCounter
  , recordUpDownCounter
  , recordGauge
  , recordHistogram
  , emitLog
  , startRootSpanContext
  , startChildSpanContext
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async, cancel)
import Control.Concurrent.STM
import Control.Exception (SomeException, catch, onException)
import Control.Monad (unless, when)
import Data.Aeson qualified as Aeson
import Data.ByteString.Lazy.Char8 qualified as BL8
import Data.Map.Strict (Map)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64)
import Network.HTTP.Client (Manager, defaultManagerSettings, newManager)
import System.IO (hFlush, stderr)
import Airdash.Telemetry.OTLP
import Airdash.Telemetry.Types
import Airdash.Types (LogLevel)

data InMemoryTelemetry = InMemoryTelemetry
  { imSpans :: !(TVar [Span])
  , imMetrics :: !(TVar [MetricPoint])
  , imLogs :: !(TVar [LogRecord])
  }

data TelemetryStats = TelemetryStats
  { tsDroppedSpans :: !Word64
  , tsDroppedMetrics :: !Word64
  , tsDroppedLogs :: !Word64
  , tsExportErrors :: !Word64
  }
  deriving stock (Eq, Show)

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
  , thHttpManager :: !(Maybe Manager)
  , thFlusher :: !(Maybe (Async ()))
  , thNoop :: !Bool
  }

newNoopTelemetry :: IO TelemetryHandle
newNoopTelemetry = do
  spanQ <- newTBQueueIO 16
  metricQ <- newTBQueueIO 16
  logQ <- newTBQueueIO 16
  dSpans <- newTVarIO 0
  dMetrics <- newTVarIO 0
  dLogs <- newTVarIO 0
  errCount <- newTVarIO 0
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
      , thHttpManager = Nothing
      , thFlusher = Nothing
      , thNoop = True
      }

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
      hasAnySink = telEnableInMemory cfg || telEnableConsole cfg || maybe False (const True) (telOtlpEndpoint cfg)
  spanQ <- newTBQueueIO cap
  metricQ <- newTBQueueIO cap
  logQ <- newTBQueueIO cap
  dSpans <- newTVarIO 0
  dMetrics <- newTVarIO 0
  dLogs <- newTVarIO 0
  errCount <- newTVarIO 0
  mMem <-
    if telEnableInMemory cfg
      then Just <$> (InMemoryTelemetry <$> newTVarIO [] <*> newTVarIO [] <*> newTVarIO [])
      else pure Nothing
  mMgr <-
    case telOtlpEndpoint cfg of
      Just _ -> Just <$> newManager defaultManagerSettings
      Nothing -> pure Nothing
  mFlusher <-
    if hasAnySink
      then Just <$> async (loopFlusher (max 50 (telFlushIntervalMs cfg)) (flushQueues cfg spanQ metricQ logQ mMem mMgr errCount))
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
      , thHttpManager = mMgr
      , thFlusher = mFlusher
      , thNoop = not hasAnySink
      }

loopFlusher :: Int -> IO () -> IO ()
loopFlusher intervalMs action = go
  where
    go = do
      threadDelay (intervalMs * 1000)
      action `catch` (\(_ :: SomeException) -> pure ())
      go

shutdownTelemetry :: TelemetryHandle -> IO ()
shutdownTelemetry th = do
  maybe (pure ()) cancel (thFlusher th)
  flushTelemetry th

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
    unless (null spans) $ BL8.hPutStrLn stderr (Aeson.encode (encodeOtlpTraces svc spans))
    unless (null metrics) $ BL8.hPutStrLn stderr (Aeson.encode (encodeOtlpMetrics svc metrics))
    unless (null logs) $ BL8.hPutStrLn stderr (Aeson.encode (encodeOtlpLogs svc logs))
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

sendOtlp :: Manager -> Text -> Map Text Text -> Aeson.Value -> TVar Word64 -> IO ()
sendOtlp mgr url hdrs body errVar = do
  res <- postOtlpJson mgr url hdrs body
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

startRootSpanContext :: TelemetryHandle -> IO SpanContext
startRootSpanContext th = do
  (tid, rawTid) <- newTraceId
  sid <- newSpanId
  let sampled = shouldSample (thSampler th) rawTid
  pure (SpanContext tid sid sampled)

startChildSpanContext :: SpanContext -> IO SpanContext
startChildSpanContext parent = do
  sid <- newSpanId
  pure parent {scSpanId = sid}

-- | Execute an action inside an OpenTelemetry span.
-- Supports always-sample-on-error and never blocks the RADIUS hot path.
withSpan ::
  TelemetryHandle ->
  Maybe SpanContext ->
  Text ->
  SpanKind ->
  [(Text, Text)] ->
  (SpanContext -> TVar [(Text, Text)] -> IO a) ->
  IO a
withSpan th mParent name kind initAttrs action
  | thNoop th = do
      let dummyCtx = SpanContext (TraceId "") (SpanId "") False
      attrsVar <- newTVarIO initAttrs
      action dummyCtx attrsVar
  | otherwise = do
      ctx <- maybe (startRootSpanContext th) startChildSpanContext mParent
      attrsVar <- newTVarIO initAttrs
      startNs <- currentEpochNanos
      let parentSid = scSpanId <$> mParent
          emitSpan status = do
            endNs <- currentEpochNanos
            finalAttrs <- readTVarIO attrsVar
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

recordCounter :: TelemetryHandle -> Text -> Double -> [(Text, Text)] -> IO ()
recordCounter th name val attrs
  | thNoop th = pure ()
  | otherwise = do
      ts <- currentEpochNanos
      tryEnqueue (thMetricQueue th) (thDroppedMetrics th) (MetricPoint name MetricCounter val ts attrs)

recordUpDownCounter :: TelemetryHandle -> Text -> Double -> [(Text, Text)] -> IO ()
recordUpDownCounter th name val attrs
  | thNoop th = pure ()
  | otherwise = do
      ts <- currentEpochNanos
      tryEnqueue (thMetricQueue th) (thDroppedMetrics th) (MetricPoint name MetricUpDownCounter val ts attrs)

recordGauge :: TelemetryHandle -> Text -> Double -> [(Text, Text)] -> IO ()
recordGauge th name val attrs
  | thNoop th = pure ()
  | otherwise = do
      ts <- currentEpochNanos
      tryEnqueue (thMetricQueue th) (thDroppedMetrics th) (MetricPoint name MetricGauge val ts attrs)

recordHistogram :: TelemetryHandle -> Text -> Double -> [(Text, Text)] -> IO ()
recordHistogram th name val attrs
  | thNoop th = pure ()
  | otherwise = do
      ts <- currentEpochNanos
      tryEnqueue (thMetricQueue th) (thDroppedMetrics th) (MetricPoint name MetricHistogram val ts attrs)

emitLog :: TelemetryHandle -> Maybe SpanContext -> LogLevel -> Text -> [(Text, Text)] -> IO ()
emitLog th mCtx lvl body attrs
  | thNoop th = pure ()
  | otherwise = do
      ts <- currentEpochNanos
      let rec =
            LogRecord
              { lrTimestampNanos = ts
              , lrLevel = lvl
              , lrBody = body
              , lrAttributes = attrs
              , lrTraceId = scTraceId <$> mCtx
              , lrSpanId = scSpanId <$> mCtx
              }
      tryEnqueue (thLogQueue th) (thDroppedLogs th) rec

getTelemetryStats :: TelemetryHandle -> IO TelemetryStats
getTelemetryStats th =
  atomically $
    TelemetryStats
      <$> readTVar (thDroppedSpans th)
      <*> readTVar (thDroppedMetrics th)
      <*> readTVar (thDroppedLogs th)
      <*> readTVar (thExportErrors th)

getInMemoryTelemetry :: TelemetryHandle -> Maybe InMemoryTelemetry
getInMemoryTelemetry = thInMemory
