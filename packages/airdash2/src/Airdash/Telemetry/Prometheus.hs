{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Telemetry.Prometheus
-- Description : In-process Prometheus metric registry, text exposition renderer, and HTTP /metrics server
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Maintains a lock-minimal 'TVar'-backed Prometheus metric registry aggregating
-- Airdash2 OpenTelemetry counters, up-down counters, gauges, and explicit-bucket
-- histograms, renders them in Prometheus text exposition format
-- (@text/plain; version=0.0.4; charset=utf-8@), and exposes an optional
-- lightweight HTTP/1.1 @/metrics@ scrape listener with zero additional Hackage
-- dependencies.
module Airdash.Telemetry.Prometheus
  ( PrometheusRegistry
  , PrometheusSnapshot (..)
  , HistogramBucketState (..)
  , defaultPrometheusBuckets
  , newPrometheusRegistry
  , observePrometheusMetric
  , snapshotPrometheusRegistry
  , renderPrometheusMetrics
  , sanitizePrometheusName
  , parseListenHostPort
  , startPrometheusServer
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async)
import Control.Concurrent.STM (TVar, atomically, modifyTVar', newTVarIO, readTVarIO)
import Control.Exception (IOException, SomeException, catch, finally, try)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Char8 qualified as BS8
import Data.Char (isAlphaNum, isAscii, isDigit)
import Data.List (sortBy)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Ord (comparing)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word64)
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import System.Timeout (timeout)
import Text.Read (readMaybe)
import Airdash.Telemetry.Types (MetricKind (..), MetricPoint (..))

-- | Standard explicit latency histogram boundaries in milliseconds, matching
-- the OTLP exporter bucket boundaries.
defaultPrometheusBuckets :: [Double]
defaultPrometheusBuckets = [0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0]

-- | Cumulative bucket counts, observation sum, and total count for a single
-- Prometheus histogram time series.
data HistogramBucketState = HistogramBucketState
  { hbsCount :: !Word64
  , hbsSum :: !Double
  , hbsBuckets :: !(Map Double Word64)
  -- ^ Cumulative counts for each finite upper bound in 'defaultPrometheusBuckets'.
  }
  deriving stock (Eq, Show)

-- | Immutable point-in-time snapshot of all aggregated Prometheus metrics.
data PrometheusSnapshot = PrometheusSnapshot
  { psCounters :: !(Map (Text, [(Text, Text)]) Double)
  , psUpDown :: !(Map (Text, [(Text, Text)]) Double)
  , psGauges :: !(Map (Text, [(Text, Text)]) Double)
  , psHistograms :: !(Map (Text, [(Text, Text)]) HistogramBucketState)
  }
  deriving stock (Eq, Show)

emptySnapshot :: PrometheusSnapshot
emptySnapshot = PrometheusSnapshot Map.empty Map.empty Map.empty Map.empty

-- | Opaque thread-safe Prometheus metric aggregation registry.
newtype PrometheusRegistry = PrometheusRegistry (TVar PrometheusSnapshot)

-- | Create an empty 't:PrometheusRegistry'.
newPrometheusRegistry :: IO PrometheusRegistry
newPrometheusRegistry = PrometheusRegistry <$> newTVarIO emptySnapshot

-- | Aggregate a single OpenTelemetry 't:MetricPoint' into the 't:PrometheusRegistry'.
observePrometheusMetric :: PrometheusRegistry -> MetricPoint -> IO ()
observePrometheusMetric (PrometheusRegistry var) mp =
  let normName = sanitizePrometheusName (mpName mp)
      canonLabels = sortBy (comparing fst) [(sanitizeLabelName k, v) | (k, v) <- mpAttributes mp]
      seriesKey = (normName, canonLabels)
      val = mpValue mp
   in atomically $
        modifyTVar' var $ \st ->
          case mpKind mp of
            MetricCounter ->
              st {psCounters = Map.insertWith (+) seriesKey val (psCounters st)}
            MetricUpDownCounter ->
              st {psUpDown = Map.insertWith (+) seriesKey val (psUpDown st)}
            MetricGauge ->
              st {psGauges = Map.insert seriesKey val (psGauges st)}
            MetricHistogram ->
              st {psHistograms = Map.alter (Just . updateHist val) seriesKey (psHistograms st)}
  where
    updateHist v Nothing =
      HistogramBucketState
        { hbsCount = 1
        , hbsSum = v
        , hbsBuckets = Map.fromList [(b, if v <= b then 1 else 0) | b <- defaultPrometheusBuckets]
        }
    updateHist v (Just h) =
      HistogramBucketState
        { hbsCount = hbsCount h + 1
        , hbsSum = hbsSum h + v
        , hbsBuckets = Map.mapWithKey (\b c -> if v <= b then c + 1 else c) (hbsBuckets h)
        }

-- | Read an atomic point-in-time 't:PrometheusSnapshot' from the registry.
snapshotPrometheusRegistry :: PrometheusRegistry -> IO PrometheusSnapshot
snapshotPrometheusRegistry (PrometheusRegistry var) = readTVarIO var

-- | Normalize an OpenTelemetry metric name (e.g. @airdash.packets.received@) to a
-- valid Prometheus metric identifier (@airdash_packets_received@).
sanitizePrometheusName :: Text -> Text
sanitizePrometheusName raw =
  let replaced = T.map (\c -> if isValidMetricChar c then c else '_') raw
   in case T.uncons replaced of
        Nothing -> "airdash_unnamed"
        Just (c, _)
          | isDigit c -> "_" <> replaced
          | otherwise -> replaced
  where
    isValidMetricChar c = (isAscii c && isAlphaNum c) || c == '_' || c == ':'

sanitizeLabelName :: Text -> Text
sanitizeLabelName raw =
  let replaced = T.map (\c -> if (isAscii c && isAlphaNum c) || c == '_' then c else '_') raw
   in case T.uncons replaced of
        Nothing -> "_label"
        Just (c, _)
          | isDigit c -> "_" <> replaced
          | otherwise -> replaced

escapeLabelValue :: Text -> Text
escapeLabelValue = T.concatMap esc
  where
    esc '\\' = "\\\\"
    esc '"' = "\\\""
    esc '\n' = "\\n"
    esc c = T.singleton c

formatLabels :: [(Text, Text)] -> Text
formatLabels [] = ""
formatLabels kvs =
  "{" <> T.intercalate "," [k <> "=\"" <> escapeLabelValue v <> "\"" | (k, v) <- kvs] <> "}"

formatDouble :: Double -> Text
formatDouble d
  | isNaN d = "NaN"
  | isInfinite d = if d > 0 then "+Inf" else "-Inf"
  | otherwise = T.pack (show d)

-- | Render a 't:PrometheusSnapshot' in Prometheus text exposition format 0.0.4.
renderPrometheusMetrics :: PrometheusSnapshot -> Text
renderPrometheusMetrics snap =
  let counterLines = renderSimpleFamilies "counter" (psCounters snap)
      upDownLines = renderSimpleFamilies "gauge" (psUpDown snap)
      gaugeLines = renderSimpleFamilies "gauge" (psGauges snap)
      histLines = renderHistogramFamilies (psHistograms snap)
      allLines = counterLines <> upDownLines <> gaugeLines <> histLines
   in if null allLines then "" else T.unlines allLines
  where
    groupByName :: Map (Text, [(Text, Text)]) a -> [(Text, [([(Text, Text)], a)])]
    groupByName m =
      Map.toAscList $
        Map.foldrWithKey
          (\(name, lbls) v acc -> Map.insertWith (<>) name [(lbls, v)] acc)
          Map.empty
          m

    renderSimpleFamilies :: Text -> Map (Text, [(Text, Text)]) Double -> [Text]
    renderSimpleFamilies promType m =
      concatMap
        ( \(name, series) ->
            ("# TYPE " <> name <> " " <> promType)
              : [name <> formatLabels lbls <> " " <> formatDouble v | (lbls, v) <- series]
        )
        (groupByName m)

    renderHistogramFamilies :: Map (Text, [(Text, Text)]) HistogramBucketState -> [Text]
    renderHistogramFamilies m =
      concatMap
        ( \(name, series) ->
            ("# TYPE " <> name <> " histogram")
              : concatMap (renderOneHist name) series
        )
        (groupByName m)

    renderOneHist :: Text -> ([(Text, Text)], HistogramBucketState) -> [Text]
    renderOneHist name (lbls, hbs) =
      let bucketLines =
            [ name <> "_bucket" <> formatLabels (lbls <> [("le", formatDouble b)]) <> " " <> T.pack (show cnt)
            | (b, cnt) <- Map.toAscList (hbsBuckets hbs)
            ]
          infLine =
            name <> "_bucket" <> formatLabels (lbls <> [("le", "+Inf")]) <> " " <> T.pack (show (hbsCount hbs))
          sumLine = name <> "_sum" <> formatLabels lbls <> " " <> formatDouble (hbsSum hbs)
          cntLine = name <> "_count" <> formatLabels lbls <> " " <> T.pack (show (hbsCount hbs))
       in bucketLines <> [infLine, sumLine, cntLine]

-- | Parse a @host:port@ (or @[ipv6]:port@ / @:port@) bind address string.
parseListenHostPort :: Text -> Either Text (String, Int)
parseListenHostPort raw =
  let trimmed = T.strip raw
   in case T.stripPrefix "[" trimmed of
        Just rest ->
          case T.breakOn "]:" rest of
            (hostPart, portPart)
              | not (T.null portPart) -> parsePort (T.unpack hostPart) (T.drop 2 portPart)
            _ -> Left ("Invalid IPv6 host:port address: " <> raw)
        Nothing ->
          case T.breakOnEnd ":" trimmed of
            ("", _) -> Left ("Missing :port in listen address: " <> raw)
            (hostWithColon, portPart) ->
              let host = T.unpack (T.dropEnd 1 hostWithColon)
                  effectiveHost = if null host then "0.0.0.0" else host
               in parsePort effectiveHost portPart
  where
    parsePort host portTxt =
      case readMaybe (T.unpack portTxt) of
        Just p | p >= 0 && p <= 65535 -> Right (host, p)
        _ -> Left ("Invalid port in listen address: " <> raw)

-- | Start a lightweight HTTP/1.1 Prometheus scrape listener serving @GET /metrics@
-- on @(host, port)@ (supporting @port = 0@ for ephemeral OS port assignment).
-- Returns @(boundPort, listenSocket, acceptWorkerAsync)@.
startPrometheusServer :: String -> Int -> PrometheusRegistry -> IO (Int, Socket, Async ())
startPrometheusServer host port reg = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  addrs <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
  case addrs of
    [] -> ioError (userError ("Cannot resolve Prometheus listen address: " <> host))
    (ai : _) -> do
      sock <- Sock.openSocket ai
      Sock.setSocketOption sock Sock.ReuseAddr 1
      Sock.bind sock (addrAddress ai)
      Sock.listen sock 64
      boundPort <- fromIntegral <$> Sock.socketPort sock
      worker <- async (acceptLoop sock)
      pure (boundPort, sock, worker)
  where
    acceptLoop sock = do
      eConn <- try (Sock.accept sock)
      case eConn of
        Left (_ :: IOException) -> do
          threadDelay 50_000
          acceptLoop sock
        Right (cSock, _) -> do
          _ <-
            async $
              handleHttpClient cSock reg
                `catch` (\(_ :: SomeException) -> pure ())
                `finally` (Sock.close cSock `catch` (\(_ :: SomeException) -> pure ()))
          acceptLoop sock

handleHttpClient :: Socket -> PrometheusRegistry -> IO ()
handleHttpClient cSock reg = do
  mReq <- timeout 5_000_000 (readRequestHeaders cSock BS.empty)
  case mReq of
    Nothing -> pure ()
    Just raw ->
      let reqLine = BS.takeWhile (\b -> b /= 13 && b /= 10) raw
       in case BS8.words reqLine of
            (mth : path : _)
              | (mth == "GET" || mth == "HEAD") && (path == "/metrics" || "/metrics?" `BS.isPrefixOf` path) -> do
                  snap <- snapshotPrometheusRegistry reg
                  let body = TE.encodeUtf8 (renderPrometheusMetrics snap)
                      hdr =
                        "HTTP/1.1 200 OK\r\n"
                          <> "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
                          <> "Content-Length: "
                          <> BS8.pack (show (BS.length body))
                          <> "\r\nConnection: close\r\n\r\n"
                  SB.sendAll cSock (if mth == "HEAD" then hdr else hdr <> body)
            _ ->
              SB.sendAll
                cSock
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found"

readRequestHeaders :: Socket -> ByteString -> IO ByteString
readRequestHeaders cSock acc
  | BS.length acc >= 16384 = pure acc
  | "\r\n\r\n" `BS.isInfixOf` acc || "\n\n" `BS.isInfixOf` acc = pure acc
  | otherwise = do
      chunk <- SB.recv cSock 4096
      if BS.null chunk then pure acc else readRequestHeaders cSock (acc <> chunk)
