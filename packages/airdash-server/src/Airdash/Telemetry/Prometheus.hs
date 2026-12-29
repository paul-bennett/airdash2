{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Telemetry.Prometheus
-- Description : In-process Prometheus metric registry, text exposition renderer, and HTTP /metrics server
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Maintains a lock-minimal 'TVar'-backed Prometheus metric registry aggregating
-- Airdash OpenTelemetry counters, up-down counters, gauges, and explicit-bucket
-- histograms, renders them in Prometheus text exposition format
-- (@text/plain; version=0.0.4; charset=utf-8@), and exposes an optional
-- lightweight HTTP/1.1 @/metrics@ scrape listener with zero additional Hackage
-- dependencies.
module Airdash.Telemetry.Prometheus
  ( PrometheusRegistry
  , PrometheusSnapshot (..)
  , HistogramBucketState (..)
  , defaultPrometheusBuckets
  , defaultPrometheusMaxSeries
  , defaultPrometheusMaxConnections
  , newPrometheusRegistry
  , newPrometheusRegistryWithMaxSeries
  , observePrometheusMetric
  , snapshotPrometheusRegistry
  , renderPrometheusMetrics
  , sanitisePrometheusName
  , sanitizePrometheusName
  , packetCodeMetricLabel
  , parseListenHostPort
  , startPrometheusServer
  , startPrometheusServerWithLimits
  , startPrometheusServerWithOptions
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async)
import Control.Concurrent.STM (TVar, atomically, modifyTVar', newTVarIO, readTVar, readTVarIO, writeTVar)
import Control.Exception (IOException, SomeAsyncException, bracketOnError, catch, finally, fromException, mask, onException, throwIO, try)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Char8 qualified as BS8
import Data.Char (isAlphaNum, isAscii, isDigit)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word64)
import Network.Radius'.Types (PacketCode (..))
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import System.IO.Error (ioeGetErrorType, isEOFError, isIllegalOperation)
import System.Timeout (timeout)
import Text.Read (readMaybe)
import Airdash.Telemetry.Types (MetricKind (..), MetricPoint (..))
import Airdash.Transport.Stream (applyIpv6OnlyOption, closeAllTrackedConns, newConnRegistry, spawnTrackedConnWithUnmask)

-- | Standard explicit latency histogram boundaries in milliseconds, matching
-- the OTLP exporter bucket boundaries.
defaultPrometheusBuckets :: [Double]
defaultPrometheusBuckets = [0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0]

-- | Default maximum distinct time series retained in a 't:PrometheusRegistry'
-- to protect against unbounded cardinality growth (@10000@).
defaultPrometheusMaxSeries :: Int
defaultPrometheusMaxSeries = 10000

-- | Default maximum concurrent HTTP scrape connections accepted by the
-- Prometheus @/metrics@ listener (@64@).
defaultPrometheusMaxConnections :: Int
defaultPrometheusMaxConnections = 64

-- | Bounded-cardinality Prometheus label value for a RADIUS 'PacketCode',
-- collapsing all 'UnknownCode' values to @"UnknownCode"@.
packetCodeMetricLabel :: PacketCode -> Text
packetCodeMetricLabel (UnknownCode _) = "UnknownCode"
packetCodeMetricLabel code = T.pack (show code)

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

snapshotSeriesCount :: PrometheusSnapshot -> Int
snapshotSeriesCount st =
  Map.size (psCounters st)
    + Map.size (psUpDown st)
    + Map.size (psGauges st)
    + Map.size (psHistograms st)

-- | Opaque thread-safe Prometheus metric aggregation registry with a bounded
-- maximum distinct time-series cap.
data PrometheusRegistry = PrometheusRegistry !Int !(TVar PrometheusSnapshot)

-- | Create an empty 't:PrometheusRegistry' using 'defaultPrometheusMaxSeries'.
newPrometheusRegistry :: IO PrometheusRegistry
newPrometheusRegistry = newPrometheusRegistryWithMaxSeries defaultPrometheusMaxSeries

-- | Create an empty 't:PrometheusRegistry' capped at @maxSeries@ distinct time
-- series (@<= 0@ disables the cap).
newPrometheusRegistryWithMaxSeries :: Int -> IO PrometheusRegistry
newPrometheusRegistryWithMaxSeries maxSeries =
  PrometheusRegistry maxSeries <$> newTVarIO emptySnapshot

-- | Aggregate a single OpenTelemetry 't:MetricPoint' into the 't:PrometheusRegistry'.
-- Deduplicates sanitised label keys and enforces the registry's max-series cap.
observePrometheusMetric :: PrometheusRegistry -> MetricPoint -> IO ()
observePrometheusMetric (PrometheusRegistry maxSeries var) mp =
  let normName = sanitisePrometheusName (mpName mp)
      canonLabels = Map.toAscList (Map.fromList [(sanitiseLabelName k, v) | (k, v) <- mpAttributes mp])
      seriesKey = (normName, canonLabels)
      val = mpValue mp
   in atomically $
        modifyTVar' var $ \st ->
          let canInsert existing =
                existing || maxSeries <= 0 || snapshotSeriesCount st < maxSeries
           in case mpKind mp of
                MetricCounter ->
                  if canInsert (Map.member seriesKey (psCounters st))
                    then st {psCounters = Map.insertWith (+) seriesKey val (psCounters st)}
                    else st
                MetricUpDownCounter ->
                  if canInsert (Map.member seriesKey (psUpDown st))
                    then st {psUpDown = Map.insertWith (+) seriesKey val (psUpDown st)}
                    else st
                MetricGauge ->
                  if canInsert (Map.member seriesKey (psGauges st))
                    then st {psGauges = Map.insert seriesKey val (psGauges st)}
                    else st
                MetricHistogram ->
                  if canInsert (Map.member seriesKey (psHistograms st))
                    then st {psHistograms = Map.alter (Just . updateHist val) seriesKey (psHistograms st)}
                    else st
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
snapshotPrometheusRegistry (PrometheusRegistry _ var) = readTVarIO var

-- | Normalise an OpenTelemetry metric name (e.g. @airdash.packets.received@) to a
-- valid Prometheus metric identifier (@airdash_packets_received@).
sanitisePrometheusName :: Text -> Text
sanitisePrometheusName raw =
  let replaced = T.map (\c -> if isValidMetricChar c then c else '_') raw
   in case T.uncons replaced of
        Nothing -> "airdash_unnamed"
        Just (c, _)
          | isDigit c -> "_" <> replaced
          | otherwise -> replaced
  where
    isValidMetricChar c = (isAscii c && isAlphaNum c) || c == '_' || c == ':'

-- | US-spelling alias for 'sanitisePrometheusName'.
sanitizePrometheusName :: Text -> Text
sanitizePrometheusName = sanitisePrometheusName

sanitiseLabelName :: Text -> Text
sanitiseLabelName raw =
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

-- | Render a 't:PrometheusSnapshot' in Prometheus text exposition format 0.0.4,
-- merging up-down counters and gauges so each metric family emits a single @# TYPE@ header.
renderPrometheusMetrics :: PrometheusSnapshot -> Text
renderPrometheusMetrics snap =
  let counterLines = renderSimpleFamilies "counter" (psCounters snap)
      mergedGauges = Map.union (psGauges snap) (psUpDown snap)
      gaugeLines = renderSimpleFamilies "gauge" mergedGauges
      histLines = renderHistogramFamilies (psHistograms snap)
      allLines = counterLines <> gaugeLines <> histLines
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
-- An omitted host (@:port@) safely defaults to @127.0.0.1@; specify @0.0.0.0:port@
-- or @[::]:port@ explicitly to bind wildcard interfaces.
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
                  effectiveHost = if null host then "127.0.0.1" else host
               in parsePort effectiveHost portPart
  where
    parsePort host portTxt =
      case readMaybe (T.unpack portTxt) of
        Just p | p >= 0 && p <= 65535 -> Right (host, p)
        _ -> Left ("Invalid port in listen address: " <> raw)

-- | Start a lightweight HTTP/1.1 Prometheus scrape listener serving @GET /metrics@
-- on @(host, port)@ (supporting @port = 0@ for ephemeral OS port assignment),
-- enforcing 'defaultPrometheusMaxConnections' and a 5-second read/write timeout.
-- Returns @(boundPort, listenSocket, acceptWorkerAsync)@.
startPrometheusServer :: String -> Int -> PrometheusRegistry -> IO (Int, Socket, Async ())
startPrometheusServer = startPrometheusServerWithLimits defaultPrometheusMaxConnections 5000

-- | Like 'startPrometheusServer', with explicit concurrent connection cap and
-- read/write timeout in milliseconds.
startPrometheusServerWithLimits ::
  -- | Maximum concurrent HTTP scrape connections (@<= 0@ defaults to 'defaultPrometheusMaxConnections').
  Int ->
  -- | Per-connection HTTP header read and response write timeout in milliseconds.
  Int ->
  String ->
  Int ->
  PrometheusRegistry ->
  IO (Int, Socket, Async ())
startPrometheusServerWithLimits maxConnsRaw ioTimeoutMsRaw =
  startPrometheusServerWithOptions maxConnsRaw ioTimeoutMsRaw Nothing

-- | Like 'startPrometheusServerWithLimits', with an optional explicit
-- @IPV6_V6ONLY@ socket option for @AF_INET6@ binds.
startPrometheusServerWithOptions ::
  Int ->
  Int ->
  Maybe Bool ->
  String ->
  Int ->
  PrometheusRegistry ->
  IO (Int, Socket, Async ())
startPrometheusServerWithOptions maxConnsRaw ioTimeoutMsRaw mIpv6Only host port reg = do
  let maxConns = if maxConnsRaw <= 0 then defaultPrometheusMaxConnections else maxConnsRaw
      ioTimeoutUs = max 100 ioTimeoutMsRaw * 1000
      hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  addrs <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
  case addrs of
    [] -> ioError (userError ("Cannot resolve Prometheus listen address: " <> host))
    (ai : _) ->
      bracketOnError (Sock.openSocket ai) closeQuietly $ \sock -> do
        Sock.setSocketOption sock Sock.ReuseAddr 1
        applyIpv6OnlyOption sock ai mIpv6Only
        Sock.bind sock (addrAddress ai)
        Sock.listen sock 64
        boundPort <- fromIntegral <$> Sock.socketPort sock
        activeConns <- newTVarIO (0 :: Int)
        connReg <- newConnRegistry
        worker <- async (acceptLoop maxConns ioTimeoutUs sock activeConns connReg `finally` closeAllTrackedConns connReg)
        pure (boundPort, sock, worker)
  where
    catchSync act handler =
      act `catch` \ex ->
        case fromException @SomeAsyncException ex of
          Just _ -> throwIO ex
          Nothing -> handler ex

    closeQuietly s = Sock.close s `catchSync` (\_ -> pure ())

    isFatalAcceptErr :: IOException -> Bool
    isFatalAcceptErr ex =
      isIllegalOperation ex
        || isEOFError ex
        || show (ioeGetErrorType ex) `elem` ["invalid argument", "hardware fault", "does not exist"]

    acceptLoop maxConns ioTimeoutUs sock activeConns connReg = do
      continue <- mask $ \restore -> do
        eConn <- try (restore (Sock.accept sock))
        case eConn of
          Left (ex :: IOException) ->
            if isFatalAcceptErr ex
              then pure False
              else do
                restore (threadDelay 50_000)
                pure True
          Right (cSock, _) -> do
            admitted <-
              ( atomically $ do
                  cur <- readTVar activeConns
                  if cur >= maxConns
                    then pure False
                    else do
                      writeTVar activeConns (cur + 1)
                      pure True
                )
                `onException` closeQuietly cSock
            if not admitted
              then closeQuietly cSock
              else
                spawnTrackedConnWithUnmask
                  connReg
                  cSock
                  ( \restoreChild ->
                      ( restoreChild (handleHttpClient ioTimeoutUs cSock reg)
                          `catchSync` (\_ -> pure ())
                      )
                        `finally` atomically (modifyTVar' activeConns (\c -> max 0 (c - 1)))
                  )
                  `onException` do
                    atomically (modifyTVar' activeConns (\c -> max 0 (c - 1)))
                    closeQuietly cSock
            pure True
      if continue
        then acceptLoop maxConns ioTimeoutUs sock activeConns connReg
        else pure ()

maxPromHeaderBytes :: Int
maxPromHeaderBytes = 16384

handleHttpClient :: Int -> Socket -> PrometheusRegistry -> IO ()
handleHttpClient ioTimeoutUs cSock reg = do
  mReq <- timeout ioTimeoutUs (readRequestHeaders cSock)
  case mReq of
    Nothing -> pure ()
    Just (Left ()) ->
      sendWithTimeout
        "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain\r\nContent-Length: 31\r\nConnection: close\r\n\r\nRequest Header Fields Too Large"
    Just (Right raw) ->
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
                  sendWithTimeout (if mth == "HEAD" then hdr else hdr <> body)
            _ ->
              sendWithTimeout
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found"
  where
    sendWithTimeout payload = do
      _ <- timeout ioTimeoutUs (SB.sendAll cSock payload)
      pure ()

readRequestHeaders :: Socket -> IO (Either () ByteString)
readRequestHeaders cSock = go [] 0
  where
    hasEndOfHeaders bs = "\r\n\r\n" `BS.isInfixOf` bs || "\n\n" `BS.isInfixOf` bs

    go chunksRev totalLen = do
      chunk <- SB.recv cSock 4096
      if BS.null chunk
        then pure (Right (BS.concat (reverse chunksRev)))
        else do
          let chunksRev' = chunk : chunksRev
              totalLen' = totalLen + BS.length chunk
              assembled = BS.concat (reverse chunksRev')
          if hasEndOfHeaders assembled
            then
              let beforeEnd =
                    case BS.breakSubstring "\r\n\r\n" assembled of
                      (prefix, rest) | not (BS.null rest) -> BS.length prefix + 4
                      _ ->
                        case BS.breakSubstring "\n\n" assembled of
                          (prefix2, _) -> BS.length prefix2 + 2
               in if beforeEnd > maxPromHeaderBytes
                    then pure (Left ())
                    else pure (Right assembled)
            else
              if totalLen' > maxPromHeaderBytes
                then pure (Left ())
                else go chunksRev' totalLen'
