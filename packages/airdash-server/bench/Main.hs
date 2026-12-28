{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Control.Concurrent (getNumCapabilities)
import Control.Concurrent.Async (Async, async, cancel, mapConcurrently)
import Control.Exception (SomeException, bracket, catch)
import Data.ByteString qualified as BS
import Data.List (intercalate, sort)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word8)
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict
import Network.Radius'
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import Options.Applicative
import System.Exit (exitFailure)
import Text.Printf (printf)
import Airdash.Config
import Airdash.Server
import Airdash.Telemetry.Types (TelemetryConfig (..), defaultTelemetryConfig)
import Airdash.Types

data Workload
  = WorkloadUdpProxy
  | WorkloadMuxFanout
  | WorkloadLocalAuth
  | WorkloadAcctIngest
  deriving stock (Eq, Show)

parseWorkload :: ReadM Workload
parseWorkload = eitherReader $ \s ->
  case T.toLower (T.pack s) of
    "udp-proxy" -> Right WorkloadUdpProxy
    "mux-fanout" -> Right WorkloadMuxFanout
    "local-auth" -> Right WorkloadLocalAuth
    "acct-ingest" -> Right WorkloadAcctIngest
    other -> Left ("Unknown workload '" <> T.unpack other <> "'. Expected one of: udp-proxy, mux-fanout, local-auth, acct-ingest")

workloadLabel :: Workload -> String
workloadLabel WorkloadUdpProxy = "udp-proxy"
workloadLabel WorkloadMuxFanout = "mux-fanout"
workloadLabel WorkloadLocalAuth = "local-auth"
workloadLabel WorkloadAcctIngest = "acct-ingest"

data BenchOpts = BenchOpts
  { boWorkload :: !Workload
  , boPackets :: !Int
  , boConcurrency :: !Int
  , boFanout :: !Int
  , boUdpWorkers :: !Int
  , boMinPps :: !Double
  , boJson :: !Bool
  }

benchParser :: Parser BenchOpts
benchParser =
  BenchOpts
    <$> option
      parseWorkload
      ( long "workload"
          <> short 'w'
          <> value WorkloadMuxFanout
          <> showDefaultWith workloadLabel
          <> help "Benchmark workload: udp-proxy | mux-fanout | local-auth | acct-ingest"
      )
    <*> option auto (long "packets" <> short 'n' <> value 5000 <> showDefault <> help "Total RADIUS packets to send")
    <*> option auto (long "concurrency" <> short 'c' <> value 128 <> showDefault <> help "Concurrent client workers")
    <*> option auto (long "fanout" <> short 'f' <> value 2 <> showDefault <> help "Upstream targets per request (used by mux-fanout)")
    <*> option auto (long "udp-workers" <> value 0 <> showDefault <> help "SO_REUSEPORT UDP listener workers (0 = auto-match GHC capabilities)")
    <*> option auto (long "min-pps" <> value 1000.0 <> showDefault <> help "Minimum required sustained pps threshold")
    <*> switch (long "json" <> help "Emit machine-readable JSON summary on stdout")

-- | Latency histogram bucket definitions in milliseconds.
latencyBuckets :: [(String, Double, Double)]
latencyBuckets =
  [ ("<1ms", 0.0, 1.0)
  , ("1-2ms", 1.0, 2.0)
  , ("2-5ms", 2.0, 5.0)
  , ("5-10ms", 5.0, 10.0)
  , ("10-25ms", 10.0, 25.0)
  , ("25-50ms", 25.0, 50.0)
  , (">=50ms", 50.0, 1e12)
  ]

countBucket :: [Double] -> Double -> Double -> Int
countBucket xs lo hi = length [x | x <- xs, x >= lo && x < hi]

main :: IO ()
main = do
  opts <- execParser (info (benchParser <**> helper) (fullDesc <> progDesc "Airdash Carrier-Scale Throughput & Latency Benchmark"))
  caps <- getNumCapabilities
  eLoaded <- loadBundledRadiusDictionary
  dict <- either (\e -> error ("Dictionary load failed: " <> show e)) (pure . ldDictionary) eLoaded

  let clientSecret = SharedSecret "bench-client-secret"
      benchUpSecret = SharedSecret "bench-upstream-secret"
      workload = boWorkload opts
      fanoutN =
        case workload of
          WorkloadUdpProxy -> 1
          WorkloadMuxFanout -> max 1 (boFanout opts)
          WorkloadLocalAuth -> 0
          WorkloadAcctIngest -> 0
      udpWorkersCfg = boUdpWorkers opts
      effUdpWorkers = if udpWorkersCfg <= 0 then max 1 caps else udpWorkersCfg

  bracket (traverse (\_ -> startMockUpstream dict benchUpSecret) [1 .. fanoutN]) (mapM_ (\(_, s, a) -> cancel a >> Sock.close s)) $ \upstreams -> do
    let upDefs =
          [ UpstreamDef
              { udId = TargetId ("up-" <> T.pack (show i))
              , udHost = "127.0.0.1"
              , udPort = port
              , udTransport = TransportUDP
              , udSecret = Just benchUpSecret
              , udTimeoutMs = 5000
              , udRetries = 0
              , udMinPoolSize = 2
              , udMaxPoolSize = 8
              , udTls = Nothing
              , udStatusServerProbe = defaultHealthCheckConfig
              , udRetransmit = Nothing
              , udMaxPacketLength = Nothing
              , udReverseCoa = False
              , udAttrFilter = Nothing
              }
          | (i, (port, _, _)) <- zip ([1 ..] :: [Int]) upstreams
          ]
        tids = map udId upDefs
        usersFile = "/tmp/airdash-bench-users.yaml"

    case workload of
      WorkloadLocalAuth ->
        writeFile
          usersFile
          ( unlines
              [ "users:"
              , "  bench@example.com:"
              , "    password: \"bench-pass\""
              , "    enabled: true"
              ]
          )
      _ -> pure ()

    let listenerRole =
          case workload of
            WorkloadAcctIngest -> RoleAcct
            _ -> RoleAuth
        backends =
          case workload of
            WorkloadLocalAuth -> [BackendFile (BackendId "bench-users") usersFile]
            _ -> []
        routeAction =
          case workload of
            WorkloadLocalAuth ->
              ActionAuthenticate (BackendId "bench-users") AuthModeLookup []
            WorkloadAcctIngest ->
              ActionAccept []
            _ ->
              ActionForward $
                ForwardActionConfig
                  { facTargets = tids
                  , facResponsePolicy = RpcAllAccept
                  , facAttrMerge = AmcFromPrimary
                  , facPostDecision = PdcCancelRemaining
                  , facStripDecoration = False
                  , facUseStatePinning = False
                  , facAddProxyState = False
                  }
        cfg =
          AirdashConfig
            { cfgDictionaries = []
            , cfgListeners = [ListenerConfig "udp-bench" "127.0.0.1" 0 TransportUDP listenerRole Nothing Nothing Nothing]
            , cfgClients = [ClientDef (ClientId "bench-nas") "Bench NAS" "127.0.0.1" clientSecret Nothing False Nothing Nothing Nothing]
            , cfgUpstreams = upDefs
            , cfgBackends = backends
            , cfgRoutes =
                [ RouteConfig
                    { rcName = "bench-route"
                    , rcMatch = RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty
                    , rcTransforms = []
                    , rcAction = routeAction
                    , rcAttrFilter = Nothing
                    }
                ]
            , cfgDedup = DedupConfig 16 30 16384
            , cfgStatePin = defaultStatePinConfig
            , cfgSecurity = defaultSecurityConfig {secUdpListenerWorkers = udpWorkersCfg}
            , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0, telQueueCapacity = 8192}
            , cfgAdmin = Nothing
            , cfgSessions = defaultSessionConfig
            , cfgDetailWal = defaultDetailWalConfig
            , cfgAttrFilters = Map.empty
            , cfgDynamicDiscovery = defaultDiscoveryConfig
            , cfgCluster = defaultClusterConfig
            }

    eSrv <- runServerFromConfig cfg
    srv <- either (\e -> error ("Server start failed: " <> T.unpack e)) pure eSrv
    let proxyPort = serverBoundPorts srv Map.! "udp-bench"
        conc = max 1 (boConcurrency opts)
        perWorker = max 1 (boPackets opts `div` conc)
        actualTotal = perWorker * conc

    if boJson opts
      then pure ()
      else
        putStrLn
          ( printf
              "Airdash Benchmark [%s]: %d packets, %d client workers, fanout=%d, caps=%d, udp_workers=%d (UDP :%d)"
              (workloadLabel workload)
              actualTotal
              conc
              fanoutN
              caps
              effUdpWorkers
              proxyPort
          )

    t0 <- getMonotonicTimeNSec
    latLists <- mapConcurrently (\wid -> runWorker workload dict proxyPort clientSecret wid perWorker) [0 .. conc - 1]
    t1 <- getMonotonicTimeNSec

    stopServer srv

    let allLats = sort (concat latLists)
        completed = length allLats
        elapsedSec = fromIntegral (t1 - t0) / 1_000_000_000.0 :: Double
        pps = fromIntegral completed / elapsedSec
        upstreamPps = if fanoutN > 0 then pps * fromIntegral fanoutN else 0.0
        pct p =
          if null allLats
            then 0.0
            else allLats !! min (completed - 1) (floor (fromIntegral completed * p :: Double))
        minLat = case allLats of (x : _) -> x; [] -> 0.0
        maxLat = if null allLats then 0.0 else allLats !! (completed - 1)
        meanLat = if completed == 0 then 0.0 else sum allLats / fromIntegral completed
        buckets = [(lbl, countBucket allLats lo hi) | (lbl, lo, hi) <- latencyBuckets]
        passed = completed == actualTotal && pps >= boMinPps opts

    if boJson opts
      then do
        let bucketJson =
              intercalate
                ","
                [ printf "{\"bucket\":\"%s\",\"count\":%d}" lbl cnt
                | (lbl, cnt) <- buckets
                ]
        putStrLn $
          printf
            "{\"workload\":\"%s\",\"completed\":%d,\"total\":%d,\"concurrency\":%d,\"fanout\":%d,\"caps\":%d,\"udp_workers\":%d,\"elapsed_sec\":%.4f,\"pps\":%.2f,\"upstream_pps\":%.2f,\"latency_ms\":{\"min\":%.3f,\"mean\":%.3f,\"p50\":%.3f,\"p90\":%.3f,\"p95\":%.3f,\"p99\":%.3f,\"p999\":%.3f,\"max\":%.3f},\"histogram\":[%s],\"passed\":%s}"
            (workloadLabel workload)
            completed
            actualTotal
            conc
            fanoutN
            caps
            effUdpWorkers
            elapsedSec
            pps
            upstreamPps
            minLat
            meanLat
            (pct 0.50)
            (pct 0.90)
            (pct 0.95)
            (pct 0.99)
            (pct 0.999)
            maxLat
            bucketJson
            (if passed then "true" :: String else "false")
        if passed then pure () else exitFailure
      else do
        putStrLn (printf "Completed:  %d / %d requests in %.3fs" completed actualTotal elapsedSec)
        if fanoutN > 0
          then putStrLn (printf "Throughput: %.1f pps (effective upstream fan-out: %.1f pps)" pps upstreamPps)
          else putStrLn (printf "Throughput: %.1f pps" pps)
        putStrLn
          ( printf
              "Latency:    min=%.2fms  p50=%.2fms  p90=%.2fms  p95=%.2fms  p99=%.2fms  p99.9=%.2fms  max=%.2fms"
              minLat
              (pct 0.50)
              (pct 0.90)
              (pct 0.95)
              (pct 0.99)
              (pct 0.999)
              maxLat
          )
        putStrLn "Distribution:"
        mapM_
          ( \(lbl, cnt) -> do
              let ratio = if completed == 0 then 0.0 else fromIntegral cnt / fromIntegral completed :: Double
                  barLen = round (ratio * 30.0) :: Int
                  bar = replicate barLen '#'
              putStrLn (printf "  %-7s | %-30s %5.1f%% (%d)" lbl bar (ratio * 100.0) cnt)
          )
          buckets
        if passed
          then putStrLn (printf "PASS: Sustained %.1f pps >= %.0f pps target." pps (boMinPps opts))
          else do
            putStrLn (printf "FAIL: Completed %d/%d, throughput %.1f pps < %.0f pps target." completed actualTotal pps (boMinPps opts))
            exitFailure

runWorker :: Workload -> Dictionary -> Int -> SharedSecret -> Int -> Int -> IO [Double]
runWorker workload dict proxyPort secret wid count = do
  let hints = Sock.defaultHints {addrSocketType = Datagram}
  addrs <- Sock.getAddrInfo (Just hints) (Just "127.0.0.1") (Just (show proxyPort))
  ai <- case addrs of
    (a : _) -> pure a
    [] -> fail ("Failed to resolve 127.0.0.1:" <> show proxyPort)
  bracket (Sock.openSocket ai) Sock.close $ \sock -> do
    Sock.connect sock (addrAddress ai)
    go sock 0 []
  where
    expectedCode =
      case workload of
        WorkloadAcctIngest -> AccountingResponse
        _ -> AccessAccept

    go _ i acc | i >= count = pure acc
    go sock i acc = do
      let pid :: Word8
          pid = fromIntegral (i `mod` 256)
          seqNum :: Word32
          seqNum = fromIntegral (wid * 1_000_000 + i)
          reqAuth = Authenticator (putWord32BE seqNum <> putWord32BE (fromIntegral wid) <> BS.replicate 8 0x5A)
          wire =
            case workload of
              WorkloadAcctIngest ->
                let sessId :: Text
                    sessId = "bench-sess-" <> T.pack (show wid) <> "-" <> T.pack (show (i `mod` 64))
                    basePkt =
                      either (error . show) id $
                        setAttrByName dict "Acct-Status-Type" (ValWord32 1)
                          =<< setAttrByName dict "Acct-Session-Id" (ValText sessId)
                          =<< setAttrByName dict "User-Name" (ValText "bench@example.com")
                          (Packet AccountingRequest pid reqAuth [])
                 in encodePacket (finalizeRequest dict secret False basePkt)
              _ ->
                let basePkt =
                      either (error . show) id $
                        setAttrByName dict "User-Name" (ValText "bench@example.com") $
                          Packet AccessRequest pid reqAuth []
                    encPkt =
                      either (error . show) id $
                        setEncryptedAttr dict (StandardAttr 2) secret reqAuth (BS.pack [0x81, 0x02]) Nothing "bench-pass" basePkt
                 in encodePacket (finalizeRequest dict secret True encPkt)
          reqAuthActual =
            case decodePacket wire of
              Right p -> pktAuthenticator p
              Left _ -> reqAuth
      t0 <- getMonotonicTimeNSec
      SB.sendAll sock wire
      respBytes <- SB.recv sock 4096
      t1 <- getMonotonicTimeNSec
      case decodePacket respBytes of
        Right resp | pktCode resp == expectedCode && verifyResponseAuth secret reqAuthActual resp ->
          let ms = fromIntegral (t1 - t0) / 1_000_000.0
           in go sock (i + 1) (ms : acc)
        other -> error ("Benchmark received invalid response: " <> show other)

startMockUpstream :: Dictionary -> SharedSecret -> IO (Int, Socket, Async ())
startMockUpstream dict secret = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
  addrs <- Sock.getAddrInfo (Just hints) (Just "127.0.0.1") (Just "0")
  ai <- case addrs of
    (a : _) -> pure a
    [] -> fail "Failed to resolve 127.0.0.1:0"
  sock <- Sock.openSocket ai
  Sock.bind sock (addrAddress ai)
  port <- fromIntegral <$> Sock.socketPort sock
  worker <- async (loop sock)
  pure (port, sock, worker)
  where
    loop sock = do
      (raw, peer) <- SB.recvFrom sock 4096
      case decodePacket raw of
        Right req -> do
          let reply = finalizeResponse dict secret (pktAuthenticator req) True (Packet AccessAccept (pktId req) (pktAuthenticator req) [])
          SB.sendAllTo sock (encodePacket reply) peer `catch` (\(_ :: SomeException) -> pure ())
        Left _ -> pure ()
      loop sock
