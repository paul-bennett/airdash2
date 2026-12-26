{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Control.Concurrent.Async (Async, async, cancel, mapConcurrently)
import Control.Exception (SomeException, bracket, catch)
import Data.ByteString qualified as BS
import Data.List (sort)
import Data.Map.Strict qualified as Map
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

data BenchOpts = BenchOpts
  { boPackets :: !Int
  , boConcurrency :: !Int
  , boFanout :: !Int
  , boMinPps :: !Double
  }

benchParser :: Parser BenchOpts
benchParser =
  BenchOpts
    <$> option auto (long "packets" <> short 'n' <> value 5000 <> showDefault <> help "Total RADIUS packets to send")
    <*> option auto (long "concurrency" <> short 'c' <> value 128 <> showDefault <> help "Concurrent client workers")
    <*> option auto (long "fanout" <> short 'f' <> value 2 <> showDefault <> help "Number of simultaneous upstream targets per request")
    <*> option auto (long "min-pps" <> value 1000.0 <> showDefault <> help "Minimum required sustained pps threshold")

main :: IO ()
main = do
  opts <- execParser (info (benchParser <**> helper) (fullDesc <> progDesc "Airdash Sustained Throughput & Latency Benchmark"))
  eLoaded <- loadBundledRadiusDictionary
  dict <- either (\e -> error ("Dictionary load failed: " <> show e)) (pure . ldDictionary) eLoaded

  let clientSecret = SharedSecret "bench-client-secret"
      benchUpSecret = SharedSecret "bench-upstream-secret"
      fanoutN = max 1 (boFanout opts)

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
        cfg =
          AirdashConfig
            { cfgDictionaries = []
            , cfgListeners = [ListenerConfig "udp-bench" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
            , cfgClients = [ClientDef (ClientId "bench-nas") "Bench NAS" "127.0.0.1" clientSecret Nothing False Nothing Nothing Nothing]
            , cfgUpstreams = upDefs
            , cfgBackends = []
            , cfgRoutes =
                [ RouteConfig
                    { rcName = "bench-fanout"
                    , rcMatch = RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty
                    , rcTransforms = []
                    , rcAction =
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
                    , rcAttrFilter = Nothing
                    }
                ]
            , cfgDedup = DedupConfig 16 30 8192
            , cfgStatePin = defaultStatePinConfig
            , cfgSecurity = defaultSecurityConfig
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

    putStrLn
      ( printf
          "Airdash Benchmark: %d packets, %d workers, fanout=%d (proxy UDP :%d)"
          actualTotal
          conc
          fanoutN
          proxyPort
      )

    t0 <- getMonotonicTimeNSec
    latLists <- mapConcurrently (\wid -> runWorker dict proxyPort clientSecret wid perWorker) [0 .. conc - 1]
    t1 <- getMonotonicTimeNSec

    stopServer srv

    let allLats = sort (concat latLists)
        completed = length allLats
        elapsedSec = fromIntegral (t1 - t0) / 1_000_000_000.0 :: Double
        pps = fromIntegral completed / elapsedSec
        pct p =
          if null allLats
            then 0.0
            else allLats !! min (completed - 1) (floor (fromIntegral completed * p :: Double))

    putStrLn (printf "Completed:  %d / %d requests in %.3fs" completed actualTotal elapsedSec)
    putStrLn (printf "Throughput: %.1f pps (effective upstream fan-out: %.1f pps)" pps (pps * fromIntegral fanoutN))
    putStrLn (printf "Latency:    p50=%.2fms  p95=%.2fms  p99=%.2fms" (pct 0.50) (pct 0.95) (pct 0.99))

    if completed == actualTotal && pps >= boMinPps opts
      then putStrLn (printf "PASS: Sustained %.1f pps >= %.0f pps target." pps (boMinPps opts))
      else do
        putStrLn (printf "FAIL: Completed %d/%d, throughput %.1f pps < %.0f pps target." completed actualTotal pps (boMinPps opts))
        exitFailure

runWorker :: Dictionary -> Int -> SharedSecret -> Int -> Int -> IO [Double]
runWorker dict proxyPort secret wid count = do
  let hints = Sock.defaultHints {addrSocketType = Datagram}
  addrs <- Sock.getAddrInfo (Just hints) (Just "127.0.0.1") (Just (show proxyPort))
  ai <- case addrs of
    (a : _) -> pure a
    [] -> fail ("Failed to resolve 127.0.0.1:" <> show proxyPort)
  bracket (Sock.openSocket ai) Sock.close $ \sock -> do
    Sock.connect sock (addrAddress ai)
    go sock 0 []
  where
    go _ i acc | i >= count = pure acc
    go sock i acc = do
      let pid :: Word8
          pid = fromIntegral (i `mod` 256)
          seqNum :: Word32
          seqNum = fromIntegral (wid * 1_000_000 + i)
          reqAuth = Authenticator (putWord32BE seqNum <> putWord32BE (fromIntegral wid) <> BS.replicate 8 0x5A)
          basePkt =
            either (error . show) id $
              setAttrByName dict "User-Name" (ValText "bench@example.com") $
                Packet AccessRequest pid reqAuth []
          encPkt =
            either (error . show) id $
              setEncryptedAttr dict (StandardAttr 2) secret reqAuth (BS.pack [0x81, 0x02]) Nothing "bench-pass" basePkt
          wire = encodePacket (finalizeRequest dict secret True encPkt)
      t0 <- getMonotonicTimeNSec
      SB.sendAll sock wire
      respBytes <- SB.recv sock 4096
      t1 <- getMonotonicTimeNSec
      case decodePacket respBytes of
        Right resp | pktCode resp == AccessAccept && verifyResponseAuth secret reqAuth resp ->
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
