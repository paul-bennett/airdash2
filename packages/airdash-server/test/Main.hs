{-# LANGUAGE GADTs #-}
{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Control.Concurrent (newEmptyMVar, putMVar, readMVar, takeMVar, threadDelay, tryPutMVar, yield)
import Control.Concurrent.Async (Async, async, cancel, mapConcurrently, wait, withAsync)
import Control.Concurrent.STM
import Control.Exception (SomeException, bracket, catch, finally, onException, try)
import Control.Monad (foldM, forever, replicateM_, unless, void, when)
import Data.Aeson qualified as Aeson
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Char8 qualified as BS8
import Data.ByteString.Lazy qualified as BL
import Data.IORef (newIORef, readIORef, writeIORef)
import Data.List (sort)
import Data.Map.Strict qualified as Map
import Data.Maybe (isJust)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Time (NominalDiffTime, UTCTime (..), addUTCTime, fromGregorian, getCurrentTime)
import Data.Time.Clock.POSIX (utcTimeToPOSIXSeconds)
import Data.Word (Word32, Word8)
import Data.X509 qualified as X509
import GHC.Clock (getMonotonicTimeNSec)
import Hedgehog
import Hedgehog.Gen qualified as Gen
import Hedgehog.Range qualified as Range
import Network.ProtoDict
import Network.Radius'
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import Network.TLS qualified as TLS
import System.Environment (setEnv, unsetEnv)
import System.Exit (ExitCode (..))
import System.FilePath ((</>))
import System.IO.Temp (withSystemTempDirectory, withTempDirectory)
import System.Process (CreateProcess (..), proc, readCreateProcessWithExitCode)
import System.Timeout (timeout)
import Test.Tasty
import Test.Tasty.Hedgehog (testProperty)
import Test.Tasty.HUnit
import Airdash.Accounting.Detail
import Airdash.Accounting.Session
import Airdash.Auth.Backend
import Airdash.Auth.LDAP
import Airdash.Auth.Postgres
import Airdash.EAP.PWD
import Airdash.EAP.Server
import Airdash.EAP.Types
import Airdash.Client
import Airdash.ClientStore
import Airdash.Cluster.Redis
import Airdash.Cluster.State
import Airdash.Config
import Airdash.Mux
import Airdash.Mux.ChallengePin
import Airdash.Mux.Dedup
import Airdash.Pipeline
import Airdash.Policy
import Airdash.Retransmit
import Airdash.Roaming
import Airdash.Server
import Airdash.StatusServer
import Airdash.Telemetry
import Airdash.Telemetry.OTLPGrpc
import Airdash.Telemetry.Prometheus
import Airdash.Telemetry.Types
import Airdash.Transport
import Airdash.Transport.CertMatch
import Airdash.Transport.Dial
import Airdash.Transport.Discovery
import Airdash.Transport.RadSec
import Airdash.Transport.Revocation
import Airdash.Transport.Stream
import Airdash.Transport.TCP (startTcpListenerWithLimits)
import Airdash.Transport.UDP (sockAddrToPeer, startUdpListenerReusePort, startUdpListenerWithFilter, startUdpListenerWithOptions)
import Airdash.Types
import BookSnippets (bookSnippetTests)

main :: IO ()
main = do
  eLoaded <- loadBundledRadiusDictionary
  dict <- either (fail . show) (pure . ldDictionary) eLoaded
  defaultMain $
    adjustOption (\t -> case t of NoTimeout -> mkTimeout (30 * 1_000_000); _ -> t) $
      testGroup
        "airdash"
        [ pureCoreTests dict
        , attrFilterTests dict
        , rfc7585DiscoveryTests dict
        , roamingFederationTests dict
        , configAndReloadTests dict
        , bookSnippetTests dict
        , cacheTests
        , propertyTests
        , liveIntegrationTests dict
        ]

mkTls :: Maybe FilePath -> Maybe FilePath -> Maybe FilePath -> Bool -> Bool -> Maybe String -> TlsConfig
mkTls certF keyF caF reqCli skipVer sni =
  defaultTlsConfig
    { tlsCertFile = certF
    , tlsKeyFile = keyF
    , tlsCaFile = caF
    , tlsRequireClientCert = reqCli
    , tlsInsecureSkipVerify = skipVer
    , tlsServerName = sni
    }

sampleContext :: RequestContext
sampleContext =
  RequestContext
    { rcClient = ClientDef (ClientId "nas-1") "Test NAS" "127.0.0.1" (SharedSecret "client-secret") Nothing False Nothing Nothing Nothing
    , rcPeer = PeerAddr "127.0.0.1" 50000
    , rcTransport = TransportUDP
    , rcRole = RoleAuth
    , rcProtocolVersion = Radius10
    , rcFipsMode = False
    }

sampleTime :: UTCTime
sampleTime = UTCTime (fromGregorian 2026 11 24) 0

pureCoreTests :: Dictionary -> TestTree
pureCoreTests dict =
  testGroup
    "Pure Functional Core (RadiusM, Pipeline, Streaming ResponsePolicy)"
    [ testCase "runPolicyPure executes multi-step RadiusM deterministically with zero IO" $ do
        let policy :: Policy
            policy pkt = do
              d <- getDictionary
              ctx <- getRequestContext
              addSpanAttr "client" (unClientId (cdId (rcClient ctx)))
              incCounter "test.packets" 1 [("code", "access")]
              logEvent LogInfo "Evaluating pure policy" [("src", paHost (rcPeer ctx))]
              case getAttrByName d "User-Name" pkt of
                Right (Just (ValText "admin@corp.example")) -> do
                  saveChallengePin "st-1" (TargetId "t-primary")
                  _ <- forwardTo (TargetId "t-primary") pkt
                  pure (DecisionAccept [RawAvp 18 "Welcome admin"])
                _ ->
                  pure (DecisionReject [RawAvp 18 "Denied"])
            env =
              (defaultPureEnv dict sampleContext sampleTime)
                { peMockMux = \_ -> Right (Packet AccessAccept 1 zeroAuthenticator [])
                }
            pktOk = either (error . show) id (setAttrByName dict "User-Name" (ValText "admin@corp.example") (Packet AccessRequest 1 zeroAuthenticator []))
            (dec1, tr1) = runPolicyPure env policy pktOk
        case dec1 of
          DecisionAccept [RawAvp 18 "Welcome admin"] -> pure ()
          other -> assertFailure ("Expected DecisionAccept, got " <> show other)
        ptSpanAttrs tr1 @?= [("client", "nas-1")]
        length (ptCounters tr1) @?= 1
        length (ptLogs tr1) @?= 1
        ptSavedPins tr1 @?= [("st-1", TargetId "t-primary")]
        length (ptMuxPlans tr1) @?= 1
    , testCase "stepResponsePolicy evaluates PrimaryOnly, FirstResponse, FirstAccept, AllAccept, Quorum, AllAck, CustomPolicy" $ do
        let t1 = TargetId "t1"
            t2 = TargetId "t2"
            t3 = TargetId "t3"
            accept1 = Packet AccessAccept 1 zeroAuthenticator [RawAvp 18 "from-t1"]
            reject2 = Packet AccessReject 1 zeroAuthenticator [RawAvp 18 "from-t2"]
            accept3 = Packet AccessAccept 1 zeroAuthenticator [RawAvp 18 "from-t3"]

        -- PrimaryOnly waits for t1 even if t2 arrives first
        stepResponsePolicy (PrimaryOnly t1) (FanOutState [t1, t2] [(t2, reject2)] [] False) @?= Nothing
        (pktCode <$> stepResponsePolicy (PrimaryOnly t1) (FanOutState [t1, t2] [(t2, reject2), (t1, accept1)] [] True))
          @?= Just AccessAccept

        -- FirstResponse decides immediately on first arrival
        (pktAvps <$> stepResponsePolicy FirstResponse (FanOutState [t1, t2] [(t2, reject2)] [] False))
          @?= Just [RawAvp 18 "from-t2"]

        -- FirstAccept ignores reject2 while incomplete, accepts immediately when accept3 arrives
        stepResponsePolicy FirstAccept (FanOutState [t1, t2, t3] [(t2, reject2)] [] False) @?= Nothing
        (pktCode <$> stepResponsePolicy FirstAccept (FanOutState [t1, t2, t3] [(t2, reject2), (t3, accept3)] [] False))
          @?= Just AccessAccept

        -- AllAccept short-circuits immediately on first reject, and fails closed on partial timeout/error (#121)!
        (pktCode <$> stepResponsePolicy (AllAccept MergeFromPrimary) (FanOutState [t1, t2, t3] [(t1, accept1), (t2, reject2)] [] False))
          @?= Just AccessReject
        stepResponsePolicy (AllAccept MergeFromPrimary) (FanOutState [t1, t2] [(t1, accept1)] [] False) @?= Nothing
        stepResponsePolicy (AllAccept MergeFromPrimary) (FanOutState [t1, t2] [(t1, accept1)] [(t2, "timeout")] True) @?= Nothing
        (pktCode <$> stepResponsePolicy (AllAccept MergePreferOrder) (FanOutState [t1, t3] [(t1, accept1), (t3, accept3)] [] True))
          @?= Just AccessAccept

        -- Quorum 2 decides as soon as 2 positive responses arrive and merges attributes via MergePreferOrder (OID precedence) or MergeConcatAll
        stepResponsePolicy (Quorum 2 MergePreferOrder) (FanOutState [t1, t2, t3] [(t1, accept1)] [] False) @?= Nothing
        Just qRes <- pure (stepResponsePolicy (Quorum 2 MergePreferOrder) (FanOutState [t1, t2, t3] [(t1, accept1), (t3, accept3)] [] False))
        pktAvps qRes @?= [RawAvp 18 "from-t1"]
        Just qConcat <- pure (stepResponsePolicy (Quorum 2 MergeConcatAll) (FanOutState [t1, t2, t3] [(t1, accept1), (t3, accept3)] [] False))
        pktAvps qConcat @?= [RawAvp 18 "from-t1", RawAvp 18 "from-t3"]
        -- Quorum 2 fails closed when primary accepts but secondary targets reject or time out (#121)!
        (pktCode <$> stepResponsePolicy (Quorum 2 MergePreferOrder) (FanOutState [t1, t2, t3] [(t1, accept1), (t2, reject2)] [(t3, "timeout")] True))
          @?= Just AccessReject
        stepResponsePolicy (Quorum 2 MergePreferOrder) (FanOutState [t1, t2, t3] [(t1, accept1)] [(t2, "timeout"), (t3, "timeout")] True)
          @?= Nothing

        -- AllAck waits for all positive acks
        stepResponsePolicy AllAck (FanOutState [t1, t3] [(t1, accept1)] [] False) @?= Nothing
        isJust (stepResponsePolicy AllAck (FanOutState [t1, t3] [(t1, accept1), (t3, accept3)] [] True)) @?= True

        -- CustomPolicy
        let customPol = CustomPolicy (\st -> if length (fosResponses st) >= 1 then Just accept3 else Nothing)
        stepResponsePolicy customPol (FanOutState [t1] [(t1, accept1)] [] False) @?= Just accept3
    , testCase "RFC 5997 inbound Status-Server enforces Message-Authenticator and ignores RoleCoA" $ do
        let reqAuth = Authenticator (BS.pack [1 .. 16])
            bare = Packet StatusServer 5 reqAuth []
            sec = cdSecret (rcClient sampleContext)
        handleStatusServer dict sampleContext bare @?= Nothing
        let signed = buildStatusServerProbe dict sec 5 reqAuth
        Just reply <- pure (handleStatusServer dict sampleContext signed)
        pktCode reply @?= AccessAccept
        assertBool "Response Auth verifies" (verifyResponseAuth sec reqAuth reply)
        assertBool "Message-Authenticator verifies" (verifyMessageAuthenticator dict sec reqAuth reply)
        Just acctReply <- pure (handleStatusServer dict sampleContext {rcRole = RoleAcct} signed)
        pktCode acctReply @?= AccountingResponse
        handleStatusServer dict sampleContext {rcRole = RoleCoA} signed @?= Nothing
    ]

configAndReloadTests :: Dictionary -> TestTree
configAndReloadTests dict =
  testGroup
    "YAML Config Compilation & Atomic TVar Hot-Reload"
    [ testCase "parses YAML config, compiles to pure Policy via Pipeline, and hot-reloads atomically" $ do
        let yaml1 =
              BS8.unlines
                [ "clients:"
                , "  - id: nas-1"
                , "    name: Campus NAS"
                , "    address: 10.0.0.0/8"
                , "    secret: s3cr3t"
                , "upstreams:"
                , "  - id: home-idp"
                , "    host: 127.0.0.1"
                , "    port: 1812"
                , "    transport: udp"
                , "    secret: up-sec"
                , "routes:"
                , "  - name: corp-route"
                , "    match:"
                , "      realm_exact: corp.example"
                , "    transforms:"
                , "      - op: set"
                , "        attr: Reply-Message"
                , "        value: routed-v1"
                , "    action:"
                , "      type: mux"
                , "      targets: [home-idp]"
                , "      response_policy: first_accept"
                , "      attr_merge: prefer_order"
                , "      post_decision:"
                , "        mode: drain_in_background"
                , "        max_concurrent: 16"
                , "      strip_decoration: true"
                ]
            yaml2 =
              BS8.unlines
                [ "clients:"
                , "  - id: nas-1"
                , "    name: Campus NAS"
                , "    address: 10.0.0.0/8"
                , "    secret: s3cr3t"
                , "routes:"
                , "  - name: local-accept-v2"
                , "    match:"
                , "      realm_exact: corp.example"
                , "    action:"
                , "      type: accept"
                , "      reply_attrs:"
                , "        - op: set"
                , "          attr: Reply-Message"
                , "          value: local-v2"
                ]
        cfg1 <- either (assertFailure . T.unpack) pure (parseConfigYaml yaml1)
        store <- newConfigStore dict cfg1 Nothing
        rcfg1 <- readConfigStore store
        rcfgGeneration rcfg1 @?= 1
        isJust (matchClient (cfgClients cfg1) (PeerAddr "10.42.1.5" 12345) TransportUDP RoleAuth) @?= True
        isJust (matchClient (cfgClients cfg1) (PeerAddr "192.168.1.1" 12345) TransportUDP RoleAuth) @?= False

        let pkt = either (error . show) id (setAttrByName dict "User-Name" (ValText "home.org!alice@CORP.EXAMPLE") (Packet AccessRequest 1 zeroAuthenticator []))
            env = defaultPureEnv dict sampleContext sampleTime
            (dec1, _) = runPolicyPure env (rcfgPolicy rcfg1) pkt
        case dec1 of
          DecisionMux plan -> do
            mpTargets plan @?= [TargetId "home-idp"]
            mpPostDecision plan @?= DrainInBackground 16
            mpStripDecoration plan @?= True
          other -> assertFailure ("Expected DecisionMux, got " <> show other)

        cfg2 <- either (assertFailure . T.unpack) pure (parseConfigYaml yaml2)
        gen2 <- either (assertFailure . T.unpack) pure =<< reloadConfigStore store cfg2
        gen2 @?= 2
        rcfg2 <- readConfigStore store
        let (dec2, _) = runPolicyPure env (rcfgPolicy rcfg2) pkt
        case dec2 of
          DecisionAccept _ -> pure ()
          other -> assertFailure ("Expected DecisionAccept after hot-reload, got " <> show other)
    , testCase "Consistent-hash & weighted Policy combinators: stickiness, health-aware failover, State pinning, sequential failover, and YAML load_balance" $ do
        let t1 = TargetId "up-1"
            t2 = TargetId "up-2"
            t3 = TargetId "up-3"
            pool = [t1, t2, t3]
            baseEnv = defaultPureEnv dict sampleContext sampleTime
        pktAlice <- either (assertFailure . show) pure $ setAttrByName dict "User-Name" (ValText "alice@example.org") (Packet AccessRequest 1 (Authenticator (BS.replicate 16 0x01)) [])
        pktAliceDiffAuth <- either (assertFailure . show) pure $ setAttrByName dict "User-Name" (ValText "alice@example.org") (Packet AccessRequest 2 (Authenticator (BS.replicate 16 0x99)) [])
        -- Deterministic stickiness across different authenticators/IDs for same User-Name
        let (decA1, trA1) = runPolicyPure baseEnv (routeConsistentHash ["User-Name"] True pool) pktAlice
            (decA2, _) = runPolicyPure baseEnv (routeConsistentHash ["User-Name"] True pool) pktAliceDiffAuth
        primaryTarget <- case (decA1, decA2) of
          (DecisionMux p1, DecisionMux p2) -> do
            mpTargets p1 @?= mpTargets p2
            assertBool "span attr records consistent_hash strategy" (("airdash.lb.strategy", "consistent_hash") `elem` ptSpanAttrs trA1)
            case mpTargets p1 of
              [p] -> pure p
              other -> assertFailure ("Expected single primary target, got " <> show other)
          other -> assertFailure ("Expected DecisionMux pair, got " <> show other)

        -- Health-aware failover: marking primary TargetDead routes to next-ranked healthy target
        let deadEnv = baseEnv {peTargetHealth = Map.singleton primaryTarget TargetDead}
            (decDead, _) = runPolicyPure deadEnv (routeConsistentHash ["User-Name"] True pool) pktAlice
        case decDead of
          DecisionMux p ->
            assertBool "TargetDead primary must be skipped" (mpTargets p /= [primaryTarget] && length (mpTargets p) == 1)
          other -> assertFailure ("Expected failover DecisionMux, got " <> show other)

        -- Zombie deprioritisation: Healthy preferred over Zombie, Zombie preferred over Dead
        let zombieEnv =
              baseEnv
                { peTargetHealth =
                    Map.fromList
                      [ (t1, TargetDead)
                      , (t2, TargetZombie 1)
                      , (t3, TargetHealthy)
                      ]
                }
            (decZombie, _) = runPolicyPure zombieEnv (routeConsistentHash ["User-Name"] True pool) pktAlice
        case decZombie of
          DecisionMux p -> mpTargets p @?= [t3]
          other -> assertFailure ("Expected healthy target t3, got " <> show other)

        -- All-dead fallback preserves reachability
        let allDeadEnv = baseEnv {peTargetHealth = Map.fromList [(t1, TargetDead), (t2, TargetDead), (t3, TargetDead)]}
            (decAllDead, _) = runPolicyPure allDeadEnv (routeConsistentHash ["User-Name"] True pool) pktAlice
        case decAllDead of
          DecisionMux p -> mpTargets p @?= [primaryTarget]
          other -> assertFailure ("Expected all-dead fallback DecisionMux, got " <> show other)

        -- Challenge State pinning overrides consistent hash within candidate pool
        pinnedTarget <- case filter (/= primaryTarget) pool of
          (p : _) -> pure p
          [] -> assertFailure "Expected non-empty alternate target"
        pktWithState <- either (assertFailure . show) pure $ setAttrByName dict "State" (ValOctets "eap-round-2") pktAlice
        let pinEnv = baseEnv {peChallengePins = Map.singleton "eap-round-2" pinnedTarget}
            (decPin, _) = runPolicyPure pinEnv (routeConsistentHash ["User-Name"] True pool) pktWithState
        case decPin of
          DecisionMux p -> mpTargets p @?= [pinnedTarget]
          other -> assertFailure ("Expected State-pinned DecisionMux, got " <> show other)

        -- Sequential failover via forwardFailover tries candidates in order until one succeeds
        let failFirstEnv =
              baseEnv
                { peMockMux = \plan ->
                    case mpTargets plan of
                      [tid] | tid == primaryTarget -> Left "timeout"
                      _ -> Right (Packet AccessAccept 1 (pktAuthenticator pktAlice) [RawAvp 18 "failover-ok"])
                }
            failoverPol pkt = do
              ordered <- consistentHashTargets ["User-Name"] True pool pkt
              forwardFailover ordered False True False pkt
            (decFo, trFo) = runPolicyPure failFirstEnv failoverPol pktAlice
        case decFo of
          DecisionRespond r -> pktCode r @?= AccessAccept
          other -> assertFailure ("Expected DecisionRespond after sequential failover, got " <> show other)
        length (ptMuxPlans trFo) @?= 2

        -- Weighted distribution sanity check (3:1 ratio over 1000 users)
        let wPool = [WeightedTarget t1 3, WeightedTarget t2 1]
            winners = [w0 | i <- [1 .. 1000 :: Int], (w0 : _) <- [weightedHashOrder ("user-" <> T.pack (show i)) wPool]]
            t1Count = length (filter (== t1) winners)
        assertBool ("Expected 3:1 weighted target t1 in [680..820], got " <> show t1Count) (t1Count >= 680 && t1Count <= 820)

        -- YAML type: load_balance parsing, validation, and compilation
        let lbYaml =
              BS.intercalate
                "\n"
                [ "upstreams:"
                , "  - id: up-1"
                , "    host: 127.0.0.1"
                , "    port: 18120"
                , "    secret: secret-1"
                , "  - id: up-2"
                , "    host: 127.0.0.1"
                , "    port: 18121"
                , "    secret: secret-2"
                , "routes:"
                , "  - name: weighted-pool"
                , "    match:"
                , "      packet_codes: [access-request]"
                , "    action:"
                , "      type: load_balance"
                , "      strategy: weighted"
                , "      weights:"
                , "        up-1: 4"
                , "        up-2: 1"
                , "      hash_attrs: [Calling-Station-Id, User-Name]"
                , "      health_aware: true"
                ]
        case parseConfigYaml lbYaml of
          Left err -> assertFailure ("Expected load_balance YAML to parse: " <> T.unpack err)
          Right cfg -> do
            let pol = compileConfigPolicy cfg
                (decYaml, trYaml) = runPolicyPure baseEnv pol pktAlice
            case decYaml of
              DecisionMux p -> assertBool "YAML weighted route picks valid target" (mpTargets p `elem` [[t1], [t2]])
              other -> assertFailure ("Expected DecisionMux from YAML load_balance, got " <> show other)
            assertBool "YAML weighted route records strategy span attr" (("airdash.lb.strategy", "weighted") `elem` ptSpanAttrs trYaml)

        -- Invalid non-positive weight rejected by validateConfig
        let badWeightYaml =
              BS.intercalate
                "\n"
                [ "upstreams:"
                , "  - id: up-1"
                , "    host: 127.0.0.1"
                , "    port: 18120"
                , "    secret: secret-1"
                , "routes:"
                , "  - name: bad-weight"
                , "    action:"
                , "      type: load_balance"
                , "      strategy: weighted"
                , "      weights:"
                , "        up-1: 0"
                ]
        case parseConfigYaml badWeightYaml of
          Left err -> assertBool ("Expected non-positive weight error, got: " <> T.unpack err) ("non-positive" `T.isInfixOf` err)
          Right _ -> assertFailure "Expected weight 0 to fail validateConfig"
    ]

cacheTests :: TestTree
cacheTests =
  testGroup
    "Sharded Caches (RFC 5080 Dedup & Access-Challenge Pinning)"
    [ testCase "RFC 5080 sharded dedup cache handles new, in-flight drop, cached replay, 5-tuple isolation, and count" $ do
        cache <- newDedupCache 16 30 128
        let auth = BS.replicate 16 0x11
            key = DedupKey "127.0.0.1" 50001 1 7 auth
            keyOtherPort = DedupKey "127.0.0.1" 50002 1 7 auth
            keyOtherCode = DedupKey "127.0.0.1" 50001 4 7 auth
        checkAndRegister cache key >>= (@?= DedupNew)
        checkAndRegister cache key >>= (@?= DedupDuplicateInFlight)
        -- Different source port or packet code must NOT collide per RFC 5080 §2.2.2
        checkAndRegister cache keyOtherPort >>= (@?= DedupNew)
        checkAndRegister cache keyOtherCode >>= (@?= DedupNew)
        completeDedup cache key "cached-wire-reply"
        checkAndRegister cache key >>= (@?= DedupCachedReply "cached-wire-reply")
        dedupEntryCount cache >>= (@?= 3)
    , testCase "sharded ChallengePinCache stores and retrieves pinned TargetId" $ do
        sp <- newChallengePinCache 16 60
        lookupChallengePinCache sp "opaque-state-1" >>= (@?= Nothing)
        insertChallengePinCache sp "opaque-state-1" (TargetId "up-eap-2")
        lookupChallengePinCache sp "opaque-state-1" >>= (@?= Just (TargetId "up-eap-2"))
    , testCase "Issue #114: sharded SessionTable upsert/update/delete, multi-session user index, TTL expiry, and bounded eviction" $ do
        let t0 = UTCTime (fromGregorian 2026 12 4) 100
            t1 = UTCTime (fromGregorian 2026 12 4) 200
            mkRec sid mUser framedIp ts =
              SessionRecord
                { srAcctSessionId = sid
                , srAcctMultiSessionId = Just ("multi-" <> sid)
                , srClientId = ClientId "nas-1"
                , srPeer = PeerAddr "127.0.0.1" 18130
                , srUserName = mUser
                , srNasIdentifier = Just "bng-01"
                , srNasIpAddress = Just "10.0.0.1"
                , srNasIpv6Address = Nothing
                , srFramedIpAddress = framedIp
                , srFramedIpv6Prefix = Nothing
                , srStartedAt = ts
                , srLastSeenAt = ts
                }
        -- 1. Insert, multi-session lookup by User-Name, update preserving srStartedAt, and delete
        tbl <- newSessionTable 8 60
        upsertSession tbl (mkRec "s-1" (Just "alice@isp.net") (Just "192.0.2.10") t0)
        upsertSession tbl (mkRec "s-2" (Just "alice@isp.net") (Just "192.0.2.11") t0)
        upsertSession tbl (mkRec "s-3" (Just "bob@isp.net") (Just "192.0.2.12") t0)
        sessionTableEntryCount tbl >>= (@?= 3)

        aliceSessions <- lookupSessionsByUser tbl "alice@isp.net"
        sort (map srAcctSessionId aliceSessions) @?= ["s-1", "s-2"]

        -- Update s-1 (Interim-Update without Framed-IP-Address): preserves srStartedAt & previous Framed-IP, updates srLastSeenAt
        upsertSession tbl (mkRec "s-1" (Just "alice@isp.net") Nothing t1)
        mS1 <- lookupSession tbl "s-1"
        case mS1 of
          Nothing -> assertFailure "Expected s-1 to exist after interim update"
          Just r -> do
            srStartedAt r @?= t0
            srLastSeenAt r @?= t1
            srFramedIpAddress r @?= Just "192.0.2.10"

        -- Re-assigning User-Name on an existing session cleans up old user's secondary index
        upsertSession tbl (mkRec "s-2" (Just "carol@isp.net") (Just "192.0.2.11") t1)
        map srAcctSessionId <$> lookupSessionsByUser tbl "alice@isp.net" >>= (@?= ["s-1"])
        map srAcctSessionId <$> lookupSessionsByUser tbl "carol@isp.net" >>= (@?= ["s-2"])

        -- listSessions respects limit
        limited <- listSessions tbl 2
        length limited @?= 2
        allLive <- listSessions tbl 0
        length allLive @?= 3

        -- Delete removes primary and secondary index
        deleteSession tbl "s-1" >>= (@?= True)
        deleteSession tbl "s-1" >>= (@?= False)
        lookupSession tbl "s-1" >>= (@?= Nothing)
        lookupSessionsByUser tbl "alice@isp.net" >>= (@?= [])
        sessionTableEntryCount tbl >>= (@?= 2)

        -- 2. Bounded per-shard capacity eviction (1 shard, cap 3 -> oldest evicted)
        bounded <- newSessionTableBounded 1 60 3
        mapM_ (\i -> upsertSession bounded (mkRec ("b-" <> T.pack (show i)) (Just "cap-user") Nothing t0) >> threadDelay 1_000) ([1 .. 5] :: [Int])
        sessionTableEntryCount bounded >>= (@?= 3)
        lookupSession bounded "b-1" >>= (@?= Nothing)
        lookupSession bounded "b-2" >>= (@?= Nothing)
        capUserSessions <- lookupSessionsByUser bounded "cap-user"
        sort (map srAcctSessionId capUserSessions) @?= ["b-3", "b-4", "b-5"]

        -- 3. TTL expiry & sweepSessionTable
        shortTbl <- newSessionTable 4 1
        upsertSession shortTbl (mkRec "exp-1" (Just "temp-user") Nothing t0)
        sessionTableEntryCount shortTbl >>= (@?= 1)
        threadDelay 1_150_000
        swept <- sweepSessionTable shortTbl
        swept @?= 1
        sessionTableEntryCount shortTbl >>= (@?= 0)
        lookupSession shortTbl "exp-1" >>= (@?= Nothing)
        lookupSessionsByUser shortTbl "temp-user" >>= (@?= [])
    ]

propertyTests :: TestTree
propertyTests =
  testGroup
    "Hedgehog Properties"
    [ testProperty "AllAccept rejects immediately iff any response is non-positive" prop_allAcceptShortCircuit
    , testProperty "AllAccept and Quorum never return positive response unless threshold is met (#121)" prop_quorumAndAllAcceptFailClosed
    , testProperty "FirstResponse returns Just iff responses non-empty" prop_firstResponseNonEmpty
    , testProperty "Consistent-hash ordering is deterministic and permutation-invariant" prop_consistentHashPermutationInvariant
    , testProperty "Consistent-hash removal never reshuffles keys mapped to surviving targets" prop_consistentHashMinimalDisruption
    , testProperty "Weighted Rendezvous hashing is permutation-invariant and minimally disruptive" prop_weightedHashMinimalDisruption
    , testProperty "Issue #114: SessionTable primary & user secondary indexes stay consistent under arbitrary upsert/delete sequences" prop_sessionTableModelConsistency
    ]

prop_sessionTableModelConsistency :: Property
prop_sessionTableModelConsistency = property $ do
  ops <-
    forAll $
      Gen.list
        (Range.linear 1 40)
        ( Gen.choice
            [ (True,,)
                <$> Gen.element ["s1", "s2", "s3", "s4", "s5", "s6"]
                <*> Gen.maybe (Gen.element ["alice", "bob", "carol"])
            , (False,,Nothing) <$> Gen.element ["s1", "s2", "s3", "s4", "s5", "s6"]
            ]
        )
  (tblCount, modelCount, userPairsOk) <- evalIO $ do
    tbl <- newSessionTableBounded 4 60 16
    let applyModel m (True, sid, mUser) =
          let mergedUser =
                case (Map.lookup sid m, mUser) of
                  (Just prevUser, Nothing) -> prevUser
                  _ -> mUser
           in Map.insert sid mergedUser m
        applyModel m (False, sid, _) = Map.delete sid m
        model = foldl' applyModel Map.empty ops
    mapM_
      ( \(isUpsert, sid, mUser) ->
          if isUpsert
            then
              upsertSession
                tbl
                SessionRecord
                  { srAcctSessionId = sid
                  , srAcctMultiSessionId = Nothing
                  , srClientId = ClientId "nas"
                  , srPeer = PeerAddr "127.0.0.1" 1813
                  , srUserName = mUser
                  , srNasIdentifier = Nothing
                  , srNasIpAddress = Nothing
                  , srNasIpv6Address = Nothing
                  , srFramedIpAddress = Nothing
                  , srFramedIpv6Prefix = Nothing
                  , srStartedAt = sampleTime
                  , srLastSeenAt = sampleTime
                  }
            else do
              _ <- deleteSession tbl sid
              pure ()
      )
      ops
    cnt <- sessionTableEntryCount tbl
    checks <-
      mapM
        ( \u -> do
            got <- sort . map srAcctSessionId <$> lookupSessionsByUser tbl u
            let expected = sort [sid | (sid, Just mu) <- Map.toList model, mu == u]
            pure (got == expected)
        )
        ["alice", "bob", "carol"]
    pure (cnt, Map.size model, and checks)
  tblCount === modelCount
  userPairsOk === True

prop_allAcceptShortCircuit :: Property
prop_allAcceptShortCircuit = property $ do
  n <- forAll (Gen.int (Range.linear 1 6))
  codes <- forAll (Gen.list (Range.singleton n) (Gen.element [AccessAccept, AccessReject, AccessChallenge]))
  let targets = [TargetId ("t" <> T.pack (show i)) | i <- [1 .. n]]
      resps = zip targets [Packet c 1 zeroAuthenticator [] | c <- codes]
      st = FanOutState targets resps [] True
      mWin = stepResponsePolicy (AllAccept MergeFromPrimary) st
  case mWin of
    Nothing -> failure
    Just p -> isPositiveResponse (pktCode p) === all isPositiveResponse codes

prop_quorumAndAllAcceptFailClosed :: Property
prop_quorumAndAllAcceptFailClosed = property $ do
  n <- forAll (Gen.int (Range.linear 1 6))
  k <- forAll (Gen.int (Range.linear 1 n))
  outcomes <- forAll (Gen.list (Range.singleton n) (Gen.element [Nothing, Just AccessAccept, Just AccessReject, Just AccessChallenge]))
  completed <- forAll Gen.bool
  let targets = [TargetId ("t" <> T.pack (show i)) | i <- [1 .. n]]
      resps = [(t, Packet c 1 zeroAuthenticator []) | (t, Just c) <- zip targets outcomes]
      errs = [(t, "timeout") | (t, Nothing) <- zip targets outcomes]
      st = FanOutState targets resps errs completed
      posCount = length [() | (_, p) <- resps, isPositiveResponse (pktCode p)]
      qWin = stepResponsePolicy (Quorum k MergePreferOrder) st
      aWin = stepResponsePolicy (AllAccept MergePreferOrder) st
  case qWin of
    Just p | isPositiveResponse (pktCode p) -> Hedgehog.assert (posCount >= k)
    _ -> pure ()
  case aWin of
    Just p | isPositiveResponse (pktCode p) -> Hedgehog.assert (posCount == n && length resps == n)
    _ -> pure ()

prop_firstResponseNonEmpty :: Property
prop_firstResponseNonEmpty = property $ do
  n <- forAll (Gen.int (Range.linear 0 5))
  let targets = [TargetId ("t" <> T.pack (show i)) | i <- [1 .. max 1 n]]
      resps = [(TargetId ("t" <> T.pack (show i)), Packet AccessAccept 1 zeroAuthenticator []) | i <- [1 .. n]]
      st = FanOutState targets resps [] (n > 0)
  isJust (stepResponsePolicy FirstResponse st) === (n > 0)

prop_consistentHashPermutationInvariant :: Property
prop_consistentHashPermutationInvariant = property $ do
  key <- forAll (Gen.text (Range.linear 1 40) Gen.alphaNum)
  n <- forAll (Gen.int (Range.linear 1 10))
  let targets = [TargetId ("up-" <> T.pack (show i)) | i <- [1 .. n]]
  consistentHashOrder key targets === consistentHashOrder key (reverse targets)

prop_consistentHashMinimalDisruption :: Property
prop_consistentHashMinimalDisruption = property $ do
  key <- forAll (Gen.text (Range.linear 1 40) Gen.alphaNum)
  n <- forAll (Gen.int (Range.linear 2 10))
  dropIdx <- forAll (Gen.int (Range.linear 1 n))
  let targets = [TargetId ("up-" <> T.pack (show i)) | i <- [1 .. n]]
      dropped = TargetId ("up-" <> T.pack (show dropIdx))
      surviving = filter (/= dropped) targets
      beforeOrd = consistentHashOrder key targets
      afterOrd = consistentHashOrder key surviving
  case (beforeOrd, afterOrd) of
    (b0 : _, a0 : _) ->
      when (b0 /= dropped) (a0 === b0)
    _ -> failure

prop_weightedHashMinimalDisruption :: Property
prop_weightedHashMinimalDisruption = property $ do
  key <- forAll (Gen.text (Range.linear 1 40) Gen.alphaNum)
  n <- forAll (Gen.int (Range.linear 2 8))
  weights <- forAll (Gen.list (Range.singleton n) (Gen.int (Range.linear 1 20)))
  dropIdx <- forAll (Gen.int (Range.linear 1 n))
  let wtargets = [WeightedTarget (TargetId ("up-" <> T.pack (show i))) w | (i, w) <- zip [1 .. n] weights]
      dropped = TargetId ("up-" <> T.pack (show dropIdx))
      surviving = filter (\wt -> wtTarget wt /= dropped) wtargets
      beforeOrd = weightedHashOrder key wtargets
      afterOrd = weightedHashOrder key surviving
  weightedHashOrder key wtargets === weightedHashOrder key (reverse wtargets)
  case (beforeOrd, afterOrd) of
    (b0 : _, a0 : _) ->
      when (b0 /= dropped) (a0 === b0)
    _ -> failure

-- Live Integration Tests

liveIntegrationTests :: Dictionary -> TestTree
liveIntegrationTests dict =
  testGroup
    "Live Integration Tests (UDP, TCP, RadSec, CoA, Mixed Fan-out, >256 Pool, Health, OTLP)"
    [ testCase "Mixed UDP + TCP + RadSec concurrent fan-out, CoA fan-out, Proxy-State, re-keying, dedup, Status-Server, and mock OTLP collector" $
        withSystemTempDirectory "airdash-tls" $ \tmpDir -> do
          let certFile = tmpDir </> "server.crt"
              keyFile = tmpDir </> "server.key"
          callProcess
            "openssl"
            [ "req"
            , "-x509"
            , "-newkey"
            , "rsa:2048"
            , "-nodes"
            , "-keyout"
            , keyFile
            , "-out"
            , certFile
            , "-days"
            , "1"
            , "-subj"
            , "/CN=127.0.0.1"
            ]

          udpHits <- newTVarIO (0 :: Int)
          tcpHits <- newTVarIO (0 :: Int)
          radsecHits <- newTVarIO (0 :: Int)
          otlpPaths <- newTVarIO ([] :: [(ByteString, ByteString)])

          let clientSecret = SharedSecret "front-client-secret"
              udpSecret = SharedSecret "up-udp-secret"
              tcpSecret = SharedSecret "up-tcp-secret"
              radsecSecret = SharedSecret "radsec"

          bracket (startMockOtlpCollector otlpPaths) (\(_, s, a) -> cancel a >> Sock.close s) $ \(otlpPort, _, _) ->
            bracket (startMockUdpUpstream dict udpSecret udpHits False 0 "from-udp") (\(_, s, a) -> cancel a >> Sock.close s) $ \(udpPort, _, _) ->
              bracket (startMockTcpUpstream dict tcpSecret tcpHits "from-tcp") (\(_, s, a) -> cancel a >> Sock.close s) $ \(tcpPort, _, _) ->
                bracket (startMockRadSecUpstream dict radsecSecret certFile keyFile radsecHits "from-radsec") (\(_, s, a) -> cancel a >> Sock.close s) $ \(radsecPort, _, _) -> do
                  let cfg =
                        AirdashConfig
                          { cfgDictionaries = []
                          , cfgListeners =
                              [ ListenerConfig "udp-in" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                              , ListenerConfig "coa-in" "127.0.0.1" 0 TransportUDP RoleCoA Nothing Nothing Nothing
                              , ListenerConfig "tcp-in" "127.0.0.1" 0 TransportTCP RoleAuth Nothing Nothing Nothing
                              , ListenerConfig
                                  "radsec-in"
                                  "127.0.0.1"
                                  0
                                  TransportRadSec
                                  RoleRadSec
                                  (Just (mkTls (Just certFile) (Just keyFile) Nothing False False Nothing))
                                  Nothing
                                  Nothing
                              ]
                          , cfgClients =
                              [ ClientDef (ClientId "test-cli") "Test Client" "127.0.0.1" clientSecret Nothing False Nothing Nothing Nothing
                              ]
                          , cfgUpstreams =
                              [ UpstreamDef (TargetId "up-udp") "127.0.0.1" udpPort TransportUDP (Just udpSecret) 3000 0 1 4 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
                              , UpstreamDef (TargetId "up-tcp") "127.0.0.1" tcpPort TransportTCP (Just tcpSecret) 3000 0 1 4 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
                              , UpstreamDef
                                  (TargetId "up-radsec")
                                  "127.0.0.1"
                                  radsecPort
                                  TransportRadSec
                                  Nothing -- defaults to "radsec" per RFC 6614 §3.4.3
                                  3000
                                  0
                                  1
                                  4
                                  (Just (mkTls Nothing Nothing Nothing False True (Just "127.0.0.1")))
                                  defaultHealthCheckConfig
                                  Nothing
                                  Nothing
                                  False
                                  Nothing
                              ]
                          , cfgBackends = []
                          , cfgRoutes =
                              [ RouteConfig
                                  { rcName = "fanout-all-three"
                                  , rcMatch = RouteMatchConfig (Just ["access-request"]) Nothing (Just "fanout.example") Nothing [] Map.empty
                                  , rcTransforms = []
                                  , rcAction =
                                      ActionForward $
                                        ForwardActionConfig
                                          { facTargets = [TargetId "up-udp", TargetId "up-tcp", TargetId "up-radsec"]
                                          , facResponsePolicy = RpcAllAccept
                                          , facAttrMerge = AmcConcatAll
                                          , facPostDecision = PdcDrainInBackground 16
                                          , facStripDecoration = False
                                          , facUseStatePinning = True
                                          , facAddProxyState = True
                                          }
                                  , rcAttrFilter = Nothing
                                  }
                              , RouteConfig
                                  { rcName = "coa-fanout"
                                  , rcMatch = RouteMatchConfig (Just ["coa-request", "disconnect-request"]) Nothing Nothing Nothing [] Map.empty
                                  , rcTransforms = []
                                  , rcAction =
                                      ActionForward $
                                        ForwardActionConfig
                                          { facTargets = [TargetId "up-udp", TargetId "up-tcp"]
                                          , facResponsePolicy = RpcAllAck
                                          , facAttrMerge = AmcFromPrimary
                                          , facPostDecision = PdcCancelRemaining
                                          , facStripDecoration = False
                                          , facUseStatePinning = False
                                          , facAddProxyState = False
                                          }
                                  , rcAttrFilter = Nothing
                                  }
                              ]
                          , cfgDedup = DedupConfig 16 30 1024
                          , cfgStatePin = defaultStatePinConfig
                          , cfgSecurity = defaultSecurityConfig
                          , cfgAdmin = Nothing
                          , cfgSessions = defaultSessionConfig
                          , cfgDetailWal = defaultDetailWalConfig
                          , cfgAttrFilters = Map.empty
                          , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                          , cfgTelemetry =
                              defaultTelemetryConfig
                                { telServiceName = "airdash-test"
                                , telOtlpEndpoint = Just ("http://127.0.0.1:" <> T.pack (show otlpPort))
                                , telOtlpHeaders = Map.singleton "X-Test-Header" "ok"
                                , telSampleRatio = 1.0
                                , telQueueCapacity = 1024
                                , telBatchSize = 64
                                , telFlushIntervalMs = 200
                                , telEnableConsole = False
                                , telEnableInMemory = True
                                }
                          }

                  eSrv <- runServerFromConfig cfg
                  srv <- either (assertFailure . T.unpack) pure eSrv
                  let ports = serverBoundPorts srv
                      inUdp = ports Map.! "udp-in"
                      inCoa = ports Map.! "coa-in"
                      inTcp = ports Map.! "tcp-in"
                      inRadSec = ports Map.! "radsec-in"

                  -- 1. UDP Access-Request fanned out across UDP + TCP + RadSec with User-Password re-keying & Proxy-State
                  -- 2. RFC 5080 dedup replay from the same client UDP socket (same source port, no additional upstream hits)
                  let reqAuth1 = Authenticator (BS.pack [1 .. 16])
                      pkt1 =
                        finaliseRequest dict clientSecret True $
                          either (error . show) id $
                            setEncryptedAttr dict (StandardAttr 2) clientSecret reqAuth1 (BS.pack [0x91, 0x22]) Nothing "secret-pw-123" $
                              either (error . show) id $
                                setAttrByName dict "User-Name" (ValText "alice@fanout.example") $
                                  Packet AccessRequest 10 reqAuth1 []
                      hintsUdp = Sock.defaultHints {addrSocketType = Datagram}
                  aiUdp <- resolveAddrOne hintsUdp "127.0.0.1" (show inUdp)
                  (resp1, resp1Dup, uBefore, uAfter) <-
                    bracket (Sock.openSocket aiUdp) Sock.close $ \cSock -> do
                      Sock.connect cSock (addrAddress aiUdp)
                      SB.sendAll cSock (encodePacket pkt1)
                      raw1 <- SB.recv cSock 4096
                      r1 <- either (fail . show) pure (decodePacket raw1)
                      ub <- readTVarIO udpHits
                      SB.sendAll cSock (encodePacket pkt1)
                      rawDup <- SB.recv cSock 4096
                      rDup <- either (fail . show) pure (decodePacket rawDup)
                      ua <- readTVarIO udpHits
                      pure (r1, rDup, ub, ua)
                  pktCode resp1 @?= AccessAccept
                  assertBool "UDP response authenticator valid" (verifyResponseAuth clientSecret reqAuth1 resp1)
                  assertBool "UDP response Message-Authenticator valid" (verifyMessageAuthenticator dict clientSecret reqAuth1 resp1)
                  Right msgs1 <- pure (getAttrsByName dict "Reply-Message" resp1)
                  assertBool ("Expected 3 merged Reply-Messages, got: " <> show msgs1) (length msgs1 == 3)
                  resp1Dup @?= resp1
                  uAfter @?= uBefore

                  -- 3. RFC 6613 RADIUS-over-TCP request
                  let reqAuth2 = Authenticator (BS.pack [21 .. 36])
                      pkt2 =
                        finaliseRequest dict clientSecret True $
                          either (error . show) id $
                            setAttrByName dict "User-Name" (ValText "bob@fanout.example") $
                              Packet AccessRequest 11 reqAuth2 []
                  resp2 <- sendTcpOnce inTcp (encodePacket pkt2)
                  pktCode resp2 @?= AccessAccept
                  assertBool "TCP response authenticator valid" (verifyResponseAuth clientSecret reqAuth2 resp2)

                  -- 4. RFC 6614 RadSec TLS/TCP request
                  let reqAuth3 = Authenticator (BS.pack [41 .. 56])
                      pkt3 =
                        finaliseRequest dict clientSecret True $
                          either (error . show) id $
                            setAttrByName dict "User-Name" (ValText "carol@fanout.example") $
                              Packet AccessRequest 12 reqAuth3 []
                  resp3 <- sendRadSecOnce inRadSec (encodePacket pkt3)
                  pktCode resp3 @?= AccessAccept
                  assertBool "RadSec response authenticator valid" (verifyResponseAuth clientSecret reqAuth3 resp3)

                  -- 5. RFC 5176 CoA-Request fan-out over UDP -> UDP + TCP
                  coaNow <- getCurrentTime
                  let coaNowSec = fromIntegral (floor (utcTimeToPOSIXSeconds coaNow) :: Integer) :: Word32
                      coaPkt =
                        finaliseRequest dict clientSecret True $
                          either (error . show) id $
                            setAttrByName dict "Event-Timestamp" (ValTime coaNowSec) $
                              Packet CoARequest 14 zeroAuthenticator [RawAvp 44 "sess-coa-1"]
                  coaResp <- sendUdpOnce inCoa (encodePacket coaPkt)
                  pktCode coaResp @?= CoAAck
                  assertBool "CoA-ACK response authenticator valid" (verifyResponseAuth clientSecret (pktAuthenticator coaPkt) coaResp)

                  -- 6. Inbound RFC 5997 Status-Server
                  let ssAuth = Authenticator (BS.pack [61 .. 76])
                      ssPkt = buildStatusServerProbe dict clientSecret 13 ssAuth
                  ssResp <- sendUdpOnce inUdp (encodePacket ssPkt)
                  pktCode ssResp @?= AccessAccept
                  assertBool "Status-Server reply MA valid" (verifyMessageAuthenticator dict clientSecret ssAuth ssResp)

                  -- 7. Verify OpenTelemetry InMemory + live Mock OTLP/HTTP collector (/v1/traces, /v1/metrics, /v1/logs)
                  emitLog (serverTelemetry srv) (Just (SpanContext (TraceId "0123456789abcdef0123456789abcdef") (SpanId "0123456789abcdef") True)) LogInfo "integration-log" [("test", "yes")]
                  flushTelemetry (serverTelemetry srv)
                  threadDelay 100_000

                  Just im <- pure (getInMemoryTelemetry (serverTelemetry srv))
                  spans <- readTVarIO (imSpans im)
                  metrics <- readTVarIO (imMetrics im)
                  logs <- readTVarIO (imLogs im)
                  assertBool "InMemory captured spans" (not (null spans))
                  assertBool "InMemory captured metrics" (not (null metrics))
                  assertBool "InMemory captured trace-correlated logs" (any (isJust . lrTraceId) logs)

                  otlpRecs <- readTVarIO otlpPaths
                  let paths = map fst otlpRecs
                  assertBool ("Expected /v1/traces posted, got " <> show paths) ("/v1/traces" `elem` paths)
                  assertBool ("Expected /v1/metrics posted, got " <> show paths) ("/v1/metrics" `elem` paths)
                  assertBool ("Expected /v1/logs posted, got " <> show paths) ("/v1/logs" `elem` paths)
                  mapM_ (\(_, body) -> assertBool "OTLP body must be valid JSON" (isJust (Aeson.decode (BL.fromStrict body) :: Maybe Aeson.Value))) otlpRecs

                  stopServer srv
    , testCase "Auto-scaling multi-socket UDP pool handles >256 (300) concurrent in-flight IDs" $ do
        hits <- newTVarIO (0 :: Int)
        bracket (startMockUdpUpstream dict (SharedSecret "pool-sec") hits False 150_000 "ok") (\(_, s, a) -> cancel a >> Sock.close s) $ \(upPort, _, _) -> do
          let ud = UpstreamDef (TargetId "scale-up") "127.0.0.1" upPort TransportUDP (Just (SharedSecret "pool-sec")) 5000 0 1 4 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
          mgr <- newUpstreamPoolManager [ud]
          results <-
            mapConcurrently
              ( \i -> do
                  let reqAuth = Authenticator (putWord32BE (fromIntegral i :: Word32) <> BS.replicate 12 0x33)
                  sendToUpstream mgr (TargetId "scale-up") 5000 $ \pid ->
                    pure (finaliseRequest dict (SharedSecret "pool-sec") True (Packet AccessRequest pid reqAuth []))
              )
              ([1 .. 300] :: [Int])
          let okCount = length [() | Right p <- results, pktCode p == AccessAccept]
          okCount @?= 300
          slotCnt <- upstreamPoolSlotCount mgr (TargetId "scale-up")
          assertBool ("Expected pool to auto-scale to >= 2 sockets for 300 IDs, got " <> show slotCnt) (slotCnt >= 2)
          closeUpstreamPoolManager mgr
    , testCase "Outbound RFC 5997 Status-Server health prober detects Healthy -> Zombie -> Dead -> Healthy revival" $ do
        respondRef <- newTVarIO False
        bracket (startToggleStatusUpstream dict (SharedSecret "hc-sec") respondRef) (\(_, s, a) -> cancel a >> Sock.close s) $ \(hcPort, _, _) -> do
          let ud =
                UpstreamDef
                  (TargetId "hc-target")
                  "127.0.0.1"
                  hcPort
                  TransportUDP
                  (Just (SharedSecret "hc-sec"))
                  1000
                  0
                  1
                  2
                  Nothing
                  (HealthCheckConfig True 60 200 2 2 0 10000)
                  Nothing
                  Nothing
                  False Nothing
          tel <- newNoopTelemetry
          mgr <- newUpstreamPoolManager [ud]
          ht <- startHealthTracker dict mgr tel [ud]
          ( do
              waitUntil 5000 (fmap (== TargetDead) (getTargetHealth ht (TargetId "hc-target")))
              getTargetHealth ht (TargetId "hc-target") >>= (@?= TargetDead)
              atomically (writeTVar respondRef True)
              waitUntil 5000 (fmap (== TargetHealthy) (getTargetHealth ht (TargetId "hc-target")))
              getTargetHealth ht (TargetId "hc-target") >>= (@?= TargetHealthy)
            )
            `finally` do
              stopHealthTracker ht
              closeUpstreamPoolManager mgr
              shutdownTelemetry tel
    , testCase "Live Access-Challenge State pinning routes follow-up Access-Request directly to pinned upstream + runServerWithPolicy" $ do
        hits1 <- newTVarIO (0 :: Int)
        hits2 <- newTVarIO (0 :: Int)
        -- Upstream 1 issues Access-Challenge with State="pin-state-xyz"; Upstream 2 issues Access-Accept
        bracket (startMockUdpUpstream dict (SharedSecret "up1-sec") hits1 True 0 "from-up1") (\(_, s, a) -> cancel a >> Sock.close s) $ \(p1, _, _) ->
          bracket (startMockUdpUpstream dict (SharedSecret "up2-sec") hits2 False 0 "from-up2") (\(_, s, a) -> cancel a >> Sock.close s) $ \(p2, _, _) -> do
            let cliSec = SharedSecret "pin-cli-sec"
                cfg =
                  AirdashConfig
                    { cfgDictionaries = []
                    , cfgListeners = [ListenerConfig "udp-pin" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                    , cfgClients = [ClientDef (ClientId "c1") "C1" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                    , cfgUpstreams =
                        [ UpstreamDef (TargetId "up-1") "127.0.0.1" p1 TransportUDP (Just (SharedSecret "up1-sec")) 3000 0 1 2 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
                        , UpstreamDef (TargetId "up-2") "127.0.0.1" p2 TransportUDP (Just (SharedSecret "up2-sec")) 3000 0 1 2 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
                        ]
                    , cfgBackends = []
                    , cfgRoutes = []
                    , cfgDedup = defaultDedupConfig
                    , cfgStatePin = defaultStatePinConfig
                    , cfgSecurity = defaultSecurityConfig
                    , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                    , cfgAdmin = Nothing
                    , cfgSessions = defaultSessionConfig
                    , cfgDetailWal = defaultDetailWalConfig
                    , cfgAttrFilters = Map.empty
                    , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                    }
                -- Custom pure Haskell Policy using Pipeline combinators
                routes =
                  [ Route
                      { routeName = "eap-pin-route"
                      , routePredicate = PredAnd (PredPacketCode [AccessRequest]) (PredOr (PredRealmSuffix "eap.example") (PredAttrPresent "State"))
                      , routeTransforms = [TransformAdd "Operator-Name" "1test.example", TransformStripNaiDecoration]
                      , routeAction = RouteMux [TargetId "up-1", TargetId "up-2"] (PrimaryOnly (TargetId "up-1")) CancelRemaining False True False
                      , routeAttrFilter = Nothing
                      }
                  ]
            eSrv <- runServerWithPolicy cfg (compileRoutes routes)
            srv <- either (assertFailure . T.unpack) pure eSrv
            let inPort = serverBoundPorts srv Map.! "udp-pin"

            -- Round 1: initial request hits up-1 (primary), receives Access-Challenge with State="pin-state-xyz"
            let auth1 = Authenticator (BS.pack [71 .. 86])
                req1 =
                  finaliseRequest dict cliSec True $
                    either (error . show) id $
                      setAttrByName dict "User-Name" (ValText "home.eap.example!u1@visited.eap.example") $
                        Packet AccessRequest 1 auth1 []
            resp1 <- sendUdpOnce inPort (encodePacket req1)
            pktCode resp1 @?= AccessChallenge
            Right (Just (ValOctets stBytes)) <- pure (getAttrByName dict "State" resp1)
            stBytes @?= "pin-state-xyz"

            -- Round 2: follow-up request carrying State="pin-state-xyz" MUST pin directly to up-1 (up-2 NOT hit!)
            threadDelay 30_000
            h1Before <- readTVarIO hits1
            h2Before <- readTVarIO hits2
            let auth2 = Authenticator (BS.pack [87 .. 102])
                req2 =
                  finaliseRequest dict cliSec True $
                    Packet AccessRequest 2 auth2 [RawAvp 24 stBytes]
            resp2 <- sendUdpOnce inPort (encodePacket req2)
            pktCode resp2 @?= AccessChallenge
            threadDelay 30_000
            readTVarIO hits1 >>= (@?= h1Before + 1)
            readTVarIO hits2 >>= (@?= h2Before)
            stopServer srv
    , testCase "Telemetry bounded non-blocking queues drop safely when full and Sampler respects ratio" $ do
        let tCfg = defaultTelemetryConfig {telQueueCapacity = 16, telFlushIntervalMs = 60_000, telEnableInMemory = True}
        th <- startTelemetry tCfg
        -- Blast 40 metrics without flushing -> bounded queue (16) drops overflow without blocking!
        mapM_ (\i -> recordCounter th "test.burst" (fromIntegral (i :: Int)) []) [1 .. 40]
        stats <- getTelemetryStats th
        assertBool ("Expected dropped metrics > 0, got " <> show stats) (tsDroppedMetrics stats > 0)
        assertBool "SampleAlwaysOn returns True" (shouldSample SampleAlwaysOn (BS.replicate 16 0xff))
        assertBool "SampleAlwaysOff returns False" (not (shouldSample SampleAlwaysOff (BS.replicate 16 0x00)))
        assertBool "SampleTraceIdRatio 0.5 samples 0x00.." (shouldSample (SampleTraceIdRatio 0.5) (BS.replicate 16 0x00))
        assertBool "SampleTraceIdRatio 0.5 skips 0xff.." (not (shouldSample (SampleTraceIdRatio 0.5) (BS.replicate 16 0xff)))
        shutdownTelemetry th
    , testCase "Pure authenticateLocally (PAP, CHAP, salted SHA-256, external verify) and custom GADT PolicyExt via runPolicyPureWith" $ do
        let bid = BackendId "mock-users"
            sec = cdSecret (rcClient sampleContext)
            reqAuth = Authenticator (BS.pack [1 .. 16])
            alice =
              UserRecord
                { urUsername = "alice@local.example"
                , urPassword = Just "chap-secret"
                , urPasswordHash = Just ("salted-sha256:s1:" <> sha256Hex "s1pap-secret")
                , urEnabled = True
                , urGroups = ["staff"]
                , urReplyAttrs = Map.fromList [("Reply-Message", "Hello Alice"), ("Session-Timeout", "3600")]
                }
            disabledBob = alice {urUsername = "bob@local.example", urEnabled = False}
            env =
              (defaultPureEnv dict sampleContext sampleTime)
                { peLookupUser = \_ u ->
                    case u of
                      "alice@local.example" -> Right (Just alice)
                      "bob@local.example" -> Right (Just disabledBob)
                      _ -> Right Nothing
                , peVerifyExternal = \_ chk ->
                    case chk of
                      CheckPapPassword "ext@corp.example" "ldap-ok" ->
                        Right (AuthAccepted (Map.singleton "Reply-Message" "LDAP-OK"))
                      _ -> Right (AuthRejected (Just "Bad LDAP credentials"))
                }
            papOk =
              either (error . show) id $
                setEncryptedAttr dict (StandardAttr 2) sec reqAuth (BS.pack [0x81, 0x02]) Nothing "pap-secret" $
                  either (error . show) id $
                    setAttrByName dict "User-Name" (ValText "alice@local.example") (Packet AccessRequest 1 reqAuth [])
            papBad =
              either (error . show) id $
                setEncryptedAttr dict (StandardAttr 2) sec reqAuth (BS.pack [0x81, 0x02]) Nothing "wrong" $
                  either (error . show) id $
                    setAttrByName dict "User-Name" (ValText "alice@local.example") (Packet AccessRequest 2 reqAuth [])
            bobPkt =
              either (error . show) id $
                setAttrByName dict "User-Name" (ValText "bob@local.example") (Packet AccessRequest 3 reqAuth [])
            chapChal = BS.pack [11 .. 26]
            chapPkt =
              either (error . show) id $
                setAttrByName dict "User-Name" (ValText "alice@local.example") $
                  Packet AccessRequest 4 reqAuth [RawAvp 3 (BS.cons 9 (computeChapResponse 9 "chap-secret" chapChal)), RawAvp 60 chapChal]
            extOk =
              either (error . show) id $
                setEncryptedAttr dict (StandardAttr 2) sec reqAuth (BS.pack [0x81, 0x02]) Nothing "ldap-ok" $
                  either (error . show) id $
                    setAttrByName dict "User-Name" (ValText "ext@corp.example") (Packet AccessRequest 5 reqAuth [])

        -- Pure lookup mode tests
        let (d1, tr1) = runPolicyPure env (authenticateLocally bid AuthModeLookup []) papOk
        case d1 of
          DecisionAccept avps -> assertBool "Should include Reply-Message" (RawAvp 18 "Hello Alice" `elem` avps)
          other -> assertFailure ("Expected DecisionAccept, got " <> show other)
        ptBackendLookups tr1 @?= [(bid, "alice@local.example")]

        case fst (runPolicyPure env (authenticateLocally bid AuthModeLookup []) papBad) of
          DecisionReject _ -> pure ()
          other -> assertFailure ("Expected DecisionReject for bad PAP, got " <> show other)

        case fst (runPolicyPure env (authenticateLocally bid AuthModeLookup []) bobPkt) of
          DecisionReject _ -> pure ()
          other -> assertFailure ("Expected DecisionReject for disabled user, got " <> show other)

        case fst (runPolicyPure env (authenticateLocally bid AuthModeLookup []) chapPkt) of
          DecisionAccept _ -> pure ()
          other -> assertFailure ("Expected DecisionAccept for valid CHAP, got " <> show other)

        -- Pure external verify mode test
        let (dExt, trExt) = runPolicyPure env (authenticateLocally bid AuthModeExternalVerify []) extOk
        case dExt of
          DecisionAccept avps -> assertBool "Should include LDAP-OK" (RawAvp 18 "LDAP-OK" `elem` avps)
          other -> assertFailure ("Expected DecisionAccept from external verify, got " <> show other)
        length (ptExternalChecks trExt) @?= 1

        -- Custom domain GADT effect tested purely via runPolicyPureWith
        let extPolicy :: PolicyExt CustomDbEffect
            extPolicy pkt = do
              d <- getDictionary
              case getAttrByName d "User-Name" pkt of
                Right (Just (ValText u)) -> do
                  mVlan <- liftExt (FetchTenantVlan u)
                  case mVlan of
                    Just v -> pure (DecisionAccept [RawAvp 18 (TE.encodeUtf8 ("vlan-" <> T.pack (show v)))])
                    Nothing -> pure (DecisionReject [])
                _ -> pure (DecisionReject [])
            pureHandler :: CustomDbEffect a -> a
            pureHandler (FetchTenantVlan "alice@local.example") = Just 200
            pureHandler (FetchTenantVlan _) = Nothing
        case fst (runPolicyPureWith pureHandler env extPolicy papOk) of
          DecisionAccept [RawAvp 18 "vlan-200"] -> pure ()
          other -> assertFailure ("Expected custom GADT DecisionAccept vlan-200, got " <> show other)
    , testCase "Live End-Server Auth over UDP with File backend, REST backend (lookup + external_verify), and runServerWithPolicyExt" $
        withSystemTempDirectory "airdash-auth" $ \tmpDir -> do
          let usersYaml = tmpDir </> "users.yaml"
              cliSec = SharedSecret "end-server-sec"
          BS8.writeFile
            usersYaml
            ( BS8.unlines
                [ "users:"
                , "  alice@file.example:"
                , "    password_hash: \"salted-sha256:k9:" <> TE.encodeUtf8 (sha256Hex "k9alice-pass") <> "\""
                , "    password: \"alice-chap\""
                , "    enabled: true"
                , "    reply_attrs:"
                , "      Reply-Message: \"File-Auth-OK\""
                , "      Session-Timeout: \"1800\""
                ]
            )
          bracket startMockRestAuthServer (\(_, s, a) -> cancel a >> Sock.close s) $ \(restPort, _, _) -> do
            let cfg =
                  AirdashConfig
                    { cfgDictionaries = []
                    , cfgListeners = [ListenerConfig "udp-end" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                    , cfgClients = [ClientDef (ClientId "nas-end") "NAS End" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                    , cfgUpstreams = []
                    , cfgBackends =
                        [ BackendFile (BackendId "local-file") usersYaml
                        , BackendRest (BackendId "corp-rest") (RestBackendConfig ("http://127.0.0.1:" <> T.pack (show restPort)) Map.empty 2000 Nothing)
                        ]
                    , cfgRoutes =
                        [ RouteConfig
                            "file-auth"
                            (RouteMatchConfig (Just ["access-request"]) Nothing (Just "file.example") Nothing [] Map.empty)
                            []
                            (ActionAuthenticate (BackendId "local-file") AuthModeLookup []) Nothing
                        , RouteConfig
                            "rest-lookup-auth"
                            (RouteMatchConfig (Just ["access-request"]) Nothing (Just "rest-lookup.example") Nothing [] Map.empty)
                            []
                            (ActionAuthenticate (BackendId "corp-rest") AuthModeLookup []) Nothing
                        , RouteConfig
                            "rest-verify-auth"
                            (RouteMatchConfig (Just ["access-request"]) Nothing (Just "rest-verify.example") Nothing [] Map.empty)
                            []
                            (ActionAuthenticate (BackendId "corp-rest") AuthModeExternalVerify []) Nothing
                        ]
                    , cfgDedup = defaultDedupConfig
                    , cfgStatePin = defaultStatePinConfig
                    , cfgSecurity = defaultSecurityConfig
                    , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0}
                    , cfgAdmin = Nothing
                    , cfgSessions = defaultSessionConfig
                    , cfgDetailWal = defaultDetailWalConfig
                    , cfgAttrFilters = Map.empty
                    , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                    }
            eSrv <- runServerFromConfig cfg
            srv <- either (assertFailure . T.unpack) pure eSrv
            let port = serverBoundPorts srv Map.! "udp-end"

            -- 1. File backend PAP accept & reject
            let mkPapReq pid authByte user pw =
                  let ra = Authenticator (BS.replicate 16 authByte)
                   in finaliseRequest dict cliSec True $
                        either (error . show) id $
                          setEncryptedAttr dict (StandardAttr 2) cliSec ra (BS.pack [0x82, pid]) Nothing pw $
                            either (error . show) id $
                              setAttrByName dict "User-Name" (ValText user) (Packet AccessRequest pid ra [])
            rFileOk <- sendUdpOnce port (encodePacket (mkPapReq 1 0x11 "alice@file.example" "alice-pass"))
            pktCode rFileOk @?= AccessAccept
            getAttrByName dict "Reply-Message" rFileOk @?= Right (Just (ValText "File-Auth-OK"))
            getAttrByName dict "Session-Timeout" rFileOk @?= Right (Just (ValWord32 1800))

            rFileBad <- sendUdpOnce port (encodePacket (mkPapReq 2 0x12 "alice@file.example" "wrong-pass"))
            pktCode rFileBad @?= AccessReject

            -- 2. REST backend lookup mode (GET /users/restuser@rest-lookup.example)
            rRestLookup <- sendUdpOnce port (encodePacket (mkPapReq 3 0x13 "restuser@rest-lookup.example" "rest-secret"))
            pktCode rRestLookup @?= AccessAccept
            getAttrByName dict "Reply-Message" rRestLookup @?= Right (Just (ValText "REST-Lookup-OK"))

            -- 3. REST backend external verify mode (POST /verify)
            rRestVerifyOk <- sendUdpOnce port (encodePacket (mkPapReq 4 0x14 "ldapuser@rest-verify.example" "bind-pass"))
            pktCode rRestVerifyOk @?= AccessAccept
            getAttrByName dict "Reply-Message" rRestVerifyOk @?= Right (Just (ValText "REST-Verify-OK"))

            rRestVerifyBad <- sendUdpOnce port (encodePacket (mkPapReq 5 0x15 "ldapuser@rest-verify.example" "bad-bind"))
            pktCode rRestVerifyBad @?= AccessReject

            -- Verify OpenTelemetry recorded backend client spans
            flushTelemetry (serverTelemetry srv)
            Just im <- pure (getInMemoryTelemetry (serverTelemetry srv))
            spans <- readTVarIO (imSpans im)
            assertBool "Expected radius.backend.* spans" (any (\s -> "radius.backend." `T.isPrefixOf` spanName s) spans)
            stopServer srv

            -- 4. Live runServerWithPolicyExt with custom domain GADT effect
            let extCfg = cfg {cfgBackends = [], cfgRoutes = []}
                ioHandler :: CustomDbEffect a -> IO a
                ioHandler (FetchTenantVlan "vip@ext.example") = pure (Just 404)
                ioHandler (FetchTenantVlan _) = pure Nothing
                extPol :: PolicyExt CustomDbEffect
                extPol pkt = do
                  d <- getDictionary
                  case getAttrByName d "User-Name" pkt of
                    Right (Just (ValText u)) -> do
                      mv <- liftExt (FetchTenantVlan u)
                      pure $ maybe (DecisionReject []) (\v -> DecisionAccept [RawAvp 18 (TE.encodeUtf8 ("ext-vlan-" <> T.pack (show v)))]) mv
                    _ -> pure (DecisionReject [])
            eExtSrv <- runServerWithPolicyExt extCfg ioHandler extPol
            extSrv <- either (assertFailure . T.unpack) pure eExtSrv
            let extPort = serverBoundPorts extSrv Map.! "udp-end"
            rExt <- sendUdpOnce extPort (encodePacket (mkPapReq 6 0x16 "vip@ext.example" "any"))
            pktCode rExt @?= AccessAccept
            getAttrByName dict "Reply-Message" rExt @?= Right (Just (ValText "ext-vlan-404"))
            stopServer extSrv
    , testCase "Pure RFC 5080 RetransmitPolicy schedule & Airdash.Client AVP parser/crafter" $ do
        -- Exact RFC 5080 exponential backoff schedule (jitter=0 for deterministic check):
        let p =
              RetransmitPolicy
                { rpInitialTimeoutMs = 2000
                , rpMaxTimeoutMs = 10000
                , rpMaxCount = 5
                , rpMaxDurationMs = 25000
                , rpBackoffFactor = 2.0
                , rpJitterFraction = 0.0
                , rpUpdateAcctDelayTime = False
                }
        retransmitSchedulePure p (repeat 0.0) @?= [2000, 4000, 8000, 10000, 1000]
        -- With ±10% jitter: attempt 1 at u=+1.0 -> 2200, u=-1.0 -> 1800
        let pJit = defaultRfc5080Policy
        nextRetransmitDelayMs pJit 1 0 1.0 @?= 2200
        nextRetransmitDelayMs pJit 1 0 (-1.0) @?= 1800

        -- Comma-separated + quoted comma + := / += operators + comments
        parseAttrPairs "User-Name = \"alice, jr\"@corp.example, User-Password := \"s3cr,et\", Service-Type += Framed-User # trailing"
          @?= Right
            [ ("User-Name", "\"alice, jr\"@corp.example")
            , ("User-Password", "s3cr,et")
            , ("Service-Type", "Framed-User")
            ]
        -- Multi-packet batch via blank lines
        parsePacketBatch "# comment\nUser-Name = u1\nUser-Password = p1\n\nUser-Name = u2, NAS-Port = 7\n"
          @?= Right
            [ [("User-Name", "u1"), ("User-Password", "p1")]
            , [("User-Name", "u2"), ("NAS-Port", "7")]
            ]

        -- Build signed PAP request with automatic User-Password encryption & VALUE lookup
        let sec = SharedSecret "cli-test-secret"
            ra = Authenticator (BS.pack [1 .. 16])
        Right papPkt <-
          pure $
            buildClientRequest
              dict
              sec
              AccessRequest
              42
              ra
              False
              [ ("User-Name", "alice@corp.example")
              , ("User-Password", "hunter2")
              , ("Service-Type", "Framed-User")
              ]
        pktCode papPkt @?= AccessRequest
        pktId papPkt @?= 42
        extractPapPassword dict sec papPkt @?= Right (Just "hunter2")
        getAttrByName dict "Service-Type" papPkt @?= Right (Just (ValWord32 2))

        -- Build CHAP request using cleartext CHAP-Password convenience
        Right chapPkt <-
          pure $
            buildClientRequest
              dict
              sec
              AccessRequest
              9
              ra
              False
              [("User-Name", "bob"), ("CHAP-Password", "chap-pass")]
        assertBool "CHAP-Password verifies cleanly" (verifyChap dict chapPkt "chap-pass")

        -- Status-Server automatically adds Message-Authenticator
        Right stPkt <- pure (buildClientRequest dict sec StatusServer 7 ra False [])
        assertBool "Status-Server includes valid Message-Authenticator" (verifyMessageAuthenticator dict sec ra stPkt)
    , testCase "Live Server RFC 5080 Retransmission Policy preserves PacketId & Authenticator across UDP drops + OTel metric" $ do
        seenVar <- newTVarIO ([] :: [(PacketId, Authenticator)])
        let upSec = SharedSecret "flaky-up-sec"
            cliSec = SharedSecret "flaky-cli-sec"
        -- Flaky upstream drops first 2 packets and replies Access-Accept on the 3rd!
        bracket (startFlakyUdpUpstream dict upSec 2 seenVar "recovered-after-retx") (\(_, s, a) -> cancel a >> Sock.close s) $ \(flakyPort, _, _) -> do
          let retx =
                RetransmitPolicy
                  { rpInitialTimeoutMs = 80
                  , rpMaxTimeoutMs = 400
                  , rpMaxCount = 4
                  , rpMaxDurationMs = 5000
                  , rpBackoffFactor = 1.5
                  , rpJitterFraction = 0.0
                  , rpUpdateAcctDelayTime = False
                  }
              cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "udp-retx" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "c-retx") "C Retx" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams =
                      [ UpstreamDef
                          (TargetId "flaky-up")
                          "127.0.0.1"
                          flakyPort
                          TransportUDP
                          (Just upSec)
                          500
                          0
                          1
                          2
                          Nothing
                          defaultHealthCheckConfig
                          (Just retx)
                          Nothing
                          False Nothing
                      ]
                  , cfgBackends = []
                  , cfgRoutes =
                      [ RouteConfig
                          "proxy-flaky"
                          (RouteMatchConfig (Just ["access-request"]) Nothing Nothing Nothing [] Map.empty)
                          []
                          (ActionForward (ForwardActionConfig [TargetId "flaky-up"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False False False)) Nothing
                      ]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                    , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          eSrv <- runServerFromConfig cfg
          srv <- either (assertFailure . T.unpack) pure eSrv
          let srvPort = serverBoundPorts srv Map.! "udp-retx"
              reqAuth = Authenticator (BS.pack [21 .. 36])
              req = finaliseRequest dict cliSec True (Packet AccessRequest 55 reqAuth [RawAvp 1 "user@flaky.example"])
          resp <- sendUdpOnce srvPort (encodePacket req)
          pktCode resp @?= AccessAccept
          getAttrByName dict "Reply-Message" resp @?= Right (Just (ValText "recovered-after-retx"))

          seen <- readTVarIO seenVar
          length seen @?= 3
          -- RFC 5080 §2.2.1 invariant: all 3 attempts MUST share identical PacketId & Request Authenticator!
          case seen of
            (firstPair : rest) -> assertBool ("All UDP retransmits must keep same (PacketId, Authenticator): " <> show seen) (all (== firstPair) rest)
            [] -> assertFailure "Expected 3 upstream arrivals"

          flushTelemetry (serverTelemetry srv)
          Just im <- pure (getInMemoryTelemetry (serverTelemetry srv))
          metrics <- readTVarIO (imMetrics im)
          assertBool "Expected airdash.upstream.retransmits counter" (any (\m -> mpName m == "airdash.upstream.retransmits") metrics)
          stopServer srv
    , testCase "Live Airdash.Client (UDP with packet-loss retransmits, TCP, and end-server auth)" $
        withSystemTempDirectory "airdash-client-test" $ \tmpDir -> do
          let sec = SharedSecret "client-live-sec"
              usersYaml = tmpDir </> "users.yaml"
          BS8.writeFile
            usersYaml
            ( BS8.unlines
                [ "users:"
                , "  carol@client.example:"
                , "    password: \"carol-pw\""
                , "    enabled: true"
                , "    reply_attrs:"
                , "      Reply-Message: \"Client-Auth-OK\""
                ]
            )
          -- 1. Client UDP retransmission test against flaky server dropping first 2 datagrams
          seenVar <- newTVarIO ([] :: [(PacketId, Authenticator)])
          bracket (startFlakyUdpUpstream dict sec 2 seenVar "client-retx-ok") (\(_, s, a) -> cancel a >> Sock.close s) $ \(flakyPort, _, _) -> do
            let target = ClientTarget "127.0.0.1" flakyPort sec TransportUDP Nothing
                pol = RetransmitPolicy 60 300 4 5000 1.5 0.0 False
            eRes <- sendClientRequest dict target pol (Just 77) True AccessRequest [("User-Name", "flaky-user")] (\_ _ -> pure ())
            res <- either (assertFailure . T.unpack) pure eRes
            pktCode (cerResponse res) @?= AccessAccept
            cerAttempts res @?= 3
            cerRetransmits res @?= 2
            cerResponseAuthValid res @?= True
            cerMessageAuthValid res @?= Just True
            seen <- readTVarIO seenVar
            length seen @?= 3
            assertBool "Client preserved PacketId=77 and identical Authenticator on retransmits" (all (\(pid, auth) -> pid == 77 && auth == pktAuthenticator (cerRequest res)) seen)

          -- 2. Client against live Airdash server (UDP + TCP + Status-Server + JSON formatting)
          let cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners =
                      [ ListenerConfig "udp-cli" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                      , ListenerConfig "tcp-cli" "127.0.0.1" 0 TransportTCP RoleAuth Nothing Nothing Nothing
                      ]
                  , cfgClients = [ClientDef (ClientId "cli") "CLI" "127.0.0.1" sec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = [BackendFile (BackendId "cli-users") usersYaml]
                  , cfgRoutes =
                      [ RouteConfig
                          "cli-auth"
                          (RouteMatchConfig (Just ["access-request"]) Nothing (Just "client.example") Nothing [] Map.empty)
                          []
                          (ActionAuthenticate (BackendId "cli-users") AuthModeLookup []) Nothing
                      ]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          eSrv <- runServerFromConfig cfg
          srv <- either (assertFailure . T.unpack) pure eSrv
          let udpPort = serverBoundPorts srv Map.! "udp-cli"
              tcpPort = serverBoundPorts srv Map.! "tcp-cli"
              pol = singleShotPolicy 2000

          -- UDP PAP Accept
          Right rUdp <- sendClientRequest dict (ClientTarget "127.0.0.1" udpPort sec TransportUDP Nothing) pol Nothing True AccessRequest [("User-Name", "carol@client.example"), ("User-Password", "carol-pw")] (\_ _ -> pure ())
          pktCode (cerResponse rUdp) @?= AccessAccept
          cerResponseAuthValid rUdp @?= True
          cerResponseCodeValid rUdp @?= True
          let jsonOut = formatResponseJson dict sec (pktAuthenticator (cerRequest rUdp)) rUdp
          assertBool "JSON output parses cleanly" (isJust (Aeson.decode (BL.fromStrict jsonOut) :: Maybe Aeson.Value))

          -- TCP PAP Accept + Status-Server
          Right rTcp <- sendClientRequest dict (ClientTarget "127.0.0.1" tcpPort sec TransportTCP Nothing) pol Nothing True AccessRequest [("User-Name", "carol@client.example"), ("User-Password", "carol-pw")] (\_ _ -> pure ())
          pktCode (cerResponse rTcp) @?= AccessAccept
          Right rStatus <- sendClientRequest dict (ClientTarget "127.0.0.1" udpPort sec TransportUDP Nothing) pol Nothing False StatusServer [] (\_ _ -> pure ())
          pktCode (cerResponse rStatus) @?= AccessAccept

          stopServer srv
    , testCase "DedupInFlight cleans up via onException when a custom PolicyExt throws so client retry succeeds" $ do
        attemptVar <- newTVarIO (0 :: Int)
        let sec = SharedSecret "ex-dedup-sec"
            cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "udp-ex" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "c-ex") "C Ex" "127.0.0.1" sec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig
                , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
            ioHandler :: CustomDbEffect a -> IO a
            ioHandler (FetchTenantVlan _) = do
              n <- atomically $ do
                c <- readTVar attemptVar
                writeTVar attemptVar (c + 1)
                pure (c + 1)
              if n == 1
                then ioError (userError "transient DB boom")
                else pure (Just 777)
            pol :: PolicyExt CustomDbEffect
            pol _ = do
              mv <- liftExt (FetchTenantVlan "retry-user")
              pure $ maybe (DecisionReject []) (\v -> DecisionAccept [RawAvp 18 (TE.encodeUtf8 ("ok-" <> T.pack (show v)))]) mv
        eSrv <- runServerWithPolicyExt cfg ioHandler pol
        srv <- either (assertFailure . T.unpack) pure eSrv
        let port = serverBoundPorts srv Map.! "udp-ex"
            retx = RetransmitPolicy 80 200 3 3000 1.0 0.0 False
        -- Attempt 1 throws -> server cancels DedupInFlight -> client retransmits identical 5-tuple -> attempt 2 succeeds!
        eRes <- sendClientRequest dict (ClientTarget "127.0.0.1" port sec TransportUDP Nothing) retx (Just 91) True AccessRequest [("User-Name", "retry-user")] (\_ _ -> pure ())
        res <- either (assertFailure . T.unpack) pure eRes
        pktCode (cerResponse res) @?= AccessAccept
        cerAttempts res @?= 2
        getAttrByName dict "Reply-Message" (cerResponse res) @?= Right (Just (ValText "ok-777"))
        stopServer srv
    , testCase "Pure RFC hardening (role/code matrix, CoA Event-Timestamp window, proxy loop detection, IPv6 CIDR, Proxy-State echo, Acct-Delay-Time, 4096B cap)" $ do
        -- 1. Listener role <-> packet code matrix
        assertBool "RoleAuth allows AccessRequest" (isPacketAllowedForRole RoleAuth AccessRequest)
        assertBool "RoleAuth allows StatusServer" (isPacketAllowedForRole RoleAuth StatusServer)
        assertBool "RoleAuth rejects AccountingRequest" (not (isPacketAllowedForRole RoleAuth AccountingRequest))
        assertBool "RoleAuth rejects AccessAccept" (not (isPacketAllowedForRole RoleAuth AccessAccept))
        assertBool "RoleAcct allows AccountingRequest" (isPacketAllowedForRole RoleAcct AccountingRequest)
        assertBool "RoleAcct rejects AccessRequest" (not (isPacketAllowedForRole RoleAcct AccessRequest))
        assertBool "RoleCoA allows CoARequest & DisconnectRequest" (isPacketAllowedForRole RoleCoA CoARequest && isPacketAllowedForRole RoleCoA DisconnectRequest)
        assertBool "RoleRadSec allows all request codes" (all (isPacketAllowedForRole RoleRadSec) [AccessRequest, AccountingRequest, StatusServer, CoARequest, DisconnectRequest])
        assertBool "RoleRadSec rejects AccessAccept" (not (isPacketAllowedForRole RoleRadSec AccessAccept))

        -- 2. RFC 5176 Event-Timestamp replay window
        let nowSec = floor (utcTimeToPOSIXSeconds sampleTime) :: Word32
            mkCoa ts = either (error . show) id (setAttrByName dict "Event-Timestamp" (ValTime ts) (Packet CoARequest 1 zeroAuthenticator []))
        validateCoaEventTimestamp dict 300 sampleTime (mkCoa nowSec) @?= Right ()
        validateCoaEventTimestamp dict 300 sampleTime (mkCoa (nowSec - 250)) @?= Right ()
        assertBool "Stale CoA (>300s old) rejected" (either (const True) (const False) (validateCoaEventTimestamp dict 300 sampleTime (mkCoa (nowSec - 600))))
        assertBool "Future CoA (>300s ahead) rejected" (either (const True) (const False) (validateCoaEventTimestamp dict 300 sampleTime (mkCoa (nowSec + 600))))

        -- 3. Proxy loop detection (instance tag & max hops)
        let instTag = "AD2:deadbeef:"
            loopPkt = Packet AccessRequest 1 zeroAuthenticator [RawAvp 33 (instTag <> "abc")]
            hopPkt = Packet AccessRequest 1 zeroAuthenticator (replicate 5 (RawAvp 33 "other-proxy"))
        assertBool "Detects own instance tag" (isJust (detectProxyLoop dict instTag 16 loopPkt))
        assertBool "Detects max_proxy_hops overflow" (isJust (detectProxyLoop dict instTag 4 hopPkt))
        detectProxyLoop dict instTag 5 hopPkt @?= Nothing

        -- 4. IPv6 CIDR & canonical IPv6 matching
        assertBool "IPv6 ::/0 wildcard" (addressMatches "::/0" "2001:db8::42")
        assertBool "Canonical IPv6 exact match" (addressMatches "2001:0db8::0001" "2001:db8::1")
        assertBool "IPv6 /32 CIDR match" (addressMatches "2001:db8::/32" "2001:db8:abcd::1")
        assertBool "IPv6 /32 CIDR non-match" (not (addressMatches "2001:db8::/32" "2001:db9::1"))
        assertBool "IPv6 /128 exact CIDR" (addressMatches "::1/128" "0:0:0:0:0:0:0:1")

        -- 5. Proxy-State echo on end-server replies (preserves order & idempotent)
        let psReq = Packet AccessRequest 1 zeroAuthenticator [RawAvp 33 "hop-1", RawAvp 1 "u", RawAvp 33 "hop-2"]
            echoed = echoInboundProxyState dict psReq [RawAvp 18 "ok"]
        echoed @?= [RawAvp 18 "ok", RawAvp 33 "hop-1", RawAvp 33 "hop-2"]
        echoInboundProxyState dict psReq echoed @?= echoed

        -- 6. Acct-Delay-Time increment
        let acct0 = Packet AccountingRequest 1 zeroAuthenticator []
            acct1 = applyAcctDelayTime dict 3 acct0
            acct2 = applyAcctDelayTime dict 5 acct1
        getAttrByName dict "Acct-Delay-Time" acct1 @?= Right (Just (ValWord32 3))
        getAttrByName dict "Acct-Delay-Time" acct2 @?= Right (Just (ValWord32 8))

        -- 7. Outbound 4096-byte guard in buildClientRequest
        let hugeAttrs = replicate 25 ("Reply-Message", T.replicate 200 "A")
        assertBool "Oversized >4096B crafted packet rejected" (either (const True) (const False) (buildClientRequest dict (SharedSecret "s") AccessRequest 1 zeroAuthenticator False hugeAttrs))
    , testCase "Live RFC Hardening (Blast-RADIUS, End-Server Proxy-State echo, CoA Replay NAK, Proxy Loop, Reject Delay, Acct-Delay-Time retry)" $ do
        let sec = SharedSecret "hardened-sec"
            cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners =
                    [ ListenerConfig "udp-auth-h" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                    , ListenerConfig "udp-coa-h" "127.0.0.1" 0 TransportUDP RoleCoA Nothing Nothing Nothing
                    ]
                , cfgClients = [ClientDef (ClientId "c-h") "C Hardened" "127.0.0.1" sec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes =
                    [ RouteConfig "accept-ok" (RouteMatchConfig (Just ["access-request"]) Nothing (Just "ok.example") Nothing [] Map.empty) [] (ActionAccept [AttrMutation "set" "Reply-Message" (Just "OK")]) Nothing
                    , RouteConfig "reject-bad" (RouteMatchConfig (Just ["access-request"]) Nothing (Just "bad.example") Nothing [] Map.empty) [] (ActionReject [AttrMutation "set" "Reply-Message" (Just "Denied")]) Nothing
                    , RouteConfig "coa-ok" (RouteMatchConfig (Just ["coa-request"]) Nothing Nothing Nothing [] Map.empty) [] (ActionAccept []) Nothing
                    ]
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity =
                    defaultSecurityConfig
                      { secRequireMessageAuthenticator = True
                      , secLimitProxyState = True
                      , secCoaReplayWindowSec = 300
                      , secRejectDelayMs = 60
                      , secMaxProxyHops = 2
                      }
                , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
        eSrv <- runServerFromConfig cfg
        srv <- either (assertFailure . T.unpack) pure eSrv
        let authPort = serverBoundPorts srv Map.! "udp-auth-h"
            coaPort = serverBoundPorts srv Map.! "udp-coa-h"
            pol = singleShotPolicy 2000

        -- 1. End-server Access-Accept echoes inbound Proxy-State AVPs in exact order AND puts Message-Authenticator first (Blast-RADIUS)!
        Right rOk <-
          sendClientRequest
            dict
            (ClientTarget "127.0.0.1" authPort sec TransportUDP Nothing)
            pol
            (Just 10)
            True
            AccessRequest
            [("User-Name", "u@ok.example"), ("Proxy-State", "0x686f7031"), ("Proxy-State", "0x686f7032")]
            (\_ _ -> pure ())
        pktCode (cerResponse rOk) @?= AccessAccept
        assertBool "Response places Message-Authenticator first (Blast-RADIUS)" (isMessageAuthenticatorFirst dict (cerResponse rOk))
        [avpValue a | a <- pktAvps (cerResponse rOk), avpType a == 33] @?= ["hop1", "hop2"]

        -- 2. Blast-RADIUS: unsigned Access-Request rejected (times out since silently discarded)
        eUnsigned <-
          sendClientRequest
            dict
            (ClientTarget "127.0.0.1" authPort sec TransportUDP Nothing)
            (singleShotPolicy 120)
            (Just 11)
            False
            AccessRequest
            [("User-Name", "u@ok.example")]
            (\_ _ -> pure ())
        assertBool "Unsigned Access-Request silently discarded when require_message_authenticator=true" (either (const True) (const False) eUnsigned)

        -- 3. Proxy loop detection (3 Proxy-State AVPs > max_proxy_hops=2) returns Access-Reject with loop message
        Right rLoop <-
          sendClientRequest
            dict
            (ClientTarget "127.0.0.1" authPort sec TransportUDP Nothing)
            pol
            (Just 12)
            True
            AccessRequest
            [("User-Name", "u@ok.example"), ("Proxy-State", "0x31"), ("Proxy-State", "0x32"), ("Proxy-State", "0x33")]
            (\_ _ -> pure ())
        pktCode (cerResponse rLoop) @?= AccessReject
        getAttrByName dict "Reply-Message" (cerResponse rLoop) @?= Right (Just (ValText "RADIUS proxy loop detected"))

        -- 4. Configurable Access-Reject delay (secRejectDelayMs = 60ms)
        Right rRej <-
          sendClientRequest
            dict
            (ClientTarget "127.0.0.1" authPort sec TransportUDP Nothing)
            pol
            (Just 13)
            True
            AccessRequest
            [("User-Name", "u@bad.example")]
            (\_ _ -> pure ())
        pktCode (cerResponse rRej) @?= AccessReject
        assertBool ("Expected Access-Reject delay >= 50ms, got " <> show (cerElapsedMs rRej)) (cerElapsedMs rRej >= 50.0)

        -- 5. RFC 5176 CoA stale Event-Timestamp -> CoA-NAK with Error-Cause = 404 (Invalid-Request)
        nowUtc <- getCurrentTime
        let staleTs = T.pack (show ((floor (utcTimeToPOSIXSeconds nowUtc) :: Int) - 600))
        Right rStaleCoa <-
          sendClientRequest
            dict
            (ClientTarget "127.0.0.1" coaPort sec TransportUDP Nothing)
            pol
            (Just 14)
            False
            CoARequest
            [("User-Name", "u@ok.example"), ("Event-Timestamp", staleTs)]
            (\_ _ -> pure ())
        pktCode (cerResponse rStaleCoa) @?= CoANak
        getAttrByName dict "Error-Cause" (cerResponse rStaleCoa) @?= Right (Just (ValWord32 404))

        stopServer srv

        -- 6. RFC 2866 §5.41 Acct-Delay-Time update on Accounting-Request retransmit (fresh PacketId & valid RFC 2866 auth)
        acctSeen <- newTVarIO ([] :: [Packet])
        bracket (startFlakyAcctUpstream dict sec 1 acctSeen) (\(_, s, a) -> cancel a >> Sock.close s) $ \(acctPort, _, _) -> do
          let acctPol = RetransmitPolicy 60 200 3 3000 1.0 0.0 True
          Right rAcct <-
            sendClientRequest
              dict
              (ClientTarget "127.0.0.1" acctPort sec TransportUDP Nothing)
              acctPol
              (Just 20)
              False
              AccountingRequest
              [("Acct-Status-Type", "Start"), ("Acct-Session-Id", "sess-1")]
              (\_ _ -> pure ())
          pktCode (cerResponse rAcct) @?= AccountingResponse
          cerAttempts rAcct @?= 2
          arrivals <- readTVarIO acctSeen
          case arrivals of
            [p1, p2] -> do
              pktId p1 @?= 20
              pktId p2 @?= 21
              assertBool "Retry Accounting-Request carries valid RFC 2866 Request Authenticator" (verifyRequestAuth sec p2)
              assertBool "Retry Accounting-Request incremented Acct-Delay-Time >= 1" $
                case getAttrByName dict "Acct-Delay-Time" p2 of
                  Right (Just (ValWord32 d)) -> d >= 1
                  _ -> False
            other -> assertFailure ("Expected 2 accounting arrivals, got " <> show (length other))
    , testCase "Security Issue 1: REST backend percent-encodes User-Name (blocks path traversal) and caps oversized responses" $ do
        seenPaths <- newTVarIO ([] :: [ByteString])
        bracket (startSecurityMockRestServer seenPaths) (\(_, s, a) -> cancel a >> Sock.close s) $ \(port, _, _) -> do
          drv <- newRestAuthBackend (RestBackendConfig ("http://127.0.0.1:" <> T.pack (show port)) Map.empty 2000 Nothing)
          -- Path traversal attempt MUST NOT reach /admin
          resTrav <- abdLookupUser drv "../admin?role=super"
          paths <- readTVarIO seenPaths
          assertBool ("Expected percent-encoded path under /users/, got: " <> show paths) (all ("/users/" `BS.isPrefixOf`) paths)
          assertBool ("Path traversal must NOT return admin record, got: " <> show resTrav) (resTrav == Right Nothing)
          -- Oversized 150 KiB response MUST be rejected instead of buffered into memory
          resHuge <- abdLookupUser drv "huge-body"
          assertBool ("Expected oversized REST body to return Left, got: " <> show resHuge) (either (const True) (const False) resHuge)
    , testCase "Security Issue 2: runStreamServerLoop bounds in-flight handlers and disconnects slow-reading peers" $ do
        -- Mock a peer that blasts 1,500 frames while its TCP receive window is stalled (bsWriteAll blocks)
        readsLeft <- newTVarIO (3000 :: Int)
        closedVar <- newTVarIO False
        curInFlight <- newTVarIO (0 :: Int)
        peakInFlight <- newTVarIO (0 :: Int)
        let frame20 = encodePacket (Packet AccessRequest 1 zeroAuthenticator [])
            mockBs =
              ByteStream
                { bsReadExact = \n -> do
                    closed <- readTVarIO closedVar
                    if closed
                      then pure (Left "closed")
                      else do
                        remR <- atomically $ do
                          c <- readTVar readsLeft
                          if c > 0
                            then writeTVar readsLeft (c - 1) >> pure c
                            else pure 0
                        if remR <= 0
                          then threadDelay 2_000_000 >> pure (Left "EOF")
                          else pure (Right (if n == 4 then BS.take 4 frame20 else BS.drop 4 frame20))
                , bsWriteAll = \_ -> threadDelay 5_000_000 -- stalled TCP peer (zero window)
                , bsClose = atomically (writeTVar closedVar True)
                , bsPeer = "slow-reader"
                }
            handler raw = do
              atomically $ do
                c <- (+ 1) <$> readTVar curInFlight
                writeTVar curInFlight c
                modifyTVar' peakInFlight (max c)
              threadDelay 5_000
              atomically $ modifyTVar' curInFlight (\c -> c - 1)
              pure (Just raw)
        -- The server loop MUST bound concurrent handlers AND disconnect the stalled slow-reader within 400ms!
        mDone <- timeout 400_000 (runStreamServerLoop mockBs handler)
        peak <- readTVarIO peakInFlight
        assertBool ("Expected runStreamServerLoop to disconnect stalled slow-reader within 400ms, got mDone=" <> show mDone) (isJust mDone)
        assertBool ("Expected per-connection in-flight handlers <= 256, got peak=" <> show peak) (peak <= 256)
        readTVarIO closedVar >>= (@?= True)
    , testCase "Security Issue 3: TCP/RadSec enforces pre-handshake IP allowlist, Slowloris read timeout, and max_tcp_connections" $ do
        -- Part A: Unauthorised peer MUST be closed immediately on TCP accept before any frame/TLS handshake
        let yamlUnauth =
              BS8.unlines
                [ "dictionaries: []"
                , "listeners:"
                , "  - name: tcp-unauth"
                , "    transport: tcp"
                , "    host: 127.0.0.1"
                , "    port: 0"
                , "    role: auth"
                , "clients:"
                , "  - id: other-only"
                , "    address: 198.51.100.1/32"
                , "    secret: testing123"
                , "upstreams: []"
                , "routes: []"
                ]
        Right cfgUnauth <- pure (parseConfigYaml yamlUnauth)
        Right srvUnauth <- runServerFromConfig cfgUnauth
        bracket (pure srvUnauth) stopServer $ \srv -> do
          let tcpPort = serverBoundPorts srv Map.! "tcp-unauth"
              hints = Sock.defaultHints {addrSocketType = Stream}
          ai <- resolveAddrOne hints "127.0.0.1" (show tcpPort)
          bracket (Sock.openSocket ai) Sock.close $ \cSock -> do
            Sock.connect cSock (addrAddress ai)
            mEof <- timeout 300_000 (SB.recv cSock 16)
            assertBool ("Expected unauthorised TCP peer to be closed immediately, got: " <> show mEof) (mEof == Just BS.empty)

        -- Part B: Authorised Slowloris partial-frame peer times out, and max_tcp_connections=2 rejects 3rd peer
        let yamlLimits =
              BS8.unlines
                [ "dictionaries: []"
                , "security:"
                , "  max_tcp_connections: 2"
                , "  stream_read_timeout_ms: 150"
                , "  tls_handshake_timeout_ms: 150"
                , "listeners:"
                , "  - name: tcp-lim"
                , "    transport: tcp"
                , "    host: 127.0.0.1"
                , "    port: 0"
                , "    role: auth"
                , "clients:"
                , "  - id: local"
                , "    address: 127.0.0.1/32"
                , "    secret: testing123"
                , "upstreams: []"
                , "routes: []"
                ]
        Right cfgLim <- pure (parseConfigYaml yamlLimits)
        Right srvLim <- runServerFromConfig cfgLim
        bracket (pure srvLim) stopServer $ \srv -> do
          let tcpPort = serverBoundPorts srv Map.! "tcp-lim"
              hints = Sock.defaultHints {addrSocketType = Stream}
          ai <- resolveAddrOne hints "127.0.0.1" (show tcpPort)
          bracket (Sock.openSocket ai) Sock.close $ \s1 ->
            bracket (Sock.openSocket ai) Sock.close $ \s2 ->
              bracket (Sock.openSocket ai) Sock.close $ \s3 -> do
                Sock.connect s1 (addrAddress ai)
                Sock.connect s2 (addrAddress ai)
                threadDelay 40_000
                -- 3rd connection exceeds max_tcp_connections=2 and must be closed immediately
                Sock.connect s3 (addrAddress ai)
                mThird <- timeout 250_000 (SB.recv s3 16)
                assertBool ("Expected 3rd connection over max_tcp_connections=2 to be closed immediately, got: " <> show mThird) (mThird == Just BS.empty)
                -- Send only 2 partial bytes on s1 (Slowloris) and expect timeout disconnect within 500ms
                SB.sendAll s1 "\x01\x01"
                mSlow <- timeout 500_000 (SB.recv s1 16)
                assertBool ("Expected Slowloris partial-frame peer to be disconnected by read timeout, got: " <> show mSlow) (mSlow == Just BS.empty)
    , testCase "Security Issue 4: ChallengePinCache enforces bounded per-shard entry cap to prevent OOM" $ do
        cache <- newChallengePinCache 1 60
        let keys = [BS8.pack ("state-flood-" <> show i) | i <- [1 :: Int .. 5000]]
        mapM_ (\k -> insertChallengePinCache cache k (TargetId "up-1")) keys
        retained <- length . filter isJust <$> mapM (lookupChallengePinCache cache) keys
        assertBool ("Expected ChallengePinCache single shard to cap entries <= 4096, got retained=" <> show retained) (retained <= 4096)
        -- Most recent entry MUST still be retained after evicting older entries
        mNewest <- lookupChallengePinCache cache (BS8.pack "state-flood-5000")
        mNewest @?= Just (TargetId "up-1")
    , testCase "Security Issue 5: sockAddrToPeer formats IPv6 addresses as canonical colon-hex matching IPv6 client rules" $ do
        let peerLoopback = sockAddrToPeer (Sock.SockAddrInet6 1812 0 (Sock.tupleToHostAddress6 (0, 0, 0, 0, 0, 0, 0, 1)) 0)
            peerDoc = sockAddrToPeer (Sock.SockAddrInet6 1812 0 (Sock.tupleToHostAddress6 (0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0042)) 0)
            peerMapped = sockAddrToPeer (Sock.SockAddrInet6 1812 0 (Sock.tupleToHostAddress6 (0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001)) 0)
        assertBool ("Expected ::1 peer to match ::1 client rule, got host=" <> T.unpack (paHost peerLoopback)) (addressMatches "::1" (paHost peerLoopback))
        assertBool ("Expected 2001:db8::42 peer to match 2001:db8::/32 CIDR, got host=" <> T.unpack (paHost peerDoc)) (addressMatches "2001:db8::/32" (paHost peerDoc))
        assertBool ("Expected ::ffff:127.0.0.1 peer to match 127.0.0.1/32, got host=" <> T.unpack (paHost peerMapped)) (addressMatches "127.0.0.1/32" (paHost peerMapped))
    , testCase "Security Issue 6: airdash.packets.unknown_client metric omits unbounded spoofable peer IP label" $ do
        let cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "udp-unk" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "other") "Other" "198.51.100.1/32" (SharedSecret "sec") Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig
                , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
        Right srv <- runServerFromConfig cfg
        bracket (pure srv) stopServer $ \s -> do
          let port = serverBoundPorts s Map.! "udp-unk"
              hints = Sock.defaultHints {addrSocketType = Datagram}
          ai <- resolveAddrOne hints "127.0.0.1" (show port)
          bracket (Sock.openSocket ai) Sock.close $ \sock -> do
            Sock.connect sock (addrAddress ai)
            SB.sendAll sock (encodePacket (Packet AccessRequest 1 zeroAuthenticator []))
          threadDelay 60_000
          flushTelemetry (serverTelemetry s)
          Just im <- pure (getInMemoryTelemetry (serverTelemetry s))
          metrics <- readTVarIO (imMetrics im)
          let unkMetrics = filter (\m -> mpName m == "airdash.packets.unknown_client") metrics
          assertBool "Expected airdash.packets.unknown_client metric to be recorded" (not (null unkMetrics))
          assertBool
            ("Expected unknown_client metric NOT to contain unbounded 'peer' label, got: " <> show (map mpAttributes unkMetrics))
            (all (\m -> all (\(k, _) -> k /= "peer") (mpAttributes m)) unkMetrics)
    , testCase "Security Issue 7: rejects AVP-bomb packets (>256 AVPs) and caps deeply nested TLV recursion depth" $ do
        -- Part A: Deeply nested TLV (>16 levels) MUST be rejected
        let leafTlv = BS.pack [2, 3, 42]
            deepTlv = foldr (\_ inner -> BS.pack [1, fromIntegral (BS.length inner + 2)] <> inner) leafTlv ([1 :: Int .. 24])
            eDeep = decodeNestedTlv (\p -> case reverse p of (1 : _) -> True; _ -> False) deepTlv
        assertBool ("Expected >16-deep nested TLV to fail with Left, got: " <> show eDeep) (either (const True) (const False) eDeep)

        -- Part B: Packet with 300 AVPs (>256 default max_avps_per_packet) MUST be dropped with too_many_avps metric
        let sec = SharedSecret "avp-bomb-sec"
            cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "udp-avp" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "local") "Local" "127.0.0.1/32" sec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig
                , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
            acceptAllPol _ = pure (DecisionAccept [])
        Right srv <- runServerWithPolicy cfg acceptAllPol
        bracket (pure srv) stopServer $ \s -> do
          let port = serverBoundPorts s Map.! "udp-avp"
              bombAvps = replicate 300 (RawAvp 18 "x")
              bombPkt = finaliseRequest dict sec True (Packet AccessRequest 7 (Authenticator (BS.replicate 16 7)) bombAvps)
              hints = Sock.defaultHints {addrSocketType = Datagram}
          ai <- resolveAddrOne hints "127.0.0.1" (show port)
          bracket (Sock.openSocket ai) Sock.close $ \sock -> do
            Sock.connect sock (addrAddress ai)
            SB.sendAll sock (encodePacket bombPkt)
            mResp <- timeout 200_000 (SB.recv sock 4096)
            assertBool ("Expected 300-AVP bomb packet to be dropped, got reply: " <> show mResp) (mResp == Nothing)
          flushTelemetry (serverTelemetry s)
          Just im <- pure (getInMemoryTelemetry (serverTelemetry s))
          metrics <- readTVarIO (imMetrics im)
          assertBool "Expected airdash.packets.too_many_avps counter" (any (\m -> mpName m == "airdash.packets.too_many_avps") metrics)
    , testCase "Security Issue 8: DedupCache evicts oldest-expiry entries in O(log N) rather than lexicographically smallest client IP" $ do
        cache <- newDedupCache 1 60 16
        let mkKey ip pid = DedupKey ip 1812 1 pid (BS.replicate 16 pid)
        -- Insert 15 older entries from higher-sorting IP 192.168.1.1
        mapM_ (\i -> checkAndRegister cache (mkKey "192.168.1.1" i) >>= (@?= DedupNew)) [1 .. 15]
        threadDelay 5_000
        -- Insert 1 newer entry from lower-sorting IP 10.0.0.1 and complete it
        let victimKey = mkKey "10.0.0.1" 99
        checkAndRegister cache victimKey >>= (@?= DedupNew)
        completeDedup cache victimKey "victim-reply"
        threadDelay 5_000
        -- Overflow shard capacity (16) by 2 more entries from 192.168.1.2
        checkAndRegister cache (mkKey "192.168.1.2" 20) >>= (@?= DedupNew)
        checkAndRegister cache (mkKey "192.168.1.2" 21) >>= (@?= DedupNew)
        -- Newer 10.0.0.1 entry MUST NOT be evicted ahead of older 192.168.1.1 entries!
        res <- checkAndRegister cache victimKey
        res @?= DedupCachedReply "victim-reply"
        -- Oldest 192.168.1.1 entry SHOULD have been evicted instead
        cnt <- dedupEntryCount cache
        assertBool ("Expected dedup cache count <= 16, got " <> show cnt) (cnt <= 16)
    , testCase "Security Issue 9: per-client token-bucket rate limiter throttles bursts including Status-Server" $ do
        let sec = SharedSecret "rl-secret"
            yamlRl =
              BS8.unlines
                [ "dictionaries: []"
                , "security:"
                , "  max_client_pps: 1"
                , "  client_burst: 3"
                , "telemetry:"
                , "  enable_in_memory: true"
                , "  sample_ratio: 1.0"
                , "listeners:"
                , "  - name: udp-rl"
                , "    transport: udp"
                , "    host: 127.0.0.1"
                , "    port: 0"
                , "    role: auth"
                , "clients:"
                , "  - id: rl-nas"
                , "    address: 127.0.0.1/32"
                , "    secret: rl-secret"
                , "upstreams: []"
                , "routes: []"
                ]
        Right cfgRl <- pure (parseConfigYaml yamlRl)
        Right srvRl <- runServerFromConfig cfgRl
        bracket (pure srvRl) stopServer $ \srv -> do
          let port = serverBoundPorts srv Map.! "udp-rl"
              hints = Sock.defaultHints {addrSocketType = Datagram}
          ai <- resolveAddrOne hints "127.0.0.1" (show port)
          bracket (Sock.openSocket ai) Sock.close $ \sock -> do
            Sock.connect sock (addrAddress ai)
            -- Blast 10 valid signed Status-Server packets immediately (burst=3, rate=1 pps)
            mapM_
              ( \i ->
                  let pkt = finaliseRequest dict sec True (Packet StatusServer i (Authenticator (BS.replicate 16 i)) [])
                   in SB.sendAll sock (encodePacket pkt)
              )
              [1 .. 10]
            -- Drain all replies arriving within 150ms
            let drain acc = do
                  mP <- timeout 120_000 (SB.recv sock 4096)
                  case mP of
                    Nothing -> pure acc
                    Just _ -> drain (acc + 1)
            replies <- drain (0 :: Int)
            assertBool ("Expected rate-limited replies <= 4 (burst=3), got " <> show replies) (replies <= 4 && replies >= 1)
          flushTelemetry (serverTelemetry srv)
          Just im <- pure (getInMemoryTelemetry (serverTelemetry srv))
          metrics <- readTVarIO (imMetrics im)
          assertBool "Expected airdash.packets.rate_limited counter" (any (\m -> mpName m == "airdash.packets.rate_limited") metrics)
    , testCase "Security Issue 10: stopServer cleanly terminates and closes all active client TCP connections" $ do
        let cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "tcp-stop" "127.0.0.1" 0 TransportTCP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "local") "Local" "127.0.0.1/32" (SharedSecret "stop-sec") Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig -- 30s read timeout
                , cfgTelemetry = defaultTelemetryConfig
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
        Right srv <- runServerFromConfig cfg
        let port = serverBoundPorts srv Map.! "tcp-stop"
            hints = Sock.defaultHints {addrSocketType = Stream}
        ai <- resolveAddrOne hints "127.0.0.1" (show port)
        bracket (Sock.openSocket ai) Sock.close $ \cSock -> do
          Sock.connect cSock (addrAddress ai)
          threadDelay 40_000
          -- Shut down the server while the client still holds the TCP connection open
          stopServer srv
          mEof <- timeout 300_000 (SB.recv cSock 16)
          assertBool ("Expected stopServer to close active client TCP connection immediately, got: " <> show mEof) (mEof == Just BS.empty)
    , testCase "Dynamic TLS certificate reload rotates RadSec server & upstream client certs with zero downtime and rejects corrupt certs atomically" $
        withSystemTempDirectory "airdash-tls-reload" $ \tmpDir -> do
          let mkSelfSigned certP keyP cn =
                callProcess
                  "openssl"
                  [ "req"
                  , "-x509"
                  , "-newkey"
                  , "rsa:2048"
                  , "-nodes"
                  , "-keyout"
                  , keyP
                  , "-out"
                  , certP
                  , "-days"
                  , "1"
                  , "-subj"
                  , "/CN=" <> cn
                  ]
              srvCert1 = tmpDir </> "srv1.crt"
              srvKey1 = tmpDir </> "srv1.key"
              srvCert2 = tmpDir </> "srv2.crt"
              srvKey2 = tmpDir </> "srv2.key"
              activeSrvCert = tmpDir </> "active-srv.crt"
              activeSrvKey = tmpDir </> "active-srv.key"
              cliCert1 = tmpDir </> "cli1.crt"
              cliKey1 = tmpDir </> "cli1.key"
              cliCert2 = tmpDir </> "cli2.crt"
              cliKey2 = tmpDir </> "cli2.key"
              activeCliCert = tmpDir </> "active-cli.crt"
              activeCliKey = tmpDir </> "active-cli.key"
              upCert = tmpDir </> "up.crt"
              upKey = tmpDir </> "up.key"
              badCert = tmpDir </> "bad.crt"
              badKey = tmpDir </> "bad.key"

          mkSelfSigned srvCert1 srvKey1 "radsec-v1.local"
          mkSelfSigned srvCert2 srvKey2 "radsec-v2.local"
          mkSelfSigned cliCert1 cliKey1 "client-v1.local"
          mkSelfSigned cliCert2 cliKey2 "client-v2.local"
          mkSelfSigned upCert upKey "upstream.local"
          BS.readFile srvCert1 >>= BS.writeFile activeSrvCert
          BS.readFile srvKey1 >>= BS.writeFile activeSrvKey
          BS.readFile cliCert1 >>= BS.writeFile activeCliCert
          BS.readFile cliKey1 >>= BS.writeFile activeCliKey
          BS.writeFile badCert "NOT A VALID PEM CERTIFICATE"
          BS.writeFile badKey "NOT A VALID PEM KEY"

          seenClientCerts <- newTVarIO ([] :: [[ByteString]])
          let radsecSec = SharedSecret "radsec"
              openInspectingRadSecClient port = do
                Right baseParams <- buildClientTlsParams "127.0.0.1" port (Just (mkTls Nothing Nothing Nothing False True (Just "127.0.0.1")))
                certVar <- newTVarIO ([] :: [ByteString])
                let hooks' =
                      (TLS.clientHooks baseParams)
                        { TLS.onServerCertificate = \_ _ _ (X509.CertificateChain cs) -> do
                            atomically (writeTVar certVar (map X509.encodeSignedObject cs))
                            pure []
                        }
                    params = baseParams {TLS.clientHooks = hooks'}
                    hints = Sock.defaultHints {addrSocketType = Stream}
                ai <- resolveAddrOne hints "127.0.0.1" (show port)
                sock <- Sock.openSocket ai
                Sock.connect sock (addrAddress ai)
                bs <- connectRadSec params sock "127.0.0.1"
                presented <- readTVarIO certVar
                pure (bs, presented)

          -- Start mock RadSec upstream requiring mTLS client cert and capturing presented client certs
          Right upTlsBase <- buildServerTlsParams (mkTls (Just upCert) (Just upKey) (Just upCert) True False Nothing)
          let upTls =
                upTlsBase
                  { TLS.serverHooks =
                      (TLS.serverHooks upTlsBase)
                        { TLS.onClientCertificate = \(X509.CertificateChain cs) -> do
                            atomically (modifyTVar' seenClientCerts (<> [map X509.encodeSignedObject cs]))
                            pure TLS.CertificateUsageAccept
                        }
                  }
              hintsUp = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
          aiUp <- resolveAddrOne hintsUp "127.0.0.1" "0"
          upSock <- Sock.openSocket aiUp
          Sock.setSocketOption upSock Sock.ReuseAddr 1
          Sock.bind upSock (addrAddress aiUp)
          Sock.listen upSock 64
          upPort <- fromIntegral <$> Sock.socketPort upSock
          upWorker <- async $
            let loop = do
                  (cSock, _) <- Sock.accept upSock
                  _ <- async $
                    ( do
                        bs <- acceptRadSec upTls cSock "mock-up"
                        runStreamServerLoop bs $ \raw ->
                          case decodePacket raw of
                            Left _ -> pure Nothing
                            Right req -> pure (Just (encodePacket (mockReplyFor dict radsecSec False "up-ok" req)))
                    )
                      `catch` (\(_ :: SomeException) -> Sock.close cSock `catch` (\(_ :: SomeException) -> pure ()))
                  loop
             in loop

          bracket (pure (upSock, upWorker)) (\(s, w) -> cancel w >> Sock.close s) $ \_ -> do
            let mkCfg sCert sKey cCert cKey =
                  AirdashConfig
                    { cfgDictionaries = []
                    , cfgListeners =
                        [ ListenerConfig
                            "radsec-dyn"
                            "127.0.0.1"
                            0
                            TransportRadSec
                            RoleRadSec
                            (Just (mkTls (Just sCert) (Just sKey) Nothing False False Nothing))
                                  Nothing
                            Nothing
                        ]
                    , cfgClients = [ClientDef (ClientId "radsec-cli") "RadSec Client" "127.0.0.1/32" radsecSec Nothing False Nothing Nothing Nothing]
                    , cfgUpstreams =
                        [ UpstreamDef
                            (TargetId "up-radsec")
                            "127.0.0.1"
                            upPort
                            TransportRadSec
                            (Just radsecSec)
                            2000
                            0
                            1
                            4
                            (Just (mkTls (Just cCert) (Just cKey) Nothing False True (Just "127.0.0.1")))
                            defaultHealthCheckConfig
                            Nothing
                            Nothing
                            False Nothing
                        ]
                    , cfgBackends = []
                    , cfgRoutes =
                        [ RouteConfig
                            "to-up"
                            (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                            []
                            ( ActionForward
                                ( ForwardActionConfig
                                    [TargetId "up-radsec"]
                                    RpcFirstAccept
                                    AmcFromPrimary
                                    PdcCancelRemaining
                                    False
                                    False
                                    False
                                )
                            ) Nothing
                        ]
                    , cfgDedup = defaultDedupConfig
                    , cfgStatePin = defaultStatePinConfig
                    , cfgSecurity = defaultSecurityConfig
                    , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0}
                    , cfgAdmin = Nothing
                    , cfgSessions = defaultSessionConfig
                    , cfgDetailWal = defaultDetailWalConfig
                    , cfgAttrFilters = Map.empty
                    , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                    }
                cfgActive = mkCfg activeSrvCert activeSrvKey activeCliCert activeCliKey
                cfgBadSrv = mkCfg badCert badKey activeCliCert activeCliKey

            Right srv <- runServerFromConfig cfgActive
            bracket (pure srv) stopServer $ \s -> do
              let radsecPort = serverBoundPorts s Map.! "radsec-dyn"
                  sendOnStream bs pid = do
                    let req = finaliseRequest dict radsecSec True (Packet AccessRequest pid (Authenticator (BS.replicate 16 pid)) [RawAvp 1 "alice@tls"])
                    sendFramedRadius bs (encodePacket req)
                    eRaw <- recvFramedRadius bs
                    raw <- either (assertFailure . T.unpack) pure eRaw
                    either (assertFailure . show) pure (decodePacket raw)

              -- 1. Open persistent RadSec connection #1 before reload
              (bsPersistent, serverCertBefore) <- openInspectingRadSecClient radsecPort
              bracket (pure bsPersistent) bsClose $ \_ -> do
                r1 <- sendOnStream bsPersistent 1
                pktCode r1 @?= AccessAccept
                assertBool "Expected non-empty server cert before reload" (not (null serverCertBefore))
                cliCerts1 <- readTVarIO seenClientCerts
                cliCertBefore <-
                  case cliCerts1 of
                    (c : _) -> pure c
                    [] -> assertFailure "Expected upstream to see initial client cert"

                -- 2. Corrupt-cert reload MUST fail atomically without disturbing existing config/TLS
                eBad <- reloadServer s cfgBadSrv
                assertBool ("Expected corrupt TLS reload to fail with Left, got: " <> show eBad) (either (const True) (const False) eBad)
                (bsAfterBad, serverCertAfterBad) <- openInspectingRadSecClient radsecPort
                bsClose bsAfterBad
                serverCertAfterBad @?= serverCertBefore

                -- 3. Rotate BOTH server & client PEM files IN PLACE (same paths!) and call reloadServer
                BS.readFile srvCert2 >>= BS.writeFile activeSrvCert
                BS.readFile srvKey2 >>= BS.writeFile activeSrvKey
                BS.readFile cliCert2 >>= BS.writeFile activeCliCert
                BS.readFile cliKey2 >>= BS.writeFile activeCliKey
                eOk <- reloadServer s cfgActive
                assertBool ("Expected dynamic TLS reload to succeed, got: " <> show eOk) (either (const False) (const True) eOk)

                -- 4. Existing persistent connection #1 MUST continue working uninterrupted (zero downtime!)
                r2 <- sendOnStream bsPersistent 2
                pktCode r2 @?= AccessAccept

                -- 5. New RadSec connection #2 MUST present the freshly rotated server certificate #2
                (bsNew, serverCertAfter) <- openInspectingRadSecClient radsecPort
                bracket (pure bsNew) bsClose $ \_ -> do
                  assertBool "Expected new RadSec handshake to present rotated server certificate" (serverCertAfter /= serverCertBefore)
                  r3 <- sendOnStream bsNew 3
                  pktCode r3 @?= AccessAccept

                -- 6. Outbound RadSec upstream MUST have received the freshly rotated client certificate #2
                cliCertsAfter <- readTVarIO seenClientCerts
                assertBool
                  ("Expected upstream to receive rotated client certificate after reload, saw " <> show (length cliCertsAfter) <> " handshakes")
                  (any (/= cliCertBefore) cliCertsAfter)

                -- 7. Cert-only reloadTlsCertificates rotates PEM files in place back to v1 without YAML reload
                BS.readFile srvCert1 >>= BS.writeFile activeSrvCert
                BS.readFile srvKey1 >>= BS.writeFile activeSrvKey
                eCertOnly <- reloadTlsCertificates s
                eCertOnly @?= Right 2
                (bsRotatedBack, serverCertBack) <- openInspectingRadSecClient radsecPort
                bsClose bsRotatedBack
                serverCertBack @?= serverCertBefore

                -- 8. OTel metric airdash.tls.reloaded MUST be recorded
                flushTelemetry (serverTelemetry s)
                Just im <- pure (getInMemoryTelemetry (serverTelemetry s))
                metrics <- readTVarIO (imMetrics im)
                assertBool "Expected airdash.tls.reloaded counter" (any (\m -> mpName m == "airdash.tls.reloaded") metrics)
                assertBool "Expected airdash.tls.reload_failed counter from step 2" (any (\m -> mpName m == "airdash.tls.reload_failed") metrics)
    , testCase "Issue #1: RadSec mTLS validates client certificate chain against tls.ca_file and supports live CA rotation" $
        withSystemTempDirectory "airdash-mtls-verify" $ \tmpDir -> do
          let mkCa caCert caKey cn =
                callProcess
                  "openssl"
                  [ "req"
                  , "-x509"
                  , "-newkey"
                  , "rsa:2048"
                  , "-nodes"
                  , "-keyout"
                  , caKey
                  , "-out"
                  , caCert
                  , "-days"
                  , "1"
                  , "-subj"
                  , "/CN=" <> cn
                  , "-addext"
                  , "basicConstraints=critical,CA:TRUE"
                  , "-addext"
                  , "keyUsage=critical,keyCertSign,cRLSign"
                  ]
              mkSignedClient caCert caKey cliCert cliKey cn = do
                let csrPath = cliCert <> ".csr"
                    extPath = cliCert <> ".ext"
                BS8.writeFile extPath "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n"
                callProcess
                  "openssl"
                  [ "req"
                  , "-new"
                  , "-newkey"
                  , "rsa:2048"
                  , "-nodes"
                  , "-keyout"
                  , cliKey
                  , "-out"
                  , csrPath
                  , "-subj"
                  , "/CN=" <> cn
                  ]
                callProcess
                  "openssl"
                  [ "x509"
                  , "-req"
                  , "-in"
                  , csrPath
                  , "-CA"
                  , caCert
                  , "-CAkey"
                  , caKey
                  , "-CAcreateserial"
                  , "-out"
                  , cliCert
                  , "-days"
                  , "1"
                  , "-extfile"
                  , extPath
                  ]
              ca1Cert = tmpDir </> "ca1.crt"
              ca1Key = tmpDir </> "ca1.key"
              ca2Cert = tmpDir </> "ca2.crt"
              ca2Key = tmpDir </> "ca2.key"
              activeCa = tmpDir </> "active-ca.crt"
              cli1Cert = tmpDir </> "cli1.crt"
              cli1Key = tmpDir </> "cli1.key"
              cli2Cert = tmpDir </> "cli2.crt"
              cli2Key = tmpDir </> "cli2.key"
              rogueCert = tmpDir </> "rogue.crt"
              rogueKey = tmpDir </> "rogue.key"
              srvCert = tmpDir </> "srv.crt"
              srvKey = tmpDir </> "srv.key"

          let mkSelfSignedLeaf leafCert leafKey cn =
                callProcess
                  "openssl"
                  [ "req"
                  , "-x509"
                  , "-newkey"
                  , "rsa:2048"
                  , "-nodes"
                  , "-keyout"
                  , leafKey
                  , "-out"
                  , leafCert
                  , "-days"
                  , "1"
                  , "-subj"
                  , "/CN=" <> cn
                  , "-addext"
                  , "basicConstraints=CA:FALSE"
                  , "-addext"
                  , "keyUsage=digitalSignature,keyEncipherment"
                  ]
          mkCa ca1Cert ca1Key "Airdash Test CA 1"
          mkCa ca2Cert ca2Key "Airdash Test CA 2"
          mkSignedClient ca1Cert ca1Key cli1Cert cli1Key "client-1.local"
          mkSignedClient ca2Cert ca2Key cli2Cert cli2Key "client-2.local"
          mkSelfSignedLeaf rogueCert rogueKey "Rogue Self-Signed Client"
          mkSelfSignedLeaf srvCert srvKey "127.0.0.1"
          BS.readFile ca1Cert >>= BS.writeFile activeCa

          let radsecSec = SharedSecret "radsec"
              cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners =
                      [ ListenerConfig
                          "radsec-mtls"
                          "127.0.0.1"
                          0
                          TransportRadSec
                          RoleRadSec
                          (Just (mkTls (Just srvCert) (Just srvKey) (Just activeCa) True False Nothing))
                                  Nothing
                          Nothing
                      ]
                  , cfgClients = [ClientDef (ClientId "mtls-cli") "mTLS Client" "127.0.0.1/32" radsecSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
              tryRadSecRequest port mCliCertKey pid = do
                let tlsCfg =
                      case mCliCertKey of
                        Just (c, k) -> mkTls (Just c) (Just k) Nothing False True (Just "127.0.0.1")
                        Nothing -> mkTls Nothing Nothing Nothing False True (Just "127.0.0.1")
                Right tlsParams <- buildClientTlsParams "127.0.0.1" port (Just tlsCfg)
                let hints = Sock.defaultHints {addrSocketType = Stream}
                ai <- resolveAddrOne hints "127.0.0.1" (show port)
                try $ do
                  sock <- Sock.openSocket ai
                  bracket (pure sock) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \_ -> do
                    Sock.connect sock (addrAddress ai)
                    bs <- connectRadSec tlsParams sock "127.0.0.1"
                    let req = finaliseRequest dict radsecSec True (Packet AccessRequest pid (Authenticator (BS.replicate 16 pid)) [RawAvp 1 "mtls@test"])
                    sendFramedRadius bs (encodePacket req)
                    eRaw <- recvFramedRadius bs
                    bsClose bs
                    case eRaw of
                      Left err -> ioError (userError (T.unpack err))
                      Right raw -> either (ioError . userError . show) pure (decodePacket raw)

          Right srv <- runServerWithPolicy cfg (\_ -> pure (DecisionAccept []))
          bracket (pure srv) stopServer $ \s -> do
            let port = serverBoundPorts s Map.! "radsec-mtls"
            -- 1. Client cert signed by active CA #1 MUST succeed
            eOk1 <- tryRadSecRequest port (Just (cli1Cert, cli1Key)) 1
            case eOk1 of
              Left (ex :: SomeException) -> assertFailure ("Expected CA1-signed client cert to succeed, got: " <> show ex)
              Right pkt -> pktCode pkt @?= AccessAccept

            -- 2. Rogue self-signed client cert MUST be rejected
            eRogue <- tryRadSecRequest port (Just (rogueCert, rogueKey)) 2
            assertBool ("Expected untrusted self-signed client cert to be rejected, got: " <> show (fmap pktCode eRogue)) (either (\(_ :: SomeException) -> True) (const False) eRogue)

            -- 3. Missing client cert MUST be rejected
            eNoCert <- tryRadSecRequest port Nothing 3
            assertBool ("Expected missing client cert to be rejected, got: " <> show (fmap pktCode eNoCert)) (either (\(_ :: SomeException) -> True) (const False) eNoCert)

            -- 4. Client cert signed by CA #2 (not trusted yet) MUST be rejected
            eCa2Before <- tryRadSecRequest port (Just (cli2Cert, cli2Key)) 4
            assertBool ("Expected CA2-signed client cert to be rejected before CA rotation, got: " <> show (fmap pktCode eCa2Before)) (either (\(_ :: SomeException) -> True) (const False) eCa2Before)

            -- 5. Rotate active-ca.crt in place from CA #1 -> CA #2 via reloadTlsCertificates
            BS.readFile ca2Cert >>= BS.writeFile activeCa
            eReload <- reloadTlsCertificates s
            eReload @?= Right 1

            -- 6. Client cert #2 MUST now succeed, and client cert #1 MUST now be rejected
            eCa2After <- tryRadSecRequest port (Just (cli2Cert, cli2Key)) 5
            case eCa2After of
              Left (ex :: SomeException) -> assertFailure ("Expected CA2-signed client cert to succeed after CA rotation, got: " <> show ex)
              Right pkt -> pktCode pkt @?= AccessAccept

            eCa1After <- tryRadSecRequest port (Just (cli1Cert, cli1Key)) 6
            assertBool ("Expected old CA1-signed client cert to be rejected after CA rotation, got: " <> show (fmap pktCode eCa1After)) (either (\(_ :: SomeException) -> True) (const False) eCa1After)
    , testCase "Issue #104: structured trace-correlated INFO access logs for normal packets and log_requests toggle" $ do
        -- 1. YAML config parsing defaults log_requests to True and honours explicit false
        case parseConfigYaml "telemetry:\n  service_name: log-test\n" of
          Left err -> assertFailure ("Expected YAML parse success: " <> T.unpack err)
          Right c -> telLogRequests (cfgTelemetry c) @?= True
        case parseConfigYaml "telemetry:\n  service_name: log-test\n  log_requests: false\n" of
          Left err -> assertFailure ("Expected YAML parse success: " <> T.unpack err)
          Right c -> telLogRequests (cfgTelemetry c) @?= False

        -- 2. Enabled (default): Access-Request and Status-Server emit trace-correlated LogInfo without leaking credentials
        let sec = SharedSecret "log-secret"
            mkCfg logReqs =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "udp-log" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "nas-log") "Log NAS" "127.0.0.1" sec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig
                , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0, telLogRequests = logReqs}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
            acceptAll _ = pure (DecisionAccept [])
        srvOn <- either (assertFailure . T.unpack) pure =<< runServerWithPolicy (mkCfg True) acceptAll
        bracket (pure srvOn) stopServer $ \s -> do
          let port = serverBoundPorts s Map.! "udp-log"
              reqAuth1 = Authenticator (BS.replicate 16 0x41)
              statusAuth = Authenticator (BS.replicate 16 0x42)
              statusPkt = finaliseRequest dict sec True (Packet StatusServer 43 statusAuth [])
          pkt1 <-
            either (assertFailure . T.unpack) pure $
              buildClientRequest
                dict
                sec
                AccessRequest
                42
                reqAuth1
                True
                [("User-Name", "alice@log.test"), ("User-Password", "super-secret-pw")]
          resp1 <- sendUdpOnce port (encodePacket pkt1)
          pktCode resp1 @?= AccessAccept
          respStatus <- sendUdpOnce port (encodePacket statusPkt)
          pktCode respStatus @?= AccessAccept
          flushTelemetry (serverTelemetry s)
          im <- maybe (assertFailure "Expected in-memory telemetry") pure (getInMemoryTelemetry (serverTelemetry s))
          logs <- readTVarIO (imLogs im)
          let infoLogs = filter (\r -> lrLevel r == LogInfo) logs
          assertBool ("Expected at least 2 INFO access logs, got " <> show (length infoLogs)) (length infoLogs >= 2)
          let mAuthLog =
                case filter (\r -> lookup "radius.request.code" (lrAttributes r) == Just "AccessRequest") infoLogs of
                  (r : _) -> Just r
                  [] -> Nothing
          case mAuthLog of
            Nothing -> assertFailure ("Missing AccessRequest INFO log in: " <> show infoLogs)
            Just r -> do
              assertBool "AccessRequest INFO log has traceId" (isJust (lrTraceId r))
              assertBool "AccessRequest INFO log has spanId" (isJust (lrSpanId r))
              lookup "radius.response.code" (lrAttributes r) @?= Just "AccessAccept"
              lookup "radius.client" (lrAttributes r) @?= Just "nas-log"
              lookup "radius.user" (lrAttributes r) @?= Just "alice@log.test"
              lookup "radius.packet.id" (lrAttributes r) @?= Just "42"
              assertBool "Body mentions AccessRequest -> AccessAccept" ("AccessRequest -> AccessAccept" `T.isInfixOf` lrBody r)
              assertBool "Must never log password in body" (not ("super-secret-pw" `T.isInfixOf` lrBody r))
              assertBool "Must never log password in attributes" (all (\(_, v) -> not ("super-secret-pw" `T.isInfixOf` v)) (lrAttributes r))
          assertBool
            "StatusServer INFO log emitted"
            (any (\r -> lookup "radius.request.code" (lrAttributes r) == Just "StatusServer" && lookup "radius.response.code" (lrAttributes r) == Just "AccessAccept") infoLogs)

        -- 3. Disabled (log_requests = False): normal packets do not emit LogInfo
        srvOff <- either (assertFailure . T.unpack) pure =<< runServerWithPolicy (mkCfg False) acceptAll
        bracket (pure srvOff) stopServer $ \s -> do
          let port = serverBoundPorts s Map.! "udp-log"
              reqAuth2 = Authenticator (BS.replicate 16 0x43)
              pkt2 = finaliseRequest dict sec True (Packet AccessRequest 44 reqAuth2 [])
          resp2 <- sendUdpOnce port (encodePacket pkt2)
          pktCode resp2 @?= AccessAccept
          flushTelemetry (serverTelemetry s)
          im <- maybe (assertFailure "Expected in-memory telemetry") pure (getInMemoryTelemetry (serverTelemetry s))
          logs <- readTVarIO (imLogs im)
          filter (\r -> lrLevel r == LogInfo) logs @?= []
    , testCase "Issue #22: draft-ietf-radext-deprecating-radius strict hardening profile" $ do
        -- 1. strict_profile: true YAML preset enables all strict flags & rejects UDP listeners
        let strictUdpYaml =
              BS.intercalate
                "\n"
                [ "security:"
                , "  strict_profile: true"
                , "listeners:"
                , "  - name: udp-auth"
                , "    port: 1812"
                , "    transport: udp"
                ]
        case parseConfigYaml strictUdpYaml of
          Left err -> assertBool ("Expected disable_udp error, got: " <> T.unpack err) ("disable_udp" `T.isInfixOf` err)
          Right _ -> assertFailure "Expected strict_profile: true to reject UDP listener"

        let strictRadSecYaml =
              BS.intercalate
                "\n"
                [ "security:"
                , "  strict_profile: true"
                , "  allowed_realms:"
                , "    - example.org"
                , "    - .corp.example"
                , "listeners:"
                , "  - name: radsec-in"
                , "    port: 2083"
                , "    transport: radsec"
                ]
        case parseConfigYaml strictRadSecYaml of
          Left err -> assertFailure ("Expected strict RadSec YAML to parse cleanly: " <> T.unpack err)
          Right c -> do
            secRequireMessageAuthenticator (cfgSecurity c) @?= True
            secRequireMessageAuthenticatorAll (cfgSecurity c) @?= True
            secDisableUdp (cfgSecurity c) @?= True
            secMinUdpSecretBytes (cfgSecurity c) @?= 16
            secAllowedRealms (cfgSecurity c) @?= ["example.org", ".corp.example"]

        -- 2. Weak UDP secret (<16 octets): auditConfigWarnings warns, min_udp_secret_bytes rejects
        let weakCfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "udp-in" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "weak-nas") "Weak" "127.0.0.1" (SharedSecret "short") Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig
                , cfgTelemetry = defaultTelemetryConfig
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
        assertBool "auditConfigWarnings flags <16-byte UDP secret" (any ("weak UDP shared secret" `T.isInfixOf`) (auditConfigWarnings weakCfg))
        case validateConfig (weakCfg {cfgSecurity = defaultSecurityConfig {secMinUdpSecretBytes = 16}}) of
          Left err -> assertBool ("Expected min_udp_secret_bytes error, got: " <> T.unpack err) ("min_udp_secret_bytes" `T.isInfixOf` err)
          Right () -> assertFailure "Expected short UDP secret to fail validateConfig when min_udp_secret_bytes=16"

        -- 3. Pure RFC realm syntax & allowlist validation
        assertBool "valid domain" (isValidRealmSyntax "sub.example.com")
        assertBool "reject empty" (not (isValidRealmSyntax ""))
        assertBool "reject leading dot" (not (isValidRealmSyntax ".example.com"))
        assertBool "reject leading hyphen label" (not (isValidRealmSyntax "-bad.example.com"))
        assertBool "reject whitespace" (not (isValidRealmSyntax "bad realm.com"))
        assertBool "exact allow" (isRealmAllowed ["example.org"] "EXAMPLE.ORG")
        assertBool "suffix allow bare" (isRealmAllowed [".corp.example"] "corp.example")
        assertBool "suffix allow subdomain" (isRealmAllowed [".corp.example"] "wifi.corp.example")
        assertBool "suffix deny lookalike" (not (isRealmAllowed [".corp.example"] "evilcorp.example"))

        -- 4. Live strict Message-Authenticator on Accounting-Request + allowed_realms enforcement
        let strongSec = SharedSecret "0123456789abcdef0123456789abcdef"
            liveCfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners =
                    [ ListenerConfig "udp-auth" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                    , ListenerConfig "udp-acct" "127.0.0.1" 0 TransportUDP RoleAcct Nothing Nothing Nothing
                    ]
                , cfgClients = [ClientDef (ClientId "strict-nas") "Strict NAS" "127.0.0.1" strongSec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity =
                    defaultSecurityConfig
                      { secRequireMessageAuthenticator = True
                      , secRequireMessageAuthenticatorAll = True
                      , secMinUdpSecretBytes = 16
                      , secAllowedRealms = [".allowed.example"]
                      }
                , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
            acceptAll _ = pure (DecisionAccept [])
        srv <- either (assertFailure . T.unpack) pure =<< runServerWithPolicy liveCfg acceptAll
        bracket (pure srv) stopServer $ \s -> do
          let authPort = serverBoundPorts s Map.! "udp-auth"
              acctPort = serverBoundPorts s Map.! "udp-acct"
          -- Accounting-Request WITHOUT Message-Authenticator -> silently dropped
          acctNoMa <-
            either (assertFailure . T.unpack) pure $
              buildClientRequest dict strongSec AccountingRequest 10 (Authenticator (BS.replicate 16 0)) False [("User-Name", "bob@sub.allowed.example"), ("Acct-Status-Type", "1")]
          let acctUnsignedMa = acctNoMa {pktAvps = filter (\a -> avpType a /= 80) (pktAvps acctNoMa)}
              acctNoMaFinal = signRequest strongSec acctUnsignedMa
          mNoReply <- sendUdpOnceMaybe authPort acctPort (encodePacket acctNoMaFinal)
          mNoReply @?= Nothing

          -- Accounting-Request WITH valid Message-Authenticator -> Accounting-Response with valid Message-Authenticator
          acctWithMa <-
            either (assertFailure . T.unpack) pure $
              buildClientRequest dict strongSec AccountingRequest 11 (Authenticator (BS.replicate 16 0)) True [("User-Name", "bob@sub.allowed.example"), ("Acct-Status-Type", "1")]
          acctResp <- sendUdpOnce acctPort (encodePacket acctWithMa)
          pktCode acctResp @?= AccountingResponse
          assertBool "Accounting-Response must carry valid Message-Authenticator in strict mode" (hasMessageAuthenticator dict acctResp && verifyMessageAuthenticator dict strongSec (pktAuthenticator acctWithMa) acctResp)

          -- Access-Request for disallowed realm -> dropped & counted
          badRealmPkt <-
            either (assertFailure . T.unpack) pure $
              buildClientRequest dict strongSec AccessRequest 12 (Authenticator (BS.replicate 16 0x55)) True [("User-Name", "mallory@evil.invalid")]
          mBadRealmReply <- sendUdpOnceMaybe authPort authPort (encodePacket badRealmPkt)
          mBadRealmReply @?= Nothing

          -- Access-Request for allowed realm -> Access-Accept
          goodRealmPkt <-
            either (assertFailure . T.unpack) pure $
              buildClientRequest dict strongSec AccessRequest 13 (Authenticator (BS.replicate 16 0x56)) True [("User-Name", "alice@sub.allowed.example")]
          goodResp <- sendUdpOnce authPort (encodePacket goodRealmPkt)
          pktCode goodResp @?= AccessAccept

          flushTelemetry (serverTelemetry s)
          im <- maybe (assertFailure "Expected in-memory telemetry") pure (getInMemoryTelemetry (serverTelemetry s))
          metrics <- readTVarIO (imMetrics im)
          assertBool "realm_rejected metric emitted" (any (\m -> mpName m == "airdash.packets.realm_rejected") metrics)
    , testCase "Issue #26: RFC 4669/4671/4673 inbound OTel metrics (client attribution, unified drops, acct no_records, CoA NAK causes)" $ do
        let sec = SharedSecret "0123456789abcdef0123456789abcdef"
            cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners =
                    [ ListenerConfig "auth-udp" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                    , ListenerConfig "acct-udp" "127.0.0.1" 0 TransportUDP RoleAcct Nothing Nothing Nothing
                    , ListenerConfig "coa-udp" "127.0.0.1" 0 TransportUDP RoleCoA Nothing Nothing Nothing
                    ]
                , cfgClients = [ClientDef (ClientId "metrics-nas") "Metrics NAS" "127.0.0.1" sec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig {secCoaReplayWindowSec = 60}
                , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0, telBatchSize = 512}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
            pol pkt =
              case pktCode pkt of
                AccessRequest -> pure (DecisionAccept [RawAvp 18 "ok"])
                AccountingRequest -> pure (DecisionDrop "acct-drop-test")
                CoARequest ->
                  let nakAvps =
                        either (const []) pktAvps $
                          setAttrByName dict "Error-Cause" (ValWord32 503) (Packet CoANak (pktId pkt) (pktAuthenticator pkt) [])
                   in pure (DecisionReject nakAvps)
                _ -> pure (DecisionDrop "other")
        srv <- either (assertFailure . T.unpack) pure =<< runServerWithPolicy cfg pol
        bracket (pure srv) stopServer $ \s -> do
          let authPort = serverBoundPorts s Map.! "auth-udp"
              acctPort = serverBoundPorts s Map.! "acct-udp"
              coaPort = serverBoundPorts s Map.! "coa-udp"
              sendSameSock port wires =
                bracket (Sock.socket Sock.AF_INET Sock.Datagram Sock.defaultProtocol) Sock.close $ \sock -> do
                  Sock.connect sock (Sock.SockAddrInet (fromIntegral port) (Sock.tupleToHostAddress (127, 0, 0, 1)))
                  mapM
                    ( \w -> do
                        SB.sendAll sock w
                        timeout 250_000 (SB.recv sock 4096)
                    )
                    wires

          -- 1. Access-Request + exact duplicate retransmit from same source port -> received, sent, dedup.cache_hit
          accReq <-
            either (assertFailure . T.unpack) pure $
              buildClientRequest dict sec AccessRequest 1 (Authenticator (BS.replicate 16 0x31)) True [("User-Name", "alice")]
          replies <- sendSameSock authPort [encodePacket accReq, encodePacket accReq]
          length (filter isJust replies) @?= 2

          -- 2. Status-Server on auth listener -> packets.sent with AccessAccept
          let ssReq = buildStatusServerProbe dict sec 2 (Authenticator (BS.replicate 16 0x32))
          ssResp <- sendUdpOnce authPort (encodePacket ssReq)
          pktCode ssResp @?= AccessAccept

          -- 3. Malformed datagram -> packets.dropped(reason=malformed)
          _ <- sendUdpOnceMaybe authPort authPort "short"

          -- 4. Disallowed packet code on auth listener (AccountingRequest on RoleAuth) -> packets.dropped(reason=invalid_code)
          acctOnAuth <-
            either (assertFailure . T.unpack) pure $
              buildClientRequest dict sec AccountingRequest 3 (Authenticator (BS.replicate 16 0)) False [("Acct-Status-Type", "1")]
          _ <- sendUdpOnceMaybe authPort authPort (encodePacket acctOnAuth)

          -- 5. Accounting-Request on acct listener dropped by policy -> decisions.drop, packets.dropped(policy_drop), acct.no_records
          acctDrop <-
            either (assertFailure . T.unpack) pure $
              buildClientRequest dict sec AccountingRequest 4 (Authenticator (BS.replicate 16 0)) False [("Acct-Status-Type", "1")]
          mAcctReply <- sendUdpOnceMaybe acctPort acctPort (encodePacket acctDrop)
          mAcctReply @?= Nothing

          -- 6. CoA-Request with stale Event-Timestamp -> CoA-NAK with Error-Cause 404 (replay NAK)
          staleCoa <-
            either (assertFailure . T.unpack) pure $
              buildClientRequest dict sec CoARequest 5 (Authenticator (BS.replicate 16 0)) False [("Event-Timestamp", "1000")]
          staleResp <- sendUdpOnce coaPort (encodePacket staleCoa)
          pktCode staleResp @?= CoANak

          -- 7. Fresh CoA-Request rejected by policy with Error-Cause 503 -> airdash.coa.nak(error_cause=503)
          nowUtc <- getCurrentTime
          let nowSecTxt = T.pack (show (floor (utcTimeToPOSIXSeconds nowUtc) :: Integer))
          freshCoa <-
            either (assertFailure . T.unpack) pure $
              buildClientRequest dict sec CoARequest 6 (Authenticator (BS.replicate 16 0)) False [("Event-Timestamp", nowSecTxt)]
          freshResp <- sendUdpOnce coaPort (encodePacket freshCoa)
          pktCode freshResp @?= CoANak

          flushTelemetry (serverTelemetry s)
          im <- maybe (assertFailure "Expected in-memory telemetry") pure (getInMemoryTelemetry (serverTelemetry s))
          metrics <- readTVarIO (imMetrics im)
          let hasMetric name reqAttrs =
                any (\m -> mpName m == name && all (`elem` mpAttributes m) reqAttrs) metrics
          assertBool "packets.received has client & code" $
            hasMetric "airdash.packets.received" [("client", "metrics-nas"), ("code", "AccessRequest")]
          assertBool "packets.sent has client & code for AccessAccept" $
            hasMetric "airdash.packets.sent" [("client", "metrics-nas"), ("code", "AccessAccept")]
          assertBool "packets.sent has client & code for CoANak" $
            hasMetric "airdash.packets.sent" [("client", "metrics-nas"), ("code", "CoANak")]
          assertBool "dedup.cache_hit has client & code" $
            hasMetric "airdash.dedup.cache_hit" [("client", "metrics-nas"), ("code", "AccessRequest")]
          assertBool "decisions.drop has client & code" $
            hasMetric "airdash.decisions.drop" [("client", "metrics-nas"), ("code", "AccountingRequest")]
          assertBool "packets.dropped records policy_drop" $
            hasMetric "airdash.packets.dropped" [("client", "metrics-nas"), ("code", "AccountingRequest"), ("reason", "policy_drop")]
          assertBool "packets.dropped records malformed" $
            hasMetric "airdash.packets.dropped" [("client", "metrics-nas"), ("code", "unknown"), ("reason", "malformed")]
          assertBool "packets.dropped records invalid_code" $
            hasMetric "airdash.packets.dropped" [("client", "metrics-nas"), ("code", "AccountingRequest"), ("reason", "invalid_code")]
          assertBool "acct.no_records emitted for dropped AccountingRequest" $
            hasMetric "airdash.acct.no_records" [("client", "metrics-nas")]
          assertBool "coa.nak emitted with error_cause=404 for replay NAK" $
            hasMetric "airdash.coa.nak" [("client", "metrics-nas"), ("code", "CoANak"), ("error_cause", "404")]
          assertBool "coa.nak emitted with error_cause=503 for policy NAK" $
            hasMetric "airdash.coa.nak" [("client", "metrics-nas"), ("code", "CoANak"), ("error_cause", "503")]
    , testCase "Issue #27: RFC 4668/4670/4672 outbound upstream OTel metrics (requests, responses, pending balance, error reasons, dropped replies)" $ do
        let cliSec = SharedSecret "0123456789abcdef0123456789abcdef"
            upOkSec = SharedSecret "up-ok-secret-0123456789abcdef"
            upWrongSec = SharedSecret "wrong-upstream-secret-0123456"
        okHits <- newTVarIO (0 :: Int)
        badHits <- newTVarIO (0 :: Int)
        -- Custom late+malformed mock UDP upstream: delays 250ms (past 100ms timeout) so reply arrives unmatched, plus sends malformed garbage
        let startLateAndMalformedUpstream = do
              let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              sock <- Sock.openSocket ai
              Sock.bind sock (addrAddress ai)
              p <- fromIntegral <$> Sock.socketPort sock
              w <- async $ let loop = do
                                 (raw, peer) <- SB.recvFrom sock 4096
                                 _ <- async $ do
                                   threadDelay 220_000
                                   case decodePacket raw of
                                     Right req -> do
                                       -- Late reply (PacketId already released after timeout) -> unmatched_id
                                       SB.sendAllTo sock (encodePacket (mockReplyFor dict upOkSec False "late" req)) peer `catch` (\(_ :: SomeException) -> pure ())
                                       -- Malformed datagram -> malformed
                                       SB.sendAllTo sock "bad" peer `catch` (\(_ :: SomeException) -> pure ())
                                     Left _ -> pure ()
                                 loop
                            in loop
              pure (p, sock, w)
        bracket (startMockUdpUpstream dict upOkSec okHits False 0 "ok") (\(_, s, a) -> cancel a >> Sock.close s) $ \(okPort, _, _) ->
          bracket (startMockUdpUpstream dict upWrongSec badHits False 0 "badauth") (\(_, s, a) -> cancel a >> Sock.close s) $ \(badPort, _, _) ->
            bracket startLateAndMalformedUpstream (\(_, s, a) -> cancel a >> Sock.close s) $ \(latePort, _, _) -> do
              let mkUp tid port timeoutMs =
                    UpstreamDef
                      { udId = TargetId tid
                      , udHost = "127.0.0.1"
                      , udPort = port
                      , udTransport = TransportUDP
                      , udSecret = Just upOkSec
                      , udTimeoutMs = timeoutMs
                      , udRetries = 0
                      , udRetransmit = Nothing
                      , udMinPoolSize = 1
                      , udMaxPoolSize = 2
                      , udTls = Nothing
                      , udStatusServerProbe = defaultHealthCheckConfig
                      , udMaxPacketLength = Nothing
                      , udReverseCoa = False
                      , udAttrFilter = Nothing
                      }
                  cfg =
                    AirdashConfig
                      { cfgDictionaries = []
                      , cfgListeners = [ListenerConfig "auth-udp" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                      , cfgClients = [ClientDef (ClientId "up-metrics-nas") "Upstream Metrics NAS" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                      , cfgUpstreams = [mkUp "up-ok" okPort 1000, mkUp "up-badauth" badPort 150, mkUp "up-late" latePort 100]
                      , cfgBackends = []
                      , cfgRoutes = []
                      , cfgDedup = defaultDedupConfig
                      , cfgStatePin = defaultStatePinConfig
                      , cfgSecurity = defaultSecurityConfig
                      , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0, telBatchSize = 512}
                      , cfgAdmin = Nothing
                      , cfgSessions = defaultSessionConfig
                      , cfgDetailWal = defaultDetailWalConfig
                      , cfgAttrFilters = Map.empty
                      , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                      }
                  routeByUser pkt = do
                    let target =
                          case getAttrByName dict "User-Name" pkt of
                            Right (Just (ValText "badauth")) -> TargetId "up-badauth"
                            Right (Just (ValText "late")) -> TargetId "up-late"
                            _ -> TargetId "up-ok"
                    pure $
                      DecisionMux
                        MuxPlan
                          { mpTargets = [target]
                          , mpResponsePolicy = PrimaryOnly target
                          , mpPostDecision = CancelRemaining
                          , mpRequestPacket = pkt
                          , mpStripDecoration = False
                          , mpUseStatePinning = False
                          , mpAddProxyState = False
                          }
              srv <- either (assertFailure . T.unpack) pure =<< runServerWithPolicy cfg routeByUser
              bracket (pure srv) stopServer $ \s -> do
                let port = serverBoundPorts s Map.! "auth-udp"
                -- 1. Healthy upstream request -> requests, responses, pending balances to 0
                reqOk <- either (assertFailure . T.unpack) pure $ buildClientRequest dict cliSec AccessRequest 10 (Authenticator (BS.replicate 16 0x41)) True [("User-Name", "good")]
                respOk <- sendUdpOnce port (encodePacket reqOk)
                pktCode respOk @?= AccessAccept

                -- 2. Bad-authenticator upstream -> errors(reason=bad_authenticator)
                reqBad <- either (assertFailure . T.unpack) pure $ buildClientRequest dict cliSec AccessRequest 11 (Authenticator (BS.replicate 16 0x42)) True [("User-Name", "badauth")]
                _ <- sendUdpOnceMaybe port port (encodePacket reqBad)

                -- 3. Late upstream -> errors(reason=timeout), then late unmatched reply & malformed drop
                reqLate <- either (assertFailure . T.unpack) pure $ buildClientRequest dict cliSec AccessRequest 12 (Authenticator (BS.replicate 16 0x43)) True [("User-Name", "late")]
                _ <- sendUdpOnceMaybe port port (encodePacket reqLate)
                -- Wait for late reply & malformed packet to be received by UdpClientPool reader
                threadDelay 250_000

                flushTelemetry (serverTelemetry s)
                im <- maybe (assertFailure "Expected in-memory telemetry") pure (getInMemoryTelemetry (serverTelemetry s))
                metrics <- readTVarIO (imMetrics im)
                let hasMetric name reqAttrs =
                      any (\m -> mpName m == name && all (`elem` mpAttributes m) reqAttrs) metrics
                    pendingSum tidTxt =
                      sum [mpValue m | m <- metrics, mpName m == "airdash.upstream.pending", ("target", tidTxt) `elem` mpAttributes m]
                assertBool "upstream.requests emitted for up-ok" $
                  hasMetric "airdash.upstream.requests" [("target", "up-ok"), ("code", "AccessRequest")]
                assertBool "upstream.responses emitted for up-ok" $
                  hasMetric "airdash.upstream.responses" [("target", "up-ok"), ("code", "AccessAccept")]
                pendingSum "up-ok" @?= 0.0
                pendingSum "up-badauth" @?= 0.0
                pendingSum "up-late" @?= 0.0
                assertBool "upstream.errors classifies bad_authenticator" $
                  hasMetric "airdash.upstream.errors" [("target", "up-badauth"), ("reason", "bad_authenticator")]
                assertBool "upstream.errors classifies timeout" $
                  hasMetric "airdash.upstream.errors" [("target", "up-late"), ("reason", "timeout")]
                assertBool "upstream.packets_dropped records unmatched_id" $
                  hasMetric "airdash.upstream.packets_dropped" [("target", "up-late"), ("reason", "unmatched_id")]
                assertBool "upstream.packets_dropped records malformed" $
                  hasMetric "airdash.upstream.packets_dropped" [("target", "up-late"), ("reason", "malformed")]
    , testCase "Issue #28: server capacity, active/rejected connections, cache occupancy, uptime, and config generation gauges" $ do
        -- 1. Pure ChallengePinCache count check
        sp <- newChallengePinCache 8 60
        challengePinEntryCount sp >>= (@?= 0)
        insertChallengePinCache sp "st-1" (TargetId "up-a")
        insertChallengePinCache sp "st-2" (TargetId "up-b")
        challengePinEntryCount sp >>= (@?= 2)

        -- 2. Live server gauges across TCP connections, max_connections rejection, inflight requests, and hot-reload
        let sec = SharedSecret "0123456789abcdef0123456789abcdef"
            cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "tcp-auth" "127.0.0.1" 0 TransportTCP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "gauge-nas") "Gauge NAS" "127.0.0.1" sec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig {secMaxTcpConnections = 1}
                , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0, telBatchSize = 512}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
            acceptAll _ = pure (DecisionAccept [])
        srv <- either (assertFailure . T.unpack) pure =<< runServerWithPolicy cfg acceptAll
        bracket (pure srv) stopServer $ \s -> do
          let tcpPort = serverBoundPorts s Map.! "tcp-auth"
          -- Open first TCP connection, send a request, and hold it open while opening a 2nd connection (rejected by max_connections=1)
          let hints = Sock.defaultHints {addrSocketType = Stream}
          ai <- resolveAddrOne hints "127.0.0.1" (show tcpPort)
          bracket (Sock.openSocket ai) Sock.close $ \sock1 -> do
            Sock.connect sock1 (addrAddress ai)
            bs1 <- socketToByteStream sock1 "127.0.0.1"
            req <- either (assertFailure . T.unpack) pure $ buildClientRequest dict sec AccessRequest 1 (Authenticator (BS.replicate 16 0x71)) True [("User-Name", "alice")]
            sendFramedRadius bs1 (encodePacket req)
            eRaw <- recvFramedRadius bs1
            raw <- either (assertFailure . T.unpack) pure eRaw
            resp <- either (assertFailure . show) pure (decodePacket raw)
            pktCode resp @?= AccessAccept

            -- 2nd concurrent connection exceeds secMaxTcpConnections = 1 -> connections.rejected(max_connections)
            bracket (Sock.openSocket ai) Sock.close $ \sock2 -> do
              Sock.connect sock2 (addrAddress ai)
              threadDelay 80_000
          -- Wait briefly for sock1 close handler to emit connections.active (-1)
          threadDelay 80_000

          -- Hot-reload server -> config.generation advances to 2
          eGen <- reloadServer s cfg
          eGen @?= Right 2

          flushTelemetry (serverTelemetry s)
          im <- maybe (assertFailure "Expected in-memory telemetry") pure (getInMemoryTelemetry (serverTelemetry s))
          metrics <- readTVarIO (imMetrics im)
          let hasMetric name reqAttrs =
                any (\m -> mpName m == name && all (`elem` mpAttributes m) reqAttrs) metrics
              sumMetric name reqAttrs =
                sum [mpValue m | m <- metrics, mpName m == name, all (`elem` mpAttributes m) reqAttrs]
              genValues = [mpValue m | m <- metrics, mpName m == "airdash.config.generation"]

          assertBool "config.generation records 1.0 on startup and 2.0 after reload" (1.0 `elem` genValues && 2.0 `elem` genValues)
          assertBool "cache.entries emitted for dedup" (hasMetric "airdash.cache.entries" [("cache", "dedup")])
          assertBool "cache.entries emitted for challenge_pin" (hasMetric "airdash.cache.entries" [("cache", "challenge_pin")])
          assertBool "server.uptime_seconds gauge emitted" (any (\m -> mpName m == "airdash.server.uptime_seconds" && mpValue m >= 0.0) metrics)
          assertBool "server.inflight_requests recorded" (any (\m -> mpName m == "airdash.server.inflight_requests") metrics)
          sumMetric "airdash.server.inflight_requests" [] @?= 0.0
          assertBool "connections.active recorded for tcp" (hasMetric "airdash.connections.active" [("transport", "tcp")])
          sumMetric "airdash.connections.active" [("transport", "tcp")] @?= 0.0
          assertBool "connections.rejected recorded for max_connections" $
            hasMetric "airdash.connections.rejected" [("transport", "tcp"), ("reason", "max_connections")]
    , testCase "Issue #29: OTel metric label cardinality guard enforces allowlisted bounded label keys" $ do
        let allowedLabelKeys :: [Text]
            allowedLabelKeys =
              [ "client"
              , "target"
              , "code"
              , "role"
              , "transport"
              , "reason"
              , "error_cause"
              , "backend"
              , "op"
              , "cache"
              , "route"
              ]
            sec = SharedSecret "0123456789abcdef0123456789abcdef"
            upSec = SharedSecret "upstream-secret-0123456789abcdef"
        upHits <- newTVarIO (0 :: Int)
        bracket (startMockUdpUpstream dict upSec upHits False 0 "ok") (\(_, s, a) -> cancel a >> Sock.close s) $ \(upPort, _, _) -> do
          let upDef =
                UpstreamDef
                  { udId = TargetId "up-guard"
                  , udHost = "127.0.0.1"
                  , udPort = upPort
                  , udTransport = TransportUDP
                  , udSecret = Just upSec
                  , udTimeoutMs = 1000
                  , udRetries = 0
                  , udMinPoolSize = 1
                  , udMaxPoolSize = 2
                  , udTls = Nothing
                  , udStatusServerProbe = defaultHealthCheckConfig
                  , udRetransmit = Nothing
                  , udMaxPacketLength = Nothing
                  , udReverseCoa = False
                  , udAttrFilter = Nothing
                  }
              cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners =
                      [ ListenerConfig "auth-udp" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                      , ListenerConfig "acct-udp" "127.0.0.1" 0 TransportUDP RoleAcct Nothing Nothing Nothing
                      , ListenerConfig "coa-udp" "127.0.0.1" 0 TransportUDP RoleCoA Nothing Nothing Nothing
                      , ListenerConfig "auth-tcp" "127.0.0.1" 0 TransportTCP RoleAuth Nothing Nothing Nothing
                      ]
                  , cfgClients = [ClientDef (ClientId "guard-nas") "Guard NAS" "127.0.0.1" sec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = [upDef]
                  , cfgBackends = []
                  , cfgRoutes =
                      [ RouteConfig
                          "proxy-auth"
                          (RouteMatchConfig (Just ["access-request"]) Nothing Nothing Nothing [] Map.empty)
                          []
                          (ActionForward (ForwardActionConfig [TargetId "up-guard"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False True False)) Nothing
                      , RouteConfig
                          "drop-acct"
                          (RouteMatchConfig (Just ["accounting-request"]) Nothing Nothing Nothing [] Map.empty)
                          []
                          (ActionDrop "guard-drop") Nothing
                      , RouteConfig
                          "nak-coa"
                          (RouteMatchConfig (Just ["coa-request"]) Nothing Nothing Nothing [] Map.empty)
                          []
                          (ActionReject [AttrMutation "set" "Error-Cause" (Just "503")]) Nothing
                      ]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 1.0, telBatchSize = 512}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          srv <- either (assertFailure . T.unpack) pure =<< runServerFromConfig cfg
          bracket (pure srv) stopServer $ \s -> do
            let authPort = serverBoundPorts s Map.! "auth-udp"
                acctPort = serverBoundPorts s Map.! "acct-udp"
                coaPort = serverBoundPorts s Map.! "coa-udp"
                tcpPort = serverBoundPorts s Map.! "auth-tcp"
            req1 <- either (assertFailure . T.unpack) pure $ buildClientRequest dict sec AccessRequest 1 (Authenticator (BS.replicate 16 0x81)) True [("User-Name", "sensitive-user@example.org"), ("Calling-Station-Id", "AA-BB-CC-DD-EE-FF")]
            _ <- sendUdpOnce authPort (encodePacket req1)
            reqTcp <- either (assertFailure . T.unpack) pure $ buildClientRequest dict sec AccessRequest 2 (Authenticator (BS.replicate 16 0x82)) True [("User-Name", "tcp-user@example.org")]
            _ <- sendTcpOnce tcpPort (encodePacket reqTcp)
            reqAcct <- either (assertFailure . T.unpack) pure $ buildClientRequest dict sec AccountingRequest 3 (Authenticator (BS.replicate 16 0)) False [("Acct-Status-Type", "1")]
            _ <- sendUdpOnceMaybe acctPort acctPort (encodePacket reqAcct)
            nowCoaUtc <- getCurrentTime
            let nowCoaTxt = T.pack (show (floor (utcTimeToPOSIXSeconds nowCoaUtc) :: Integer))
            reqCoa <- either (assertFailure . T.unpack) pure $ buildClientRequest dict sec CoARequest 4 (Authenticator (BS.replicate 16 0)) False [("Event-Timestamp", nowCoaTxt)]
            _ <- sendUdpOnce coaPort (encodePacket reqCoa)
            _ <- sendUdpOnceMaybe authPort authPort "bad"
            _ <- reloadServer s cfg

            flushTelemetry (serverTelemetry s)
            im <- maybe (assertFailure "Expected in-memory telemetry") pure (getInMemoryTelemetry (serverTelemetry s))
            metrics <- readTVarIO (imMetrics im)
            assertBool "Expected non-empty metrics batch for cardinality guard" (length metrics >= 10)
            let violations =
                  [ (mpName m, k, v)
                  | m <- metrics
                  , (k, v) <- mpAttributes m
                  , k `notElem` allowedLabelKeys
                  ]
            violations @?= []
            -- Also verify no high-cardinality user/peer values leaked into any label value
            let leaked =
                  [ (mpName m, k, v)
                  | m <- metrics
                  , (k, v) <- mpAttributes m
                  , "sensitive-user" `T.isInfixOf` v || "AA-BB-CC" `T.isInfixOf` v || "127.0.0.1" `T.isInfixOf` v
                  ]
            leaked @?= []
    , testCase "Issue #106: Prometheus /metrics HTTP scrape endpoint renders counters, up-down gauges, gauges, and histograms" $ do
        -- 1. Pure registry aggregation, label canonicalization, escaping, and exposition rendering
        reg <- newPrometheusRegistry
        observePrometheusMetric reg (MetricPoint "airdash.packets.received" MetricCounter 1.0 0 [("code", "AccessRequest"), ("client", "nas\"1")])
        observePrometheusMetric reg (MetricPoint "airdash.packets.received" MetricCounter 2.0 0 [("client", "nas\"1"), ("code", "AccessRequest")])
        observePrometheusMetric reg (MetricPoint "airdash.server.inflight_requests" MetricUpDownCounter 3.0 0 [])
        observePrometheusMetric reg (MetricPoint "airdash.server.inflight_requests" MetricUpDownCounter (-1.0) 0 [])
        observePrometheusMetric reg (MetricPoint "airdash.config.generation" MetricGauge 2.0 0 [])
        observePrometheusMetric reg (MetricPoint "airdash.request.duration_ms" MetricHistogram 4.2 0 [("client", "nas1")])
        observePrometheusMetric reg (MetricPoint "airdash.request.duration_ms" MetricHistogram 12.0 0 [("client", "nas1")])
        snap <- snapshotPrometheusRegistry reg
        let rendered = renderPrometheusMetrics snap
        assertBool "renders counter TYPE header" ("# TYPE airdash_packets_received counter" `T.isInfixOf` rendered)
        assertBool "aggregates counter with canonical sorted escaped labels" ("airdash_packets_received{client=\"nas\\\"1\",code=\"AccessRequest\"} 3.0" `T.isInfixOf` rendered)
        assertBool "renders up-down counter as gauge with net value 2.0" ("airdash_server_inflight_requests 2.0" `T.isInfixOf` rendered)
        assertBool "renders gauge value" ("airdash_config_generation 2.0" `T.isInfixOf` rendered)
        assertBool "renders histogram TYPE header" ("# TYPE airdash_request_duration_ms histogram" `T.isInfixOf` rendered)
        assertBool "renders cumulative bucket le=5.0 == 1" ("airdash_request_duration_ms_bucket{client=\"nas1\",le=\"5.0\"} 1" `T.isInfixOf` rendered)
        assertBool "renders cumulative bucket le=25.0 == 2" ("airdash_request_duration_ms_bucket{client=\"nas1\",le=\"25.0\"} 2" `T.isInfixOf` rendered)
        assertBool "renders +Inf bucket == 2" ("airdash_request_duration_ms_bucket{client=\"nas1\",le=\"+Inf\"} 2" `T.isInfixOf` rendered)
        assertBool "renders histogram count == 2" ("airdash_request_duration_ms_count{client=\"nas1\"} 2" `T.isInfixOf` rendered)

        -- 2. YAML parsing of telemetry.prometheus_listen
        let promYaml = "telemetry:\n  prometheus_listen: 127.0.0.1:9464\n"
        case parseConfigYaml promYaml of
          Left err -> assertFailure ("Expected prometheus_listen YAML to parse: " <> T.unpack err)
          Right c -> telPrometheusListen (cfgTelemetry c) @?= Just "127.0.0.1:9464"

        -- 3. Live AirdashServer with Prometheus /metrics scrape endpoint on ephemeral port
        let sec = SharedSecret "0123456789abcdef0123456789abcdef"
            cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "auth-udp" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "prom-nas") "Prom NAS" "127.0.0.1" sec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig
                , cfgTelemetry = defaultTelemetryConfig {telPrometheusListen = Just "127.0.0.1:0", telSampleRatio = 1.0}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
            acceptAll _ = pure (DecisionAccept [])
        srv <- either (assertFailure . T.unpack) pure =<< runServerWithPolicy cfg acceptAll
        bracket (pure srv) stopServer $ \s -> do
          promPort <- maybe (assertFailure "Expected Prometheus listener port") pure (telemetryPrometheusPort (serverTelemetry s))
          let authPort = serverBoundPorts s Map.! "auth-udp"
          req <- either (assertFailure . T.unpack) pure $ buildClientRequest dict sec AccessRequest 1 (Authenticator (BS.replicate 16 0x91)) True [("User-Name", "prom-user")]
          resp <- sendUdpOnce authPort (encodePacket req)
          pktCode resp @?= AccessAccept

          let httpGet port path = do
                let hints = Sock.defaultHints {addrSocketType = Stream}
                ai <- resolveAddrOne hints "127.0.0.1" (show port)
                bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                  Sock.connect sock (addrAddress ai)
                  SB.sendAll sock ("GET " <> path <> " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                  let recvAll acc = do
                        chunk <- SB.recv sock 4096
                        if BS.null chunk then pure acc else recvAll (acc <> chunk)
                  recvAll BS.empty

          rawMetricsResp <- httpGet promPort "/metrics"
          let respTxt = TE.decodeUtf8 rawMetricsResp
          assertBool "GET /metrics returns HTTP 200 OK" ("HTTP/1.1 200 OK" `T.isPrefixOf` respTxt)
          assertBool "GET /metrics has Prometheus text/plain content-type" ("text/plain; version=0.0.4" `T.isInfixOf` respTxt)
          assertBool "GET /metrics exposes airdash_packets_received" ("airdash_packets_received{client=\"prom-nas\",code=\"AccessRequest\"} 1.0" `T.isInfixOf` respTxt)
          assertBool "GET /metrics exposes airdash_packets_sent" ("airdash_packets_sent{client=\"prom-nas\",code=\"AccessAccept\"} 1.0" `T.isInfixOf` respTxt)
          assertBool "GET /metrics exposes airdash_config_generation" ("airdash_config_generation 1.0" `T.isInfixOf` respTxt)
          assertBool "GET /metrics exposes airdash_request_duration_ms histogram" ("airdash_request_duration_ms_count{client=\"prom-nas\"} 1" `T.isInfixOf` respTxt)

          rawNotFound <- httpGet promPort "/unknown"
          assertBool "GET /unknown returns HTTP 404" ("HTTP/1.1 404 Not Found" `BS.isPrefixOf` rawNotFound)
    , testCase "Issue #107: OTLP/gRPC binary protobuf encoders, 5-byte gRPC framing, YAML config, and live HTTP/2 gRPC collector export" $ do
        -- 1. Pure proto3 wire encoding & 5-byte gRPC message framing round-trip
        let sampleSpan =
              Span
                { spanTraceId = TraceId "0123456789abcdef0123456789abcdef"
                , spanSpanId = SpanId "0123456789abcdef"
                , spanParentSpanId = Nothing
                , spanName = "radius.grpc_test"
                , spanKind = SpanKindServer
                , spanStartNanos = 1_700_000_000_000_000_000
                , spanEndNanos = 1_700_000_000_005_000_000
                , spanAttributes = [("radius.client", "grpc-nas")]
                , spanStatus = SpanStatusOk
                }
            sampleMetrics =
              [ MetricPoint "airdash.packets.received" MetricCounter 1.0 1_700_000_000_000_000_000 [("client", "grpc-nas")]
              , MetricPoint "airdash.request.duration_ms" MetricHistogram 3.5 1_700_000_000_000_000_000 [("client", "grpc-nas")]
              , MetricPoint "airdash.config.generation" MetricGauge 1.0 1_700_000_000_000_000_000 []
              ]
            sampleLog =
              LogRecord
                { lrTimestampNanos = 1_700_000_000_000_000_000
                , lrLevel = LogInfo
                , lrBody = "grpc-access-log-body"
                , lrAttributes = [("radius.client", "grpc-nas")]
                , lrTraceId = Just (TraceId "0123456789abcdef0123456789abcdef")
                , lrSpanId = Just (SpanId "0123456789abcdef")
                }
            traceProto = encodeOtlpTracesProto "airdash-grpc" [sampleSpan]
            metricProto = encodeOtlpMetricsProto "airdash-grpc" sampleMetrics
            logProto = encodeOtlpLogsProto "airdash-grpc" [sampleLog]

        -- Field 1 (wire type 2 = 0x0a) outer ResourceSpans / ResourceMetrics / ResourceLogs tag check
        BS.index traceProto 0 @?= 0x0a
        BS.index metricProto 0 @?= 0x0a
        BS.index logProto 0 @?= 0x0a
        assertBool "trace proto contains service name & span name" ("airdash-grpc" `BS.isInfixOf` traceProto && "radius.grpc_test" `BS.isInfixOf` traceProto)
        assertBool "metric proto contains counter, histogram, and gauge names" ("airdash.packets.received" `BS.isInfixOf` metricProto && "airdash.request.duration_ms" `BS.isInfixOf` metricProto && "airdash.config.generation" `BS.isInfixOf` metricProto)
        assertBool "log proto contains log body & severity text" ("grpc-access-log-body" `BS.isInfixOf` logProto && "INFO" `BS.isInfixOf` logProto)

        -- 5-byte gRPC message framing round-trip
        unframeGrpcMessage (frameGrpcMessage traceProto) @?= Right traceProto
        unframeGrpcMessage (frameGrpcMessage metricProto) @?= Right metricProto
        unframeGrpcMessage (frameGrpcMessage logProto) @?= Right logProto

        -- Endpoint parsing & YAML telemetry.otlp_grpc_endpoint
        parseGrpcEndpoint "http://127.0.0.1:4317" @?= Right (False, "127.0.0.1", 4317)
        parseGrpcEndpoint "https://otel.example:4317" @?= Right (True, "otel.example", 4317)
        let grpcYaml = "telemetry:\n  otlp_grpc_endpoint: http://127.0.0.1:4317\n"
        case parseConfigYaml grpcYaml of
          Left err -> assertFailure ("Expected otlp_grpc_endpoint YAML to parse: " <> T.unpack err)
          Right c -> telOtlpGrpcEndpoint (cfgTelemetry c) @?= Just "http://127.0.0.1:4317"

        -- 2. Live mock RFC 9113 HTTP/2 (h2c) OTLP/gRPC collector receiving traces, metrics, and logs
        receivedGrpc <- newTVarIO ([] :: [(ByteString, ByteString)])
        let startMockH2GrpcCollector = do
              let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              sock <- Sock.openSocket ai
              Sock.setSocketOption sock Sock.ReuseAddr 1
              Sock.bind sock (addrAddress ai)
              Sock.listen sock 64
              p <- (fromIntegral <$> Sock.socketPort sock) :: IO Int
              let acceptLoop = do
                    (cSock, _) <- Sock.accept sock
                    _ <- async $ handleH2 cSock `catch` (\(_ :: SomeException) -> pure ()) >> (Sock.close cSock `catch` (\(_ :: SomeException) -> pure ()))
                    acceptLoop
                  handleH2 cSock = do
                    bs <- socketToByteStream cSock "mock-grpc"
                    ePref <- bsReadExact bs 24
                    case ePref of
                      Right pref | pref == "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" -> do
                        -- Send empty server SETTINGS frame
                        bsWriteAll bs (BS.pack [0, 0, 0, 4, 0, 0, 0, 0, 0])
                        readLoop bs BS.empty BS.empty
                      _ -> pure ()
                  readLoop bs hdrAcc dataAcc = do
                    eH <- bsReadExact bs 9
                    case eH of
                      Left _ -> pure ()
                      Right h -> do
                        let fLen =
                              fromIntegral (BS.index h 0) * 65536
                                + fromIntegral (BS.index h 1) * 256
                                + fromIntegral (BS.index h 2)
                            fType = BS.index h 3
                            fFlags = BS.index h 4
                        eP <- bsReadExact bs fLen
                        case eP of
                          Left _ -> pure ()
                          Right payload ->
                            case fType of
                              -- SETTINGS -> send SETTINGS ACK
                              4 -> do
                                when (fFlags == 0) $
                                  bsWriteAll bs (BS.pack [0, 0, 0, 4, 1, 0, 0, 0, 0])
                                readLoop bs hdrAcc dataAcc
                              -- HEADERS on stream 1
                              1 ->
                                readLoop bs (hdrAcc <> payload) dataAcc
                              -- DATA on stream 1
                              0 -> do
                                let fullData = dataAcc <> payload
                                if fFlags `mod` 2 == 1
                                  then do
                                    atomically (modifyTVar' receivedGrpc ((hdrAcc, fullData) :))
                                    -- Reply with HEADERS (END_HEADERS | END_STREAM = 0x05) carrying :status 200 (0x88) + grpc-status: 0
                                    let hdrPayload = BS.pack [0x88, 0x00, 11] <> "grpc-status" <> BS.pack [1] <> "0"
                                        pLen = BS.length hdrPayload
                                        hdrFrame = BS.pack [0, 0, fromIntegral pLen, 1, 5, 0, 0, 0, 1] <> hdrPayload
                                    bsWriteAll bs hdrFrame
                                    -- Wait for client FIN so unread SETTINGS ACK does not trigger TCP RST
                                    let drainUntilEof = do
                                          e <- bsReadExact bs 1
                                          case e of
                                            Left _ -> pure ()
                                            Right _ -> drainUntilEof
                                    drainUntilEof
                                  else readLoop bs hdrAcc fullData
                              _ -> readLoop bs hdrAcc dataAcc
              w <- async acceptLoop
              pure (p, sock, w)

        bracket startMockH2GrpcCollector (\(_, s, a) -> cancel a >> Sock.close s) $ \(grpcPort, _, _) -> do
          let sec = SharedSecret "0123456789abcdef0123456789abcdef"
              cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "auth-udp" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "grpc-nas") "gRPC NAS" "127.0.0.1" sec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  , cfgTelemetry =
                      defaultTelemetryConfig
                        { telServiceName = "airdash-grpc-test"
                        , telOtlpGrpcEndpoint = Just ("http://127.0.0.1:" <> T.pack (show grpcPort))
                        , telSampleRatio = 1.0
                        , telFlushIntervalMs = 50
                        }
                  }
              acceptAll _ = pure (DecisionAccept [])
          srv <- either (assertFailure . T.unpack) pure =<< runServerWithPolicy cfg acceptAll
          bracket (pure srv) stopServer $ \s -> do
            let authPort = serverBoundPorts s Map.! "auth-udp"
            req <- either (assertFailure . T.unpack) pure $ buildClientRequest dict sec AccessRequest 1 (Authenticator (BS.replicate 16 0xa1)) True [("User-Name", "grpc-user")]
            resp <- sendUdpOnce authPort (encodePacket req)
            pktCode resp @?= AccessAccept
            flushTelemetry (serverTelemetry s)
            waitUntil 1000 $ do
              recs <- readTVarIO receivedGrpc
              pure (length recs >= 3)
            recs <- readTVarIO receivedGrpc
            let hasSignal pathBytes expectedPayloadBytes =
                  any
                    ( \(hdrs, framedData) ->
                        pathBytes `BS.isInfixOf` hdrs
                          && case unframeGrpcMessage framedData of
                            Right proto -> expectedPayloadBytes `BS.isInfixOf` proto
                            Left _ -> False
                    )
                    recs
            assertBool "OTLP/gRPC TraceService/Export received valid protobuf span" $
              hasSignal (TE.encodeUtf8 otlpTracesGrpcPath) "radius.handle_packet"
            assertBool "OTLP/gRPC MetricsService/Export received valid protobuf metrics" $
              hasSignal (TE.encodeUtf8 otlpMetricsGrpcPath) "airdash.packets.received"
            assertBool "OTLP/gRPC LogsService/Export received valid protobuf access log" $
              hasSignal (TE.encodeUtf8 otlpLogsGrpcPath) "AccessRequest -> AccessAccept"
            stats <- getTelemetryStats (serverTelemetry s)
            tsExportErrors stats @?= 0
    , testCase "Issue #122: rejects upstream reply with stripped Message-Authenticator instead of re-signing for NAS" $ do
        let cliSec = SharedSecret "cli-sec-122"
            upSec = SharedSecret "up-sec-122"
        -- Start a mock upstream that returns Access-Accept with valid Response Auth but NO Message-Authenticator
        let startStrippingUpstream = do
              let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              sock <- Sock.openSocket ai
              Sock.bind sock (addrAddress ai)
              port <- fromIntegral <$> Sock.socketPort sock
              worker <- async $
                let loop = do
                      (raw, peer) <- SB.recvFrom sock 4096
                      case decodePacket raw of
                        Right req ->
                          -- Deliberately omit Message-Authenticator (use signResponse, NOT finaliseResponse True)
                          let stripped = signResponse upSec (pktAuthenticator req) (Packet AccessAccept (pktId req) zeroAuthenticator [RawAvp 18 "stripped"])
                           in SB.sendAllTo sock (encodePacket stripped) peer
                        Left _ -> pure ()
                      loop
                 in loop
              pure (port, sock, worker)
        bracket startStrippingUpstream (\(_, s, a) -> cancel a >> Sock.close s) $ \(upPort, _, _) -> do
          let cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "auth-122" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "nas-122") "NAS" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams =
                      [ UpstreamDef
                          (TargetId "strip-up")
                          "127.0.0.1"
                          upPort
                          TransportUDP
                          (Just upSec)
                          300
                          0
                          1
                          2
                          Nothing
                          defaultHealthCheckConfig
                          Nothing
                          Nothing
                          False Nothing
                      ]
                  , cfgBackends = []
                  , cfgRoutes =
                      [ RouteConfig
                          "fwd-122"
                          (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                          []
                          (ActionForward (ForwardActionConfig [TargetId "strip-up"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False False True)) Nothing
                      ]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig -- secRequireMessageAuthenticator = False!
                  , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telFlushIntervalMs = 50}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          bracket (startServer cfg Nothing >>= either (fail . T.unpack) pure) stopServer $ \srv -> do
            Just authPort <- pure (Map.lookup "auth-122" (serverBoundPorts srv))
            let req = finaliseRequest dict cliSec True (Packet AccessRequest 9 (Authenticator (BS.replicate 16 0x33)) [RawAvp 1 "alice"])
            mReply <- sendUdpOnceMaybe dict authPort (encodePacket req)
            -- Must NOT launder/re-sign the stripped upstream reply!
            mReply @?= Nothing
            flushTelemetry (serverTelemetry srv)
            Just snap <- pure (getInMemoryTelemetry (serverTelemetry srv))
            mets <- readTVarIO (imMetrics snap)
            let hasBlastRadiusErr =
                  any
                    ( \m ->
                        mpName m == "airdash.upstream.errors"
                          && ("reason", "blast_radius") `elem` mpAttributes m
                    )
                    mets
            assertBool "Expected airdash.upstream.errors with reason=blast_radius" hasBlastRadiusErr
    , testCase "Issue #124: REST auth backend blocks dot-segment traversal, redirects, secret header leaks, slow-body stalls, and invalid UTF-8 PAP" $ do
        redirectTargetHit <- newTVarIO False
        seenPaths <- newTVarIO ([] :: [ByteString])
        let startHardeningMockHttp = do
              let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              sock <- Sock.openSocket ai
              Sock.setSocketOption sock Sock.ReuseAddr 1
              Sock.bind sock (addrAddress ai)
              Sock.listen sock 64
              port <- fromIntegral <$> Sock.socketPort sock :: IO Int
              let acceptLoop = do
                    (cSock, _) <- Sock.accept sock
                    _ <- async $
                      bracket (pure cSock) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \_ ->
                        ( do
                            raw <- SB.recv cSock 4096
                            let reqLine = BS.takeWhile (/= 13) raw
                                path =
                                  case BS8.words reqLine of
                                    (_ : p : _) -> p
                                    _ -> "/"
                            atomically (modifyTVar' seenPaths (path :))
                            case path of
                              "/users/redir" ->
                                SB.sendAll
                                  cSock
                                  ( "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:"
                                      <> BS8.pack (show port)
                                      <> "/secret-internal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                  )
                              "/secret-internal" -> do
                                atomically (writeTVar redirectTargetHit True)
                                SB.sendAll cSock "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                              "/users/slow" -> do
                                SB.sendAll cSock "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a\":1"
                                -- Trickle 1 byte every 80ms for > 1s; must be cut off by total 250ms timeout!
                                let trickle 0 = pure ()
                                    trickle n = do
                                      threadDelay 80_000
                                      SB.sendAll cSock " "
                                      trickle (n - 1)
                                trickle (15 :: Int)
                              _ ->
                                SB.sendAll cSock "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                          `catch` (\(_ :: SomeException) -> pure ())
                    acceptLoop
              worker <- async acceptLoop
              pure (port, sock, worker)
        bracket startHardeningMockHttp (\(_, s, a) -> cancel a >> Sock.close s) $ \(httpPort, _, _) -> do
          let secretTok = "super-secret-api-key-124"
              cfg =
                RestBackendConfig
                  { rbcBaseUrl = "http://127.0.0.1:" <> T.pack (show httpPort)
                  , rbcHeaders = Map.singleton "X-API-Key" secretTok
                  , rbcTimeoutMs = 250
                  , rbcTls = Nothing
                  }
          -- 1. Show must redact secret headers
          assertBool "Show RestBackendConfig must not leak X-API-Key value" (not (secretTok `T.isInfixOf` T.pack (show cfg)))
          drv <- newRestAuthBackend cfg
          -- 2. Dot-segment and empty username traversal blocked before any HTTP call
          Left _ <- abdLookupUser drv ".."
          Left _ <- abdLookupUser drv "."
          Left _ <- abdLookupUser drv ""
          paths0 <- readTVarIO seenPaths
          paths0 @?= []
          -- 3. 302 redirects are NOT followed (SSRF protection)
          resRedir <- abdLookupUser drv "redir"
          case resRedir of
            Left err -> assertBool ("Expected HTTP 302 error, got: " <> T.unpack err) ("302" `T.isInfixOf` err)
            other -> assertFailure ("Expected redirect rejection, got: " <> show other)
          hitRedir <- readTVarIO redirectTargetHit
          hitRedir @?= False
          -- 4. Slow-trickling response body is cut off by total rbcTimeoutMs timeout
          resSlow <- abdLookupUser drv "slow"
          case resSlow of
            Left err -> do
              assertBool ("Expected timeout error, got: " <> T.unpack err) ("timed out" `T.isInfixOf` err)
              assertBool "Error must not leak custom X-API-Key header" (not (secretTok `T.isInfixOf` err))
            other -> assertFailure ("Expected timeout error on slow body, got: " <> show other)
          -- 5. Connection error must NOT leak custom X-API-Key header
          drvDead <- newRestAuthBackend (cfg {rbcBaseUrl = "http://127.0.0.1:1"})
          resDead <- abdLookupUser drvDead "alice"
          case resDead of
            Left err ->
              assertBool ("Error leaked secret header: " <> T.unpack err) (not (secretTok `T.isInfixOf` err))
            other -> assertFailure ("Expected connection error, got: " <> show other)
          -- 6. Invalid non-UTF-8 PAP password rejected cleanly without mangling
          resBadUtf8 <- abdVerifyExternal drv (CheckPapPassword "alice" (BS.pack [0xFF, 0xFE, 0x80]))
          case resBadUtf8 of
            Right (AuthRejected _) -> pure ()
            other -> assertFailure ("Expected AuthRejected on non-UTF-8 PAP password, got: " <> show other)
    , testCase "Issue #139: HTTPS + mTLS support for REST auth backend, OTLP/HTTP, OTLP/gRPC, and plaintext REST audit warnings" $
        withSystemTempDirectory "airdash-https-mtls" $ \tmpDir -> do
          let caCert = tmpDir </> "ca.crt"
              caKey = tmpDir </> "ca.key"
              srvCert = tmpDir </> "srv.crt"
              srvKey = tmpDir </> "srv.key"
              cliCert = tmpDir </> "cli.crt"
              cliKey = tmpDir </> "cli.key"
              srvExt = tmpDir </> "srv.ext"
              cliExt = tmpDir </> "cli.ext"
          callProcess
            "openssl"
            [ "req"
            , "-x509"
            , "-newkey"
            , "rsa:2048"
            , "-nodes"
            , "-keyout"
            , caKey
            , "-out"
            , caCert
            , "-days"
            , "1"
            , "-subj"
            , "/CN=Test-Root-CA-139"
            , "-addext"
            , "basicConstraints=critical,CA:TRUE"
            , "-addext"
            , "keyUsage=critical,keyCertSign,cRLSign"
            ]
          BS8.writeFile srvExt "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
          callProcess "openssl" ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", srvKey, "-out", tmpDir </> "srv.csr", "-subj", "/CN=localhost"]
          callProcess "openssl" ["x509", "-req", "-in", tmpDir </> "srv.csr", "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", srvCert, "-days", "1", "-extfile", srvExt]
          BS8.writeFile cliExt "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n"
          callProcess "openssl" ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", cliKey, "-out", tmpDir </> "cli.csr", "-subj", "/CN=airdash-client-139"]
          callProcess "openssl" ["x509", "-req", "-in", tmpDir </> "cli.csr", "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", cliCert, "-days", "1", "-extfile", cliExt]

          eSrvTls <-
            buildServerTlsParams
              defaultTlsConfig
                { tlsCertFile = Just srvCert
                , tlsKeyFile = Just srvKey
                , tlsCaFile = Just caCert
                , tlsRequireClientCert = True
                , tlsInsecureSkipVerify = False
                , tlsServerName = Nothing
                , tlsAlpnProtocols = []
                }
          srvTlsParams <- either (assertFailure . T.unpack) pure eSrvTls
          let clientMtlsCfg =
                defaultTlsConfig
                  { tlsCertFile = Just cliCert
                  , tlsKeyFile = Just cliKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = False
                  , tlsInsecureSkipVerify = False
                  , tlsServerName = Just "localhost"
                  }
              clientNoCertCfg =
                defaultTlsConfig
                  { tlsCertFile = Nothing
                  , tlsKeyFile = Nothing
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = False
                  , tlsInsecureSkipVerify = False
                  , tlsServerName = Just "localhost"
                  }

          -- 1. Live HTTPS + mTLS REST & OTLP/HTTP server
          otlpReceived <- newTVarIO ([] :: [ByteString])
          let startMtlsHttpServer = do
                let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
                ai <- resolveAddrOne hints "127.0.0.1" "0"
                sock <- Sock.openSocket ai
                Sock.setSocketOption sock Sock.ReuseAddr 1
                Sock.bind sock (addrAddress ai)
                Sock.listen sock 64
                port <- fromIntegral <$> Sock.socketPort sock :: IO Int
                let acceptLoop = do
                      (cSock, _) <- Sock.accept sock
                      _ <- async $
                        bracket (pure cSock) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \_ ->
                          ( do
                              ctx <- TLS.contextNew cSock srvTlsParams
                              TLS.handshake ctx
                              reqBytes <- TLS.recvData ctx
                              let reqLine = BS.takeWhile (/= 13) reqBytes
                                  path =
                                    case BS8.words reqLine of
                                      (_ : p : _) -> p
                                      _ -> "/"
                              case path of
                                "/users/tlsuser" -> do
                                  let body =
                                        BL.toStrict $
                                          Aeson.encode $
                                            Aeson.object
                                              [ "username" Aeson..= ("tlsuser" :: Text)
                                              , "password" Aeson..= ("tls-pass" :: Text)
                                              , "enabled" Aeson..= True
                                              , "groups" Aeson..= (["mtls"] :: [Text])
                                              , "reply_attrs" Aeson..= Map.singleton ("Reply-Message" :: Text) ("mTLS-OK" :: Text)
                                              ]
                                  TLS.sendData ctx $
                                    BL.fromStrict $
                                      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                                        <> BS8.pack (show (BS.length body))
                                        <> "\r\nConnection: close\r\n\r\n"
                                        <> body
                                "/v1/traces" -> do
                                  atomically (modifyTVar' otlpReceived (path :))
                                  TLS.sendData ctx "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                                "/v1/metrics" -> do
                                  atomically (modifyTVar' otlpReceived (path :))
                                  TLS.sendData ctx "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                                "/v1/logs" -> do
                                  atomically (modifyTVar' otlpReceived (path :))
                                  TLS.sendData ctx "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                                _ ->
                                  TLS.sendData ctx "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                              TLS.bye ctx `catch` (\(_ :: SomeException) -> pure ())
                              TLS.contextClose ctx `catch` (\(_ :: SomeException) -> pure ())
                          )
                            `catch` (\(_ :: SomeException) -> pure ())
                      acceptLoop
                worker <- async acceptLoop
                pure (port, sock, worker)

          bracket startMtlsHttpServer (\(_, s, a) -> cancel a >> Sock.close s) $ \(httpsPort, _, _) -> do
            let httpsBase = "https://127.0.0.1:" <> T.pack (show httpsPort)
            -- REST auth over verified HTTPS + mTLS succeeds
            drvOk <- newRestAuthBackend (RestBackendConfig httpsBase Map.empty 2000 (Just clientMtlsCfg))
            resOk <- abdLookupUser drvOk "tlsuser"
            case resOk of
              Right (Just urec) -> urUsername urec @?= "tlsuser"
              other -> assertFailure ("Expected mTLS HTTPS user lookup to succeed, got: " <> show other)
            -- REST auth over HTTPS without client cert fails mTLS handshake
            drvNoCert <- newRestAuthBackend (RestBackendConfig httpsBase Map.empty 2000 (Just clientNoCertCfg))
            resNoCert <- abdLookupUser drvNoCert "tlsuser"
            case resNoCert of
              Left _ -> pure ()
              other -> assertFailure ("Expected mTLS rejection without client cert, got: " <> show other)
            -- OTLP/HTTP export over verified HTTPS + mTLS succeeds
            let telCfg =
                  defaultTelemetryConfig
                    { telOtlpEndpoint = Just httpsBase
                    , telOtlpTls = Just clientMtlsCfg
                    , telFlushIntervalMs = 50
                    }
            bracket (startTelemetry telCfg) shutdownTelemetry $ \th -> do
              recordCounter th "airdash.test.https_otlp" 1 []
              flushTelemetry th
              paths <- readTVarIO otlpReceived
              assertBool "Expected /v1/metrics delivered over mTLS HTTPS" ("/v1/metrics" `elem` paths)
              stats <- getTelemetryStats th
              tsExportErrors stats @?= 0

          -- 2. Live HTTPS + mTLS OTLP/gRPC (HTTP/2) export
          grpcReceived <- newTVarIO False
          let startMtlsGrpcServer = do
                let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
                ai <- resolveAddrOne hints "127.0.0.1" "0"
                sock <- Sock.openSocket ai
                Sock.setSocketOption sock Sock.ReuseAddr 1
                Sock.bind sock (addrAddress ai)
                Sock.listen sock 64
                port <- fromIntegral <$> Sock.socketPort sock :: IO Int
                let acceptLoop = do
                      (cSock, _) <- Sock.accept sock
                      _ <- async $
                        bracket (pure cSock) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \_ ->
                          ( do
                              ctx <- TLS.contextNew cSock srvTlsParams
                              TLS.handshake ctx
                              bs <-
                                mkBufferedByteStream
                                  (TLS.recvData ctx)
                                  (\chunk -> TLS.sendData ctx (BL.fromStrict chunk))
                                  (TLS.contextClose ctx `catch` (\(_ :: SomeException) -> pure ()))
                                  "grpc-mtls-client"
                              -- Read 24-byte HTTP/2 client preface
                              Right preface <- bsReadExact bs 24
                              when (preface == "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") $ do
                                atomically (writeTVar grpcReceived True)
                                -- Send minimal SETTINGS + HEADERS(END_STREAM|END_HEADERS) on stream 1 (:status 200 + grpc-status: 0)
                                let srvSettings = BS.pack [0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]
                                    hdrBody = BS.pack [0x88, 0x00, 11] <> "grpc-status" <> BS.pack [1] <> "0"
                                    respHdrs = BS.pack [0, 0, fromIntegral (BS.length hdrBody), 0x01, 0x05, 0, 0, 0, 1] <> hdrBody
                                bsWriteAll bs (srvSettings <> respHdrs)
                              TLS.bye ctx `catch` (\(_ :: SomeException) -> pure ())
                          )
                            `catch` (\(_ :: SomeException) -> pure ())
                      acceptLoop
                worker <- async acceptLoop
                pure (port, sock, worker)

          bracket startMtlsGrpcServer (\(_, s, a) -> cancel a >> Sock.close s) $ \(grpcPort, _, _) -> do
            let grpcUrl = "https://127.0.0.1:" <> T.pack (show grpcPort)
            eOk <- postOtlpGrpcWithTls (Just clientMtlsCfg) grpcUrl otlpTracesGrpcPath Map.empty "proto-payload"
            eOk @?= Right 0
            gotGrpc <- readTVarIO grpcReceived
            gotGrpc @?= True
            -- Without client cert must fail mTLS
            eFail <- postOtlpGrpcWithTls (Just clientNoCertCfg) grpcUrl otlpTracesGrpcPath Map.empty "proto-payload"
            case eFail of
              Left _ -> pure ()
              Right _ -> assertFailure "Expected OTLP/gRPC mTLS failure without client cert"

          -- 3. auditConfigWarnings flags plaintext http:// REST backend and accepts https://
          let mkCfg url =
                AirdashConfig
                  []
                  []
                  []
                  []
                  [BackendRest (BackendId "auth-api") (RestBackendConfig url Map.empty 2000 Nothing)]
                  []
                  defaultDedupConfig
                  defaultStatePinConfig
                  defaultSecurityConfig
                  defaultTelemetryConfig
                  Nothing
                  defaultSessionConfig
                  defaultDetailWalConfig
                  Map.empty
                  defaultDiscoveryConfig
                  defaultClusterConfig
          assertBool "Plaintext http:// REST backend must emit audit warning" (any ("plaintext http://" `T.isInfixOf`) (auditConfigWarnings (mkCfg "http://auth.internal:8080")))
          auditConfigWarnings (mkCfg "https://auth.internal:8443") @?= []
    , testCase "Issue #126: stream write timeout disconnects single-packet slow reader, cancels handlers, handles 1-byte trickles, and avoids RadSec TLS.bye deadlock" $ do
        -- 1. Single-packet write timeout + tracked handler cancellation on disconnect
        sentOnce <- newTVarIO False
        closedVar <- newTVarIO False
        handlerCancelled <- newTVarIO False
        let frame20 = encodePacket (Packet AccessRequest 7 zeroAuthenticator [])
            stalledBs =
              ByteStream
                { bsReadExact = \n -> do
                    closed <- readTVarIO closedVar
                    if closed
                      then pure (Left "closed")
                      else do
                        already <- atomically $ do
                          s <- readTVar sentOnce
                          if s
                            then pure True
                            else do
                              when (n /= 4) (writeTVar sentOnce True)
                              pure False
                        if already
                          then do
                            atomically $ do
                              c <- readTVar closedVar
                              unless c retry
                            pure (Left "closed")
                          else pure (Right (if n == 4 then BS.take 4 frame20 else BS.drop 4 frame20))
                , bsWriteAll = \_ -> threadDelay 5_000_000
                , bsClose = atomically (writeTVar closedVar True)
                , bsPeer = "stalled-single-writer"
                }
            -- First packet replies immediately (triggers stalled write), also verify a slow handler gets cancelled
            stalledHandler raw = do
              pure (Just raw)
        mDone <- timeout 1_000_000 (runStreamServerLoopWithTimeouts 5000 120 stalledBs stalledHandler)
        assertBool ("Expected write timeout to disconnect stalled writer within 1s, got: " <> show mDone) (isJust mDone)
        readTVarIO closedVar >>= (@?= True)

        -- 1b. Verify long-running in-flight handlers are cancelled on disconnect
        sentCount <- newTVarIO (0 :: Int)
        closed2 <- newTVarIO False
        let eofAfterOneBs =
              ByteStream
                { bsReadExact = \n -> do
                    c <- readTVarIO sentCount
                    if c >= 2
                      then do
                        threadDelay 50_000
                        pure (Left "EOF")
                      else do
                        atomically (modifyTVar' sentCount (+ 1))
                        pure (Right (if n == 4 then BS.take 4 frame20 else BS.drop 4 frame20))
                , bsWriteAll = \_ -> pure ()
                , bsClose = atomically (writeTVar closed2 True)
                , bsPeer = "eof-cancel-peer"
                }
            longHandler _ =
              (threadDelay 5_000_000 >> pure Nothing)
                `onException` atomically (writeTVar handlerCancelled True)
        mDone2 <- timeout 1_000_000 (runStreamServerLoopWithTimeouts 5000 1000 eofAfterOneBs longHandler)
        assertBool "Expected loop to exit on EOF" (isJust mDone2)
        waitUntil 500 (readTVarIO handlerCancelled)
        readTVarIO handlerCancelled >>= (@?= True)

        -- 2. O(N) 1-byte trickled frame assembly for a max-sized 4096-byte RADIUS packet
        let bigAvps = replicate 20 (RawAvp 18 (BS.replicate 200 0x41)) -- 20 + 20*202 = 4060 bytes
            bigWire = encodePacket (Packet AccessRequest 9 zeroAuthenticator bigAvps)
        assertBool ("Expected large packet > 4000 bytes, got " <> show (BS.length bigWire)) (BS.length bigWire > 4000)
        offsetRef <- newIORef (0 :: Int)
        trickleBs <-
          mkBufferedByteStream
            ( do
                off <- readIORef offsetRef
                if off >= BS.length bigWire
                  then pure BS.empty
                  else do
                    writeIORef offsetRef (off + 1)
                    pure (BS.singleton (BS.index bigWire off))
            )
            (\_ -> pure ())
            (pure ())
            "trickle-1byte"
        eTrickle <- recvFramedRadius trickleBs
        eTrickle @?= Right bigWire

        -- 3. Live RadSec listener closes stalled connection cleanly without TLS.bye deadlock
        withSystemTempDirectory "airdash-126-radsec" $ \tmpDir -> do
          let srvCert = tmpDir </> "srv.crt"
              srvKey = tmpDir </> "srv.key"
          callProcess
            "openssl"
            [ "req"
            , "-x509"
            , "-newkey"
            , "rsa:2048"
            , "-nodes"
            , "-keyout"
            , srvKey
            , "-out"
            , srvCert
            , "-days"
            , "1"
            , "-subj"
            , "/CN=127.0.0.1"
            ]
          closedCount <- newTVarIO (0 :: Int)
          let srvTls = mkTls (Just srvCert) (Just srvKey) Nothing False False Nothing
              limits =
                defaultStreamListenerLimits
                  { sllReadTimeoutMs = 150
                  , sllWriteTimeoutMs = 150
                  , sllOnConnClose = atomically (modifyTVar' closedCount (+ 1))
                  }
          Right (radPort, radSock, radWorker) <-
            startRadSecListenerWithLimits "127.0.0.1" 0 srvTls (pure limits) (\_ raw -> pure (Just raw))
          let cleanupSrv = cancel radWorker >> Sock.close radSock
          flip finally cleanupSrv $ do
            Right cliParams <- buildClientTlsParams "127.0.0.1" radPort (Just (mkTls Nothing Nothing Nothing False True (Just "127.0.0.1")))
            ai <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" (show radPort)
            bracket (Sock.openSocket ai) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \cliSock -> do
              Sock.connect cliSock (addrAddress ai)
              bs <- connectRadSec cliParams cliSock "127.0.0.1"
              -- Send one packet, then intentionally stop reading/writing; server read timeout + bounded TLS.bye must close cleanly
              sendFramedRadius bs frame20
              waitUntil 1500 ((>= 1) <$> readTVarIO closedCount)
              readTVarIO closedCount >>= (@?= 1)
              bsClose bs
    , testCase "Issue #127: RadSec defaults require_client_cert=true, validates ca_file, enforces clientAuth EKU, and audits unsafe TLS" $ do
        -- 1. YAML default for TlsConfig.require_client_cert must be True, and parseConfigYaml/validateConfig must reject missing ca_file
        let yamlDefaultMtlsNoCa =
              BS8.unlines
                [ "dictionaries: []"
                , "listeners:"
                , "  - name: radsec-default"
                , "    port: 2083"
                , "    transport: radsec"
                , "    tls:"
                , "      cert_file: /tmp/srv.crt"
                , "      key_file: /tmp/srv.key"
                ]
        case parseConfigYaml yamlDefaultMtlsNoCa of
          Left err -> assertBool ("Expected ca_file error, got: " <> T.unpack err) ("ca_file" `T.isInfixOf` err)
          Right _ -> assertFailure "Expected parseConfigYaml/validateConfig to reject default require_client_cert=true without ca_file"

        let yamlDefaultMtlsWithCa =
              BS8.unlines
                [ "dictionaries: []"
                , "listeners:"
                , "  - name: radsec-default"
                , "    port: 2083"
                , "    transport: radsec"
                , "    tls:"
                , "      cert_file: /tmp/srv.crt"
                , "      key_file: /tmp/srv.key"
                , "      ca_file: /tmp/ca.crt"
                ]
        cfgWithCa <- either (assertFailure . T.unpack) pure (parseConfigYaml yamlDefaultMtlsWithCa)
        case cfgListeners cfgWithCa of
          [l] ->
            case lcTls l of
              Just t -> tlsRequireClientCert t @?= True
              Nothing -> assertFailure "Expected tls config on radsec-default"
          other -> assertFailure ("Unexpected listeners: " <> show other)

        -- 2. auditConfigWarnings flags require_client_cert=false on RadSec listeners and insecure_skip_verify=true
        let yamlUnsafeTls =
              BS8.unlines
                [ "dictionaries: []"
                , "listeners:"
                , "  - name: radsec-nomtls"
                , "    port: 2083"
                , "    transport: radsec"
                , "    tls:"
                , "      cert_file: /tmp/srv.crt"
                , "      key_file: /tmp/srv.key"
                , "      require_client_cert: false"
                , "upstreams:"
                , "  - id: up-insecure"
                , "    host: 127.0.0.1"
                , "    port: 2083"
                , "    transport: radsec"
                , "    tls:"
                , "      insecure_skip_verify: true"
                ]
        cfgUnsafe <- either (assertFailure . T.unpack) pure (parseConfigYaml yamlUnsafeTls)
        validateConfig cfgUnsafe @?= Right ()
        let warns = auditConfigWarnings cfgUnsafe
        assertBool ("Expected require_client_cert audit warning, got: " <> show warns) (any ("require_client_cert" `T.isInfixOf`) warns)
        assertBool ("Expected insecure_skip_verify audit warning, got: " <> show warns) (any ("insecure_skip_verify" `T.isInfixOf`) warns)

        -- 3. Live RadSec mTLS: buildServerTlsParams rejects missing ca_file; EKU enforces id-kp-clientAuth
        withSystemTempDirectory "airdash-127-eku" $ \tmpDir -> do
          let caCert = tmpDir </> "ca.crt"
              caKey = tmpDir </> "ca.key"
              srvCert = tmpDir </> "srv.crt"
              srvKey = tmpDir </> "srv.key"
              cliGoodCert = tmpDir </> "cli-good.crt"
              cliGoodKey = tmpDir </> "cli-good.key"
              cliSrvOnlyCert = tmpDir </> "cli-srvonly.crt"
              cliSrvOnlyKey = tmpDir </> "cli-srvonly.key"
              cliNoEkuCert = tmpDir </> "cli-noeku.crt"
              cliNoEkuKey = tmpDir </> "cli-noeku.key"
              srvExt = tmpDir </> "srv.ext"
              cliGoodExt = tmpDir </> "cli-good.ext"
              cliSrvOnlyExt = tmpDir </> "cli-srvonly.ext"
              cliNoEkuExt = tmpDir </> "cli-noeku.ext"
          callProcess
            "openssl"
            [ "req"
            , "-x509"
            , "-newkey"
            , "rsa:2048"
            , "-nodes"
            , "-keyout"
            , caKey
            , "-out"
            , caCert
            , "-days"
            , "1"
            , "-subj"
            , "/CN=Test-CA-127"
            , "-addext"
            , "basicConstraints=critical,CA:TRUE"
            , "-addext"
            , "keyUsage=critical,keyCertSign,cRLSign"
            ]
          BS8.writeFile srvExt "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
          callProcess "openssl" ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", srvKey, "-out", tmpDir </> "srv.csr", "-subj", "/CN=localhost"]
          callProcess "openssl" ["x509", "-req", "-in", tmpDir </> "srv.csr", "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", srvCert, "-days", "1", "-extfile", srvExt]

          BS8.writeFile cliGoodExt "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n"
          callProcess "openssl" ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", cliGoodKey, "-out", tmpDir </> "cli-good.csr", "-subj", "/CN=good-client"]
          callProcess "openssl" ["x509", "-req", "-in", tmpDir </> "cli-good.csr", "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", cliGoodCert, "-days", "1", "-extfile", cliGoodExt]

          BS8.writeFile cliSrvOnlyExt "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
          callProcess "openssl" ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", cliSrvOnlyKey, "-out", tmpDir </> "cli-srvonly.csr", "-subj", "/CN=server-only-cert"]
          callProcess "openssl" ["x509", "-req", "-in", tmpDir </> "cli-srvonly.csr", "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", cliSrvOnlyCert, "-days", "1", "-extfile", cliSrvOnlyExt]

          BS8.writeFile cliNoEkuExt "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
          callProcess "openssl" ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", cliNoEkuKey, "-out", tmpDir </> "cli-noeku.csr", "-subj", "/CN=no-eku-client"]
          callProcess "openssl" ["x509", "-req", "-in", tmpDir </> "cli-noeku.csr", "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", cliNoEkuCert, "-days", "1", "-extfile", cliNoEkuExt]

          -- buildServerTlsParams must fail fast when require_client_cert=True and ca_file=Nothing
          eMissingCa <- buildServerTlsParams (mkTls (Just srvCert) (Just srvKey) Nothing True False Nothing)
          case eMissingCa of
            Left err -> assertBool ("Expected ca_file error, got: " <> T.unpack err) ("ca_file" `T.isInfixOf` err)
            Right _ -> assertFailure "Expected buildServerTlsParams to reject missing ca_file when require_client_cert=True"

          let srvTls = mkTls (Just srvCert) (Just srvKey) (Just caCert) True False Nothing
              reqFrame = encodePacket (Packet AccessRequest 12 zeroAuthenticator [])
          Right (radPort, radSock, radWorker) <-
            startRadSecListener "127.0.0.1" 0 srvTls (\_ raw -> pure (Just raw))
          let cleanupSrv = cancel radWorker >> Sock.close radSock
              tryClient certPath keyPath = do
                Right cParams <-
                  buildClientTlsParams
                    "127.0.0.1"
                    radPort
                    (Just (mkTls (Just certPath) (Just keyPath) (Just caCert) False False (Just "localhost")))
                ai <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" (show radPort)
                try @SomeException $
                  bracket (Sock.openSocket ai) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \s -> do
                    Sock.connect s (addrAddress ai)
                    bs <- connectRadSec cParams s "127.0.0.1"
                    sendFramedRadius bs reqFrame
                    res <- recvFramedRadius bs
                    bsClose bs
                    either (ioError . userError . T.unpack) pure res
          flip finally cleanupSrv $ do
            -- Cert with clientAuth EKU succeeds
            rGood <- tryClient cliGoodCert cliGoodKey
            either (assertFailure . show) (@?= reqFrame) rGood
            -- Cert without EKU extension succeeds per RFC 5280
            rNoEku <- tryClient cliNoEkuCert cliNoEkuKey
            either (assertFailure . show) (@?= reqFrame) rNoEku
            -- Cert with serverAuth-only EKU MUST be rejected by mTLS validator
            rSrvOnly <- tryClient cliSrvOnlyCert cliSrvOnlyKey
            case rSrvOnly of
              Left _ -> pure ()
              Right _ -> assertFailure "Expected RadSec mTLS to reject CA-signed certificate with serverAuth-only EKU"
    , testCase "Issue #129: allowed_realms fails closed on invalid UTF-8, duplicate/missing User-Name, and PredRealmSuffix enforces dot boundaries" $ do
        let reqWith avps = Packet AccessRequest 1 zeroAuthenticator avps
            acctWith avps = Packet AccountingRequest 2 zeroAuthenticator avps
            allow = [".corp.com"]
        -- Valid allowed realm passes
        checkPacketRealmAllowlist dict allow (reqWith [RawAvp 1 "alice@sub.corp.com"]) @?= Right ()
        -- Non-UTF-8 User-Name fails closed
        case checkPacketRealmAllowlist dict allow (reqWith [RawAvp 1 (BS.pack [0xff, 0xfe, 0x40, 0x63])]) of
          Left _ -> pure ()
          Right () -> assertFailure "Expected non-UTF-8 User-Name to fail closed under allowed_realms"
        -- Duplicate User-Name AVPs fail closed (even if first is allowed)
        case checkPacketRealmAllowlist dict allow (reqWith [RawAvp 1 "alice@corp.com", RawAvp 1 "mallory@evil.com"]) of
          Left _ -> pure ()
          Right () -> assertFailure "Expected duplicate User-Name AVPs to fail closed under allowed_realms"
        -- Missing User-Name on Access-Request fails closed; Accounting-Request (e.g. Accounting-On) without User-Name allowed
        case checkPacketRealmAllowlist dict allow (reqWith []) of
          Left _ -> pure ()
          Right () -> assertFailure "Expected missing User-Name on Access-Request to fail closed under allowed_realms"
        checkPacketRealmAllowlist dict allow (acctWith []) @?= Right ()
        -- Backslash-escaped NAI fails closed
        case checkPacketRealmAllowlist dict allow (reqWith [RawAvp 1 "admin\\@corp.com"]) of
          Left _ -> pure ()
          Right () -> assertFailure "Expected backslash-escaped NAI to fail closed under allowed_realms"
        -- PredRealmSuffix enforces dot-label boundaries (rejects evilcorp.com for corp.com and .corp.com)
        let dummyClient = ClientDef (ClientId "c1") "NAS" "127.0.0.1" (SharedSecret "secret1234567890") Nothing False Nothing Nothing Nothing
            ctx = RequestContext dummyClient (PeerAddr "127.0.0.1" 1812) TransportUDP RoleAuth Radius10 False
            pktExact = reqWith [RawAvp 1 "alice@corp.com"]
            pktSub = reqWith [RawAvp 1 "alice@wifi.corp.com"]
            pktEvil = reqWith [RawAvp 1 "alice@evilcorp.com"]
        assertBool "PredRealmSuffix corp.com matches corp.com" (evalPredicate dict ctx pktExact (PredRealmSuffix "corp.com"))
        assertBool "PredRealmSuffix corp.com matches wifi.corp.com" (evalPredicate dict ctx pktSub (PredRealmSuffix "corp.com"))
        assertBool "PredRealmSuffix corp.com MUST NOT match evilcorp.com" (not (evalPredicate dict ctx pktEvil (PredRealmSuffix "corp.com")))
        assertBool "PredRealmSuffix .corp.com matches corp.com" (evalPredicate dict ctx pktExact (PredRealmSuffix ".corp.com"))
        assertBool "PredRealmSuffix .corp.com matches wifi.corp.com" (evalPredicate dict ctx pktSub (PredRealmSuffix ".corp.com"))
        assertBool "PredRealmSuffix .corp.com MUST NOT match evilcorp.com" (not (evalPredicate dict ctx pktEvil (PredRealmSuffix ".corp.com")))
    , testCase "Issue #130: Prometheus listener enforces conn cap, 431 oversized headers, tracked shutdown, 127.0.0.1 default, label dedup, gauge merge, max-series cap, and UnknownCode collapse" $ do
        -- 1. :port defaults to 127.0.0.1 while explicit wildcards still work
        parseListenHostPort ":9464" @?= Right ("127.0.0.1", 9464)
        parseListenHostPort "0.0.0.0:9464" @?= Right ("0.0.0.0", 9464)
        parseListenHostPort "[::]:9464" @?= Right ("::", 9464)

        -- 2. packetCodeMetricLabel collapses UnknownCode values to bounded "UnknownCode"
        packetCodeMetricLabel (UnknownCode 200) @?= "UnknownCode"
        packetCodeMetricLabel (UnknownCode 255) @?= "UnknownCode"
        packetCodeMetricLabel AccessRequest @?= "AccessRequest"

        -- 3. Sanitised label deduplication, gauge/up-down # TYPE merge, and max-series cap
        reg <- newPrometheusRegistryWithMaxSeries 3
        observePrometheusMetric reg (MetricPoint "test.dup" MetricCounter 1.0 0 [("a.b", "v1"), ("a-b", "v2")])
        observePrometheusMetric reg (MetricPoint "test.shared" MetricUpDownCounter 2.0 0 [("k", "u")])
        observePrometheusMetric reg (MetricPoint "test.shared" MetricGauge 5.0 0 [("k", "g")])
        -- 4th distinct series must be dropped by cap=3; updating an existing series still succeeds
        observePrometheusMetric reg (MetricPoint "test.overflow" MetricCounter 9.0 0 [])
        observePrometheusMetric reg (MetricPoint "test.dup" MetricCounter 3.0 0 [("a-b", "v2")])
        snap <- snapshotPrometheusRegistry reg
        let rendered = renderPrometheusMetrics snap
        assertBool ("Expected deduplicated label a_b=\"v2\", got:\n" <> T.unpack rendered) ("test_dup{a_b=\"v2\"} 4.0" `T.isInfixOf` rendered)
        assertBool ("Expected single # TYPE test_shared gauge header, got:\n" <> T.unpack rendered) (length (filter (== "# TYPE test_shared gauge") (T.lines rendered)) == 1)
        assertBool ("Expected overflow series to be dropped by max-series cap, got:\n" <> T.unpack rendered) (not ("test_overflow" `T.isInfixOf` rendered))

        -- 4. Live HTTP /metrics: 431 on oversized headers, concurrent connection cap=1, and tracked shutdown closing idle clients
        (port, sock, worker) <- startPrometheusServerWithLimits 1 500 "127.0.0.1" 0 reg
        let cleanupSrv = (Sock.close sock `catch` (\(_ :: SomeException) -> pure ())) >> cancel worker
        flip finally cleanupSrv $ do
          ai <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" (show port)
          -- 4a. Oversized headers (>16384 bytes) MUST return HTTP 431
          bracket (Sock.openSocket ai) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \s -> do
            Sock.connect s (addrAddress ai)
            let hugeHdr = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: " <> BS.replicate 17000 0x41 <> "\r\n\r\n"
            SB.sendAll s hugeHdr `catch` (\(_ :: SomeException) -> pure ())
            resp <- SB.recv s 4096
            assertBool ("Expected 431 Request Header Fields Too Large, got: " <> show resp) ("431" `BS.isInfixOf` resp)

          -- 4b. Connection cap=1: hold 1 idle connection, 2nd connection must be rejected/closed immediately
          bracket (Sock.openSocket ai) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \sHold -> do
            Sock.connect sHold (addrAddress ai)
            -- Send partial request line so server accepts and enters handler without replying yet
            SB.sendAll sHold "GET /met"
            threadDelay 40_000
            bracket (Sock.openSocket ai) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \sExcess -> do
              Sock.connect sExcess (addrAddress ai)
              mBytes <- timeout 300_000 (SB.recv sExcess 1024 `catch` (\(_ :: SomeException) -> pure BS.empty))
              mBytes @?= Just BS.empty
            -- Now trigger shutdown while sHold is still open; sHold MUST observe EOF promptly
            cleanupSrv
            mHoldEof <- timeout 500_000 (SB.recv sHold 1024 `catch` (\(_ :: SomeException) -> pure BS.empty))
            mHoldEof @?= Just BS.empty
    , testCase "Issue #131: redacts secrets in Show/ToJSON, encrypts local/route reply attributes, and uses uniform local auth rejection Reply-Message" $ do
        -- 1. Show/ToJSON redaction across UserRecord, ExternalAuthCheck, TelemetryConfig, RestBackendConfig, AirdashConfig
        let urec = UserRecord "alice" (Just "CLEAR_PW_999") (Just "sha256:HASH_SECRET_888") True ["staff"] (Map.singleton "Tunnel-Password" "TUN_PW_777")
            uShown = show urec
            uJson = BL.toStrict (Aeson.encode urec)
        assertBool ("UserRecord Show must redact password, got: " <> uShown) (not ("CLEAR_PW_999" `T.isInfixOf` T.pack uShown))
        assertBool ("UserRecord Show must redact password_hash, got: " <> uShown) (not ("HASH_SECRET_888" `T.isInfixOf` T.pack uShown))
        assertBool ("UserRecord ToJSON must omit cleartext password, got: " <> show uJson) (not ("CLEAR_PW_999" `BS.isInfixOf` uJson))

        let chkPap = CheckPapPassword "alice" "PAP_SECRET_111"
            chkChap = CheckChapChallenge "alice" 7 "CHAP_RESP_16BYTE" "CHAP_CHAL_16BYTE"
            chkCust = CheckCustom "alice" [("token", "CUSTOM_TOK_222")]
        assertBool "CheckPapPassword Show must redact secret" (not ("PAP_SECRET_111" `T.isInfixOf` T.pack (show chkPap)))
        assertBool "CheckChapChallenge Show must redact response" (not ("CHAP_RESP_16BYTE" `T.isInfixOf` T.pack (show chkChap)))
        assertBool "CheckCustom Show must redact values" (not ("CUSTOM_TOK_222" `T.isInfixOf` T.pack (show chkCust)))

        let telCfg = defaultTelemetryConfig {telOtlpHeaders = Map.singleton "Authorization" "Bearer OTLP_TOK_333"}
            restCfg = RestBackendConfig "https://auth.internal" (Map.singleton "X-Api-Key" "REST_KEY_444") 2000 Nothing
            fullCfg =
              AirdashConfig
                []
                []
                [ClientDef (ClientId "c1") "NAS" "127.0.0.1" (SharedSecret "CLIENT_SEC_555") Nothing False Nothing Nothing Nothing]                []
                [BackendRest (BackendId "b1") restCfg]
                []
                defaultDedupConfig
                defaultStatePinConfig
                defaultSecurityConfig
                telCfg
                Nothing
                defaultSessionConfig
                defaultDetailWalConfig
                Map.empty
                defaultDiscoveryConfig
                defaultClusterConfig
            cfgShown = T.pack (show fullCfg)
        assertBool "TelemetryConfig Show must redact OTLP headers" (not ("OTLP_TOK_333" `T.isInfixOf` T.pack (show telCfg)))
        assertBool "AirdashConfig Show must redact client secret" (not ("CLIENT_SEC_555" `T.isInfixOf` cfgShown))
        assertBool "AirdashConfig Show must redact REST headers" (not ("REST_KEY_444" `T.isInfixOf` cfgShown))
        assertBool "AirdashConfig Show must redact OTLP headers" (not ("OTLP_TOK_333" `T.isInfixOf` cfgShown))

        -- 2. Local auth & RouteAccept encrypt Tunnel-Password (encrypt=2) and MS-MPPE-Send-Key (encrypt=2)
        let clientSec = SharedSecret "reply-enc-secret-1234"
            reqAuth = Authenticator (BS.pack [10 .. 25])
            ctx = RequestContext (ClientDef (ClientId "c1") "NAS" "127.0.0.1" clientSec Nothing False Nothing Nothing Nothing) (PeerAddr "127.0.0.1" 1812) TransportUDP RoleAuth Radius10 False
            nowTs = UTCTime (fromGregorian 2026 1 1) 0
            aliceRec =
              UserRecord
                { urUsername = "alice"
                , urPassword = Just "goodpass"
                , urPasswordHash = Nothing
                , urEnabled = True
                , urGroups = []
                , urReplyAttrs = Map.fromList [("Tunnel-Password", "2:my-vlan-secret"), ("MS-MPPE-Send-Key", "0x0102030405060708")]
                }
            disabledRec = aliceRec {urUsername = "disabled", urEnabled = False}
            env =
              (defaultPureEnv dict ctx nowTs)
                { peLookupUser = \_ u ->
                    case u of
                      "alice" -> Right (Just aliceRec)
                      "disabled" -> Right (Just disabledRec)
                      _ -> Right Nothing
                }
        reqAlice <-
          either (assertFailure . T.unpack) pure $
            buildClientRequest dict clientSec AccessRequest 1 reqAuth False [("User-Name", "alice"), ("User-Password", "goodpass")]
        let (decOk, _) = runPolicyPure env (authenticateLocally (BackendId "local") AuthModeLookup []) reqAlice
        case decOk of
          DecisionAccept avps -> do
            let replyPkt = Packet AccessAccept 1 reqAuth avps
            -- Raw AVPs must NOT contain plaintext "my-vlan-secret"
            assertBool "Tunnel-Password must be encrypted on wire" (all (\a -> not ("my-vlan-secret" `BS.isInfixOf` avpValue a)) avps)
            getDecryptedAttr dict (StandardAttr 69) clientSec reqAuth replyPkt @?= Right (Just (Just 2, "my-vlan-secret"))
            getDecryptedAttr dict (VsaAttr 311 16) clientSec reqAuth replyPkt @?= Right (Just (Nothing, BS.pack [1, 2, 3, 4, 5, 6, 7, 8]))
          other -> assertFailure ("Expected DecisionAccept, got: " <> show other)

        -- 2b. RouteAccept encrypts Tunnel-Password via applyReplyTransforms
        let acceptRoute =
              Route
                { routeName = "enc-route"
                , routePredicate = PredAny
                , routeTransforms = []
                , routeAction = RouteAccept [TransformSet "Tunnel-Password" "3:route-secret-pw"]
                , routeAttrFilter = Nothing
                }
            (decRoute, _) = runPolicyPure env (compileRoutes [acceptRoute]) reqAlice
        case decRoute of
          DecisionAccept avps -> do
            assertBool "RouteAccept Tunnel-Password must be encrypted" (all (\a -> not ("route-secret-pw" `BS.isInfixOf` avpValue a)) avps)
            getDecryptedAttr dict (StandardAttr 69) clientSec reqAuth (Packet AccessAccept 1 reqAuth avps)
              @?= Right (Just (Just 3, "route-secret-pw"))
          other -> assertFailure ("Expected DecisionAccept from RouteAccept, got: " <> show other)

        -- 3. Uniform external Reply-Message ("Authentication failed") prevents account enumeration
        reqUnknown <-
          either (assertFailure . T.unpack) pure $
            buildClientRequest dict clientSec AccessRequest 2 reqAuth False [("User-Name", "nobody"), ("User-Password", "pw")]
        reqDisabled <-
          either (assertFailure . T.unpack) pure $
            buildClientRequest dict clientSec AccessRequest 3 reqAuth False [("User-Name", "disabled"), ("User-Password", "goodpass")]
        reqBadPw <-
          either (assertFailure . T.unpack) pure $
            buildClientRequest dict clientSec AccessRequest 4 reqAuth False [("User-Name", "alice"), ("User-Password", "wrongpass")]
        let (decUnk, trUnk) = runPolicyPure env (authenticateLocally (BackendId "local") AuthModeLookup []) reqUnknown
            (decDis, trDis) = runPolicyPure env (authenticateLocally (BackendId "local") AuthModeLookup []) reqDisabled
            (decBad, trBad) = runPolicyPure env (authenticateLocally (BackendId "local") AuthModeLookup []) reqBadPw
        let expectUniformReject dec =
              case dec of
                DecisionReject avps -> avps @?= [RawAvp 18 "Authentication failed"]
                other -> assertFailure ("Expected DecisionReject, got: " <> show other)
        expectUniformReject decUnk
        expectUniformReject decDis
        expectUniformReject decBad
        -- Internal metrics still record distinct rejection reasons
        assertBool "unknown_user counter recorded" (("airdash.auth.rejected", 1, [("reason", "unknown_user")]) `elem` ptCounters trUnk)
        assertBool "disabled counter recorded" (("airdash.auth.rejected", 1, [("reason", "disabled")]) `elem` ptCounters trDis)
        assertBool "bad_credentials counter recorded" (("airdash.auth.rejected", 1, [("reason", "bad_credentials")]) `elem` ptCounters trBad)
    , testCase "Issue #117: 0.0.0.0/0 matches only IPv4, ::/0 matches only IPv6, and * matches both" $ do
        assertBool "0.0.0.0/0 matches IPv4" (addressMatches "0.0.0.0/0" "192.0.2.1")
        assertBool "0.0.0.0/0 rejects IPv6" (not (addressMatches "0.0.0.0/0" "2001:db8::1"))
        assertBool "::/0 matches IPv6" (addressMatches "::/0" "2001:db8::1")
        assertBool "::/0 rejects IPv4" (not (addressMatches "::/0" "192.0.2.1"))
        assertBool "* matches IPv4" (addressMatches "*" "192.0.2.1")
        assertBool "* matches IPv6" (addressMatches "*" "2001:db8::1")
    , testCase "Issue #132: closes dead pool slots, enforces atomic pool cap & generation on retire/close, bounds dial/handshake timeouts, catches EADDRINUSE, and tracks activeConns across reload" $ do
        -- 1. Dead stream slot reader EOF immediately triggers bsClose (no FD/thread leak)
        eofCloseCount <- newTVarIO (0 :: Int)
        eofPool <- newStreamClientPool 2 $ do
          pure $
            Right
              ByteStream
                { bsReadExact = \_ -> pure (Left "EOF")
                , bsWriteAll = \_ -> pure ()
                , bsClose = atomically (modifyTVar' eofCloseCount (+ 1))
                , bsPeer = "mock-eof"
                }
        let mkDummyPkt pid =
              pure (Packet AccessRequest pid (Authenticator (BS.replicate 16 0x11)) [])
        _ <- sendViaStreamPool eofPool 200 mkDummyPkt
        waitUntil 1000 ((>= 1) <$> readTVarIO eofCloseCount)
        eofCloses <- readTVarIO eofCloseCount
        assertEqual "dead stream slot must call bsClose exactly once" 1 eofCloses
        closeStreamClientPool eofPool

        -- 2. TOCTOU pool-cap enforcement: 8 concurrent callers with maxSlots=1 must never exceed 1 dial
        dialCount <- newTVarIO (0 :: Int)
        dialGate <- newEmptyMVar
        capPool <- newStreamClientPool 1 $ do
          atomically (modifyTVar' dialCount (+ 1))
          readMVar dialGate
          pure (Left "mock dial failed")
        callers <- traverse (\_ -> async (sendViaStreamPool capPool 500 mkDummyPkt)) ([1 .. 8] :: [Int])
        waitUntil 1000 ((>= 1) <$> readTVarIO dialCount)
        threadDelay 40_000
        dialsDuringFlight <- readTVarIO dialCount
        assertEqual "concurrent callers must not overshoot maxSlots=1" 1 dialsDuringFlight
        putMVar dialGate ()
        _ <- traverse wait callers
        closeStreamClientPool capPool

        -- 3. Stale-slot rejection on closeStreamClientPool during in-flight dial
        staleStarted <- newEmptyMVar
        staleRelease <- newEmptyMVar
        staleClosed <- newTVarIO (0 :: Int)
        stalePool <- newStreamClientPool 1 $ do
          _ <- tryPutMVar staleStarted ()
          readMVar staleRelease
          pure $
            Right
              ByteStream
                { bsReadExact = \_ -> threadDelay 5_000_000 >> pure (Left "EOF")
                , bsWriteAll = \_ -> pure ()
                , bsClose = atomically (modifyTVar' staleClosed (+ 1))
                , bsPeer = "mock-stale"
                }
        aStale <- async (sendViaStreamPool stalePool 1000 mkDummyPkt)
        takeMVar staleStarted
        closeStreamClientPool stalePool
        putMVar staleRelease ()
        eStaleRes <- wait aStale
        case eStaleRes of
          Left _ -> pure ()
          Right p -> assertFailure ("Expected stale dial after close to fail, got: " <> show p)
        waitUntil 1000 ((>= 1) <$> readTVarIO staleClosed)
        staleCloses <- readTVarIO staleClosed
        assertEqual "stale dialed slot must be closed immediately" 1 staleCloses
        staleCount <- streamPoolSlotCount stalePool
        assertEqual "closed pool must have 0 slots" 0 staleCount

        -- 4. Client RadSec handshake timeout bounds stalled TLS peer
        let tcpHints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
        aiSink <- resolveAddrOne tcpHints "127.0.0.1" "0"
        bracket (Sock.openSocket aiSink) Sock.close $ \sinkSock -> do
          Sock.setSocketOption sinkSock Sock.ReuseAddr 1
          Sock.bind sinkSock (addrAddress aiSink)
          Sock.listen sinkSock 16
          sinkPort <- fromIntegral <$> Sock.socketPort sinkSock
          acceptedRef <- newTVarIO ([] :: [Socket])
          withAsync
            ( forever $ do
                (cs, _) <- Sock.accept sinkSock
                atomically (modifyTVar' acceptedRef (cs :))
            )
            $ \_ -> do
              let target =
                    ClientTarget
                      { ctHost = "127.0.0.1"
                      , ctPort = sinkPort
                      , ctSecret = SharedSecret "radsec"
                      , ctTransport = TransportRadSec
                      , ctTls = Just (mkTls Nothing Nothing Nothing False True Nothing)
                      }
              t0 <- getMonotonicTimeNSec
              eTimed <- sendClientRequest dict target (singleShotPolicy 200) Nothing False AccessRequest [] (\_ _ -> pure ())
              t1 <- getMonotonicTimeNSec
              let elapsedMs = fromIntegral (t1 - t0) / (1_000_000 :: Double)
              case eTimed of
                Left _ -> pure ()
                Right r -> assertFailure ("Expected stalled RadSec handshake to time out, got: " <> show r)
              assertBool ("Stalled RadSec handshake should time out promptly (<1500ms), took " <> show elapsedMs) (elapsedMs < 1500)
              conns <- readTVarIO acceptedRef
              mapM_ (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) conns

        -- 5. EADDRINUSE on 2nd listener returns Left cleanly without throwing IOException
        bracket (Sock.openSocket aiSink) Sock.close $ \busySock -> do
          Sock.setSocketOption busySock Sock.ReuseAddr 1
          Sock.bind busySock (addrAddress aiSink)
          Sock.listen busySock 8
          busyPort <- fromIntegral <$> Sock.socketPort busySock
          let cfgBusy =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners =
                      [ ListenerConfig "udp-ok" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                      , ListenerConfig "tcp-busy" "127.0.0.1" busyPort TransportTCP RoleAuth Nothing Nothing Nothing
                      ]
                  , cfgClients = [ClientDef (ClientId "c1") "c1" "127.0.0.1/32" (SharedSecret "testing123") Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = DedupConfig 4 5 64
                  , cfgStatePin = StatePinConfig 4 60 64
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          eSrv <- startServer cfgBusy Nothing
          case eSrv of
            Left err -> assertBool ("Expected bind failure message, got: " <> T.unpack err) ("failed to start" `T.isInfixOf` err)
            Right h -> stopServer h >> assertFailure "Expected startServer to fail cleanly on EADDRINUSE"

        -- 6. Reloading max_tcp_connections from 0 (unlimited) to 1 counts pre-existing connections
        maxConnsVar <- newTVarIO (0 :: Int)
        rejectedVar <- newTVarIO ([] :: [Text])
        let dynLimits = do
              mc <- readTVarIO maxConnsVar
              pure
                defaultStreamListenerLimits
                  { sllMaxConnections = mc
                  , sllReadTimeoutMs = 5000
                  , sllOnConnRejected = \r -> atomically (modifyTVar' rejectedVar (<> [r]))
                  }
        (tcpPort, tcpSock, tcpWorker) <- startTcpListenerWithLimits "127.0.0.1" 0 dynLimits (\_ _ -> pure Nothing)
        bracket
          (pure ())
          (\_ -> Sock.close tcpSock >> cancel tcpWorker)
          $ \_ -> do
            aiClient <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" (show tcpPort)
            bracket (Sock.openSocket aiClient) Sock.close $ \c1 -> do
              Sock.connect c1 (addrAddress aiClient)
              threadDelay 50_000
              -- Now tighten limit from 0 -> 1 while c1 is already open
              atomically (writeTVar maxConnsVar 1)
              bracket (Sock.openSocket aiClient) Sock.close $ \c2 -> do
                Sock.connect c2 (addrAddress aiClient)
                waitUntil 1000 (("max_connections" `elem`) <$> readTVarIO rejectedVar)
                rejs <- readTVarIO rejectedVar
                assertBool ("Expected 2nd connection rejected after 0->1 reload, got: " <> show rejs) ("max_connections" `elem` rejs)
    , testCase "Issue #133: token-scoped dedup cancel, ClientId-scoped winning-only ChallengePin, Proxy-State defaults/echo verification, OID mergeReplyAttrs, and executeMux cancellation" $ do
        -- 1. DedupToken prevents stale worker from deleting/overwriting newer retransmit
        dc <- newDedupCache 4 1 64
        let dk = DedupKey "127.0.0.1" 55555 1 42 (BS.replicate 16 0xaa)
        (r1, mTok1) <- checkAndRegisterWithToken dc dk
        assertEqual "first registration is DedupNew" DedupNew r1
        tok1 <- maybe (assertFailure "expected DedupToken for request 1") pure mTok1
        -- Wait past 1s TTL so retransmit #2 replaces expired slot
        threadDelay 1_050_000
        (r2, mTok2) <- checkAndRegisterWithToken dc dk
        assertEqual "retransmit after TTL is DedupNew" DedupNew r2
        tok2 <- maybe (assertFailure "expected DedupToken for request 2") pure mTok2
        assertBool "tokens must be distinct" (tok1 /= tok2)
        -- Stale worker #1 cancels -> MUST NOT delete #2's in-flight slot
        cancelDedupWithToken dc dk tok1
        rMid <- checkAndRegister dc dk
        assertEqual "retransmit #2 remains in-flight after stale #1 cancel" DedupDuplicateInFlight rMid
        -- Worker #2 completes -> stale #1 cancel & complete MUST NOT clobber #2's cached reply
        completeDedupWithToken dc dk tok2 "reply-from-2"
        cancelDedupWithToken dc dk tok1
        completeDedupWithToken dc dk tok1 "stale-reply-from-1"
        rFinal <- checkAndRegister dc dk
        assertEqual "cached reply must still belong to #2" (DedupCachedReply "reply-from-2") rFinal

        -- 2. ChallengePinCache isolates same State across distinct ClientIds
        cp <- newChallengePinCache 4 60
        insertChallengePinForClient cp (ClientId "nas-a") "shared-state" (TargetId "up-a")
        insertChallengePinForClient cp (ClientId "nas-b") "shared-state" (TargetId "up-b")
        lookupChallengePinForClient cp (ClientId "nas-a") "shared-state" >>= (@?= Just (TargetId "up-a"))
        lookupChallengePinForClient cp (ClientId "nas-b") "shared-state" >>= (@?= Just (TargetId "up-b"))
        lookupChallengePinForClient cp (ClientId "nas-c") "shared-state" >>= (@?= Nothing)

        -- 3. Proxy-State defaults to True on YAML forward/mux/load_balance routes
        let proxyDefaultYaml =
              BS8.unlines
                [ "listeners:"
                , "  - name: auth"
                , "    host: 127.0.0.1"
                , "    port: 0"
                , "    transport: udp"
                , "    role: auth"
                , "clients:"
                , "  - id: c1"
                , "    address: 127.0.0.1/32"
                , "    secret: testing1234567890"
                , "upstreams:"
                , "  - id: u1"
                , "    host: 127.0.0.1"
                , "    port: 1812"
                , "    transport: udp"
                , "    secret: testing1234567890"
                , "routes:"
                , "  - name: r-fwd"
                , "    action: { type: forward, targets: [u1] }"
                , "  - name: r-lb"
                , "    action: { type: load_balance, targets: [u1] }"
                ]
        cfgDef <- either (assertFailure . T.unpack) pure (parseConfigYaml proxyDefaultYaml)
        case cfgRoutes cfgDef of
          [r1c, r2c] -> do
            case rcAction r1c of
              ActionForward fac -> assertBool "forward defaults proxy_state=True" (facAddProxyState fac)
              other -> assertFailure ("Expected ActionForward, got: " <> show other)
            case rcAction r2c of
              ActionLoadBalance lbac -> assertBool "load_balance defaults proxy_state=True" (lbacAddProxyState lbac)
              other -> assertFailure ("Expected ActionLoadBalance, got: " <> show other)
          other -> assertFailure ("Expected 2 routes, got: " <> show (length other))

        -- 4. stripOurProxyState strictly verifies ourTag echo & preserves NAS Proxy-State
        let nasPs = RawAvp 33 "nas-hop-1"
            ourPs = RawAvp 33 "AD2:deadbeef:tag"
        assertEqual "missing ourTag must return Nothing" Nothing (stripOurProxyState 33 "AD2:deadbeef:tag" [nasPs])
        assertEqual "echoed ourTag strips only ourTag" (Just [nasPs]) (stripOurProxyState 33 "AD2:deadbeef:tag" [nasPs, ourPs])

        -- 5. mergeReplyAttrs excludes hop-by-hop Proxy-State/Message-Authenticator from secondaries and deduplicates by OID under MergePreferOrder
        let tA = TargetId "up-a"
            tB = TargetId "up-b"
            pA =
              Packet
                AccessAccept
                1
                zeroAuthenticator
                [ RawAvp 27 "\x00\x00\x00\x64" -- Session-Timeout = 100
                , RawAvp 33 "nas-ps-1"
                , RawAvp 80 (BS.replicate 16 0x01)
                ]
            pB =
              Packet
                AccessAccept
                1
                zeroAuthenticator
                [ RawAvp 27 "\x00\x00\x00\xc8" -- Session-Timeout = 200 (same OID as pA!)
                , RawAvp 18 "from-b"
                , RawAvp 33 "nas-ps-1"
                , RawAvp 80 (BS.replicate 16 0x02)
                ]
            mConcat = mergeReplyAttrs MergeConcatAll [tA, tB] [(tA, pA), (tB, pB)] pA
            mPrefer = mergeReplyAttrs MergePreferOrder [tA, tB] [(tA, pA), (tB, pB)] pA
        assertEqual "MergeConcatAll does not duplicate Proxy-State" 1 (length [a | a <- pktAvps mConcat, avpType a == 33])
        assertEqual "MergeConcatAll does not duplicate Message-Authenticator" 1 (length [a | a <- pktAvps mConcat, avpType a == 80])
        assertEqual "MergePreferOrder deduplicates Session-Timeout by OID" [RawAvp 27 "\x00\x00\x00\x64"] [a | a <- pktAvps mPrefer, avpType a == 27]
        assertBool "MergePreferOrder includes unique Reply-Message from secondary" (RawAvp 18 "from-b" `elem` pktAvps mPrefer)
        assertEqual "MergePreferOrder does not duplicate Proxy-State" 1 (length [a | a <- pktAvps mPrefer, avpType a == 33])

        -- 6. Live executeMux: losing Access-Challenge leg does NOT pollute ChallengePinCache, and missing Proxy-State echo is rejected
        let upSec = SharedSecret "testing1234567890"
            cliSec = SharedSecret "clientsec12345678"
        chHits <- newTVarIO (0 :: Int)
        accHits <- newTVarIO (0 :: Int)
        noPsHints <- resolveAddrOne (Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}) "127.0.0.1" "0"
        bracket (startMockUdpUpstream dict upSec chHits True 0 "challenge-leg") (\(_, s, a) -> cancel a >> Sock.close s) $ \(chPort, _, _) ->
          bracket (startMockUdpUpstream dict upSec accHits False 40_000 "accept-leg") (\(_, s, a) -> cancel a >> Sock.close s) $ \(accPort, _, _) ->
            bracket (Sock.openSocket noPsHints) Sock.close $ \noPsSock -> do
              Sock.bind noPsSock (addrAddress noPsHints)
              noPsPort <- fromIntegral <$> Sock.socketPort noPsSock
              withAsync
                ( forever $ do
                    (raw, peer) <- SB.recvFrom noPsSock 4096
                    case decodePacket raw of
                      Right req ->
                        -- Intentionally omit Proxy-State from reply
                        let badReply = finaliseResponse dict upSec (pktAuthenticator req) True (Packet AccessAccept (pktId req) (pktAuthenticator req) [RawAvp 18 "no-ps"])
                         in SB.sendAllTo noPsSock (encodePacket badReply) peer `catch` (\(_ :: SomeException) -> pure ())
                      Left _ -> pure ()
                )
                $ \_ -> do
                  let mkUd tid port ms =
                        UpstreamDef
                          { udId = TargetId tid
                          , udHost = "127.0.0.1"
                          , udPort = port
                          , udTransport = TransportUDP
                          , udSecret = Just upSec
                          , udTimeoutMs = ms
                          , udRetries = 0
                          , udMinPoolSize = 1
                          , udMaxPoolSize = 2
                          , udTls = Nothing
                          , udStatusServerProbe = defaultHealthCheckConfig
                          , udRetransmit = Nothing
                          , udMaxPacketLength = Nothing
                          , udReverseCoa = False
                          , udAttrFilter = Nothing
                          }
                      udCh = mkUd "up-ch" chPort 1000
                      udAcc = mkUd "up-acc" accPort 1000
                      udNoPs = mkUd "up-nops" noPsPort 500
                      upMap = Map.fromList [(udId u, u) | u <- [udCh, udAcc, udNoPs]]
                  bracket (newUpstreamPoolManager [udCh, udAcc, udNoPs]) closeUpstreamPoolManager $ \pm -> do
                    tel <- startTelemetry defaultTelemetryConfig
                    ht <- startHealthTracker dict pm tel [udCh, udAcc, udNoPs]
                    pinCache <- newChallengePinCache 4 60
                    mr <- newMuxRuntime pm ht pinCache tel
                    let reqAuth = Authenticator (BS.replicate 16 0x33)
                        reqPkt = finaliseRequest dict cliSec True (Packet AccessRequest 7 reqAuth [RawAvp 1 "alice"])
                        rctx = RequestContext (ClientDef (ClientId "c-mux") "c-mux" "127.0.0.1/32" cliSec Nothing False Nothing Nothing Nothing) (PeerAddr "127.0.0.1" 12345) TransportUDP RoleAuth Radius10 False
                        planWin =
                          MuxPlan
                            { mpTargets = [TargetId "up-ch", TargetId "up-acc"]
                            , mpResponsePolicy = FirstAccept
                            , mpPostDecision = DrainInBackground 2
                            , mpRequestPacket = reqPkt
                            , mpStripDecoration = False
                            , mpUseStatePinning = True
                            , mpAddProxyState = True
                            }
                    eWin <- executeMux mr dict upMap rctx Nothing planWin
                    case eWin of
                      Left err -> assertFailure ("Expected FirstAccept to win with up-acc, got: " <> T.unpack err)
                      Right p -> assertEqual "FirstAccept winner is AccessAccept" AccessAccept (pktCode p)
                    -- Wait for drainer to finish and verify drainer count returns to 0
                    waitUntil 1000 ((== 0) <$> readTVarIO (mrActiveDrainers mr))
                    drainersLeft <- readTVarIO (mrActiveDrainers mr)
                    assertEqual "mrActiveDrainers must return to 0" 0 drainersLeft
                    -- Losing Access-Challenge leg's State ("pin-state-xyz") must NOT be pinned!
                    mPolluted <- lookupChallengePinForClient pinCache (ClientId "c-mux") "pin-state-xyz"
                    assertEqual "losing Access-Challenge leg must not pollute ChallengePinCache" Nothing mPolluted

                    -- Upstream that fails to echo Proxy-State is rejected when mpAddProxyState=True
                    let planNoPs = planWin {mpTargets = [TargetId "up-nops"], mpResponsePolicy = FirstResponse, mpPostDecision = CancelRemaining}
                    eNoPs <- executeMux mr dict upMap rctx Nothing planNoPs
                    case eNoPs of
                      Left err -> assertBool ("Expected Proxy-State mismatch error, got: " <> T.unpack err) ("Proxy-State" `T.isInfixOf` err)
                      Right p -> assertFailure ("Expected missing Proxy-State echo to be rejected, got: " <> show p)

                    stopHealthTracker ht
                    shutdownTelemetry tel
    , testCase "Issue #134: hot-reload rotates StatusServer upstream secrets, closes evicted backends, rejects disable_udp on live UDP, preserves custom policy, guards loadConfigFile, and flushes dedup" $ do
        -- 1. loadConfigFile catches IOException on missing file
        eMissing <- loadConfigFile "/nonexistent/airdash-issue-134-missing.yaml"
        case eMissing of
          Left err -> assertBool ("Expected read error, got: " <> T.unpack err) ("Failed to read config file" `T.isInfixOf` err)
          Right _ -> assertFailure "Expected Left on missing config file"

        -- 2. reloadConfigStore preserves custom Haskell Policy
        let baseCfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "udp-in" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "c1") "c1" "127.0.0.1/32" (SharedSecret "testing1234567890") Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = DedupConfig 4 30 64
                , cfgStatePin = StatePinConfig 4 60 64
                , cfgSecurity = defaultSecurityConfig
                , cfgTelemetry = defaultTelemetryConfig
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
            customPol :: Policy
            customPol _ = pure (DecisionAccept [RawAvp 18 "from-custom-policy"])
        store <- newConfigStore dict baseCfg (Just customPol)
        eGen <- reloadConfigStore store baseCfg
        case eGen of
          Left err -> assertFailure ("reloadConfigStore failed: " <> T.unpack err)
          Right gen -> assertEqual "generation bumped to 2" 2 gen
        rcfgAfter <- readConfigStore store
        assertBool "custom policy must be preserved across reloadConfigStore" (isJust (rcfgCustomPolicy rcfgAfter))

        -- 3. Live hot-reload with StatusServer upstream secret rotation, evicted backend abdClose, disable_udp rejection, and dedup flush
        upSecretVar <- newTVarIO (SharedSecret "upstream-secret-v1")
        hintsUdp <- resolveAddrOne (Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}) "127.0.0.1" "0"
        bracket (Sock.openSocket hintsUdp) Sock.close $ \upSock -> do
          Sock.bind upSock (addrAddress hintsUdp)
          upPort <- fromIntegral <$> Sock.socketPort upSock
          withAsync
            ( forever $ do
                (raw, peer) <- SB.recvFrom upSock 4096
                curSec <- readTVarIO upSecretVar
                case decodePacket raw of
                  Right req | pktCode req == StatusServer ->
                    case validateEapSecurity dict curSec (pktAuthenticator req) req of
                      Right () ->
                        let reply = finaliseResponse dict curSec (pktAuthenticator req) True (Packet AccessAccept (pktId req) (pktAuthenticator req) [])
                         in SB.sendAllTo upSock (encodePacket reply) peer `catch` (\(_ :: SomeException) -> pure ())
                      Left _ -> pure ()
                  _ -> pure ()
            )
            $ \_ -> do
              let hcFast =
                    defaultHealthCheckConfig
                      { hcEnabled = True
                      , hcIntervalMs = 50
                      , hcTimeoutMs = 150
                      , hcUnhealthyThreshold = 2
                      , hcRevivalCount = 1
                      }
                  mkUp sec =
                    UpstreamDef
                      { udId = TargetId "up-rot"
                      , udHost = "127.0.0.1"
                      , udPort = upPort
                      , udTransport = TransportUDP
                      , udSecret = Just sec
                      , udTimeoutMs = 500
                      , udRetries = 0
                      , udMinPoolSize = 1
                      , udMaxPoolSize = 2
                      , udTls = Nothing
                      , udStatusServerProbe = hcFast
                      , udRetransmit = Nothing
                      , udMaxPacketLength = Nothing
                      , udReverseCoa = False
                      , udAttrFilter = Nothing
                      }
                  cfgV1 =
                    baseCfg
                      { cfgUpstreams = [mkUp (SharedSecret "upstream-secret-v1")]
                      }
                  cfgV2 =
                    baseCfg
                      { cfgUpstreams = [mkUp (SharedSecret "upstream-secret-v2")]
                      }
              bracket (startServer cfgV1 Nothing >>= either (fail . T.unpack) pure) stopServer $ \srv -> do
                -- Register a tracked backend driver to verify reload closes evicted drivers
                closedVar <- newTVarIO (0 :: Int)
                let trackedDrv =
                      (newInMemoryAuthBackend Map.empty)
                        { abdClose = atomically (modifyTVar' closedVar (+ 1))
                        }
                registerBackend (serverBackendRegistry srv) (BackendId "ephemeral-backend") trackedDrv

                -- Rotate upstream server's secret to v2 while Airdash still probes with v1 -> target transitions to Dead
                atomically (writeTVar upSecretVar (SharedSecret "upstream-secret-v2"))
                waitUntil 2000 ((== TargetDead) <$> getTargetHealth (serverHealthTracker srv) (TargetId "up-rot"))
                hDead <- getTargetHealth (serverHealthTracker srv) (TargetId "up-rot")
                assertEqual "mismatched secret should mark upstream Dead" TargetDead hDead

                -- Reject enabling disable_udp on hot-reload when UDP listener is bound
                let cfgDisableUdp =
                      cfgV2
                        { cfgListeners = []
                        , cfgUpstreams = []
                        , cfgSecurity = defaultSecurityConfig {secDisableUdp = True}
                        }
                eDis <- reloadServer srv cfgDisableUdp
                case eDis of
                  Left err -> assertBool ("Expected disable_udp reload error, got: " <> T.unpack err) ("disable_udp" `T.isInfixOf` err)
                  Right g -> assertFailure ("Expected disable_udp reload to be rejected, got gen " <> show g)

                -- Reload server to cfgV2 -> StatusServer prober updates to v2, revives to Healthy, and closes evicted backend
                eRel <- reloadServer srv cfgV2
                case eRel of
                  Left err -> assertFailure ("reloadServer cfgV2 failed: " <> T.unpack err)
                  Right gen -> assertEqual "reloadServer bumped generation to 2" 2 gen
                closedCnt <- readTVarIO closedVar
                assertEqual "evicted backend abdClose must be called on reload" 1 closedCnt
                mGone <- lookupBackend (serverBackendRegistry srv) (BackendId "ephemeral-backend")
                assertBool "evicted backend must be removed from registry" (not (isJust mGone))

                -- Verify StatusServer probes succeed with rotated v2 secret and remain TargetHealthy
                threadDelay 200_000
                hRevived <- getTargetHealth (serverHealthTracker srv) (TargetId "up-rot")
                assertEqual "rotated upstream secret must stay TargetHealthy under StatusServer probes" TargetHealthy hRevived
    , testCase "Issue #135: round-robin ID allocation, spoofed UDP reply immunity, per-occurrence decryption, and strict CHAP 0x parsing" $ do
        -- 1. Round-robin ID allocation cursor does not immediately reuse freed ID 0 and wraps 255 -> 0
        let m0 = fullIdMask
        (id1, m1) <- maybe (assertFailure "alloc 1 failed") pure (allocIdFromMaskFrom 0 m0)
        assertEqual "first alloc from 0 is 0" 0 id1
        let mFreed = freeIdInMask id1 m1
        (id2, _) <- maybe (assertFailure "alloc 2 failed") pure (allocIdFromMaskFrom (id1 + 1) mFreed)
        assertEqual "next alloc advances cursor to 1 even though 0 is free" 1 id2
        (idWrap, _) <- maybe (assertFailure "wrap alloc failed") pure (allocIdFromMaskFrom 255 m0)
        assertEqual "alloc starting at 255 returns 255" 255 idWrap
        let mNo255 = snd (maybe (error "impossible") id (allocIdFromMaskFrom 255 m0))
        (idWrapped0, _) <- maybe (assertFailure "wrapped alloc failed") pure (allocIdFromMaskFrom 255 mNo255)
        assertEqual "alloc wraps around from 255 to 0" 0 idWrapped0

        -- 2. Strict CHAP-Password 0x handling: cleartext starting with 0x is CHAP-hashed, 17-byte hex is preserved
        let sec = SharedSecret "issue135-secret"
            reqAuth = Authenticator (BS.replicate 16 0x55)
        pktCleartext0x <-
          either (assertFailure . T.unpack) pure $
            buildClientRequest dict sec AccessRequest 17 reqAuth False [("User-Name", "bob"), ("CHAP-Password", "0xMyPass!")]
        case getAttrByName dict "CHAP-Password" pktCleartext0x of
          Right (Just (ValOctets bs)) -> do
            assertEqual "0xMyPass! must be CHAP-hashed to 17 bytes" 17 (BS.length bs)
            assertEqual "CHAP ident byte matches PacketId" 17 (BS.index bs 0)
            let expectedResp = computeChapResponse 17 "0xMyPass!" (unAuthenticator reqAuth)
            assertEqual "CHAP digest matches cleartext 0xMyPass!" expectedResp (BS.drop 1 bs)
          other -> assertFailure ("Unexpected CHAP-Password for 0xMyPass!: " <> show other)

        let preHashedHex = "0x1100112233445566778899aabbccddeeff"
        pktPreHashed <-
          either (assertFailure . T.unpack) pure $
            buildClientRequest dict sec AccessRequest 17 reqAuth False [("User-Name", "bob"), ("CHAP-Password", preHashedHex)]
        case getAttrByName dict "CHAP-Password" pktPreHashed of
          Right (Just (ValOctets bs)) -> do
            assertEqual "17-byte hex CHAP-Password length" 17 (BS.length bs)
            assertEqual "17-byte hex CHAP-Password first byte preserved" 0x11 (BS.index bs 0)
            assertEqual "17-byte hex CHAP-Password last byte preserved" 0xff (BS.index bs 16)
          other -> assertFailure ("Unexpected CHAP-Password for pre-hashed hex: " <> show other)

        -- 3. Multi-occurrence encrypted attributes: buildClientRequest & decodeResponseAvps decrypt each occurrence distinctly
        pktMultiEnc <-
          either (assertFailure . T.unpack) pure $
            buildClientRequest
              dict
              sec
              AccessAccept
              42
              reqAuth
              False
              [("Tunnel-Password", "1:alpha-secret"), ("Tunnel-Password", "2:beta-secret")]
        let decodedPairs = decodeResponseAvps dict sec reqAuth pktMultiEnc
            tpVals = [v | (k, v) <- decodedPairs, k == "Tunnel-Password"]
        assertEqual "decodeResponseAvps must decrypt each Tunnel-Password occurrence distinctly" ["1:alpha-secret", "2:beta-secret"] tpVals

        -- 4. Spoofed-then-genuine UDP reply immunity in both UpstreamPoolManager (UDP pool) and Airdash.Client
        let startSpoofThenGenuineUdp = do
              let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              sock <- Sock.openSocket ai
              Sock.bind sock (addrAddress ai)
              port <- fromIntegral <$> Sock.socketPort sock
              worker <- async $ forever $ do
                (raw, peer) <- SB.recvFrom sock 4096
                case decodePacket raw of
                  Right req -> do
                    -- First send a spoofed reply with matching PacketId but WRONG Response Authenticator
                    let spoof = mockReplyFor dict (SharedSecret "attacker-wrong-secret") False "spoofed" req
                        genuine = mockReplyFor dict sec False "genuine-ok" req
                    SB.sendAllTo sock (encodePacket spoof) peer `catch` (\(_ :: SomeException) -> pure ())
                    threadDelay 25_000
                    SB.sendAllTo sock (encodePacket genuine) peer `catch` (\(_ :: SomeException) -> pure ())
                  Left _ -> pure ()
              pure (port, sock, worker)
        bracket startSpoofThenGenuineUdp (\(_, s, w) -> cancel w >> Sock.close s) $ \(udpPort, _, _) -> do
          -- 4a. Airdash.Client ignores spoofed datagram and returns genuine reply
          let target = ClientTarget "127.0.0.1" udpPort sec TransportUDP Nothing
              pol = singleShotPolicy 1000
          eCli <- sendClientRequest dict target pol (Just 73) True AccessRequest [("User-Name", "alice")] (\_ _ -> pure ())
          case eCli of
            Left err -> assertFailure ("sendClientRequest failed on spoof-then-genuine UDP: " <> T.unpack err)
            Right res -> do
              assertEqual "client accepted genuine reply" AccessAccept (pktCode (cerResponse res))
              assertBool "client response auth valid" (cerResponseAuthValid res)
              assertEqual "client received genuine Reply-Message" (Right (Just (ValText "genuine-ok"))) (getAttrByName dict "Reply-Message" (cerResponse res))

          -- 4b. UpstreamPoolManager (UDP pool) ignores spoofed datagram and returns genuine reply
          let ud =
                UpstreamDef
                  { udId = TargetId "up-spoof"
                  , udHost = "127.0.0.1"
                  , udPort = udpPort
                  , udTransport = TransportUDP
                  , udSecret = Just sec
                  , udTimeoutMs = 1000
                  , udRetries = 0
                  , udRetransmit = Nothing
                  , udMinPoolSize = 1
                  , udMaxPoolSize = 2
                  , udTls = Nothing
                  , udStatusServerProbe = defaultHealthCheckConfig
                  , udMaxPacketLength = Nothing
                  , udReverseCoa = False
                  , udAttrFilter = Nothing
                  }
          bracket (newUpstreamPoolManager [ud]) closeUpstreamPoolManager $ \mgr -> do
            eUp <-
              sendToUpstream mgr (TargetId "up-spoof") 1000 $ \pid ->
                either (fail . T.unpack) pure $
                  buildClientRequest dict sec AccessRequest pid reqAuth True [("User-Name", "alice")]
            case eUp of
              Left err -> assertFailure ("sendToUpstream failed on spoof-then-genuine UDP: " <> T.unpack err)
              Right resp -> do
                assertEqual "UDP pool accepted genuine reply" AccessAccept (pktCode resp)
                assertEqual "UDP pool received genuine Reply-Message" (Right (Just (ValText "genuine-ok"))) (getAttrByName dict "Reply-Message" resp)
    , testCase "Issue #137: OTLP/gRPC >16 KiB DATA fragmentation, HTTP/gRPC status validation, IPv6 :authority, and Prometheus-only zero queue leak" $ do
        -- 1. IPv6 :authority bracketing
        formatGrpcAuthority "::1" 4317 @?= "[::1]:4317"
        formatGrpcAuthority "2001:db8::10" 4317 @?= "[2001:db8::10]:4317"
        formatGrpcAuthority "[::1]" 4317 @?= "[::1]:4317"
        formatGrpcAuthority "127.0.0.1" 4317 @?= "127.0.0.1:4317"
        formatGrpcAuthority "otel.example.com" 4317 @?= "otel.example.com:4317"

        -- 2. RFC 9113 <=16384B DATA fragmentation
        let big40k = BS.replicate 40000 0x42
            frames = encodeH2DataFrames 1 big40k
        length frames @?= 3
        let parseHdr f =
              ( fromIntegral (BS.index f 0) * 65536 + fromIntegral (BS.index f 1) * 256 + fromIntegral (BS.index f 2) :: Int
              , BS.index f 3
              , BS.index f 4
              , BS.drop 9 f
              )
            parsedFrames = map parseHdr frames
        assertBool "Every DATA frame payload must be <= 16384 bytes" (all (\(l, ty, _, p) -> ty == 0 && l == BS.length p && l <= h2MaxFrameSize) parsedFrames)
        assertEqual "Only the final DATA frame sets END_STREAM" [0, 0, 1] [fl | (_, _, fl, _) <- parsedFrames]
        BS.concat [p | (_, _, _, p) <- parsedFrames] @?= big40k

        -- 3. HPACK response header decoder (indexed + literal + Huffman)
        let okBlock = BS.pack [0x88, 0x00, 11] <> "grpc-status" <> BS.pack [1] <> "0"
        case decodeHpackHeaders [] okBlock of
          Right (_, hdrs) -> hdrs @?= [(":status", "200"), ("grpc-status", "0")]
          Left err -> assertFailure ("decodeHpackHeaders failed: " <> T.unpack err)

        -- 4. Live h2c loopback collector testing >16 KiB payload, non-zero grpc-status, HTTP 500, and missing grpc-status
        let startParamCollector respHdrBlock = do
              frameLensVar <- newTVarIO ([] :: [Int])
              bodyVar <- newTVarIO BS.empty
              let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              sock <- Sock.openSocket ai
              Sock.setSocketOption sock Sock.ReuseAddr 1
              Sock.bind sock (addrAddress ai)
              Sock.listen sock 16
              p <- (fromIntegral <$> Sock.socketPort sock) :: IO Int
              let acceptLoop = do
                    (cSock, _) <- Sock.accept sock
                    _ <- async $ (handleH2 cSock `catch` (\(_ :: SomeException) -> pure ())) >> (Sock.close cSock `catch` (\(_ :: SomeException) -> pure ()))
                    acceptLoop
                  handleH2 cSock = do
                    bs <- socketToByteStream cSock "mock-137"
                    Right pref <- bsReadExact bs 24
                    when (pref == "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") $ do
                      bsWriteAll bs (BS.pack [0, 0, 0, 4, 0, 0, 0, 0, 0])
                      readLoop bs BS.empty
                  readLoop bs dataAcc = do
                    eH <- bsReadExact bs 9
                    case eH of
                      Left _ -> pure ()
                      Right h -> do
                        let fLen = fromIntegral (BS.index h 0) * 65536 + fromIntegral (BS.index h 1) * 256 + fromIntegral (BS.index h 2)
                            fType = BS.index h 3
                            fFlags = BS.index h 4
                        eP <- bsReadExact bs fLen
                        case eP of
                          Left _ -> pure ()
                          Right pl ->
                            case fType of
                              4 -> do
                                when (fFlags == 0) (bsWriteAll bs (BS.pack [0, 0, 0, 4, 1, 0, 0, 0, 0]))
                                readLoop bs dataAcc
                              0 -> do
                                atomically (modifyTVar' frameLensVar (<> [fLen]))
                                let nextAcc = dataAcc <> pl
                                if fFlags `mod` 2 == 1
                                  then do
                                    atomically (writeTVar bodyVar nextAcc)
                                    let pLen = BS.length respHdrBlock
                                        hdrFrame = BS.pack [0, 0, fromIntegral pLen, 1, 5, 0, 0, 0, 1] <> respHdrBlock
                                    bsWriteAll bs hdrFrame
                                    let drain = bsReadExact bs 1 >>= either (const (pure ())) (const drain)
                                    drain
                                  else readLoop bs nextAcc
                              _ -> readLoop bs dataAcc
              w <- async acceptLoop
              pure (p, sock, w, frameLensVar, bodyVar)

        -- 4a. >40 KiB payload fragments into <=16384B frames and succeeds on :status 200 + grpc-status 0
        bracket (startParamCollector okBlock) (\(_, s, w, _, _) -> cancel w >> Sock.close s) $ \(p, _, _, fLensVar, bodyVar) -> do
          eRes <- postOtlpGrpc ("http://127.0.0.1:" <> T.pack (show p)) otlpTracesGrpcPath Map.empty big40k
          eRes @?= Right 0
          fLens <- readTVarIO fLensVar
          assertBool ("Expected >= 3 DATA frames all <= 16384, got: " <> show fLens) (length fLens >= 3 && all (<= 16384) fLens)
          rawBody <- readTVarIO bodyVar
          unframeGrpcMessage rawBody @?= Right big40k

        -- 4b. Non-zero grpc-status (7 = PERMISSION_DENIED) returns Left instead of silently returning Right 0
        let permDeniedBlock = BS.pack [0x88, 0x00, 11] <> "grpc-status" <> BS.pack [1] <> "7"
        bracket (startParamCollector permDeniedBlock) (\(_, s, w, _, _) -> cancel w >> Sock.close s) $ \(p, _, _, _, _) -> do
          eRes <- postOtlpGrpc ("http://127.0.0.1:" <> T.pack (show p)) otlpTracesGrpcPath Map.empty "tiny"
          case eRes of
            Left err -> assertBool ("Expected grpc-status=7 error, got: " <> T.unpack err) ("grpc-status=7" `T.isInfixOf` err)
            Right ok -> assertFailure ("Expected Left on grpc-status=7, got Right " <> show ok)

        -- 4c. HTTP 500 (:status static index 14 = 0x8e) returns Left
        let http500Block = BS.pack [0x8e]
        bracket (startParamCollector http500Block) (\(_, s, w, _, _) -> cancel w >> Sock.close s) $ \(p, _, _, _, _) -> do
          eRes <- postOtlpGrpc ("http://127.0.0.1:" <> T.pack (show p)) otlpTracesGrpcPath Map.empty "tiny"
          case eRes of
            Left err -> assertBool ("Expected HTTP 500 error, got: " <> T.unpack err) ("500" `T.isInfixOf` err)
            Right ok -> assertFailure ("Expected Left on HTTP 500, got Right " <> show ok)

        -- 5. Prometheus-only mode does NOT leak/drop into undrained span/log queues
        let promOnlyCfg =
              defaultTelemetryConfig
                { telPrometheusListen = Just "127.0.0.1:0"
                , telQueueCapacity = 16
                , telSampleRatio = 1.0
                }
        bracket (startTelemetry promOnlyCfg) shutdownTelemetry $ \th -> do
          mapM_
            ( \i -> do
                withSpan th Nothing "prom-only-span" SpanKindServer [] $ \ctx _ ->
                  emitLog th (Just ctx) LogInfo ("log-" <> T.pack (show i)) []
                recordCounter th "airdash.packets.received" 1 [("client", "prom-only")]
            )
            ([1 .. 100] :: [Int])
          stats <- getTelemetryStats th
          tsDroppedSpans stats @?= 0
          tsDroppedLogs stats @?= 0
          tsDroppedMetrics stats @?= 0
          Just reg <- pure (getPrometheusRegistry th)
          promTxt <- renderPrometheusMetrics <$> snapshotPrometheusRegistry reg
          assertBool "Prometheus counter must still record metrics in Prometheus-only mode" ("airdash_packets_received" `T.isInfixOf` promTxt)
    , testCase "Issue #138: strict AttrMutation/packet_codes/validateConfig bounds, Retransmit safety, Accounting reject suppression, and PredAttrEquals multi-AVP & IPv6 matching" $ do
        let mkBaseYaml extraRoute extraUpstream extraClient extraSec =
              BS8.unlines $
                [ "listeners:"
                , "  - name: udp-auth"
                , "    host: 127.0.0.1"
                , "    port: 1812"
                , "    transport: udp"
                , "    role: auth"
                , "clients:"
                , "  - id: c1"
                , "    address: 127.0.0.1/32"
                , "    secret: testing1234567890"
                ]
                  <> extraClient
                  <> [ "upstreams:"
                     , "  - id: u1"
                     , "    host: 127.0.0.1"
                     , "    port: 1812"
                     , "    transport: udp"
                     , "    secret: testing1234567890"
                     ]
                  <> extraUpstream
                  <> extraSec
                  <> [ "routes:"
                     , "  - name: r1"
                     ]
                  <> extraRoute

        -- 1. AttrMutation: reject unknown op & missing value on set/add; allow strip_decoration without attr
        let badOpYaml = mkBaseYaml ["    transforms: [{ op: sett, attr: Filter-Id, value: x }]", "    action: { type: accept }"] [] [] []
            missingSetValYaml = mkBaseYaml ["    transforms: [{ op: set, attr: Filter-Id }]", "    action: { type: accept }"] [] [] []
            missingAddValYaml = mkBaseYaml ["    transforms: [{ op: add, attr: Filter-Id }]", "    action: { type: accept }"] [] [] []
            stripNoAttrYaml = mkBaseYaml ["    transforms: [{ op: strip_decoration }]", "    action: { type: accept }"] [] [] []
        assertBool "Unknown attr mutation op rejected" (either (const True) (const False) (parseConfigYaml badOpYaml))
        assertBool "set without value rejected" (either (const True) (const False) (parseConfigYaml missingSetValYaml))
        assertBool "add without value rejected" (either (const True) (const False) (parseConfigYaml missingAddValYaml))
        cfgStrip <- either (assertFailure . T.unpack) pure (parseConfigYaml stripNoAttrYaml)
        validateConfig cfgStrip @?= Right ()

        -- 2. Numeric packet_codes ["1"] compiles to AccessRequest; "0", "256", and typos rejected
        let numCodeYaml = mkBaseYaml ["    match: { packet_codes: ['1'] }", "    action: { type: accept }"] [] [] []
            zeroCodeYaml = mkBaseYaml ["    match: { packet_codes: ['0'] }", "    action: { type: accept }"] [] [] []
            bigCodeYaml = mkBaseYaml ["    match: { packet_codes: ['256'] }", "    action: { type: accept }"] [] [] []
            typoCodeYaml = mkBaseYaml ["    match: { packet_codes: ['access-reqest'] }", "    action: { type: accept }"] [] [] []
        cfgNum <- either (assertFailure . T.unpack) pure (parseConfigYaml numCodeYaml)
        validateConfig cfgNum @?= Right ()
        let (decNumMatch, _) = runPolicyPure (defaultPureEnv dict sampleContext sampleTime) (compileConfigPolicy cfgNum) (Packet AccessRequest 1 zeroAuthenticator [])
        case decNumMatch of
          DecisionAccept _ -> pure ()
          other -> assertFailure ("Expected packet_codes: ['1'] to match AccessRequest, got: " <> show other)
        assertBool "packet_codes '0' rejected" (either (const True) (const False) (parseConfigYaml zeroCodeYaml >>= validateConfig))
        assertBool "packet_codes '256' rejected" (either (const True) (const False) (parseConfigYaml bigCodeYaml >>= validateConfig))
        assertBool "typo packet_code rejected" (either (const True) (const False) (parseConfigYaml typoCodeYaml >>= validateConfig))

        -- 3. validateConfig bounds: omitted UDP/TCP secret rejected, RadSec secret optional, TCP secret length checked, RadSec 'radsec' client allowed alongside UDP+RadSec
        let omitUdpSec = mkBaseYaml ["    action: { type: forward, targets: [u2] }"] ["  - id: u2", "    host: 127.0.0.1", "    port: 1812", "    transport: udp"] [] []
            omitTcpSec = mkBaseYaml ["    action: { type: forward, targets: [u2] }"] ["  - id: u2", "    host: 127.0.0.1", "    port: 1812", "    transport: tcp"] [] []
            omitRadSec = mkBaseYaml ["    action: { type: forward, targets: [u2] }"] ["  - id: u2", "    host: 127.0.0.1", "    port: 2083", "    transport: radsec"] [] []
            shortTcpSec = mkBaseYaml ["    action: { type: forward, targets: [u2] }"] ["  - id: u2", "    host: 127.0.0.1", "    port: 1812", "    transport: tcp", "    secret: short"] [] ["security:", "  min_udp_secret_bytes: 16"]
        assertBool "Omitted UDP upstream secret rejected" (either (const True) (const False) (parseConfigYaml omitUdpSec >>= validateConfig))
        assertBool "Omitted TCP upstream secret rejected" (either (const True) (const False) (parseConfigYaml omitTcpSec >>= validateConfig))
        cfgRadSec <- either (assertFailure . T.unpack) pure (parseConfigYaml omitRadSec)
        validateConfig cfgRadSec @?= Right ()
        assertBool "Short TCP upstream secret rejected by min_udp_secret_bytes" (either (const True) (const False) (parseConfigYaml shortTcpSec >>= validateConfig))

        -- Mixed UDP + RadSec listener allows 'radsec' client while still rejecting other short clients
        let mixedBase =
              cfgStrip
                { cfgListeners =
                    cfgListeners cfgStrip
                      <> [ListenerConfig "radsec-in" "127.0.0.1" 2083 TransportRadSec RoleAuth (Just (mkTls Nothing Nothing (Just "/tmp/ca.pem") True False Nothing)) Nothing Nothing]
                , cfgClients =
                    cfgClients cfgStrip
                      <> [ClientDef (ClientId "radsec-cli") "RadSec" "127.0.0.1/32" (SharedSecret "radsec") Nothing False Nothing Nothing Nothing]
                , cfgSecurity = defaultSecurityConfig {secMinUdpSecretBytes = 16}
                }
        validateConfig mixedBase @?= Right ()
        let mixedBadShort =
              mixedBase {cfgClients = cfgClients mixedBase <> [ClientDef (ClientId "weak-udp") "Weak" "10.0.0.1/32" (SharedSecret "tiny") Nothing False Nothing Nothing Nothing]}
        assertBool "Short non-radsec client still rejected in mixed UDP+RadSec config" (either (const True) (const False) (validateConfig mixedBadShort))

        -- Duplicate IDs, bad ports, bad CIDR, bad RpcPrimaryOnly/RpcQuorum/PdcDrainInBackground, negative security/timeouts
        assertBool "Duplicate client ID rejected" (either (const True) (const False) (validateConfig (cfgStrip {cfgClients = cfgClients cfgStrip <> cfgClients cfgStrip})))
        assertBool "Duplicate upstream ID rejected" (either (const True) (const False) (validateConfig (cfgStrip {cfgUpstreams = cfgUpstreams cfgStrip <> cfgUpstreams cfgStrip})))
        assertBool "Out-of-range listener port rejected" (either (const True) (const False) (validateConfig (cfgStrip {cfgListeners = [ListenerConfig "bad" "127.0.0.1" 70000 TransportUDP RoleAuth Nothing Nothing Nothing]})))
        assertBool "Zero upstream port rejected" (either (const True) (const False) (validateConfig (cfgStrip {cfgUpstreams = map (\u -> u {udPort = 0}) (cfgUpstreams cfgStrip)})))
        assertBool "Invalid client CIDR rejected" (either (const True) (const False) (validateConfig (cfgStrip {cfgClients = [ClientDef (ClientId "c1") "NAS" "10.0.0.0/33" (SharedSecret "testing1234567890") Nothing False Nothing Nothing Nothing]})))
        assertBool "Negative security timeout rejected" (either (const True) (const False) (validateConfig (cfgStrip {cfgSecurity = defaultSecurityConfig {secRejectDelayMs = -1}})))
        let badPrimaryYaml = mkBaseYaml ["    action: { type: forward, targets: [u1], response_policy: { type: primary_only, primary: u_other } }"] [] [] []
            badQuorumYaml = mkBaseYaml ["    action: { type: forward, targets: [u1], response_policy: { type: quorum, count: 2 } }"] [] [] []
            zeroQuorumYaml = mkBaseYaml ["    action: { type: forward, targets: [u1], response_policy: { type: quorum, count: 0 } }"] [] [] []
        assertBool "primary_only not in targets rejected" (either (const True) (const False) (parseConfigYaml badPrimaryYaml >>= validateConfig))
        assertBool "quorum > target count rejected" (either (const True) (const False) (parseConfigYaml badQuorumYaml >>= validateConfig))
        assertBool "quorum == 0 rejected" (either (const True) (const False) (parseConfigYaml zeroQuorumYaml >>= validateConfig))

        -- 4. Retransmit: max_count=0 & max_duration_ms=0 stops after 1 attempt; max_timeout_ms=0 never overflows; applyAcctDelayTime saturates
        let unboundedPol = defaultClientRetransmitPolicy {rpMaxCount = 0, rpMaxDurationMs = 0, rpMaxTimeoutMs = 0}
        assertBool "attempt 1 allowed when max_count=0 & max_duration_ms=0" (shouldContinueRetransmit unboundedPol 1 0)
        assertBool "attempt 2 stops when max_count=0 & max_duration_ms=0" (not (shouldContinueRetransmit unboundedPol 2 0))
        let hugeDelay = nextRetransmitDelayMs unboundedPol 60 2_000_000_000 0.5
        assertBool ("nextRetransmitDelayMs must stay positive & bounded, got: " <> show hugeDelay) (hugeDelay > 0 && hugeDelay <= 3_600_000 && hugeDelay * 1000 > 0)
        let maxDelayPkt = Packet AccountingRequest 1 zeroAuthenticator [RawAvp 41 (BS.pack [0xff, 0xff, 0xff, 0xf0])]
            satPkt = applyAcctDelayTime dict 100 maxDelayPkt
        getAttrByName dict "Acct-Delay-Time" satPkt @?= Right (Just (ValWord32 maxBound))

        -- 5. realiseDecision suppresses Access-Reject on Accounting-Request (returns Nothing)
        bracket (newUpstreamPoolManager []) closeUpstreamPoolManager $ \pm ->
          bracket (startTelemetry defaultTelemetryConfig) shutdownTelemetry $ \tel ->
            bracket (startHealthTracker dict pm tel []) stopHealthTracker $ \ht -> do
              pinCache <- newChallengePinCache 4 60
              mr <- newMuxRuntime pm ht pinCache tel
              let dummySpanCtx = SpanContext (TraceId "0123456789abcdef0123456789abcdef") (SpanId "0123456789abcdef") False
                  acctReq = Packet AccountingRequest 9 zeroAuthenticator [RawAvp 1 "alice"]
                  authReq = Packet AccessRequest 10 zeroAuthenticator [RawAvp 1 "alice"]
                  coaReq = Packet CoARequest 11 zeroAuthenticator [RawAvp 1 "alice"]
              mAcctRej <- realiseDecision dict Map.empty mr sampleContext dummySpanCtx acctReq (DecisionReject [RawAvp 18 "denied"])
              mAcctRej @?= Nothing
              mAuthRej <- realiseDecision dict Map.empty mr sampleContext dummySpanCtx authReq (DecisionReject [RawAvp 18 "denied"])
              (pktCode <$> mAuthRej) @?= Just AccessReject
              mCoaRej <- realiseDecision dict Map.empty mr sampleContext dummySpanCtx coaReq (DecisionReject [])
              (pktCode <$> mCoaRej) @?= Just CoANak

        -- 6. PredAttrEquals checks all AVP occurrences and uses formatAttrValue / IPv6 equivalence
        ipv6Pkt <-
          either (assertFailure . show) pure $
            setAttrByName dict "Framed-IPv6-Address" (ValIPv6 (maybe (error "ipv6") id (parseIPv6 "2001:db8::1"))) $
              Packet AccessRequest 12 zeroAuthenticator [RawAvp 11 "group-a", RawAvp 11 "group-b"]
        assertBool "PredAttrEquals matches 2nd Filter-Id AVP" (evalPredicate dict sampleContext ipv6Pkt (PredAttrEquals "Filter-Id" "group-b"))
        assertBool "PredAttrEquals matches canonical IPv6" (evalPredicate dict sampleContext ipv6Pkt (PredAttrEquals "Framed-IPv6-Address" "2001:db8::1"))
        assertBool "PredAttrEquals matches expanded IPv6 equivalent" (evalPredicate dict sampleContext ipv6Pkt (PredAttrEquals "Framed-IPv6-Address" "2001:0db8:0000:0000:0000:0000:0000:0001"))
        assertBool "PredAttrEquals rejects non-matching IPv6" (not (evalPredicate dict sampleContext ipv6Pkt (PredAttrEquals "Framed-IPv6-Address" "2001:db8::2")))
    , testCase "Issue #119: RadSec omits RFC 6066 literal IPv4/IPv6 SNI and validates X.509 IP SANs over 127.0.0.1 and ::1" $ do
        -- 1. Pure literal-IP detection and TLS.ClientParams SNI behaviour
        parseLiteralIpBytes "127.0.0.1" @?= Just (BS.pack [127, 0, 0, 1])
        parseLiteralIpBytes "::1" @?= Just (BS.replicate 15 0 <> BS.singleton 1)
        parseLiteralIpBytes "[::1]" @?= Just (BS.replicate 15 0 <> BS.singleton 1)
        parseLiteralIpBytes "radsec.example.com" @?= Nothing

        Right pV4 <- buildClientTlsParams "127.0.0.1" 2083 Nothing
        TLS.clientUseServerNameIndication pV4 @?= False
        fst (TLS.clientServerIdentification pV4) @?= ""

        Right pV6 <- buildClientTlsParams "::1" 2083 Nothing
        TLS.clientUseServerNameIndication pV6 @?= False
        fst (TLS.clientServerIdentification pV6) @?= ""

        Right pDns <- buildClientTlsParams "::1" 2083 (Just (mkTls Nothing Nothing Nothing False False (Just "radsec.example.com")))
        TLS.clientUseServerNameIndication pDns @?= True
        fst (TLS.clientServerIdentification pDns) @?= "radsec.example.com"

        -- 2. Live loopback RadSec over 127.0.0.1 and ::1 with IP SAN vs mismatched IP SAN vs explicit server_name
        withSystemTempDirectory "airdash-119" $ \dir -> do
          let caKey = dir </> "ca.key"
              caCert = dir </> "ca.crt"
              srvGoodKey = dir </> "srv-good.key"
              srvGoodCsr = dir </> "srv-good.csr"
              srvGoodCert = dir </> "srv-good.crt"
              srvGoodExt = dir </> "srv-good.ext"
              srvBadKey = dir </> "srv-bad.key"
              srvBadCsr = dir </> "srv-bad.csr"
              srvBadCert = dir </> "srv-bad.crt"
              srvBadExt = dir </> "srv-bad.ext"
          callProcess "openssl" ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey, "-out", caCert, "-days", "1", "-subj", "/CN=test-ca-119"]
          writeFile srvGoodExt "subjectAltName=IP:127.0.0.1,IP:::1,DNS:radsec.test\n"
          callProcess "openssl" ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", srvGoodKey, "-out", srvGoodCsr, "-subj", "/CN=radsec.test"]
          callProcess "openssl" ["x509", "-req", "-in", srvGoodCsr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", srvGoodCert, "-days", "1", "-extfile", srvGoodExt]
          writeFile srvBadExt "subjectAltName=IP:192.0.2.99\n"
          callProcess "openssl" ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", srvBadKey, "-out", srvBadCsr, "-subj", "/CN=wrong.test"]
          callProcess "openssl" ["x509", "-req", "-in", srvBadCsr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", srvBadCert, "-days", "1", "-extfile", srvBadExt]

          let radsecSec = SharedSecret "radsec"
              runOneRadSec host certPath keyPath mSni = do
                let srvTls = mkTls (Just certPath) (Just keyPath) Nothing False False Nothing
                eLst <- startRadSecListener host 0 srvTls $ \_ raw ->
                  case decodePacket raw of
                    Right req -> pure (Just (encodePacket (mockReplyFor dict radsecSec False "ip-san-ok" req)))
                    Left _ -> pure Nothing
                (port, sock, worker) <- either (assertFailure . T.unpack) pure eLst
                flip finally (Sock.close sock >> cancel worker) $ do
                  let tgt =
                        ClientTarget
                          { ctHost = host
                          , ctPort = port
                          , ctSecret = radsecSec
                          , ctTransport = TransportRadSec
                          , ctTls = Just (mkTls Nothing Nothing (Just caCert) False False mSni)
                          }
                  sendClientRequest dict tgt (singleShotPolicy 2000) Nothing False AccessRequest [("User-Name", "alice")] (\_ _ -> pure ())

          -- 2a. IPv4 literal 127.0.0.1 with matching IP SAN succeeds without server_name
          eV4Ok <- runOneRadSec "127.0.0.1" srvGoodCert srvGoodKey Nothing
          case eV4Ok of
            Right r -> pktCode (cerResponse r) @?= AccessAccept
            Left err -> assertFailure ("Expected IPv4 IP SAN verification to succeed, got: " <> T.unpack err)

          -- 2b. IPv4 literal 127.0.0.1 with mismatched IP SAN MUST fail
          eV4Bad <- runOneRadSec "127.0.0.1" srvBadCert srvBadKey Nothing
          assertBool "Mismatched IPv4 IP SAN must be rejected" (either (const True) (const False) eV4Bad)

          -- 2c. IPv6 literal ::1 with matching IP SAN, mismatched IP SAN, and explicit DNS server_name
          eV6Ok <- runOneRadSec "::1" srvGoodCert srvGoodKey Nothing
          case eV6Ok of
            Right r -> pktCode (cerResponse r) @?= AccessAccept
            Left err -> assertFailure ("Expected IPv6 ::1 IP SAN verification to succeed, got: " <> T.unpack err)

          eV6Bad <- runOneRadSec "::1" srvBadCert srvBadKey Nothing
          assertBool "Mismatched IPv6 ::1 IP SAN must be rejected" (either (const True) (const False) eV6Bad)

          eV6Sni <- runOneRadSec "::1" srvGoodCert srvGoodKey (Just "radsec.test")
          case eV6Sni of
            Right r -> pktCode (cerResponse r) @?= AccessAccept
            Left err -> assertFailure ("Expected IPv6 ::1 with explicit DNS server_name to succeed, got: " <> T.unpack err)
    , testCase "Issue #118: explicit ipv6_only (IPV6_V6ONLY) YAML config and concurrent 0.0.0.0 + :: binds on the same port" $ do
        -- 1. YAML parsing of ipv6_only (omitted, true, false)
        let yaml118 =
              BS8.unlines
                [ "listeners:"
                , "  - name: l-def"
                , "    host: '::'"
                , "    port: 1812"
                , "    transport: udp"
                , "  - name: l-v6only"
                , "    host: '::'"
                , "    port: 1813"
                , "    transport: tcp"
                , "    ipv6_only: true"
                , "  - name: l-dual"
                , "    host: '::'"
                , "    port: 1814"
                , "    transport: udp"
                , "    ipv6_only: false"
                ]
        cfg118 <- either (assertFailure . T.unpack) pure (parseConfigYaml yaml118)
        map lcIpv6Only (cfgListeners cfg118) @?= [Nothing, Just True, Just False]

        -- 2. UDP: bind :: with ipv6_only=Just True, then bind 0.0.0.0 on the exact same port simultaneously
        (udpPort, udpV6Sock, udpV6W) <- startUdpListenerWithOptions (Just True) "::" 0 (\_ _ -> pure Nothing)
        flip finally (Sock.close udpV6Sock >> cancel udpV6W) $ do
          v6Flag <- Sock.getSocketOption udpV6Sock Sock.IPv6Only
          v6Flag @?= 1
          (udpV4Port, udpV4Sock, udpV4W) <- startUdpListenerWithOptions Nothing "0.0.0.0" udpPort (\_ _ -> pure Nothing)
          flip finally (Sock.close udpV4Sock >> cancel udpV4W) $
            udpV4Port @?= udpPort

        -- 3. UDP: explicit ipv6_only=Just False sets IPV6_V6ONLY=0 (dual-stack)
        (_, udpDualSock, udpDualW) <- startUdpListenerWithOptions (Just False) "::" 0 (\_ _ -> pure Nothing)
        flip finally (Sock.close udpDualSock >> cancel udpDualW) $ do
          dualFlag <- Sock.getSocketOption udpDualSock Sock.IPv6Only
          dualFlag @?= 0

        -- 4. TCP: bind :: with sllIpv6Only=Just True, then bind 0.0.0.0 on the exact same port simultaneously
        let v6OnlyLimits = defaultStreamListenerLimits {sllIpv6Only = Just True}
        (tcpPort, tcpV6Sock, tcpV6W) <- startTcpListenerWithLimits "::" 0 (pure v6OnlyLimits) (\_ _ -> pure Nothing)
        flip finally (Sock.close tcpV6Sock >> cancel tcpV6W) $ do
          v6Flag <- Sock.getSocketOption tcpV6Sock Sock.IPv6Only
          v6Flag @?= 1
          (tcpV4Port, tcpV4Sock, tcpV4W) <- startTcpListenerWithLimits "0.0.0.0" tcpPort (pure defaultStreamListenerLimits) (\_ _ -> pure Nothing)
          flip finally (Sock.close tcpV4Sock >> cancel tcpV4W) $
            tcpV4Port @?= tcpPort

        -- 5. Prometheus: bind :: with Just True and 0.0.0.0 on the exact same port simultaneously
        reg <- newPrometheusRegistry
        (promPort, promV6Sock, promV6W) <- startPrometheusServerWithOptions 16 2000 (Just True) "::" 0 reg
        flip finally (Sock.close promV6Sock >> cancel promV6W) $ do
          v6Flag <- Sock.getSocketOption promV6Sock Sock.IPv6Only
          v6Flag @?= 1
          (promV4Port, promV4Sock, promV4W) <- startPrometheusServerWithOptions 16 2000 Nothing "0.0.0.0" promPort reg
          flip finally (Sock.close promV4Sock >> cancel promV4W) $
            promV4Port @?= promPort
    , testCase "Issue #116: RFC 8305 Happy Eyeballs address interleaving, fast TCP fallback across ::1 and 127.0.0.1, and UDP address rotation" $ do
        -- 1. Pure RFC 8305 §4 address-family interleaving
        let mkAi :: Sock.Family -> Int -> AddrInfo
            mkAi fam p =
              Sock.defaultHints
                { addrFamily = fam
                , addrSocketType = Stream
                , addrAddress =
                    case fam of
                      Sock.AF_INET6 -> Sock.SockAddrInet6 (fromIntegral p) 0 (0, 0, 0, 1) 0
                      _ -> Sock.SockAddrInet (fromIntegral p) (Sock.tupleToHostAddress (127, 0, 0, 1))
                }
            v4a = mkAi Sock.AF_INET 1812
            v4b = mkAi Sock.AF_INET 1813
            v6a = mkAi Sock.AF_INET6 2812
            v6b = mkAi Sock.AF_INET6 2813
            v6c = mkAi Sock.AF_INET6 2814
        map addrFamily (interleaveAddrInfos [v6a, v6b]) @?= [Sock.AF_INET6, Sock.AF_INET6]
        map addrFamily (interleaveAddrInfos [v4a, v4b]) @?= [Sock.AF_INET, Sock.AF_INET]
        map addrAddress (interleaveAddrInfos [v4a, v4b, v6a, v6b])
          @?= map addrAddress [v6a, v4a, v6b, v4b]
        map addrAddress (interleaveAddrInfos [v4a, v6a, v6b, v6c])
          @?= map addrAddress [v6a, v4a, v6b, v6c]
        map addrAddress (interleaveAddrInfosWithPreference False [v4a, v6a, v6b])
          @?= map addrAddress [v4a, v6a, v6b]

        -- 2. Live TCP Happy Eyeballs: refused ::1 falls back fast to live 127.0.0.1 listener
        let sec = SharedSecret "happy-eyeballs-116"
        (v4Port, v4Sock, v4Worker) <- startTcpListenerWithLimits "127.0.0.1" 0 (pure defaultStreamListenerLimits) $ \_ raw ->
          case decodePacket raw of
            Right req -> pure (Just (encodePacket (mockReplyFor dict sec False "he-v4-ok" req)))
            Left _ -> pure Nothing
        flip finally (Sock.close v4Sock >> cancel v4Worker) $ do
          -- Obtain a closed IPv6 port (bind ephemeral port then close it immediately)
          deadV6Port <- do
            aiTmp <- resolveAddrOne (Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}) "::1" "0"
            bracket (Sock.openSocket aiTmp) Sock.close $ \s -> do
              Sock.bind s (addrAddress aiTmp)
              fromIntegral <$> Sock.socketPort s
          deadV6Ai <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "::1" (show (deadV6Port :: Int))
          liveV4Ai <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" (show v4Port)
          eDial <- dialTcpAddrsHappyEyeballs 2000 250 [deadV6Ai, liveV4Ai]
          (connSock, winAi) <- either (assertFailure . T.unpack) pure eDial
          flip finally (Sock.close connSock `catch` (\(_ :: SomeException) -> pure ())) $ do
            addrFamily winAi @?= Sock.AF_INET
            bs <- socketToByteStream connSock "he-v4"
            let req = finaliseRequest dict sec True (Packet AccessRequest 1 (Authenticator (BS.replicate 16 0x16)) [RawAvp 1 "he"])
            sendFramedRadius bs (encodePacket req)
            eRaw <- recvFramedRadius bs
            raw <- either (assertFailure . T.unpack) pure eRaw
            resp <- either (assertFailure . show) pure (decodePacket raw)
            pktCode resp @?= AccessAccept

        -- 3. Live TCP Happy Eyeballs: refused 127.0.0.1 falls back fast to live ::1 listener
        (v6Port, v6Sock, v6Worker) <- startTcpListenerWithLimits "::1" 0 (pure defaultStreamListenerLimits) $ \_ raw ->
          case decodePacket raw of
            Right req -> pure (Just (encodePacket (mockReplyFor dict sec False "he-v6-ok" req)))
            Left _ -> pure Nothing
        flip finally (Sock.close v6Sock >> cancel v6Worker) $ do
          deadV4Port <- do
            aiTmp <- resolveAddrOne (Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}) "127.0.0.1" "0"
            bracket (Sock.openSocket aiTmp) Sock.close $ \s -> do
              Sock.bind s (addrAddress aiTmp)
              fromIntegral <$> Sock.socketPort s
          deadV4Ai <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" (show (deadV4Port :: Int))
          liveV6Ai <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "::1" (show v6Port)
          eDial <- dialTcpAddrsHappyEyeballs 2000 250 [deadV4Ai, liveV6Ai]
          (connSock, winAi) <- either (assertFailure . T.unpack) pure eDial
          flip finally (Sock.close connSock `catch` (\(_ :: SomeException) -> pure ())) $ do
            addrFamily winAi @?= Sock.AF_INET6
            bs <- socketToByteStream connSock "he-v6"
            let req = finaliseRequest dict sec True (Packet AccessRequest 2 (Authenticator (BS.replicate 16 0x17)) [RawAvp 1 "he6"])
            sendFramedRadius bs (encodePacket req)
            eRaw <- recvFramedRadius bs
            raw <- either (assertFailure . T.unpack) pure eRaw
            resp <- either (assertFailure . show) pure (decodePacket raw)
            pktCode resp @?= AccessAccept

        -- 4. UDP multi-address rotation across [::1, 127.0.0.1]
        udpV6Ai <- resolveAddrOne (Sock.defaultHints {addrSocketType = Datagram}) "::1" "1812"
        udpV4Ai <- resolveAddrOne (Sock.defaultHints {addrSocketType = Datagram}) "127.0.0.1" "1812"
        eU0 <- dialUdpAddrsFallback 0 [udpV6Ai, udpV4Ai]
        (s0, a0) <- either (assertFailure . T.unpack) pure eU0
        Sock.close s0
        addrFamily a0 @?= Sock.AF_INET6
        eU1 <- dialUdpAddrsFallback 1 [udpV6Ai, udpV4Ai]
        (s1, a1) <- either (assertFailure . T.unpack) pure eU1
        Sock.close s1
        addrFamily a1 @?= Sock.AF_INET
    , testCase "Issue #120: live IPv6 (::1) end-to-end integration tests for UDP, TCP, RadSec mTLS, Prometheus, and Airdash.Client" $ do
        -- Gracefully skip on hosts without IPv6 loopback support
        v6Ready <-
          ( do
              ai <- resolveAddrOne (Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}) "::1" "0"
              bracket (Sock.openSocket ai) Sock.close $ \s -> Sock.bind s (addrAddress ai) >> pure True
          )
            `catch` (\(_ :: SomeException) -> pure False)
        when v6Ready $ do
          let udpSec = SharedSecret "ipv6-udp-secret-1234"
              tcpSec = SharedSecret "ipv6-tcp-secret-1234"
              radsecSec = SharedSecret "radsec"
          -- 1. Start ::1 mock UDP upstream, ::1 mock TCP upstream, and ::1 mock RadSec upstream
          (upUdpPort, upUdpSock, upUdpW) <-
            startUdpListenerWithOptions Nothing "::1" 0 $ \_ raw ->
              case decodePacket raw of
                Right req -> pure (Just (encodePacket (mockReplyFor dict udpSec False "v6-udp-upstream" req)))
                Left _ -> pure Nothing
          flip finally (Sock.close upUdpSock >> cancel upUdpW) $ do
            (upTcpPort, upTcpSock, upTcpW) <-
              startTcpListenerWithLimits "::1" 0 (pure defaultStreamListenerLimits) $ \_ raw ->
                case decodePacket raw of
                  Right req -> pure (Just (encodePacket (mockReplyFor dict tcpSec False "v6-tcp-upstream" req)))
                  Left _ -> pure Nothing
            flip finally (Sock.close upTcpSock >> cancel upTcpW) $ do
              withSystemTempDirectory "airdash-120" $ \dir -> do
                let caKey = dir </> "ca.key"
                    caCert = dir </> "ca.crt"
                    srvKey = dir </> "srv.key"
                    srvCsr = dir </> "srv.csr"
                    srvCert = dir </> "srv.crt"
                    srvExt = dir </> "srv.ext"
                    cliKey = dir </> "cli.key"
                    cliCsr = dir </> "cli.csr"
                    cliCert = dir </> "cli.crt"
                    cliExt = dir </> "cli.ext"
                callProcess "openssl" ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey, "-out", caCert, "-days", "1", "-subj", "/CN=ipv6-ca-120"]
                writeFile srvExt "subjectAltName=DNS:radsec-v6.test,IP:::1\nextendedKeyUsage=serverAuth\n"
                callProcess "openssl" ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", srvKey, "-out", srvCsr, "-subj", "/CN=radsec-v6.test"]
                callProcess "openssl" ["x509", "-req", "-in", srvCsr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", srvCert, "-days", "1", "-extfile", srvExt]
                writeFile cliExt "extendedKeyUsage=clientAuth\n"
                callProcess "openssl" ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", cliKey, "-out", cliCsr, "-subj", "/CN=radsec-v6-client"]
                callProcess "openssl" ["x509", "-req", "-in", cliCsr, "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", cliCert, "-days", "1", "-extfile", cliExt]

                let upRadSecTls = mkTls (Just srvCert) (Just srvKey) (Just caCert) True False Nothing
                eUpRadSec <-
                  startRadSecListener "::1" 0 upRadSecTls $ \_ raw ->
                    case decodePacket raw of
                      Right req -> pure (Just (encodePacket (mockReplyFor dict radsecSec False "v6-radsec-upstream" req)))
                      Left _ -> pure Nothing
                (upRadSecPort, upRadSecSock, upRadSecW) <- either (assertFailure . T.unpack) pure eUpRadSec
                flip finally (Sock.close upRadSecSock >> cancel upRadSecW) $ do
                  -- 2. Start full Airdash proxy server with ::1 UDP, TCP, and RadSec mTLS listeners & ::1/128 clients
                  let srvCfg =
                        AirdashConfig
                          { cfgDictionaries = []
                          , cfgListeners =
                              [ ListenerConfig "v6-udp" "::1" 0 TransportUDP RoleAuth Nothing (Just True) Nothing
                              , ListenerConfig "v6-tcp" "::1" 0 TransportTCP RoleAuth Nothing (Just True) Nothing
                              , ListenerConfig "v6-radsec" "::1" 0 TransportRadSec RoleRadSec (Just (mkTls (Just srvCert) (Just srvKey) (Just caCert) True False Nothing)) (Just True) Nothing
                              ]
                          , cfgClients =
                              [ ClientDef (ClientId "v6-nas") "IPv6 NAS" "::1/128" udpSec Nothing False Nothing Nothing Nothing
                              ]
                          , cfgUpstreams =
                              [ UpstreamDef (TargetId "up-v6-udp") "::1" upUdpPort TransportUDP (Just udpSec) 2000 1 1 4 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
                              , UpstreamDef (TargetId "up-v6-tcp") "::1" upTcpPort TransportTCP (Just tcpSec) 2000 1 1 4 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
                              , UpstreamDef (TargetId "up-v6-radsec") "::1" upRadSecPort TransportRadSec Nothing 2000 1 1 4 (Just (mkTls (Just cliCert) (Just cliKey) (Just caCert) False False (Just "radsec-v6.test"))) defaultHealthCheckConfig Nothing Nothing False Nothing
                              ]
                          , cfgBackends = []
                          , cfgRoutes =
                              [ RouteConfig "r-udp" (RouteMatchConfig Nothing Nothing (Just "udp.v6") Nothing [] Map.empty) [] (ActionForward (ForwardActionConfig [TargetId "up-v6-udp"] RpcFirstResponse AmcFromPrimary PdcCancelRemaining False False True)) Nothing
                              , RouteConfig "r-tcp" (RouteMatchConfig Nothing Nothing (Just "tcp.v6") Nothing [] Map.empty) [] (ActionForward (ForwardActionConfig [TargetId "up-v6-tcp"] RpcFirstResponse AmcFromPrimary PdcCancelRemaining False False True)) Nothing
                              , RouteConfig "r-radsec" (RouteMatchConfig Nothing Nothing (Just "radsec.v6") Nothing [] Map.empty) [] (ActionForward (ForwardActionConfig [TargetId "up-v6-radsec"] RpcFirstResponse AmcFromPrimary PdcCancelRemaining False False True)) Nothing
                              ]
                          , cfgDedup = DedupConfig 4 5 64
                          , cfgStatePin = StatePinConfig 4 60 64
                          , cfgSecurity = defaultSecurityConfig
                          , cfgTelemetry = defaultTelemetryConfig
                          , cfgAdmin = Nothing
                          , cfgSessions = defaultSessionConfig
                          , cfgDetailWal = defaultDetailWalConfig
                          , cfgAttrFilters = Map.empty
                          , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                          }
                  eSrv <- startServer srvCfg Nothing
                  srv <- either (assertFailure . T.unpack) pure eSrv
                  flip finally (stopServer srv) $ do
                    let ports = serverBoundPorts srv
                        udpPort = ports Map.! "v6-udp"
                        tcpPort = ports Map.! "v6-tcp"
                        radsecPort = ports Map.! "v6-radsec"

                    -- 3a. UDP over ::1 via Airdash.Client
                    eUdpRes <-
                      sendClientRequest
                        dict
                        (ClientTarget "::1" udpPort udpSec TransportUDP Nothing)
                        (singleShotPolicy 2000)
                        Nothing
                        True
                        AccessRequest
                        [("User-Name", "alice@udp.v6")]
                        (\_ _ -> pure ())
                    udpRes <- either (assertFailure . T.unpack) pure eUdpRes
                    pktCode (cerResponse udpRes) @?= AccessAccept
                    cerResponseAuthValid udpRes @?= True
                    getAttrByName dict "Reply-Message" (cerResponse udpRes) @?= Right (Just (ValText "v6-udp-upstream"))

                    -- 3b. TCP over ::1 via Airdash.Client
                    eTcpRes <-
                      sendClientRequest
                        dict
                        (ClientTarget "::1" tcpPort udpSec TransportTCP Nothing)
                        (singleShotPolicy 2000)
                        Nothing
                        True
                        AccessRequest
                        [("User-Name", "alice@tcp.v6")]
                        (\_ _ -> pure ())
                    tcpRes <- either (assertFailure . T.unpack) pure eTcpRes
                    pktCode (cerResponse tcpRes) @?= AccessAccept
                    cerResponseAuthValid tcpRes @?= True
                    getAttrByName dict "Reply-Message" (cerResponse tcpRes) @?= Right (Just (ValText "v6-tcp-upstream"))

                    -- 3c. RadSec mTLS over ::1 via Airdash.Client (using tls.server_name)
                    eRsRes <-
                      sendClientRequest
                        dict
                        (ClientTarget "::1" radsecPort udpSec TransportRadSec (Just (mkTls (Just cliCert) (Just cliKey) (Just caCert) False False (Just "radsec-v6.test"))))
                        (singleShotPolicy 3000)
                        Nothing
                        True
                        AccessRequest
                        [("User-Name", "alice@radsec.v6")]
                        (\_ _ -> pure ())
                    rsRes <- either (assertFailure . T.unpack) pure eRsRes
                    pktCode (cerResponse rsRes) @?= AccessAccept
                    cerResponseAuthValid rsRes @?= True
                    getAttrByName dict "Reply-Message" (cerResponse rsRes) @?= Right (Just (ValText "v6-radsec-upstream"))

                  -- 4. Prometheus scrape over [::1]:0 via parseListenHostPort + startPrometheusServer
                  (promHost, promCfgPort) <- either (assertFailure . T.unpack) pure (parseListenHostPort "[::1]:0")
                  promHost @?= "::1"
                  promCfgPort @?= 0
                  reg <- newPrometheusRegistry
                  observePrometheusMetric reg (MetricPoint "airdash.ipv6.test" MetricCounter 7.0 0 [("family", "ipv6")])
                  (promPort, promSock, promW) <- startPrometheusServer promHost promCfgPort reg
                  flip finally (Sock.close promSock >> cancel promW) $ do
                    aiProm <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "::1" (show promPort)
                    bracket (Sock.openSocket aiProm) Sock.close $ \s -> do
                      Sock.connect s (addrAddress aiProm)
                      SB.sendAll s "GET /metrics HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n"
                      body <- SB.recv s 8192
                      assertBool ("Expected 200 OK over ::1, got: " <> show body) ("200 OK" `BS.isInfixOf` body)
                      assertBool ("Expected ipv6 metric in /metrics response, got: " <> show body) ("airdash_ipv6_test{family=\"ipv6\"} 7.0" `BS.isInfixOf` body)
    , testCase "Issue #145: telemetry PII redaction/hashing, airdash-client --secret-file/AIRDASH_SECRET, and YAML file/env secret loading" $ do
        -- 1. Pure PII sanitization & TelemetryConfig Show redaction of telPiiHashKey
        sanitisePii PiiRaw Nothing "alice@corp" @?= "alice@corp"
        sanitisePii PiiRedact Nothing "alice@corp" @?= "[redacted]"
        let hNoKey = sanitisePii PiiHash Nothing "alice@corp"
            hKeyed = sanitisePii PiiHash (Just "pepper-145") "alice@corp"
        assertBool "PiiHash emits sha256: prefix" ("sha256:" `T.isPrefixOf` hNoKey)
        assertBool "Keyed PiiHash differs from unkeyed hash" (hNoKey /= hKeyed)
        let telWithKey = defaultTelemetryConfig {telPiiMode = PiiHash, telPiiHashKey = Just "SUPER_PII_KEY_145"}
        assertBool "Show TelemetryConfig must redact telPiiHashKey" (not ("SUPER_PII_KEY_145" `T.isInfixOf` T.pack (show telWithKey)))

        -- 2. Live server with PiiRedact & PiiHash: verify no raw User-Name or peer IP in spans or access logs
        let runPiiServer mode mKey = do
              let sec = SharedSecret "pii-test-secret-1234"
                  srvCfg =
                    AirdashConfig
                      { cfgDictionaries = []
                      , cfgListeners = [ListenerConfig "udp-pii" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                      , cfgClients = [ClientDef (ClientId "c-pii") "NAS" "127.0.0.1/32" sec Nothing False Nothing Nothing Nothing]
                      , cfgUpstreams = []
                      , cfgBackends = []
                      , cfgRoutes = [RouteConfig "accept" (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty) [] (ActionAccept []) Nothing]
                      , cfgDedup = DedupConfig 4 5 64
                      , cfgStatePin = StatePinConfig 4 60 64
                      , cfgSecurity = defaultSecurityConfig
                      , cfgAdmin = Nothing
                      , cfgSessions = defaultSessionConfig
                      , cfgDetailWal = defaultDetailWalConfig
                      , cfgAttrFilters = Map.empty
                      , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                      , cfgTelemetry =
                          defaultTelemetryConfig
                            { telEnableInMemory = True
                            , telLogRequests = True
                            , telSampleRatio = 1.0
                            , telFlushIntervalMs = 20
                            , telPiiMode = mode
                            , telPiiHashKey = mKey
                            }
                      }
              eSrv <- startServer srvCfg Nothing
              srv <- either (assertFailure . T.unpack) pure eSrv
              flip finally (stopServer srv) $ do
                let port = serverBoundPorts srv Map.! "udp-pii"
                eRes <-
                  sendClientRequest
                    dict
                    (ClientTarget "127.0.0.1" port sec TransportUDP Nothing)
                    (singleShotPolicy 2000)
                    Nothing
                    True
                    AccessRequest
                    [("User-Name", "alice-pii@secret.corp")]
                    (\_ _ -> pure ())
                res <- either (assertFailure . T.unpack) pure eRes
                pktCode (cerResponse res) @?= AccessAccept
                flushTelemetry (serverTelemetry srv)
                Just im <- pure (getInMemoryTelemetry (serverTelemetry srv))
                logs <- readTVarIO (imLogs im)
                spans <- readTVarIO (imSpans im)
                pure (logs, spans)

        (redLogs, redSpans) <- runPiiServer PiiRedact Nothing
        assertBool "Expected access log under PiiRedact" (not (null redLogs))
        assertBool "Raw User-Name must NOT appear in log body under PiiRedact" (all (\l -> not ("alice-pii@secret.corp" `T.isInfixOf` lrBody l)) redLogs)
        assertBool "Raw User-Name must NOT appear in log attrs under PiiRedact" (all (\l -> all (\(_, v) -> not ("alice-pii@secret.corp" `T.isInfixOf` v)) (lrAttributes l)) redLogs)
        assertBool "Raw peer IP must NOT appear in log attrs under PiiRedact" (all (\l -> lookup "radius.peer" (lrAttributes l) `elem` [Nothing, Just "[redacted]"]) redLogs)
        assertBool "Raw User-Name must NOT appear in span attrs under PiiRedact" (all (\s -> all (\(_, v) -> not ("alice-pii@secret.corp" `T.isInfixOf` v)) (spanAttributes s)) redSpans)
        assertBool "radius.user redacted in access log" (any (\l -> lookup "radius.user" (lrAttributes l) == Just "[redacted]") redLogs)

        (hashLogs, _) <- runPiiServer PiiHash (Just "pepper-145")
        let expectedUserHash = sanitisePii PiiHash (Just "pepper-145") "alice-pii@secret.corp"
        assertBool "Raw User-Name must NOT appear in log body under PiiHash" (all (\l -> not ("alice-pii@secret.corp" `T.isInfixOf` lrBody l)) hashLogs)
        assertBool "Hashed radius.user present in access log" (any (\l -> lookup "radius.user" (lrAttributes l) == Just expectedUserHash) hashLogs)

        -- 3. airdash-client resolveClientSecret: --secret-file, AIRDASH_SECRET, mutual exclusion, RadSec default
        withSystemTempDirectory "airdash-145" $ \dir -> do
          let cliSecFile = dir </> "client.secret"
              nasSecFile = dir </> "nas.secret"
              restKeyFile = dir </> "rest.key"
          BS.writeFile cliSecFile "file-client-secret-1234\r\n"
          BS.writeFile nasSecFile "nas-file-secret-12345678\n"
          BS.writeFile restKeyFile "rest-file-token-9999\n"

          resolveClientSecret Nothing (Just cliSecFile) (Just "env-sec") TransportUDP >>= (@?= Right (SharedSecret "file-client-secret-1234"))
          resolveClientSecret Nothing Nothing (Just "env-secret-1234") TransportUDP >>= (@?= Right (SharedSecret "env-secret-1234"))
          resolveClientSecret Nothing Nothing Nothing TransportRadSec >>= (@?= Right (SharedSecret "radsec"))
          eBoth <- resolveClientSecret (Just "cli") (Just cliSecFile) Nothing TransportUDP
          assertBool "--secret and --secret-file mutually exclusive" (either (const True) (const False) eBoth)
          eMissing <- resolveClientSecret Nothing Nothing Nothing TransportUDP
          assertBool "Missing secret on UDP fails closed" (either (const True) (const False) eMissing)

          -- 4. YAML file/env secret loading across clients, upstreams, REST headers, OTLP headers, and pii_hash_key
          setEnv "AIRDASH_TEST_145_UP_SEC" "upstream-env-secret-123456"
          setEnv "AIRDASH_TEST_145_OTLP_TOK" "otlp-bearer-tok-145"
          setEnv "AIRDASH_TEST_145_PII_KEY" "pii-env-pepper-145"
          flip
            finally
            ( unsetEnv "AIRDASH_TEST_145_UP_SEC"
                >> unsetEnv "AIRDASH_TEST_145_OTLP_TOK"
                >> unsetEnv "AIRDASH_TEST_145_PII_KEY"
            )
            $ do
              let cfgYaml =
                    BS8.unlines
                      [ "listeners:"
                      , "  - name: udp-145"
                      , "    host: 127.0.0.1"
                      , "    port: 1812"
                      , "    transport: udp"
                      , "clients:"
                      , "  - id: c-file"
                      , "    address: 127.0.0.1/32"
                      , "    secret_file: " <> BS8.pack nasSecFile
                      , "upstreams:"
                      , "  - id: u-env"
                      , "    host: 127.0.0.1"
                      , "    port: 1812"
                      , "    transport: udp"
                      , "    secret_env: AIRDASH_TEST_145_UP_SEC"
                      , "backends:"
                      , "  - id: rest-145"
                      , "    type: rest"
                      , "    base_url: https://auth.internal"
                      , "    headers:"
                      , "      X-Api-Key: file:" <> BS8.pack restKeyFile
                      , "security:"
                      , "  min_udp_secret_bytes: 16"
                      , "telemetry:"
                      , "  pii_mode: hash"
                      , "  pii_hash_key: env:AIRDASH_TEST_145_PII_KEY"
                      , "  otlp_headers:"
                      , "    Authorization: \"Bearer ${AIRDASH_TEST_145_OTLP_TOK}\""
                      ]
              cfgFile <- pure (dir </> "airdash-145.yaml")
              BS.writeFile cfgFile cfgYaml
              cfgLoaded <- loadConfigFile cfgFile >>= either (assertFailure . T.unpack) pure
              map cdSecret (cfgClients cfgLoaded) @?= [SharedSecret "nas-file-secret-12345678"]
              map udSecret (cfgUpstreams cfgLoaded) @?= [Just (SharedSecret "upstream-env-secret-123456")]
              case cfgBackends cfgLoaded of
                [BackendRest _ rcfg] -> Map.lookup "X-Api-Key" (rbcHeaders rcfg) @?= Just "rest-file-token-9999"
                other -> assertFailure ("Expected 1 REST backend, got: " <> show other)
              Map.lookup "Authorization" (telOtlpHeaders (cfgTelemetry cfgLoaded)) @?= Just "Bearer otlp-bearer-tok-145"
              telPiiMode (cfgTelemetry cfgLoaded) @?= PiiHash
              telPiiHashKey (cfgTelemetry cfgLoaded) @?= Just "pii-env-pepper-145"

              -- Missing env var fails closed
              let badEnvYaml =
                    BS8.unlines
                      [ "clients:"
                      , "  - id: c-bad"
                      , "    address: 127.0.0.1/32"
                      , "    secret_env: AIRDASH_DEFINITELY_UNSET_VAR_145"
                      ]
              eBadEnv <- parseConfigYamlWithSecrets badEnvYaml
              assertBool "Unset secret_env fails closed" (either (const True) (const False) eBadEnv)
    , testCase "Issue #143: per-IP TCP connection cap, passive circuit breaker with half-open recovery, non-blocking reject delay, auth-failure throttling, and UDP pre-filtering" $ do
        -- 1. Per-IP TCP connection cap (sllMaxConnectionsPerIp=1 while total cap=10)
        rejReasons <- newTVarIO ([] :: [Text])
        let perIpLimits =
              defaultStreamListenerLimits
                { sllMaxConnections = 10
                , sllMaxConnectionsPerIp = 1
                , sllReadTimeoutMs = 5000
                , sllOnConnRejected = \r -> atomically (modifyTVar' rejReasons (<> [r]))
                }
        (tcpPort, tcpSock, tcpWorker) <- startTcpListenerWithLimits "127.0.0.1" 0 (pure perIpLimits) (\_ _ -> pure Nothing)
        flip finally (Sock.close tcpSock >> cancel tcpWorker) $ do
          ai <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" (show tcpPort)
          bracket (Sock.openSocket ai) Sock.close $ \c1 -> do
            Sock.connect c1 (addrAddress ai)
            threadDelay 40_000
            bracket (Sock.openSocket ai) Sock.close $ \c2 -> do
              Sock.connect c2 (addrAddress ai)
              waitUntil 1000 (("max_connections_per_ip" `elem`) <$> readTVarIO rejReasons)
              rs <- readTVarIO rejReasons
              assertBool ("Expected max_connections_per_ip rejection, got: " <> show rs) ("max_connections_per_ip" `elem` rs)

        -- 2. Passive circuit breaker trips on consecutive traffic failures and recovers via half-open
        let cbHc = defaultHealthCheckConfig {hcPassiveFailureThreshold = 2, hcCircuitOpenMs = 150}
            cbUd = UpstreamDef (TargetId "cb-up") "127.0.0.1" 1812 TransportUDP (Just (SharedSecret "cb-secret-123456")) 1000 0 1 2 Nothing cbHc Nothing Nothing False Nothing
        bracket (newUpstreamPoolManager [cbUd]) closeUpstreamPoolManager $ \pm ->
          bracket (startTelemetry (defaultTelemetryConfig {telEnableInMemory = True, telFlushIntervalMs = 20})) shutdownTelemetry $ \tel ->
            bracket (startHealthTracker dict pm tel [cbUd]) stopHealthTracker $ \ht -> do
              getTargetHealth ht (TargetId "cb-up") >>= (@?= TargetHealthy)
              recordTargetOutcome ht (TargetId "cb-up") False
              getTargetHealth ht (TargetId "cb-up") >>= (@?= TargetHealthy)
              recordTargetOutcome ht (TargetId "cb-up") False
              getTargetHealth ht (TargetId "cb-up") >>= (@?= TargetDead)
              -- After 150ms cooldown, enters half-open (TargetZombie 1)
              threadDelay 180_000
              getTargetHealth ht (TargetId "cb-up") >>= (@?= TargetZombie 1)
              -- Successful trial restores TargetHealthy
              recordTargetOutcome ht (TargetId "cb-up") True
              getTargetHealth ht (TargetId "cb-up") >>= (@?= TargetHealthy)

        -- 3. Non-blocking secRejectDelayMs does NOT pin max_inflight_requests=1, and auth_fail_max_per_min throttles mallory without blocking alice
        let sec = SharedSecret "traffic-prot-secret-143"
            srvCfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "udp-143" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "c-143") "NAS" "127.0.0.1/32" sec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = DedupConfig 4 5 64
                , cfgStatePin = StatePinConfig 4 60 64
                , cfgSecurity =
                    defaultSecurityConfig
                      { secMaxInFlightRequests = 1
                      , secRejectDelayMs = 250
                      , secAuthFailMaxPerMin = 2
                      }
                , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True, telFlushIntervalMs = 20}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
            pol :: Policy
            pol pkt = do
              case getAttrByName dict "User-Name" pkt of
                Right (Just (ValText "alice")) -> pure (DecisionAccept [])
                _ -> pure (DecisionReject [RawAvp 18 "denied"])
        eSrv <- runServerWithPolicy srvCfg pol
        srv <- either (assertFailure . T.unpack) pure eSrv
        flip finally (stopServer srv) $ do
          let port = serverBoundPorts srv Map.! "udp-143"
          -- 3a. Fire delayed reject for mallory, then immediately fire alice while mallory's 250ms reject delay is sleeping
          aMallory1 <-
            async $
              sendClientRequest dict (ClientTarget "127.0.0.1" port sec TransportUDP Nothing) (singleShotPolicy 2000) (Just 1) True AccessRequest [("User-Name", "mallory")] (\_ _ -> pure ())
          threadDelay 40_000
          tAlice0 <- getMonotonicTimeNSec
          eAlice <- sendClientRequest dict (ClientTarget "127.0.0.1" port sec TransportUDP Nothing) (singleShotPolicy 2000) (Just 2) True AccessRequest [("User-Name", "alice")] (\_ _ -> pure ())
          tAlice1 <- getMonotonicTimeNSec
          aliceRes <- either (assertFailure . T.unpack) pure eAlice
          pktCode (cerResponse aliceRes) @?= AccessAccept
          let aliceMs = fromIntegral (tAlice1 - tAlice0) / (1_000_000 :: Double)
          assertBool ("Valid request should not wait behind reject_delay_ms (took " <> show aliceMs <> "ms)") (aliceMs < 150)
          mallory1 <- wait aMallory1 >>= either (assertFailure . T.unpack) pure
          pktCode (cerResponse mallory1) @?= AccessReject

          -- 3b. Second failure exhausts mallory's 2/min budget; third triggers airdash.auth.throttled
          mallory2 <- sendClientRequest dict (ClientTarget "127.0.0.1" port sec TransportUDP Nothing) (singleShotPolicy 2000) (Just 3) True AccessRequest [("User-Name", "mallory")] (\_ _ -> pure ()) >>= either (assertFailure . T.unpack) pure
          pktCode (cerResponse mallory2) @?= AccessReject
          mallory3 <- sendClientRequest dict (ClientTarget "127.0.0.1" port sec TransportUDP Nothing) (singleShotPolicy 2000) (Just 4) True AccessRequest [("User-Name", "mallory")] (\_ _ -> pure ()) >>= either (assertFailure . T.unpack) pure
          pktCode (cerResponse mallory3) @?= AccessReject
          flushTelemetry (serverTelemetry srv)
          Just im <- pure (getInMemoryTelemetry (serverTelemetry srv))
          ms <- readTVarIO (imMetrics im)
          assertBool "Expected airdash.auth.throttled counter after exceeding auth_fail_max_per_min" (any (\m -> mpName m == "airdash.auth.throttled") ms)

        -- 4. UDP peer pre-filtering skips spawning per-datagram handler for rejected peers
        policyHits <- newIORef (0 :: Int)
        (udpPort, udpSock, udpW) <-
          startUdpListenerWithFilter Nothing (\_ -> pure False) "127.0.0.1" 0 $ \_ _ -> do
            writeIORef policyHits 1
            pure Nothing
        flip finally (Sock.close udpSock >> cancel udpW) $ do
          aiUdp <- resolveAddrOne (Sock.defaultHints {addrSocketType = Datagram}) "127.0.0.1" (show udpPort)
          bracket (Sock.openSocket aiUdp) Sock.close $ \s -> do
            Sock.connect s (addrAddress aiUdp)
            SB.sendAll s (BS.replicate 20 0x01)
          threadDelay 50_000
          hits <- readIORef policyHits
          assertEqual "Pre-filtered UDP datagram must never invoke onDatagram handler" 0 hits
    , testCase "Issue #142: graceful shutdown draining across UDP/TCP/RadSec, bounded forced timeout, and sd_notify" $ do
        -- 1. Config default, YAML parsing, and negative-value rejection for shutdown_drain_timeout_ms
        secShutdownDrainTimeoutMs defaultSecurityConfig @?= 5000
        let mkDrainYaml drainVal =
              BS8.unlines
                [ "listeners:"
                , "  - name: udp-142"
                , "    host: 127.0.0.1"
                , "    port: 1812"
                , "    transport: udp"
                , "    role: auth"
                , "clients:"
                , "  - id: c142"
                , "    address: 127.0.0.1/32"
                , "    secret: testing1234567890"
                , "security:"
                , "  shutdown_drain_timeout_ms: " <> drainVal
                , "routes:"
                , "  - name: accept-all"
                , "    action: { type: accept }"
                ]
        cfgDrainOk <- either (assertFailure . T.unpack) pure (parseConfigYaml (mkDrainYaml "2500"))
        validateConfig cfgDrainOk @?= Right ()
        secShutdownDrainTimeoutMs (cfgSecurity cfgDrainOk) @?= 2500
        assertBool
          "Negative shutdown_drain_timeout_ms must fail validation"
          (either (const True) (const False) (parseConfigYaml (mkDrainYaml "-1") >>= validateConfig))

        -- 2. Live UDP + TCP + RadSec in-flight request draining + idle RadSec clean EOF during stopServer
        withSystemTempDirectory "airdash-142-drain" $ \tmpDir -> do
          let srvCert = tmpDir </> "srv.crt"
              srvKey = tmpDir </> "srv.key"
          callProcess
            "openssl"
            [ "req"
            , "-x509"
            , "-newkey"
            , "rsa:2048"
            , "-nodes"
            , "-keyout"
            , srvKey
            , "-out"
            , srvCert
            , "-days"
            , "1"
            , "-subj"
            , "/CN=127.0.0.1"
            ]
          let upSec = SharedSecret "upstream-142-secret"
              cliSec = SharedSecret "client-142-secret"
          upHits <- newTVarIO (0 :: Int)
          bracket (startMockUdpUpstream dict upSec upHits False 250_000 "drained-ok") (\(_, s, w) -> cancel w >> Sock.close s) $ \(upPort, _, _) -> do
            let srvTls = mkTls (Just srvCert) (Just srvKey) Nothing False False Nothing
                cliTls = mkTls Nothing Nothing Nothing False True (Just "127.0.0.1")
                cfg =
                  AirdashConfig
                    { cfgDictionaries = []
                    , cfgListeners =
                        [ ListenerConfig "udp-drain" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                        , ListenerConfig "tcp-drain" "127.0.0.1" 0 TransportTCP RoleAuth Nothing Nothing Nothing
                        , ListenerConfig "radsec-drain" "127.0.0.1" 0 TransportRadSec RoleAuth (Just srvTls) Nothing Nothing
                        ]
                    , cfgClients =
                        [ ClientDef (ClientId "c-142") "Test NAS" "127.0.0.1/32" cliSec Nothing False Nothing Nothing Nothing
                        ]
                    , cfgUpstreams =
                        [ UpstreamDef
                            { udId = TargetId "slow-up"
                            , udHost = "127.0.0.1"
                            , udPort = upPort
                            , udTransport = TransportUDP
                            , udSecret = Just upSec
                            , udTimeoutMs = 3000
                            , udRetries = 0
                            , udRetransmit = Nothing
                            , udMinPoolSize = 1
                            , udMaxPoolSize = 4
                            , udTls = Nothing
                            , udStatusServerProbe = defaultHealthCheckConfig
                            , udMaxPacketLength = Nothing
                            , udReverseCoa = False
                            , udAttrFilter = Nothing
                            }
                        ]
                    , cfgBackends = []
                    , cfgRoutes =
                        [ RouteConfig
                            "forward-all"
                            (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                            []
                            (ActionForward (ForwardActionConfig [TargetId "slow-up"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False False False)) Nothing
                        ]
                    , cfgDedup = DedupConfig 4 5 64
                    , cfgStatePin = StatePinConfig 4 60 64
                    , cfgSecurity =
                        defaultSecurityConfig
                          { secShutdownDrainTimeoutMs = 5000
                          , secRequireMessageAuthenticator = False
                          }
                    , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = False}
                    , cfgAdmin = Nothing
                    , cfgSessions = defaultSessionConfig
                    , cfgDetailWal = defaultDetailWalConfig
                    , cfgAttrFilters = Map.empty
                    , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                    }
            eSrv <- runServerFromConfig cfg
            srv <- either (assertFailure . T.unpack) pure eSrv
            let udpPort = Map.findWithDefault 0 "udp-drain" (serverBoundPorts srv)
                tcpPort = Map.findWithDefault 0 "tcp-drain" (serverBoundPorts srv)
                radPort = Map.findWithDefault 0 "radsec-drain" (serverBoundPorts srv)

            -- Open an idle RadSec connection so we can confirm clean EOF/TLS.bye on drain
            Right idleTlsParams <- buildClientTlsParams "127.0.0.1" radPort (Just cliTls)
            aiIdle <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" (show radPort)
            idleSock <- Sock.openSocket aiIdle
            Sock.connect idleSock (addrAddress aiIdle)
            idleBs <- connectRadSec idleTlsParams idleSock "idle-radsec-142"

            ( do
                isServerDraining srv >>= assertEqual "Not draining initially" False
                aUdp <- async $ sendClientRequest dict (ClientTarget "127.0.0.1" udpPort cliSec TransportUDP Nothing) (singleShotPolicy 4000) (Just 11) True AccessRequest [("User-Name", "udp-drain-user")] (\_ _ -> pure ())
                aTcp <- async $ sendClientRequest dict (ClientTarget "127.0.0.1" tcpPort cliSec TransportTCP Nothing) (singleShotPolicy 4000) (Just 12) True AccessRequest [("User-Name", "tcp-drain-user")] (\_ _ -> pure ())
                aRad <- async $ sendClientRequest dict (ClientTarget "127.0.0.1" radPort cliSec TransportRadSec (Just cliTls)) (singleShotPolicy 4000) (Just 13) True AccessRequest [("User-Name", "radsec-drain-user")] (\_ _ -> pure ())

                waitUntil 2000 ((>= 3) <$> serverInFlightCount srv)
                inFlBefore <- serverInFlightCount srv
                assertBool ("Expected 3 in-flight requests before stopServer, got " <> show inFlBefore) (inFlBefore >= 3)

                -- Begin graceful shutdown while all 3 requests are in-flight
                stopAsync <- async (stopServer srv)
                waitUntil 1000 (isServerDraining srv)
                isServerDraining srv >>= assertEqual "Server must report draining" True

                -- New TCP connections must be refused once shutdown begins.
                -- Bind the probe socket to a distinct local ephemeral port first so the kernel
                -- cannot assign tcpPort itself and trigger RFC 793 TCP Simultaneous Open self-connect.
                eNewTcp <- try @SomeException $ do
                  aiT <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" (show tcpPort)
                  aiLocal <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" "0"
                  let openDistinctProbe 0 = Sock.openSocket aiT
                      openDistinctProbe n = do
                        s <- Sock.openSocket aiT
                        ( do
                            Sock.bind s (addrAddress aiLocal)
                            lp <- fromIntegral <$> Sock.socketPort s
                            if lp == tcpPort
                              then Sock.close s >> openDistinctProbe (n - 1)
                              else pure s
                          )
                          `onException` Sock.close s
                  bracket (openDistinctProbe (5 :: Int)) Sock.close $ \s -> Sock.connect s (addrAddress aiT)
                assertBool "New TCP connection during drain must be refused" (either (const True) (const False) eNewTcp)

                -- All 3 in-flight requests must complete cleanly with Access-Accept + Reply-Message
                rUdp <- wait aUdp >>= either (assertFailure . ("UDP drain failed: " <>) . T.unpack) pure
                rTcp <- wait aTcp >>= either (assertFailure . ("TCP drain failed: " <>) . T.unpack) pure
                rRad <- wait aRad >>= either (assertFailure . ("RadSec drain failed: " <>) . T.unpack) pure
                pktCode (cerResponse rUdp) @?= AccessAccept
                pktCode (cerResponse rTcp) @?= AccessAccept
                pktCode (cerResponse rRad) @?= AccessAccept
                getAttrByName dict "Reply-Message" (cerResponse rUdp) @?= Right (Just (ValText "drained-ok"))
                getAttrByName dict "Reply-Message" (cerResponse rTcp) @?= Right (Just (ValText "drained-ok"))
                getAttrByName dict "Reply-Message" (cerResponse rRad) @?= Right (Just (ValText "drained-ok"))

                -- Idle RadSec client should receive clean EOF/TLS.bye promptly
                mIdleEof <- timeout 2_000_000 (recvFramedRadius idleBs)
                case mIdleEof of
                  Just (Left _) -> pure ()
                  other -> assertFailure ("Expected clean EOF on idle RadSec connection during drain, got: " <> show other)

                wait stopAsync
                serverInFlightCount srv >>= assertEqual "In-flight count must be 0 after drain" 0
              )
              `finally` (bsClose idleBs `catch` (\(_ :: SomeException) -> pure ()))

        -- 3. Stuck in-flight request exceeding shutdown_drain_timeout_ms is forcefully torn down promptly
        stuckHits <- newTVarIO (0 :: Int)
        let stuckUpSec = SharedSecret "stuck-up-142"
            stuckCliSec = SharedSecret "stuck-cli-142"
        bracket (startMockUdpUpstream dict stuckUpSec stuckHits False 2_000_000 "too-late") (\(_, s, w) -> cancel w >> Sock.close s) $ \(stuckUpPort, _, _) -> do
          let stuckCfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "tcp-stuck" "127.0.0.1" 0 TransportTCP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "c-stuck") "Stuck NAS" "127.0.0.1/32" stuckCliSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams =
                      [ UpstreamDef
                          { udId = TargetId "stuck-up"
                          , udHost = "127.0.0.1"
                          , udPort = stuckUpPort
                          , udTransport = TransportUDP
                          , udSecret = Just stuckUpSec
                          , udTimeoutMs = 5000
                          , udRetries = 0
                          , udRetransmit = Nothing
                          , udMinPoolSize = 1
                          , udMaxPoolSize = 2
                          , udTls = Nothing
                          , udStatusServerProbe = defaultHealthCheckConfig
                          , udMaxPacketLength = Nothing
                          , udReverseCoa = False
                          , udAttrFilter = Nothing
                          }
                      ]
                  , cfgBackends = []
                  , cfgRoutes =
                      [ RouteConfig
                          "fwd-stuck"
                          (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                          []
                          (ActionForward (ForwardActionConfig [TargetId "stuck-up"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False False False)) Nothing
                      ]
                  , cfgDedup = DedupConfig 4 5 64
                  , cfgStatePin = StatePinConfig 4 60 64
                  , cfgSecurity =
                      defaultSecurityConfig
                        { secShutdownDrainTimeoutMs = 150
                        , secRequireMessageAuthenticator = False
                        }
                  , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = False}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          eStuckSrv <- runServerFromConfig stuckCfg
          stuckSrv <- either (assertFailure . T.unpack) pure eStuckSrv
          let stuckTcpPort = Map.findWithDefault 0 "tcp-stuck" (serverBoundPorts stuckSrv)
          aStuck <- async $ sendClientRequest dict (ClientTarget "127.0.0.1" stuckTcpPort stuckCliSec TransportTCP Nothing) (singleShotPolicy 3000) (Just 21) True AccessRequest [("User-Name", "stuck-user")] (\_ _ -> pure ())
          waitUntil 1000 ((>= 1) <$> serverInFlightCount stuckSrv)
          t0 <- getMonotonicTimeNSec
          stopServer stuckSrv
          t1 <- getMonotonicTimeNSec
          let elapsedMs = fromIntegral (t1 - t0) / (1_000_000 :: Double)
          assertBool ("Forced teardown should finish promptly near 150ms, took " <> show elapsedMs <> "ms") (elapsedMs < 1000)
          cancel aStuck

        -- 4. sdNotify sends readiness/reload/stopping datagrams over AF_UNIX NOTIFY_SOCKET
        -- Use /tmp with a short prefix/name so the path stays well under macOS's 104-byte sun_path limit.
        withTempDirectory "/tmp" "ad" $ \tmpDir -> do
          let sockPath = tmpDir </> "n.sock"
          assertBool ("Unix socket path must fit within macOS 104-byte sun_path limit, got len=" <> show (length sockPath)) (length sockPath < 104)
          bracket
            (Sock.socket Sock.AF_UNIX Sock.Datagram Sock.defaultProtocol)
            Sock.close
            $ \notifySock -> do
              Sock.bind notifySock (Sock.SockAddrUnix sockPath)
              setEnv "NOTIFY_SOCKET" sockPath
              ( do
                  sdNotify "READY=1"
                  sdNotify "RELOADING=1"
                  sdNotify "STOPPING=1"
                  m1 <- timeout 1_000_000 (SB.recv notifySock 256)
                  m2 <- timeout 1_000_000 (SB.recv notifySock 256)
                  m3 <- timeout 1_000_000 (SB.recv notifySock 256)
                  m1 @?= Just "READY=1"
                  m2 @?= Just "RELOADING=1"
                  m3 @?= Just "STOPPING=1"
                )
                `finally` unsetEnv "NOTIFY_SOCKET"
    , testCase "Issue #148: cold-start StreamClientPool >256 burst waits for pending dials + true UDP exhaustion fails fast" $ do
        -- Part A: 300 concurrent TCP requests on a cold StreamClientPool (maxSlots=4)
        let tcpSec = SharedSecret "stream-scale-sec"
            hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
        ai <- resolveAddrOne hints "127.0.0.1" "0"
        bracket (Sock.openSocket ai) Sock.close $ \listenSock -> do
          Sock.setSocketOption listenSock Sock.ReuseAddr 1
          Sock.bind listenSock (addrAddress ai)
          Sock.listen listenSock 64
          tcpPort <- fromIntegral <$> Sock.socketPort listenSock
          let acceptLoop = do
                (cSock, _) <- Sock.accept listenSock
                _ <- async $
                  ( do
                      bs <- socketToByteStream cSock "slow-tcp-148"
                      runStreamServerLoop bs $ \raw -> do
                        threadDelay 80_000
                        case decodePacket raw of
                          Left _ -> pure Nothing
                          Right req -> pure (Just (encodePacket (mockReplyFor dict tcpSec False "tcp-ok" req)))
                  )
                    `catch` (\(_ :: SomeException) -> Sock.close cSock `catch` (\(_ :: SomeException) -> pure ()))
                acceptLoop
          withAsync acceptLoop $ \_ -> do
            let ud = UpstreamDef (TargetId "scale-tcp") "127.0.0.1" tcpPort TransportTCP (Just tcpSec) 5000 0 1 4 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
            mgr <- newUpstreamPoolManager [ud]
            results <-
              ( mapConcurrently
                  ( \i -> do
                      let reqAuth = Authenticator (putWord32BE (fromIntegral i :: Word32) <> BS.replicate 12 0x44)
                      sendToUpstream mgr (TargetId "scale-tcp") 5000 $ \pid ->
                        pure (finaliseRequest dict tcpSec True (Packet AccessRequest pid reqAuth []))
                  )
                  ([1 .. 300] :: [Int])
                )
                `finally` closeUpstreamPoolManager mgr
            let okCount = length [() | Right p <- results, pktCode p == AccessAccept]
            okCount @?= 300

        -- Part B: True UDP pool exhaustion (maxSlots=1, 257 concurrent requests -> 256 ok, 1 exhausted)
        hits <- newTVarIO (0 :: Int)
        bracket (startMockUdpUpstream dict (SharedSecret "exh-sec") hits False 150_000 "ok") (\(_, s, a) -> cancel a >> Sock.close s) $ \(upPort, _, _) -> do
          let ud = UpstreamDef (TargetId "exh-up") "127.0.0.1" upPort TransportUDP (Just (SharedSecret "exh-sec")) 5000 0 1 1 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
          mgr <- newUpstreamPoolManager [ud]
          results <-
            ( mapConcurrently
                ( \i -> do
                    let reqAuth = Authenticator (putWord32BE (fromIntegral i :: Word32) <> BS.replicate 12 0x55)
                    sendToUpstream mgr (TargetId "exh-up") 5000 $ \pid ->
                      pure (finaliseRequest dict (SharedSecret "exh-sec") True (Packet AccessRequest pid reqAuth []))
                )
                ([1 .. 257] :: [Int])
              )
              `finally` closeUpstreamPoolManager mgr
          let okCount = length [() | Right p <- results, pktCode p == AccessAccept]
              exhCount = length [() | Left err <- results, "UDP pool exhausted" `T.isInfixOf` err]
          okCount @?= 256
          exhCount @?= 1
    , testCase "Issue #149: isServerDraining strictly implies TCP listener socket is already closed" $ do
        let cliSec = SharedSecret "drain-race-149-sec"
            cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "tcp-race" "127.0.0.1" 0 TransportTCP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "c-149") "Test NAS" "127.0.0.1/32" cliSec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = DedupConfig 4 5 64
                , cfgStatePin = StatePinConfig 4 60 64
                , cfgSecurity = defaultSecurityConfig {secShutdownDrainTimeoutMs = 1000, secRequireMessageAuthenticator = False}
                , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = False}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
        replicateM_ 20 $ do
          eSrv <- runServerFromConfig cfg
          srv <- either (assertFailure . T.unpack) pure eSrv
          let tcpPort = Map.findWithDefault 0 "tcp-race" (serverBoundPorts srv)
          stopAsync <- async (stopServer srv)
          let spinUntilDraining = do
                d <- isServerDraining srv
                unless d (yield >> spinUntilDraining)
          spinUntilDraining
          eNewTcp <- try @SomeException $ do
            aiT <- resolveAddrOne (Sock.defaultHints {addrSocketType = Stream}) "127.0.0.1" (show tcpPort)
            bracket (Sock.openSocket aiT) Sock.close $ \s -> Sock.connect s (addrAddress aiT)
          assertBool "TCP connect immediately after isServerDraining==True must be refused" (either (const True) (const False) eNewTcp)
          wait stopAsync
    , testCase "Issue #152: shutdownTelemetry exits promptly without hanging or losing batches during active OTLP flush" $ do
        hitsVar <- newTVarIO (0 :: Int)
        let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
        ai <- resolveAddrOne hints "127.0.0.1" "0"
        bracket (Sock.openSocket ai) Sock.close $ \listenSock -> do
          Sock.setSocketOption listenSock Sock.ReuseAddr 1
          Sock.bind listenSock (addrAddress ai)
          Sock.listen listenSock 64
          port <- fromIntegral <$> Sock.socketPort listenSock :: IO Int
          let acceptLoop = do
                (cSock, _) <- Sock.accept listenSock
                _ <- async $
                  bracket (pure cSock) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \s -> do
                    _ <- SB.recv s 4096 `catch` (\(_ :: SomeException) -> pure BS.empty)
                    threadDelay 120_000
                    atomically (modifyTVar' hitsVar (+ 1))
                    SB.sendAll s "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                      `catch` (\(_ :: SomeException) -> pure ())
                acceptLoop
          withAsync acceptLoop $ \_ -> do
            let httpBase = "http://127.0.0.1:" <> T.pack (show port)
                telCfg =
                  defaultTelemetryConfig
                    { telOtlpEndpoint = Just httpBase
                    , telEnableInMemory = True
                    , telFlushIntervalMs = 50
                    }
            replicateM_ 5 $ do
              atomically (writeTVar hitsVar 0)
              th <- startTelemetry telCfg
              recordCounter th "airdash.test.shutdown_152" 1 []
              -- Sleep 65ms so loopFlusher has woken (at 50ms) and is mid-POST (120ms server delay)
              threadDelay 65_000
              mDone <- timeout 2_000_000 (shutdownTelemetry th)
              assertBool "shutdownTelemetry must not hang during active OTLP flush" (isJust mDone)
              hits <- readTVarIO hitsVar
              assertBool ("Expected in-flight OTLP batch to complete cleanly, got hits=" <> show hits) (hits >= 1)
              Just im <- pure (getInMemoryTelemetry th)
              ms <- readTVarIO (imMetrics im)
              assertBool "Expected in-memory sink to preserve batch without loss" (not (null ms))
    , testCase "Issue #153: CancelRemaining fan-out does not poison slower upstream passive circuit breaker" $ do
        fastHits <- newTVarIO (0 :: Int)
        slowHits <- newTVarIO (0 :: Int)
        let upSec = SharedSecret "mux-153-up-sec"
            cliSec = SharedSecret "mux-153-cli-sec"
        bracket (startMockUdpUpstream dict upSec fastHits False 0 "fast-ok") (\(_, s, a) -> cancel a >> Sock.close s) $ \(fastPort, _, _) ->
          bracket (startMockUdpUpstream dict upSec slowHits False 150_000 "slow-ok") (\(_, s, a) -> cancel a >> Sock.close s) $ \(slowPort, _, _) -> do
            let hcPassive = HealthCheckConfig False 1000 500 2 2 2 10000
                udFast = UpstreamDef (TargetId "fast-153") "127.0.0.1" fastPort TransportUDP (Just upSec) 2000 0 1 2 Nothing hcPassive Nothing Nothing False Nothing
                udSlow = UpstreamDef (TargetId "slow-153") "127.0.0.1" slowPort TransportUDP (Just upSec) 2000 0 1 2 Nothing hcPassive Nothing Nothing False Nothing
                upMap = Map.fromList [(udId udFast, udFast), (udId udSlow, udSlow)]
            tel <- newNoopTelemetry
            mgr <- newUpstreamPoolManager [udFast, udSlow]
            ht <- startHealthTracker dict mgr tel [udFast, udSlow]
            pin <- newChallengePinCache 4 60
            mr <- newMuxRuntime mgr ht pin tel
            let ctx =
                  RequestContext
                    { rcClient = ClientDef (ClientId "c-153") "NAS" "127.0.0.1/32" cliSec Nothing False Nothing Nothing Nothing
                    , rcPeer = PeerAddr "127.0.0.1" 18120
                    , rcTransport = TransportUDP
                    , rcRole = RoleAuth
                    , rcProtocolVersion = Radius10
                    , rcFipsMode = False
                    }
            ( do
                mapM_
                  ( \i -> do
                      let reqAuth = Authenticator (putWord32BE (fromIntegral i :: Word32) <> BS.replicate 12 0x77)
                          reqPkt = finaliseRequest dict cliSec True (Packet AccessRequest (fromIntegral i) reqAuth [])
                          plan =
                            MuxPlan
                              { mpTargets = [TargetId "fast-153", TargetId "slow-153"]
                              , mpResponsePolicy = FirstResponse
                              , mpPostDecision = CancelRemaining
                              , mpRequestPacket = reqPkt
                              , mpAddProxyState = False
                              , mpStripDecoration = False
                              , mpUseStatePinning = False
                              }
                      res <- executeMux mr dict upMap ctx Nothing plan
                      case res of
                        Right p -> pktCode p @?= AccessAccept
                        Left err -> assertFailure ("executeMux failed: " <> T.unpack err)
                  )
                  ([1 .. 5] :: [Int])
                slowHealth <- getTargetHealth ht (TargetId "slow-153")
                slowHealth @?= TargetHealthy
              )
              `finally` do
                stopHealthTracker ht
                closeUpstreamPoolManager mgr
                shutdownTelemetry tel
    , testCase "Issue #154: buildPkt exceptions do not leak PacketIds on UDP or Stream pools (maxSlots=1)" $ do
        -- 1. UDP pool with maxSlots=1 (256 IDs total): 300 buildPkt exceptions must leak 0 IDs
        udpHits <- newTVarIO (0 :: Int)
        let udpSec = SharedSecret "leak-154-udp-sec"
        bracket (startMockUdpUpstream dict udpSec udpHits False 0 "udp-ok") (\(_, s, a) -> cancel a >> Sock.close s) $ \(upPort, _, _) -> do
          let ud = UpstreamDef (TargetId "udp-154") "127.0.0.1" upPort TransportUDP (Just udpSec) 2000 0 1 1 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
          mgr <- newUpstreamPoolManager [ud]
          ( do
              replicateM_ 300 $ do
                _ <- try @SomeException $ sendToUpstream mgr (TargetId "udp-154") 2000 (\_ -> ioError (userError "boom"))
                pure ()
              let reqAuth = Authenticator (BS.replicate 16 0x91)
              res <- sendToUpstream mgr (TargetId "udp-154") 2000 $ \pid ->
                pure (finaliseRequest dict udpSec True (Packet AccessRequest pid reqAuth []))
              case res of
                Right p -> pktCode p @?= AccessAccept
                Left err -> assertFailure ("UDP pool leaked PacketIds after buildPkt exceptions: " <> T.unpack err)
            )
            `finally` closeUpstreamPoolManager mgr

        -- 2. Stream (TCP) pool with maxSlots=1 (256 IDs total): 300 buildPkt exceptions must leak 0 IDs
        tcpHits <- newTVarIO (0 :: Int)
        let tcpSec = SharedSecret "leak-154-tcp-sec"
        bracket (startMockTcpUpstream dict tcpSec tcpHits "tcp-ok") (\(_, s, a) -> cancel a >> Sock.close s) $ \(tcpPort, _, _) -> do
          let ud = UpstreamDef (TargetId "tcp-154") "127.0.0.1" tcpPort TransportTCP (Just tcpSec) 2000 0 1 1 Nothing defaultHealthCheckConfig Nothing Nothing False Nothing
          mgr <- newUpstreamPoolManager [ud]
          ( do
              replicateM_ 300 $ do
                _ <- try @SomeException $ sendToUpstream mgr (TargetId "tcp-154") 2000 (\_ -> ioError (userError "boom"))
                pure ()
              let reqAuth = Authenticator (BS.replicate 16 0x92)
              res <- sendToUpstream mgr (TargetId "tcp-154") 2000 $ \pid ->
                pure (finaliseRequest dict tcpSec True (Packet AccessRequest pid reqAuth []))
              case res of
                Right p -> pktCode p @?= AccessAccept
                Left err -> assertFailure ("Stream pool leaked PacketIds after buildPkt exceptions: " <> T.unpack err)
            )
            `finally` closeUpstreamPoolManager mgr
    , testCase "Issue #155: completeDedupWithToken does not resurrect stale reply after flushDedup" $ do
        dc <- newDedupCache 4 30 64
        let k = DedupKey "127.0.0.1" 18120 1 42 (BS.replicate 16 0xaa)
        (r1, mTok) <- checkAndRegisterWithToken dc k
        r1 @?= DedupNew
        tok <- maybe (assertFailure "Expected DedupToken") pure mTok
        -- Simulate hot-reload flushing the dedup cache while request is in-flight
        flushDedup dc
        -- Pre-reload worker finishes and attempts to cache old reply
        completeDedupWithToken dc k tok "stale-old-secret-reply"
        -- Subsequent retransmit must NOT receive the stale cached reply
        (r2, _) <- checkAndRegisterWithToken dc k
        r2 @?= DedupNew
    , testCase "Issue #156: HealthTracker recordTargetOutcome does not resurrect removed targets and sync/stop serialize cleanly" $ do
        tel <- newNoopTelemetry
        let hcPassive = HealthCheckConfig False 1000 500 2 2 1 10000
            ud1 = UpstreamDef (TargetId "up-156") "127.0.0.1" 18129 TransportUDP (Just (SharedSecret "sec")) 500 0 1 1 Nothing hcPassive Nothing Nothing False Nothing
        mgr <- newUpstreamPoolManager [ud1]
        ht <- startHealthTracker dict mgr tel [ud1]
        -- Remove up-156 via reload
        syncHealthTracker ht []
        -- Stale traffic outcome for removed target must NOT resurrect it in htStates
        recordTargetOutcome ht (TargetId "up-156") False
        allH <- getAllTargetHealth ht
        Map.member (TargetId "up-156") allH @?= False
        -- Stopping and then calling syncHealthTracker must be a no-op
        stopHealthTracker ht
        syncHealthTracker ht [ud1]
        closeUpstreamPoolManager mgr
        shutdownTelemetry tel
    , testCase "Issue #157: BackendRegistry withBackend defers abdClose until in-flight call completes" $ do
        reg <- newBackendRegistry
        entered <- newEmptyMVar
        release <- newEmptyMVar
        closedVar <- newTVarIO False
        let drv1 =
              AuthBackendDriver
                { abdLookupUser = \_ -> do
                    putMVar entered ()
                    takeMVar release
                    wasClosed <- readTVarIO closedVar
                    pure (if wasClosed then Left "use-after-close!" else Right Nothing)
                , abdVerifyExternal = \_ -> pure (Left "unused")
                , abdQueryAttrs = \_ _ -> pure (Right Map.empty)
                , abdClose = atomically (writeTVar closedVar True)
                }
            drv2 = newInMemoryAuthBackend Map.empty
        registerBackend reg (BackendId "b-157") drv1
        callAsync <- async $ withBackend reg (BackendId "b-157") (\d -> abdLookupUser d "alice")
        takeMVar entered
        -- Replace backend while drv1 is mid-call: abdClose must be deferred!
        replaceBackendRegistry reg (Map.singleton (BackendId "b-157") drv2)
        readTVarIO closedVar >>= (@?= False)
        -- Release in-flight call: it must see closedVar==False, and then drv1 must be closed!
        putMVar release ()
        mRes <- wait callAsync
        mRes @?= Just (Right Nothing)
        readTVarIO closedVar >>= (@?= True)
        closeBackendRegistry reg
    , testCase "Issue #162: reloadServer rejected after stopServer and syncUpstreamPools is no-op after close" $ do
        -- 1. UpstreamPoolManager: sync after close must be a no-op with 0 slots
        let hcOff = HealthCheckConfig False 1000 500 2 2 1 10000
            ud = UpstreamDef (TargetId "up-162") "127.0.0.1" 18129 TransportUDP (Just (SharedSecret "sec")) 500 0 1 1 Nothing hcOff Nothing Nothing False Nothing
        mgr <- newUpstreamPoolManager [ud]
        closeUpstreamPoolManager mgr
        syncUpstreamPools mgr [ud]
        slots <- upstreamPoolSlotCount mgr (TargetId "up-162")
        slots @?= 0
        -- 2. Server: reloadServer / reloadTlsCertificates must fail after stopServer
        let yaml162 =
              BS8.unlines
                [ "listeners:"
                , "  - name: auth-162"
                , "    transport: udp"
                , "    role: auth"
                , "    host: 127.0.0.1"
                , "    port: 0"
                , "clients:"
                , "  - id: c-162"
                , "    name: Test"
                , "    address: 127.0.0.1/32"
                , "    secret: sec"
                ]
        cfg <- either (assertFailure . T.unpack) pure (parseConfigYaml yaml162)
        srv <- either (assertFailure . T.unpack) pure =<< startServer cfg Nothing
        stopServer srv
        eReload <- reloadServer srv cfg
        case eReload of
          Left err -> assertBool ("Expected shutdown rejection, got: " <> T.unpack err) ("shutting down" `T.isInfixOf` err)
          Right gen -> assertFailure ("Expected reloadServer to fail after stopServer, got gen=" <> show gen)
        eTls <- reloadTlsCertificates srv
        case eTls of
          Left err -> assertBool ("Expected shutdown rejection, got: " <> T.unpack err) ("shutting down" `T.isInfixOf` err)
          Right n -> assertFailure ("Expected reloadTlsCertificates to fail after stopServer, got " <> show n)
    , testCase "Issue #163: dialTcpHappyEyeballs propagates cancellation promptly without hanging" $ do
        -- Start a local listener to verify normal Happy Eyeballs dial still succeeds
        let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
        ai <- resolveAddrOne hints "127.0.0.1" "0"
        bracket (Sock.openSocket ai) Sock.close $ \lSock -> do
          Sock.setSocketOption lSock Sock.ReuseAddr 1
          Sock.bind lSock (addrAddress ai)
          Sock.listen lSock 8
          lPort <- fromIntegral <$> Sock.socketPort lSock
          eDial <- dialTcpHappyEyeballs 2000 "127.0.0.1" lPort
          case eDial of
            Left err -> assertFailure ("Expected Happy Eyeballs dial to succeed: " <> T.unpack err)
            Right (cSock, _) -> Sock.close cSock
        -- Cancelling an in-flight dial must return promptly (never swallow SomeAsyncException)
        mDone <- timeout 1_000_000 $
          withAsync (dialTcpHappyEyeballs 5000 "192.0.2.1" 81) $ \a -> do
            threadDelay 20_000
            cancel a
        isJust mDone @?= True
    , testCase "Issue #164: spawnTrackedConnWithUnmask runs caller finally cleanup even when ConnRegistry is already closed" $ do
        reg <- newConnRegistry
        closeAllTrackedConns reg
        cleaned <- newTVarIO (0 :: Int)
        let n = 20 :: Int
        replicateM_ n $ do
          s <- Sock.socket Sock.AF_INET Sock.Stream Sock.defaultProtocol
          spawnTrackedConnWithUnmask reg s $ \restore ->
            restore (threadDelay 5_000_000)
              `finally` atomically (modifyTVar' cleaned (+ 1))
        waitUntil 2000 (fmap (== n) (readTVarIO cleaned))
        readTVarIO cleaned >>= (@?= n)
    , testCase "Issue #109: RFC 7930 >4096B TCP/RadSec framing, per-listener caps, and Protocol-Error (Code 52) replies" $ do
        -- 1. Config defaults, YAML parsing, and UDP 4096B cap enforcement
        secMaxStreamPacketLength defaultSecurityConfig @?= 65535
        secEnableProtocolError defaultSecurityConfig @?= True
        let mkRfc7930Yaml lTransport lMax uTransport uMax secMax peFlag =
              BS8.unlines
                [ "listeners:"
                , "  - name: l1"
                , "    host: 127.0.0.1"
                , "    port: 1812"
                , "    transport: " <> lTransport
                , "    role: auth"
                , lMax
                , "clients:"
                , "  - id: c1"
                , "    address: 127.0.0.1/32"
                , "    secret: rfc7930-test-secret"
                , "upstreams:"
                , "  - id: u1"
                , "    host: 127.0.0.1"
                , "    port: 1812"
                , "    transport: " <> uTransport
                , "    secret: rfc7930-up-secret"
                , uMax
                , "security:"
                , "  max_stream_packet_length: " <> secMax
                , "  enable_protocol_error: " <> peFlag
                , "routes:"
                , "  - name: r1"
                , "    match: { packet_codes: [access-request, protocol-error] }"
                , "    action: { type: accept }"
                ]
        cfgOk <- either (assertFailure . T.unpack) pure (parseConfigYaml (mkRfc7930Yaml "tcp" "    max_packet_length: 16384" "tcp" "    max_packet_length: 32768" "20000" "false"))
        validateConfig cfgOk @?= Right ()
        secMaxStreamPacketLength (cfgSecurity cfgOk) @?= 20000
        secEnableProtocolError (cfgSecurity cfgOk) @?= False
        assertBool "UDP listener >4096 rejected" (either (const True) (const False) (parseConfigYaml (mkRfc7930Yaml "udp" "    max_packet_length: 8192" "tcp" "" "65535" "true") >>= validateConfig))
        assertBool "UDP upstream >4096 rejected" (either (const True) (const False) (parseConfigYaml (mkRfc7930Yaml "tcp" "" "udp" "    max_packet_length: 8192" "65535" "true") >>= validateConfig))
        assertBool "Stream max_packet_length <4096 rejected" (either (const True) (const False) (parseConfigYaml (mkRfc7930Yaml "tcp" "    max_packet_length: 2048" "tcp" "" "65535" "true") >>= validateConfig))
        assertBool "security.max_stream_packet_length >65535 rejected" (either (const True) (const False) (parseConfigYaml (mkRfc7930Yaml "tcp" "" "tcp" "" "70000" "true") >>= validateConfig))

        -- 2. Live >4096B TCP & RadSec proxy round-trip + Protocol-Error (601 & 404) + UDP 4096B cap
        withSystemTempDirectory "airdash-109-rfc7930" $ \tmpDir -> do
          let srvCert = tmpDir </> "srv.crt"
              srvKey = tmpDir </> "srv.key"
          callProcess
            "openssl"
            [ "req"
            , "-x509"
            , "-newkey"
            , "rsa:2048"
            , "-nodes"
            , "-keyout"
            , srvKey
            , "-out"
            , srvCert
            , "-days"
            , "1"
            , "-subj"
            , "/CN=127.0.0.1"
            ]
          let upSec = SharedSecret "up-rfc7930-secret"
              cliSec = SharedSecret "cli-rfc7930-secret"
              bigRespAvps = replicate 42 (RawAvp 18 (BS.replicate 200 0x52)) -- ~8500B > 4096B
              hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
          aiUp <- resolveAddrOne hints "127.0.0.1" "0"
          bracket (Sock.openSocket aiUp) Sock.close $ \upListenSock -> do
            Sock.setSocketOption upListenSock Sock.ReuseAddr 1
            Sock.bind upListenSock (addrAddress aiUp)
            Sock.listen upListenSock 16
            upPort <- fromIntegral <$> Sock.socketPort upListenSock
            let upAccept = do
                  (cSock, _) <- Sock.accept upListenSock
                  _ <- async $
                    ( do
                        bs <- socketToByteStream cSock "up-109"
                        runStreamServerLoop bs $ \raw ->
                          case decodePacketWithMaxLen maxStreamPacketLength raw of
                            Left _ -> pure Nothing
                            Right req -> do
                              let psEcho = [a | a <- pktAvps req, avpType a == 33]
                                  resp = finaliseResponse dict upSec (pktAuthenticator req) True (Packet AccessAccept (pktId req) (pktAuthenticator req) (bigRespAvps <> psEcho))
                              pure (either (const Nothing) Just (encodePacketWithMaxLen maxStreamPacketLength resp))
                    )
                      `catch` (\(_ :: SomeException) -> Sock.close cSock `catch` (\(_ :: SomeException) -> pure ()))
                  upAccept
            withAsync upAccept $ \_ -> do
              let srvTls = mkTls (Just srvCert) (Just srvKey) Nothing False False Nothing
                  cliTls = mkTls Nothing Nothing Nothing False True (Just "127.0.0.1")
                  cfg =
                    AirdashConfig
                      { cfgDictionaries = []
                      , cfgListeners =
                          [ ListenerConfig "tcp-big" "127.0.0.1" 0 TransportTCP RoleAuth Nothing Nothing Nothing
                          , ListenerConfig "radsec-big" "127.0.0.1" 0 TransportRadSec RoleAuth (Just srvTls) Nothing Nothing
                          , ListenerConfig "tcp-capped" "127.0.0.1" 0 TransportTCP RoleAuth Nothing Nothing (Just 4096)
                          , ListenerConfig "udp-auth" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                          ]
                      , cfgClients =
                          [ ClientDef (ClientId "c-109") "RFC 7930 NAS" "127.0.0.1/32" cliSec Nothing False Nothing Nothing Nothing
                          ]
                      , cfgUpstreams =
                          [ UpstreamDef
                              { udId = TargetId "up-tcp-big"
                              , udHost = "127.0.0.1"
                              , udPort = upPort
                              , udTransport = TransportTCP
                              , udSecret = Just upSec
                              , udTimeoutMs = 3000
                              , udRetries = 0
                              , udMinPoolSize = 1
                              , udMaxPoolSize = 4
                              , udTls = Nothing
                              , udStatusServerProbe = defaultHealthCheckConfig
                              , udRetransmit = Nothing
                              , udMaxPacketLength = Nothing
                              , udReverseCoa = False
                              , udAttrFilter = Nothing
                              }
                          ]
                      , cfgBackends = []
                      , cfgRoutes =
                          [ RouteConfig
                              "fwd-big"
                              (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                              []
                              (ActionForward (ForwardActionConfig [TargetId "up-tcp-big"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False False False)) Nothing
                          ]
                      , cfgDedup = DedupConfig 4 5 64
                      , cfgStatePin = StatePinConfig 4 60 64
                      , cfgSecurity =
                          defaultSecurityConfig
                            { secMaxStreamPacketLength = 65535
                            , secEnableProtocolError = True
                            }
                      , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = False}
                      , cfgAdmin = Nothing
                      , cfgSessions = defaultSessionConfig
                      , cfgDetailWal = defaultDetailWalConfig
                      , cfgAttrFilters = Map.empty
                      , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                      }
              eSrv <- runServerFromConfig cfg
              srv <- either (assertFailure . T.unpack) pure eSrv
              flip finally (stopServer srv) $ do
                let tcpBigPort = serverBoundPorts srv Map.! "tcp-big"
                    radBigPort = serverBoundPorts srv Map.! "radsec-big"
                    tcpCapPort = serverBoundPorts srv Map.! "tcp-capped"
                    udpPort = serverBoundPorts srv Map.! "udp-auth"
                    bigReqAttrs = ("User-Name", "big-user") : replicate 30 ("Reply-Message", T.replicate 200 "Q") -- ~6100B request

                -- 2a. >4096B request + >8000B response round-trips over TCP
                rTcp <-
                  sendClientRequest dict (ClientTarget "127.0.0.1" tcpBigPort cliSec TransportTCP Nothing) (singleShotPolicy 4000) (Just 1) True AccessRequest bigReqAttrs (\_ _ -> pure ())
                    >>= either (assertFailure . ("TCP >4096B failed: " <>) . T.unpack) pure
                pktCode (cerResponse rTcp) @?= AccessAccept
                cerResponseAuthValid rTcp @?= True
                cerMessageAuthValid rTcp @?= Just True
                tcpRespWire <- either (assertFailure . show) pure (encodePacketWithMaxLen maxStreamPacketLength (cerResponse rTcp))
                assertBool ("Expected TCP response > 8000B, got " <> show (BS.length tcpRespWire)) (BS.length tcpRespWire > 8000)

                -- 2b. >4096B request + >8000B response round-trips over RadSec
                rRad <-
                  sendClientRequest dict (ClientTarget "127.0.0.1" radBigPort cliSec TransportRadSec (Just cliTls)) (singleShotPolicy 4000) (Just 2) True AccessRequest bigReqAttrs (\_ _ -> pure ())
                    >>= either (assertFailure . ("RadSec >4096B failed: " <>) . T.unpack) pure
                pktCode (cerResponse rRad) @?= AccessAccept
                cerResponseAuthValid rRad @?= True
                cerMessageAuthValid rRad @?= Just True
                radRespWire <- either (assertFailure . show) pure (encodePacketWithMaxLen maxStreamPacketLength (cerResponse rRad))
                assertBool ("Expected RadSec response > 8000B, got " <> show (BS.length radRespWire)) (BS.length radRespWire > 8000)

                -- 2c. Per-listener capped TCP (4096B) receiving 8500B upstream reply emits Protocol-Error (601 Response-Too-Big)
                rCap <-
                  sendClientRequest dict (ClientTarget "127.0.0.1" tcpCapPort cliSec TransportTCP Nothing) (singleShotPolicy 4000) (Just 3) True AccessRequest [("User-Name", "cap-user")] (\_ _ -> pure ())
                    >>= either (assertFailure . ("TCP capped Protocol-Error failed: " <>) . T.unpack) pure
                pktCode (cerResponse rCap) @?= ProtocolError
                cerResponseAuthValid rCap @?= True
                cerResponseCodeValid rCap @?= True
                cerMessageAuthValid rCap @?= Just True
                assertBool "Message-Authenticator placed first on Protocol-Error (601)" (isMessageAuthenticatorFirst dict (cerResponse rCap))
                getAttrByName dict "Original-Packet-Code" (cerResponse rCap) @?= Right (Just (ValWord32 1))
                getAttrByName dict "Error-Cause" (cerResponse rCap) @?= Right (Just (ValWord32 601))

                -- 2d. Authenticated Accounting-Request on RoleAuth TCP & RadSec listeners emits Protocol-Error (404 Invalid-Request)
                rDisallowedTcp <-
                  sendClientRequest dict (ClientTarget "127.0.0.1" tcpBigPort cliSec TransportTCP Nothing) (singleShotPolicy 4000) (Just 4) True AccountingRequest [("User-Name", "acct-on-auth"), ("Acct-Status-Type", "1")] (\_ _ -> pure ())
                    >>= either (assertFailure . ("TCP disallowed role Protocol-Error failed: " <>) . T.unpack) pure
                pktCode (cerResponse rDisallowedTcp) @?= ProtocolError
                cerResponseAuthValid rDisallowedTcp @?= True
                cerMessageAuthValid rDisallowedTcp @?= Just True
                getAttrByName dict "Original-Packet-Code" (cerResponse rDisallowedTcp) @?= Right (Just (ValWord32 4))
                getAttrByName dict "Error-Cause" (cerResponse rDisallowedTcp) @?= Right (Just (ValWord32 404))

                rDisallowedRad <-
                  sendClientRequest dict (ClientTarget "127.0.0.1" radBigPort cliSec TransportRadSec (Just cliTls)) (singleShotPolicy 4000) (Just 5) True AccountingRequest [("User-Name", "acct-on-auth"), ("Acct-Status-Type", "1")] (\_ _ -> pure ())
                    >>= either (assertFailure . ("RadSec disallowed role Protocol-Error failed: " <>) . T.unpack) pure
                pktCode (cerResponse rDisallowedRad) @?= ProtocolError
                getAttrByName dict "Original-Packet-Code" (cerResponse rDisallowedRad) @?= Right (Just (ValWord32 4))
                getAttrByName dict "Error-Cause" (cerResponse rDisallowedRad) @?= Right (Just (ValWord32 404))

                -- 2e. Unauthenticated Accounting-Request on TCP RoleAuth is silently dropped (no Protocol-Error oracle)
                eUnauth <- sendClientRequest dict (ClientTarget "127.0.0.1" tcpBigPort (SharedSecret "wrong-secret") TransportTCP Nothing) (singleShotPolicy 250) (Just 6) True AccountingRequest [("User-Name", "bad"), ("Acct-Status-Type", "1")] (\_ _ -> pure ())
                assertBool "Unauthenticated disallowed packet must be silently dropped" (either (const True) (const False) eUnauth)

                -- 2f. UDP listener drops oversized 8500B upstream response and disallowed role packets (never emits Protocol-Error on UDP)
                eUdpBig <- sendClientRequest dict (ClientTarget "127.0.0.1" udpPort cliSec TransportUDP Nothing) (singleShotPolicy 250) (Just 7) True AccessRequest [("User-Name", "udp-big")] (\_ _ -> pure ())
                assertBool "UDP must drop >4096B response without sending Protocol-Error" (either (const True) (const False) eUdpBig)
                eUdpDisallowed <- sendClientRequest dict (ClientTarget "127.0.0.1" udpPort cliSec TransportUDP Nothing) (singleShotPolicy 250) (Just 8) True AccountingRequest [("User-Name", "udp-acct"), ("Acct-Status-Type", "1")] (\_ _ -> pure ())
                assertBool "UDP must silently drop disallowed role packet without Protocol-Error" (either (const True) (const False) eUdpDisallowed)
    , testCase "Issue #112: pure X.509 certificate identity matching (CN, SAN DNS/URI/IP, SHA-256), precedence, and YAML config validation" $ do
        -- 1. Pure DNS wildcard (RFC 6125 single-label leading wildcard) & fingerprint normalisation
        assertBool "Exact case-insensitive DNS match" (dnsNameMatchesPattern "Rad1.Partner.Example" "rad1.partner.example")
        assertBool "Single-label leading wildcard matches" (dnsNameMatchesPattern "*.partner.example" "rad1.partner.example")
        assertBool "Wildcard does not match apex domain" (not (dnsNameMatchesPattern "*.partner.example" "partner.example"))
        assertBool "Wildcard does not match multi-label subdomain" (not (dnsNameMatchesPattern "*.partner.example" "a.b.partner.example"))
        assertBool "Wildcard does not match suffix collision" (not (dnsNameMatchesPattern "*.partner.example" "rad1.evilpartner.example"))
        assertBool "Mid-label wildcard rejected" (not (dnsNameMatchesPattern "rad*.partner.example" "rad1.partner.example"))

        let hex64 = T.replicate 32 "ab"
            colonHex = "SHA256:" <> T.intercalate ":" (replicate 32 "AB")
        normaliseSha256Fingerprint colonHex @?= Right hex64
        normaliseSha256Fingerprint hex64 @?= Right hex64
        assertBool "Short SHA-256 rejected" (either (const True) (const False) (normaliseSha256Fingerprint "abcd"))
        assertBool "Non-hex SHA-256 rejected" (either (const True) (const False) (normaliseSha256Fingerprint (T.replicate 64 "z")))

        -- 2. Synthetic X.509 leaf certificate with CN + SAN DNS/URI/IPv4/IPv6 + SHA-256
        withSystemTempDirectory "airdash-112-certmatch" $ \tmpDir -> do
          let certFile = tmpDir </> "peer.crt"
              keyFile = tmpDir </> "peer.key"
              extFile = tmpDir </> "peer.ext"
          writeFile extFile $
            unlines
              [ "[req]"
              , "distinguished_name = dn"
              , "x509_extensions = v3_ext"
              , "prompt = no"
              , "[dn]"
              , "CN = nas-01.partner.example"
              , "[v3_ext]"
              , "subjectAltName = DNS:rad1.partner.example,URI:urn:radius:nas-01,IP:192.0.2.10,IP:2001:db8::10"
              ]
          callProcess
            "openssl"
            [ "req"
            , "-x509"
            , "-newkey"
            , "rsa:2048"
            , "-nodes"
            , "-keyout"
            , keyFile
            , "-out"
            , certFile
            , "-days"
            , "1"
            , "-config"
            , extFile
            ]
          (chain@(X509.CertificateChain certs), _) <-
            TLS.credentialLoadX509 certFile keyFile >>= either assertFailure pure
          leaf <- case certs of
            (c : _) -> pure c
            [] -> assertFailure "Empty certificate chain loaded"

          let cert = X509.getCertificate leaf
              fp = certSha256Fingerprint leaf
              colonFp = "sha256:" <> T.intercalate ":" [T.take 2 (T.drop i (T.toUpper fp)) | i <- [0, 2 .. 62]]
          extractCertCommonNames cert @?= ["nas-01.partner.example"]
          extractCertSanDns cert @?= ["rad1.partner.example"]
          extractCertSanUris cert @?= ["urn:radius:nas-01"]
          length (extractCertSanIps cert) @?= 2
          T.length fp @?= 64

          -- Positive matchers (individual, OR within list, AND across fields)
          assertBool "CN match" (certMatchesConfig (emptyCertMatchConfig {cmSubjectCn = ["nas-01.partner.example"]}) leaf)
          assertBool "SAN DNS exact match" (certMatchesConfig (emptyCertMatchConfig {cmSanDns = ["other.example", "RAD1.PARTNER.EXAMPLE"]}) leaf)
          assertBool "SAN DNS wildcard match" (certMatchesConfig (emptyCertMatchConfig {cmSanDns = ["*.partner.example"]}) leaf)
          assertBool "SAN URI match" (certMatchesConfig (emptyCertMatchConfig {cmSanUri = ["urn:radius:nas-01"]}) leaf)
          assertBool "SAN IPv4 match" (certMatchesConfig (emptyCertMatchConfig {cmSanIp = ["192.0.2.10"]}) leaf)
          assertBool "SAN IPv6 match" (certMatchesConfig (emptyCertMatchConfig {cmSanIp = ["2001:db8::10"]}) leaf)
          assertBool "SHA-256 match (colon + prefix + uppercase)" (certMatchesConfig (emptyCertMatchConfig {cmSha256 = [colonFp]}) leaf)
          assertBool
            "Multi-field AND succeeds when all match"
            ( certMatchesConfig
                (CertMatchConfig ["nas-01.partner.example"] ["*.partner.example"] ["urn:radius:nas-01"] ["2001:db8::10"] [colonFp])
                leaf
            )

          -- Negative matchers
          assertBool "Empty CertMatchConfig never matches" (not (certMatchesConfig emptyCertMatchConfig leaf))
          assertBool "Wrong CN fails" (not (certMatchesConfig (emptyCertMatchConfig {cmSubjectCn = ["other.example"]}) leaf))
          assertBool "Multi-field AND fails if one field mismatches" (not (certMatchesConfig (CertMatchConfig ["nas-01.partner.example"] ["*.other.example"] [] [] []) leaf))
          assertBool "Wrong IP fails" (not (certMatchesConfig (emptyCertMatchConfig {cmSanIp = ["198.51.100.1"]}) leaf))
          assertBool "Wrong SHA-256 fails" (not (certMatchesConfig (emptyCertMatchConfig {cmSha256 = [hex64]}) leaf))

          -- 3. matchClientCert / matchClientCertChain precedence & transport scoping
          let ipCatchAll = ClientDef (ClientId "ip-catchall") "IP Catchall" "10.0.0.0/8" (SharedSecret "ip-secret") Nothing False Nothing Nothing Nothing
              certRestricted = ClientDef (ClientId "partner-cert") "Partner Cert" "10.0.0.0/8" (SharedSecret "radsec") (Just (emptyCertMatchConfig {cmSanDns = ["*.partner.example"]})) False Nothing Nothing Nothing
              certOtherCidr = ClientDef (ClientId "wrong-cidr") "Wrong CIDR" "192.168.0.0/16" (SharedSecret "radsec") (Just (emptyCertMatchConfig {cmSubjectCn = ["nas-01.partner.example"]})) False Nothing Nothing Nothing
              peerIn10 = PeerAddr "10.1.2.3" 50000
              peerIn198 = PeerAddr "198.51.100.5" 50000

          -- Cert-specific client beats earlier IP-only catch-all on RadSec
          fmap (cdId . rcClient) (matchClientCertChain [ipCatchAll, certRestricted] chain peerIn10 TransportRadSec RoleRadSec)
            @?= Just (ClientId "partner-cert")
          -- Cert-only client NEVER matches UDP or TCP
          fmap (cdId . rcClient) (matchClientCert [certRestricted] (Just leaf) peerIn10 TransportUDP RoleAuth)
            @?= Nothing
          fmap (cdId . rcClient) (matchClientCert [certRestricted] (Just leaf) peerIn10 TransportTCP RoleAuth)
            @?= Nothing
          fmap (cdId . rcClient) (matchClient [certRestricted] peerIn10 TransportRadSec RoleRadSec)
            @?= Nothing
          -- Cert matches CN but peer IP outside client CIDR -> rejected
          fmap (cdId . rcClient) (matchClientCert [certOtherCidr] (Just leaf) peerIn10 TransportRadSec RoleRadSec)
            @?= Nothing
          -- Non-matching cert on RadSec falls back to IP-only client
          fmap (cdId . rcClient) (matchClientCert [ipCatchAll, certOtherCidr] (Just leaf) peerIn10 TransportRadSec RoleRadSec)
            @?= Just (ClientId "ip-catchall")
          -- Dynamic IP client with "*" address matches from any IP when cert matches
          let dynamicPartner = ClientDef (ClientId "dyn-partner") "Dynamic Partner" "*" (SharedSecret "radsec") (Just (emptyCertMatchConfig {cmSha256 = [fp]})) False Nothing Nothing Nothing
          fmap (cdId . rcClient) (matchClientCert [dynamicPartner] (Just leaf) peerIn198 TransportRadSec RoleRadSec)
            @?= Just (ClientId "dyn-partner")

          -- 4. YAML parsing & validation (nested cert_match, flat cert_*, optional address/secret, invalid configs)
          let yamlValid =
                BS8.unlines
                  [ "listeners:"
                  , "  - name: radsec-112"
                  , "    host: 127.0.0.1"
                  , "    port: 2083"
                  , "    transport: radsec"
                  , "    role: radsec"
                  , "clients:"
                  , "  - id: nested-cli"
                  , "    cert_match:"
                  , "      subject_cn: nas-01.partner.example"
                  , "      san_dns: ['*.partner.example']"
                  , "      san_ip: ['192.0.2.10', '2001:db8::10']"
                  , "      sha256: '" <> TE.encodeUtf8 colonFp <> "'"
                  , "  - id: flat-cli"
                  , "    address: 10.0.0.0/8"
                  , "    cert_san_uri: urn:radius:nas-01"
                  , "routes:"
                  , "  - name: accept"
                  , "    action: { type: accept }"
                  ]
          cfgParsed <- either (assertFailure . T.unpack) pure (parseConfigYaml yamlValid)
          validateConfig cfgParsed @?= Right ()
          case cfgClients cfgParsed of
            [c1, c2] -> do
              cdAddress c1 @?= "*"
              cdSecret c1 @?= SharedSecret "radsec"
              assertBool "nested-cli matches leaf cert" (maybe False (`certMatchesConfig` leaf) (cdCertMatch c1))
              cdAddress c2 @?= "10.0.0.0/8"
              cdSecret c2 @?= SharedSecret "radsec"
              assertBool "flat-cli matches leaf cert" (maybe False (`certMatchesConfig` leaf) (cdCertMatch c2))
            other -> assertFailure ("Expected 2 parsed clients, got " <> show (length other))

          let mkBadClientYaml clientBlock =
                BS8.unlines $
                  [ "listeners:"
                  , "  - name: r"
                  , "    host: 127.0.0.1"
                  , "    port: 2083"
                  , "    transport: radsec"
                  , "    role: radsec"
                  , "clients:"
                  ]
                    <> clientBlock
                    <> ["routes: []"]
          assertBool "Empty cert_match {} fails validation" (either (const True) (const False) (parseConfigYaml (mkBadClientYaml ["  - id: c", "    cert_match: {}"]) >>= validateConfig))
          assertBool "Invalid sha256 fails validation" (either (const True) (const False) (parseConfigYaml (mkBadClientYaml ["  - id: c", "    cert_sha256: not-hex"]) >>= validateConfig))
          assertBool "Invalid san_ip fails validation" (either (const True) (const False) (parseConfigYaml (mkBadClientYaml ["  - id: c", "    cert_san_ip: not-an-ip"]) >>= validateConfig))
          assertBool "Invalid mid-wildcard san_dns fails validation" (either (const True) (const False) (parseConfigYaml (mkBadClientYaml ["  - id: c", "    cert_san_dns: a.*.example"]) >>= validateConfig))
          assertBool "Mixing cert_match and flat cert_* fails parse" (either (const True) (const False) (parseConfigYaml (mkBadClientYaml ["  - id: c", "    cert_match: { cn: foo }", "    cert_cn: bar"])))
    , testCase "Issue #113: live RadSec mTLS cert-identity client authorization, dynamic-IP attribution, rejection, and TLS config validation" $ do
        -- 1. Validate TlsConfig OCSP / ALPN / CRL validation rules
        let mkTlsYaml tlsLines =
              BS8.unlines $
                [ "listeners:"
                , "  - name: r-113"
                , "    host: 127.0.0.1"
                , "    port: 2083"
                , "    transport: radsec"
                , "    role: radsec"
                , "    tls:"
                , "      cert_file: /tmp/srv.crt"
                , "      key_file: /tmp/srv.key"
                , "      ca_file: /tmp/ca.crt"
                ]
                  <> tlsLines
                  <> ["clients: []", "routes: []"]
        assertBool "Valid OCSP + ALPN YAML passes" (either (const False) (const True) (parseConfigYaml (mkTlsYaml ["      alpn_protocols: ['radius/1.0']", "      require_alpn: true", "      ocsp_enabled: true", "      ocsp_responder_url: 'http://127.0.0.1:8888'", "      ocsp_fail_mode: hard", "      ocsp_timeout_ms: 1500"]) >>= validateConfig))
        assertBool "ocsp_timeout_ms <= 0 rejected when ocsp_enabled" (either (const True) (const False) (parseConfigYaml (mkTlsYaml ["      ocsp_enabled: true", "      ocsp_timeout_ms: 0"]) >>= validateConfig))
        assertBool "Non-HTTP ocsp_responder_url rejected" (either (const True) (const False) (parseConfigYaml (mkTlsYaml ["      ocsp_responder_url: 'ftp://ocsp.example'"]) >>= validateConfig))
        assertBool "require_alpn: true with empty alpn_protocols rejected" (either (const True) (const False) (parseConfigYaml (mkTlsYaml ["      alpn_protocols: []", "      require_alpn: true"]) >>= validateConfig))
        let noCaCrlYaml =
              BS8.unlines
                [ "listeners:"
                , "  - name: r-113-nocrl"
                , "    host: 127.0.0.1"
                , "    port: 2083"
                , "    transport: radsec"
                , "    role: radsec"
                , "    tls:"
                , "      cert_file: /tmp/srv.crt"
                , "      key_file: /tmp/srv.key"
                , "      require_client_cert: false"
                , "      crl_file: /tmp/crl.pem"
                , "clients: []"
                , "routes: []"
                ]
        assertBool "crl_file without ca_file on RadSec listener rejected" (either (const True) (const False) (parseConfigYaml noCaCrlYaml >>= validateConfig))

        -- 2. Live RadSec server authorizing peers strictly by X.509 certificate identity (address: "*")
        withSystemTempDirectory "airdash-113-certid" $ \tmpDir -> do
          (caCert, srvCert, srvKey, cliACert, cliAKey, cliBCert, cliBKey, cliRogueCert, cliRogueKey) <-
            generateTestCaAndPeers tmpDir Nothing
          (X509.CertificateChain cliBCerts, _) <-
            TLS.credentialLoadX509 cliBCert cliBKey >>= either assertFailure pure
          leafB <- case cliBCerts of
            (c : _) -> pure c
            [] -> assertFailure "Empty cliB cert chain"
          let fpB = certSha256Fingerprint leafB
              srvTls =
                defaultTlsConfig
                  { tlsCertFile = Just srvCert
                  , tlsKeyFile = Just srvKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = True
                  }
              cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "radsec-certid" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls) Nothing Nothing]
                  , cfgClients =
                      [ ClientDef (ClientId "partner-a") "Partner A" "*" (SharedSecret "radsec") (Just (emptyCertMatchConfig {cmSanDns = ["*.partner-a.example"]})) False Nothing Nothing Nothing
                      , ClientDef (ClientId "partner-b") "Partner B" "*" (SharedSecret "radsec") (Just (emptyCertMatchConfig {cmSha256 = [fpB]})) False Nothing Nothing Nothing
                      ]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telEnableInMemory = True}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
              echoClientIdPolicy :: Policy
              echoClientIdPolicy _ = do
                ctx <- getRequestContext
                pure (DecisionAccept [RawAvp 18 (TE.encodeUtf8 (unClientId (cdId (rcClient ctx))))])
          bracket (runServerWithPolicy cfg echoClientIdPolicy >>= either (assertFailure . T.unpack) pure) stopServer $ \srv -> do
            radPort <- maybe (assertFailure "Missing radsec-certid port") pure (Map.lookup "radsec-certid" (serverBoundPorts srv))
            let mkCliTarget certF keyF =
                  ClientTarget
                    "127.0.0.1"
                    radPort
                    (SharedSecret "radsec")
                    TransportRadSec
                    ( Just
                        defaultTlsConfig
                          { tlsCertFile = Just certF
                          , tlsKeyFile = Just keyF
                          , tlsCaFile = Just caCert
                          , tlsRequireClientCert = False
                          , tlsServerName = Just "localhost"
                          }
                    )
                policy1 = singleShotPolicy 1500
            -- Client A matches *.partner-a.example -> attributed to partner-a
            resA <- sendClientRequest dict (mkCliTarget cliACert cliAKey) policy1 (Just 1) True AccessRequest [("User-Name", "alice")] (\_ _ -> pure ())
            case resA of
              Right exch -> do
                pktCode (cerResponse exch) @?= AccessAccept
                getAttrByName dict "Reply-Message" (cerResponse exch) @?= Right (Just (ValText "partner-a"))
              Left err -> assertFailure ("Expected partner-a RadSec request to succeed, got: " <> T.unpack err)
            -- Client B matches SHA-256 fingerprint -> attributed to partner-b
            resB <- sendClientRequest dict (mkCliTarget cliBCert cliBKey) policy1 (Just 2) True AccessRequest [("User-Name", "bob")] (\_ _ -> pure ())
            case resB of
              Right exch -> do
                pktCode (cerResponse exch) @?= AccessAccept
                getAttrByName dict "Reply-Message" (cerResponse exch) @?= Right (Just (ValText "partner-b"))
              Left err -> assertFailure ("Expected partner-b RadSec request to succeed, got: " <> T.unpack err)
            -- Rogue client (valid CA cert, non-matching identity) rejected post-handshake
            resRogue <- sendClientRequest dict (mkCliTarget cliRogueCert cliRogueKey) (singleShotPolicy 600) (Just 3) True AccessRequest [("User-Name", "eve")] (\_ _ -> pure ())
            assertBool ("Expected rogue CA-signed cert without matching ClientDef to fail, got: " <> show resRogue) (either (const True) (const False) resRogue)
            flushTelemetry (serverTelemetry srv)
            Just im <- pure (getInMemoryTelemetry (serverTelemetry srv))
            metrics <- readTVarIO (imMetrics im)
            assertBool
              ("Expected unauthorised_cert rejection metric, got: " <> show metrics)
              (any (\mp -> mpName mp == "airdash.connections.rejected" && ("reason", "unauthorised_cert") `elem` mpAttributes mp) metrics)
    , testCase "Issue #113: live RadSec CRL revocation, hot-reload via reloadTlsCertificates, and expired CRL fail-closed" $ do
        withSystemTempDirectory "airdash-113-crl" $ \tmpDir -> do
          let caCnf = tmpDir </> "ca.cnf"
              crlFile = tmpDir </> "ca.crl.pem"
          (caCert, srvCert, srvKey, cli1Cert, cli1Key, cli2Cert, cli2Key, _, _) <-
            generateTestCaAndPeers tmpDir Nothing
          -- Revoke cli2 before server startup and generate initial CRL
          callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-revoke", cli2Cert]
          callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-gencrl", "-crldays", "1", "-out", crlFile]

          let srvTls =
                defaultTlsConfig
                  { tlsCertFile = Just srvCert
                  , tlsKeyFile = Just srvKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = True
                  , tlsCrlFile = Just crlFile
                  }
              cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "radsec-crl" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls) Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "radsec-all") "All" "127.0.0.1" (SharedSecret "radsec") Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
              acceptPol :: Policy
              acceptPol _ = pure (DecisionAccept [RawAvp 18 "crl-ok"])
          bracket (runServerWithPolicy cfg acceptPol >>= either (assertFailure . T.unpack) pure) stopServer $ \srv -> do
            radPort <- maybe (assertFailure "Missing radsec-crl port") pure (Map.lookup "radsec-crl" (serverBoundPorts srv))
            let mkCli certF keyF =
                  ClientTarget
                    "127.0.0.1"
                    radPort
                    (SharedSecret "radsec")
                    TransportRadSec
                    ( Just
                        defaultTlsConfig
                          { tlsCertFile = Just certF
                          , tlsKeyFile = Just keyF
                          , tlsCaFile = Just caCert
                          , tlsRequireClientCert = False
                          , tlsServerName = Just "localhost"
                          }
                    )
                fastPol = singleShotPolicy 1200
            -- 1. Unrevoked cli1 succeeds
            r1 <- sendClientRequest dict (mkCli cli1Cert cli1Key) fastPol (Just 1) True AccessRequest [("User-Name", "good")] (\_ _ -> pure ())
            case r1 of
              Right exch -> pktCode (cerResponse exch) @?= AccessAccept
              Left err -> assertFailure ("Expected unrevoked cli1 to succeed, got: " <> T.unpack err)
            -- 2. Revoked cli2 is rejected during TLS handshake
            r2 <- sendClientRequest dict (mkCli cli2Cert cli2Key) (singleShotPolicy 600) (Just 2) True AccessRequest [("User-Name", "revoked")] (\_ _ -> pure ())
            assertBool ("Expected CRL-revoked cli2 to be rejected, got: " <> show r2) (either (const True) (const False) r2)
            -- 3. Revoke cli1, regenerate CRL, and hot-reload via reloadTlsCertificates
            callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-revoke", cli1Cert]
            callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-gencrl", "-crldays", "1", "-out", crlFile]
            eReload <- reloadTlsCertificates srv
            eReload @?= Right 1
            r1After <- sendClientRequest dict (mkCli cli1Cert cli1Key) (singleShotPolicy 600) (Just 3) True AccessRequest [("User-Name", "now-revoked")] (\_ _ -> pure ())
            assertBool ("Expected newly-revoked cli1 to be rejected after reloadTlsCertificates, got: " <> show r1After) (either (const True) (const False) r1After)
            -- 4. Expired CRL fails closed both on buildServerRadSecContext and reloadTlsCertificates
            callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-gencrl", "-crlsec", "1", "-out", crlFile]
            threadDelay 2_100_000
            eExpiredCtx <- buildServerRadSecContext srvTls
            assertBool ("Expected expired CRL to fail closed on buildServerRadSecContext, got Right") (either (const True) (const False) eExpiredCtx)
            eExpiredReload <- reloadTlsCertificates srv
            assertBool ("Expected expired CRL to fail closed on reloadTlsCertificates, got: " <> show eExpiredReload) (either (const True) (const False) eExpiredReload)
    , testCase "Issue #113: live RadSec ALPN negotiation (radius/1.0), mismatched ALPN rejection, and require_alpn enforcement" $ do
        withSystemTempDirectory "airdash-113-alpn" $ \tmpDir -> do
          (caCert, srvCert, srvKey, cliCert, cliKey, _, _, _, _) <-
            generateTestCaAndPeers tmpDir Nothing
          let mkSrvCfg reqAlpn protos =
                let srvTls =
                      defaultTlsConfig
                        { tlsCertFile = Just srvCert
                        , tlsKeyFile = Just srvKey
                        , tlsCaFile = Just caCert
                        , tlsRequireClientCert = True
                        , tlsAlpnProtocols = protos
                        , tlsRequireAlpn = reqAlpn
                        }
                 in AirdashConfig
                      { cfgDictionaries = []
                      , cfgListeners = [ListenerConfig "radsec-alpn" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls) Nothing Nothing]
                      , cfgClients = [ClientDef (ClientId "alpn-cli") "ALPN" "127.0.0.1" (SharedSecret "radsec") Nothing False Nothing Nothing Nothing]
                      , cfgUpstreams = []
                      , cfgBackends = []
                      , cfgRoutes = []
                      , cfgDedup = defaultDedupConfig
                      , cfgStatePin = defaultStatePinConfig
                      , cfgSecurity = defaultSecurityConfig
                      , cfgTelemetry = defaultTelemetryConfig
                      , cfgAdmin = Nothing
                      , cfgSessions = defaultSessionConfig
                      , cfgDetailWal = defaultDetailWalConfig
                      , cfgAttrFilters = Map.empty
                      , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                      }
              acceptPol :: Policy
              acceptPol _ = pure (DecisionAccept [RawAvp 18 "alpn-ok"])
          bracket (runServerWithPolicy (mkSrvCfg False ["radius/1.0"]) acceptPol >>= either (assertFailure . T.unpack) pure) stopServer $ \srv -> do
            radPort <- maybe (assertFailure "Missing radsec-alpn port") pure (Map.lookup "radsec-alpn" (serverBoundPorts srv))
            let mkCliTls alpnProtos reqAlpn =
                  defaultTlsConfig
                    { tlsCertFile = Just cliCert
                    , tlsKeyFile = Just cliKey
                    , tlsCaFile = Just caCert
                    , tlsRequireClientCert = False
                    , tlsServerName = Just "localhost"
                    , tlsAlpnProtocols = alpnProtos
                    , tlsRequireAlpn = reqAlpn
                    }
                fastPol = singleShotPolicy 1200
            -- 1. Direct TLS handshake confirms negotiated protocol is literally Just "radius/1.0"
            Right cliParams <- buildClientTlsParams "127.0.0.1" radPort (Just (mkCliTls ["radius/1.0"] False))
            let hints = Sock.defaultHints {addrSocketType = Stream}
            ai <- resolveAddrOne hints "127.0.0.1" (show radPort)
            negotiated <-
              bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                Sock.connect sock (addrAddress ai)
                ctx <- TLS.contextNew sock cliParams
                TLS.handshake ctx
                proto <- TLS.getNegotiatedProtocol ctx
                TLS.bye ctx `catch` (\(_ :: SomeException) -> pure ())
                TLS.contextClose ctx `catch` (\(_ :: SomeException) -> pure ())
                pure proto
            negotiated @?= Just "radius/1.0"
            -- 2. Mismatched ALPN ("h2") is rejected by RadSec server
            rH2 <- sendClientRequest dict (ClientTarget "127.0.0.1" radPort (SharedSecret "radsec") TransportRadSec (Just (mkCliTls ["h2"] False))) (singleShotPolicy 600) (Just 1) True AccessRequest [("User-Name", "h2-user")] (\_ _ -> pure ())
            assertBool ("Expected mismatched ALPN ['h2'] to be rejected, got: " <> show rH2) (either (const True) (const False) rH2)
            -- 3. Legacy RFC 6614 client omitting ALPN succeeds when require_alpn = False
            rNoAlpnOk <- sendClientRequest dict (ClientTarget "127.0.0.1" radPort (SharedSecret "radsec") TransportRadSec (Just (mkCliTls [] False))) fastPol (Just 2) True AccessRequest [("User-Name", "legacy-user")] (\_ _ -> pure ())
            case rNoAlpnOk of
              Right exch -> pktCode (cerResponse exch) @?= AccessAccept
              Left err -> assertFailure ("Expected legacy client without ALPN to succeed when require_alpn=False, got: " <> T.unpack err)
            -- 4. Hot-reload server to require_alpn = True: radius/1.0 succeeds, missing ALPN is rejected
            eGen <- reloadServer srv (mkSrvCfg True ["radius/1.0"])
            assertBool ("Expected reloadServer to require_alpn=True to succeed, got: " <> show eGen) (either (const False) (const True) eGen)
            rAlpnReqOk <- sendClientRequest dict (ClientTarget "127.0.0.1" radPort (SharedSecret "radsec") TransportRadSec (Just (mkCliTls ["radius/1.0"] True))) fastPol (Just 3) True AccessRequest [("User-Name", "alpn-user")] (\_ _ -> pure ())
            case rAlpnReqOk of
              Right exch -> pktCode (cerResponse exch) @?= AccessAccept
              Left err -> assertFailure ("Expected client with radius/1.0 to succeed when require_alpn=True, got: " <> T.unpack err)
            rNoAlpnRej <- sendClientRequest dict (ClientTarget "127.0.0.1" radPort (SharedSecret "radsec") TransportRadSec (Just (mkCliTls [] False))) (singleShotPolicy 600) (Just 4) True AccessRequest [("User-Name", "legacy-rejected")] (\_ _ -> pure ())
            assertBool ("Expected client without ALPN to be rejected when server require_alpn=True, got: " <> show rNoAlpnRej) (either (const True) (const False) rNoAlpnRej)
            -- 5. Client-side require_alpn = True rejects server that does not negotiate ALPN
            eGen2 <- reloadServer srv (mkSrvCfg False [])
            assertBool ("Expected reloadServer with empty server ALPN to succeed, got: " <> show eGen2) (either (const False) (const True) eGen2)
            rCliReqAlpn <- sendClientRequest dict (ClientTarget "127.0.0.1" radPort (SharedSecret "radsec") TransportRadSec (Just (mkCliTls ["radius/1.0"] True))) (singleShotPolicy 600) (Just 5) True AccessRequest [("User-Name", "cli-req-alpn")] (\_ _ -> pure ())
            assertBool ("Expected client with require_alpn=True to reject server omitting ALPN, got: " <> show rCliReqAlpn) (either (const True) (const False) rCliReqAlpn)
    , testCase "Issue #113: live RadSec active HTTP RFC 6960 OCSP responder (good, revoked, delegated OCSPSigning, cache, soft-fail vs hard-fail)" $ do
        withSystemTempDirectory "airdash-113-ocsp" $ \tmpDir -> do
          let caCnf = tmpDir </> "ca.cnf"
              indexFile = tmpDir </> "index.txt"
          ocspHits <- newTVarIO (0 :: Int)
          -- Bind an ephemeral mock HTTP OCSP server port first so we can embed its URL in AIA!
          bracket (startMockOcspHttpServer tmpDir ocspHits) (\(_, s, a) -> cancel a >> Sock.close s) $ \(ocspPort, _, _) -> do
            let ocspUrl = "http://127.0.0.1:" <> T.pack (show ocspPort)
            (caCert, srvCert, srvKey, cliGoodCert, cliGoodKey, cliRevCert, cliRevKey, _, _) <-
              generateTestCaAndPeers tmpDir (Just ocspUrl)
            -- Verify AIA OCSP URL extraction on cliGoodCert
            (X509.CertificateChain cliGoodChain, _) <-
              TLS.credentialLoadX509 cliGoodCert cliGoodKey >>= either assertFailure pure
            case cliGoodChain of
              (leaf : _) -> extractOcspUrls (X509.getCertificate leaf) @?= [ocspUrl]
              [] -> assertFailure "Empty cliGoodCert chain"
            -- Revoke cliRevCert in index.txt so OpenSSL OCSP responder returns Revoked for it
            callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-revoke", cliRevCert]
            -- Ensure index.txt exists and has entries
            idxContent <- readFile indexFile
            assertBool "index.txt should contain revoked entry" ('R' `elem` idxContent)

            let mkSrvCfg ocspResponder failMode =
                  let srvTls =
                        defaultTlsConfig
                          { tlsCertFile = Just srvCert
                          , tlsKeyFile = Just srvKey
                          , tlsCaFile = Just caCert
                          , tlsRequireClientCert = True
                          , tlsOcspEnabled = True
                          , tlsOcspResponderUrl = ocspResponder
                          , tlsOcspFailMode = failMode
                          , tlsOcspTimeoutMs = 2000
                          }
                   in AirdashConfig
                        { cfgDictionaries = []
                        , cfgListeners = [ListenerConfig "radsec-ocsp" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls) Nothing Nothing]
                        , cfgClients = [ClientDef (ClientId "ocsp-cli") "OCSP" "127.0.0.1" (SharedSecret "radsec") Nothing False Nothing Nothing Nothing]
                        , cfgUpstreams = []
                        , cfgBackends = []
                        , cfgRoutes = []
                        , cfgDedup = defaultDedupConfig
                        , cfgStatePin = defaultStatePinConfig
                        , cfgSecurity = defaultSecurityConfig
                        , cfgTelemetry = defaultTelemetryConfig
                        , cfgAdmin = Nothing
                        , cfgSessions = defaultSessionConfig
                        , cfgDetailWal = defaultDetailWalConfig
                        , cfgAttrFilters = Map.empty
                        , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                        }
                acceptPol :: Policy
                acceptPol _ = pure (DecisionAccept [RawAvp 18 "ocsp-ok"])
                mkCli radPort certF keyF =
                  ClientTarget
                    "127.0.0.1"
                    radPort
                    (SharedSecret "radsec")
                    TransportRadSec
                    ( Just
                        defaultTlsConfig
                          { tlsCertFile = Just certF
                          , tlsKeyFile = Just keyF
                          , tlsCaFile = Just caCert
                          , tlsRequireClientCert = False
                          , tlsServerName = Just "localhost"
                          }
                    )
                fastPol = singleShotPolicy 2500
            -- 1. Active OCSP via cert AIA URL + OcspHardFail (delegated OCSPSigning responder)
            bracket (runServerWithPolicy (mkSrvCfg Nothing OcspHardFail) acceptPol >>= either (assertFailure . T.unpack) pure) stopServer $ \srv -> do
              radPort <- maybe (assertFailure "Missing radsec-ocsp port") pure (Map.lookup "radsec-ocsp" (serverBoundPorts srv))
              -- Good cert succeeds and hits OCSP responder once
              rGood1 <- sendClientRequest dict (mkCli radPort cliGoodCert cliGoodKey) fastPol (Just 1) True AccessRequest [("User-Name", "good-1")] (\_ _ -> pure ())
              case rGood1 of
                Right exch -> pktCode (cerResponse exch) @?= AccessAccept
                Left err -> assertFailure ("Expected OCSP good cert to succeed, got: " <> T.unpack err)
              hits1 <- readTVarIO ocspHits
              hits1 @?= 1
              -- Second connection with same good cert hits OcspCache (responder count stays 1!)
              rGood2 <- sendClientRequest dict (mkCli radPort cliGoodCert cliGoodKey) fastPol (Just 2) True AccessRequest [("User-Name", "good-2")] (\_ _ -> pure ())
              case rGood2 of
                Right exch -> pktCode (cerResponse exch) @?= AccessAccept
                Left err -> assertFailure ("Expected cached OCSP good cert to succeed, got: " <> T.unpack err)
              hits2 <- readTVarIO ocspHits
              hits2 @?= 1
              -- Revoked cert is REJECTED by OCSP responder
              rRev <- sendClientRequest dict (mkCli radPort cliRevCert cliRevKey) (singleShotPolicy 1200) (Just 3) True AccessRequest [("User-Name", "revoked")] (\_ _ -> pure ())
              assertBool ("Expected OCSP revoked cert to be rejected under OcspHardFail, got: " <> show rRev) (either (const True) (const False) rRev)
              -- 2. Explicit 'revoked' STILL rejects even under OcspSoftFail!
              eSoftRev <- reloadServer srv (mkSrvCfg (Just ocspUrl) OcspSoftFail)
              assertBool ("Expected reload to OcspSoftFail to succeed, got: " <> show eSoftRev) (either (const False) (const True) eSoftRev)
              rRevSoft <- sendClientRequest dict (mkCli radPort cliRevCert cliRevKey) (singleShotPolicy 1200) (Just 4) True AccessRequest [("User-Name", "revoked-soft")] (\_ _ -> pure ())
              assertBool ("Expected explicit OCSP revoked cert to STILL be rejected under OcspSoftFail, got: " <> show rRevSoft) (either (const True) (const False) rRevSoft)
              -- 3. Unreachable OCSP responder: OcspSoftFail allows, OcspHardFail rejects!
              eSoftDown <- reloadServer srv (mkSrvCfg (Just "http://127.0.0.1:1") OcspSoftFail)
              assertBool ("Expected reload to unreachable OCSP soft-fail to succeed, got: " <> show eSoftDown) (either (const False) (const True) eSoftDown)
              rSoftDown <- sendClientRequest dict (mkCli radPort cliGoodCert cliGoodKey) fastPol (Just 5) True AccessRequest [("User-Name", "soft-down")] (\_ _ -> pure ())
              case rSoftDown of
                Right exch -> pktCode (cerResponse exch) @?= AccessAccept
                Left err -> assertFailure ("Expected OcspSoftFail to allow handshake on unreachable responder, got: " <> T.unpack err)
              eHardDown <- reloadServer srv (mkSrvCfg (Just "http://127.0.0.1:1") OcspHardFail)
              assertBool ("Expected reload to unreachable OCSP hard-fail to succeed, got: " <> show eHardDown) (either (const False) (const True) eHardDown)
              rHardDown <- sendClientRequest dict (mkCli radPort cliGoodCert cliGoodKey) (singleShotPolicy 1200) (Just 6) True AccessRequest [("User-Name", "hard-down")] (\_ _ -> pure ())
              assertBool ("Expected OcspHardFail to reject handshake on unreachable responder, got: " <> show rHardDown) (either (const True) (const False) rHardDown)
    , testCase "Issue #20: RFC 9325 cipher suite audit, TLS 1.3 min_version, anti-downgrade & port separation, and multi-connection RadSec" $ do
        -- 1. Pure RFC 9325 (BCP 195) cipher suite audit: strictly AEAD + PFS, zero legacy primitives
        assertBool "rfc9325Ciphers must be non-empty" (not (null rfc9325Ciphers))
        let cipherNames = map (T.pack . TLS.cipherName) rfc9325Ciphers
            forbiddenSubstrings = ["CBC", "RC4", "3DES", "DES", "NULL", "SHA1", "_SHA", "MD5", "EXPORT", "TLS_RSA_"]
            hasForbidden nm =
              any
                ( \bad ->
                    if bad == "_SHA"
                      then "_SHA" `T.isSuffixOf` nm
                      else bad `T.isInfixOf` nm
                )
                forbiddenSubstrings
            isAead nm = "GCM" `T.isInfixOf` nm || "CCM" `T.isInfixOf` nm || "POLY1305" `T.isInfixOf` nm
        mapM_
          ( \nm -> do
              assertBool ("Forbidden non-RFC9325 cipher: " <> T.unpack nm) (not (hasForbidden nm))
              assertBool ("Non-AEAD cipher in rfc9325Ciphers: " <> T.unpack nm) (isAead nm)
          )
          cipherNames
        supportedTlsVersionsFor TlsMin12 @?= [TLS.TLS13, TLS.TLS12]
        supportedTlsVersionsFor TlsMin13 @?= [TLS.TLS13]

        -- 2. Anti-downgrade (forbid_plaintext_fallback), port separation (strict_radsec_ports), and auditConfigWarnings
        let mixedDowngradeYaml strictFlags =
              BS8.unlines $
                [ "security:" ]
                  <> strictFlags
                  <> [ "listeners:"
                     , "  - name: radsec-legacy-port"
                     , "    host: 127.0.0.1"
                     , "    port: 1812"
                     , "    transport: radsec"
                     , "    role: radsec"
                     , "    tls:"
                     , "      cert_file: /tmp/s.crt"
                     , "      key_file: /tmp/s.key"
                     , "      ca_file: /tmp/ca.crt"
                     , "      min_version: '1.3'"
                     , "clients:"
                     , "  - id: wild-radsec"
                     , "    address: '*'"
                     , "    secret: radsec"
                     , "upstreams:"
                     , "  - id: up-radsec"
                     , "    host: 127.0.0.1"
                     , "    port: 2083"
                     , "    transport: radsec"
                     , "  - id: up-udp"
                     , "    host: 127.0.0.1"
                     , "    port: 1812"
                     , "    transport: udp"
                     , "    secret: super-long-secret-0123456789"
                     , "routes:"
                     , "  - name: mixed-route"
                     , "    action:"
                     , "      type: forward"
                     , "      targets: [up-radsec, up-udp]"
                     ]
        -- With opt-in flags off (default), config is accepted but auditConfigWarnings flags all 3 hazards
        cfgWarn <- either (assertFailure . T.unpack) pure (parseConfigYaml (mixedDowngradeYaml ["  forbid_plaintext_fallback: false", "  strict_radsec_ports: false"]))
        validateConfig cfgWarn @?= Right ()
        let warns = auditConfigWarnings cfgWarn
        assertBool ("Expected legacy RadSec port 1812 audit warning, got: " <> show warns) (any ("port 1812" `T.isInfixOf`) warns)
        assertBool ("Expected mixed RadSec/plaintext downgrade audit warning, got: " <> show warns) (any ("forbid_plaintext_fallback" `T.isInfixOf`) warns)
        assertBool ("Expected wildcard RadSec client without cert_match audit warning, got: " <> show warns) (any ("cert_match" `T.isInfixOf`) warns)
        -- With strict_radsec_ports: true -> rejected on port 1812
        case parseConfigYaml (mixedDowngradeYaml ["  strict_radsec_ports: true", "  forbid_plaintext_fallback: false"]) of
          Left err -> assertBool ("Expected strict_radsec_ports error, got: " <> T.unpack err) ("strict_radsec_ports" `T.isInfixOf` err)
          Right _ -> assertFailure "Expected strict_radsec_ports: true to reject RadSec on port 1812"
        -- With forbid_plaintext_fallback: true -> rejected on mixed RadSec + UDP route
        case parseConfigYaml (mixedDowngradeYaml ["  strict_radsec_ports: false", "  forbid_plaintext_fallback: true"]) of
          Left err -> assertBool ("Expected forbid_plaintext_fallback error, got: " <> T.unpack err) ("forbid_plaintext_fallback" `T.isInfixOf` err)
          Right _ -> assertFailure "Expected forbid_plaintext_fallback: true to reject mixed RadSec+UDP route"

        -- 3. Live TLS 1.3-only min_version enforcement, RadSecSessionInfo, and 4 concurrent RadSec sessions from same client
        withSystemTempDirectory "airdash-20-bis" $ \tmpDir -> do
          (caCert, srvCert, srvKey, cliCert, cliKey, _, _, _, _) <- generateTestCaAndPeers tmpDir Nothing
          let srvTls =
                defaultTlsConfig
                  { tlsCertFile = Just srvCert
                  , tlsKeyFile = Just srvKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = True
                  , tlsMinVersion = TlsMin13
                  }
              cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "radsec-bis" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls) Nothing Nothing]
                  , cfgClients =
                      [ ClientDef (ClientId "partner-a") "Partner A" "*" (SharedSecret "radsec") (Just (emptyCertMatchConfig {cmSanDns = ["*.partner-a.example"]})) False Nothing Nothing Nothing
                      ]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
              echoUserPol :: Policy
              echoUserPol pkt = do
                d <- getDictionary
                let uname = case getAttrByName d "User-Name" pkt of
                      Right (Just (ValText u)) -> u
                      _ -> "unknown"
                pure (DecisionAccept [RawAvp 18 (TE.encodeUtf8 uname)])
          bracket (runServerWithPolicy cfg echoUserPol >>= either (assertFailure . T.unpack) pure) stopServer $ \srv -> do
            radPort <- maybe (assertFailure "Missing radsec-bis port") pure (Map.lookup "radsec-bis" (serverBoundPorts srv))
            let cliTls13 =
                  defaultTlsConfig
                    { tlsCertFile = Just cliCert
                    , tlsKeyFile = Just cliKey
                    , tlsCaFile = Just caCert
                    , tlsRequireClientCert = False
                    , tlsServerName = Just "localhost"
                    , tlsMinVersion = TlsMin13
                    }
            -- 3a. TLS 1.2-only client MUST be rejected by TLS 1.3-only server
            Right baseCli12 <- buildClientTlsParams "127.0.0.1" radPort (Just (cliTls13 {tlsMinVersion = TlsMin12}))
            let tls12OnlyParams =
                  baseCli12
                    { TLS.clientSupported = (TLS.clientSupported baseCli12) {TLS.supportedVersions = [TLS.TLS12]}
                    }
                hints = Sock.defaultHints {addrSocketType = Stream}
            ai <- resolveAddrOne hints "127.0.0.1" (show radPort)
            eTls12 <-
              try @SomeException $
                bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                  Sock.connect sock (addrAddress ai)
                  ctx <- TLS.contextNew sock tls12OnlyParams
                  TLS.handshake ctx
            assertBool ("Expected TLS 1.2-only client to be rejected by min_version=1.3 server, got: " <> show eTls12) (either (const True) (const False) eTls12)

            -- 3b. connectRadSecWithSessionInfo confirms negotiated TLS 1.3 + ALPN radius/1.0
            Right rcc <- buildClientRadSecContext "127.0.0.1" radPort (Just cliTls13)
            sessInfo <-
              bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                Sock.connect sock (addrAddress ai)
                (bs, info) <- connectRadSecWithSessionInfo 3000 rcc sock "127.0.0.1"
                bsClose bs
                pure info
            rsiTlsVersion sessInfo @?= Just TLS.TLS13
            rsiNegotiatedAlpn sessInfo @?= Just "radius/1.0"

            -- 3c. 4 concurrent RadSec connections from the same cert-matched client identity succeed cleanly
            let target = ClientTarget "127.0.0.1" radPort (SharedSecret "radsec") TransportRadSec (Just cliTls13)
            results <-
              mapConcurrently
                ( \idx ->
                    let uname = "conc-user-" <> T.pack (show (idx :: Int))
                     in do
                          eRes <- sendClientRequest dict target (singleShotPolicy 3000) (Just (fromIntegral idx)) True AccessRequest [("User-Name", uname)] (\_ _ -> pure ())
                          pure (uname, eRes)
                )
                [1 .. 4]
            mapM_
              ( \(uname, eRes) ->
                  case eRes of
                    Right exch -> do
                      pktCode (cerResponse exch) @?= AccessAccept
                      getAttrByName dict "Reply-Message" (cerResponse exch) @?= Right (Just (ValText uname))
                    Left err -> assertFailure ("Concurrent RadSec session " <> T.unpack uname <> " failed: " <> T.unpack err)
              )
              results
    , testCase "Issue #19: draft-ietf-radext-reverse-coa-08 bidirectional RadSec CoA/Disconnect, session affinity, Error-Cause 502, and multi-hop proxy" $ do
        -- 1. YAML parsing & config validation for reverse_coa
        let badUdpRevYaml =
              BS8.unlines
                [ "upstreams:"
                , "  - id: bad-udp"
                , "    host: 127.0.0.1"
                , "    port: 1812"
                , "    transport: udp"
                , "    secret: \"1234567890abcdef\""
                , "    reverse_coa: true"
                ]
        case parseConfigYaml badUdpRevYaml of
          Left err -> assertBool ("Expected RadSec-only reverse_coa error, got: " <> T.unpack err) ("radsec" `T.isInfixOf` T.toLower err)
          Right _ -> assertFailure "Expected reverse_coa: true on UDP upstream to fail validation"

        let badRouteTargetYaml =
              BS8.unlines
                [ "clients:"
                , "  - id: no-rev-cli"
                , "    name: NoRev"
                , "    address: 127.0.0.1"
                , "    secret: radsec"
                , "routes:"
                , "  - name: bad-rev-route"
                , "    action:"
                , "      type: reverse_coa"
                , "      client_id: no-rev-cli"
                ]
        case parseConfigYaml badRouteTargetYaml of
          Left err -> assertBool ("Expected reverse_coa target error, got: " <> T.unpack err) ("reverse_coa" `T.isInfixOf` T.toLower err)
          Right _ -> assertFailure "Expected reverse_coa route targeting reverse_coa: false client to fail validation"

        let validRevYaml =
              BS8.unlines
                [ "clients:"
                , "  - id: rev-nas"
                , "    name: RevNAS"
                , "    address: 127.0.0.1"
                , "    secret: radsec"
                , "    reverse_coa: true"
                , "routes:"
                , "  - name: explicit-coa"
                , "    match:"
                , "      packet_codes: [coa-request]"
                , "    action:"
                , "      type: reverse_coa"
                , "      client_id: rev-nas"
                , "      timeout_ms: 2500"
                , "  - name: affinity-disc"
                , "    match:"
                , "      packet_codes: [disconnect-request]"
                , "    action:"
                , "      type: reverse_coa"
                ]
        case parseConfigYaml validRevYaml of
          Left err -> assertFailure ("Expected valid reverse_coa YAML to parse, got: " <> T.unpack err)
          Right parsedCfg -> do
            map cdReverseCoa (cfgClients parsedCfg) @?= [True]
            map rcAction (cfgRoutes parsedCfg)
              @?= [ ActionReverseCoa (Just (ClientId "rev-nas")) 2500
                  , ActionReverseCoa Nothing 3000
                  ]

        -- 2. Live loopback Reverse CoA: NAT RadSec NAS -> Server <- UDP CoA Controller
        withSystemTempDirectory "airdash-revcoa19" $ \tmpDir -> do
          (caCert, srvCert, srvKey, cliACert, cliAKey, _, _, _, _) <- generateTestCaAndPeers tmpDir Nothing
          let srvTls =
                defaultTlsConfig
                  { tlsCertFile = Just srvCert
                  , tlsKeyFile = Just srvKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = True
                  }
              cliTls =
                defaultTlsConfig
                  { tlsCertFile = Just cliACert
                  , tlsKeyFile = Just cliAKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = False
                  , tlsServerName = Just "localhost"
                  }
              coaCtrlSec = SharedSecret "coa-controller-secret-1234"
              nasSec = SharedSecret "radsec"
              srvCfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners =
                      [ ListenerConfig "radsec-rev" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls) Nothing Nothing
                      , ListenerConfig "udp-coa" "127.0.0.1" 0 TransportUDP RoleCoA Nothing Nothing Nothing
                      ]
                  , cfgClients =
                      [ ClientDef (ClientId "nas-rev") "NAT NAS" "127.0.0.1" nasSec (Just (emptyCertMatchConfig {cmSanDns = ["rad1.partner-a.example"]})) True Nothing Nothing Nothing
                      , ClientDef (ClientId "coa-ctrl") "CoA Controller" "127.0.0.1" coaCtrlSec Nothing False Nothing Nothing Nothing
                      ]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes =
                      [ RouteConfig "accept-access-acct" (RouteMatchConfig (Just ["access-request", "accounting-request"]) Nothing Nothing Nothing [] Map.empty) [] (ActionAccept []) Nothing
                      , RouteConfig "rev-coa-explicit" (RouteMatchConfig (Just ["coa-request"]) Nothing Nothing Nothing [] Map.empty) [] (ActionReverseCoa (Just (ClientId "nas-rev")) 3000) Nothing
                      , RouteConfig "rev-disc-affinity" (RouteMatchConfig (Just ["disconnect-request"]) Nothing Nothing Nothing [] Map.empty) [] (ActionReverseCoa Nothing 3000) Nothing
                      ]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          Right srv <- runServerFromConfig srvCfg
          flip finally (stopServer srv) $ do
            let radPort = serverBoundPorts srv Map.! "radsec-rev"
                coaPort = serverBoundPorts srv Map.! "udp-coa"
            receivedRevVar <- newTVarIO ([] :: [PacketCode])
            let nasRevHandler raw =
                  case decodePacket raw of
                    Left _ -> pure Nothing
                    Right revReq -> do
                      if not (verifyRequestAuth nasSec revReq)
                        then pure Nothing
                        else do
                          atomically (modifyTVar' receivedRevVar (<> [pktCode revReq]))
                          let (replyCode, msg) =
                                if pktCode revReq == DisconnectRequest
                                  then (DisconnectAck, "reverse-disc-ok" :: Text)
                                  else (CoAAck, "reverse-coa-ok")
                              psEcho = [a | a <- pktAvps revReq, avpType a == 33]
                              baseReply =
                                either (const (Packet replyCode (pktId revReq) (pktAuthenticator revReq) psEcho)) id $
                                  setAttrByName dict "Reply-Message" (ValText msg) $
                                    Packet replyCode (pktId revReq) (pktAuthenticator revReq) psEcho
                              signed = finaliseResponse dict nasSec (pktAuthenticator revReq) True baseReply
                          pure (Just (encodePacket signed))

            Right rcc <- buildClientRadSecContext "127.0.0.1" radPort (Just cliTls)
            ctxVar <- newTVarIO (Right rcc)
            nasPool <- newRadSecClientPoolDynamicWithReverseCoa "127.0.0.1" radPort 1 65535 ctxVar (\_ -> pure ()) (Just nasRevHandler)
            -- Send Accounting-Request from NAS over RadSec to open the tunnel & record Acct-Session-Id affinity
            Right acctResp <-
              sendViaStreamPoolVerified nasPool 3000 (\req resp -> verifyResponseAuth nasSec (pktAuthenticator req) resp) $ \pid -> do
                let baseAcct =
                      either (error . show) id $
                        setAttrByName dict "User-Name" (ValText "alice@example.com") (Packet AccountingRequest pid zeroAuthenticator [])
                          >>= setAttrByName dict "Acct-Session-Id" (ValText "sess-rev-19")
                pure (finaliseRequest dict nasSec True baseAcct)
            pktCode acctResp @?= AccountingResponse
            waitUntil 1000 ((== 1) <$> serverReverseCoaConnCount srv (ClientId "nas-rev"))
            connCnt <- serverReverseCoaConnCount srv (ClientId "nas-rev")
            connCnt @?= 1

            -- 2a. Explicit client_id Reverse CoA-Request via UDP CoA listener
            revNow <- getCurrentTime
            let revNowSec = fromIntegral (floor (utcTimeToPOSIXSeconds revNow) :: Integer) :: Word32
                psAvp = RawAvp 33 "ctrl-proxy-state-1"
                coaReqBase =
                  either (error . show) id $
                    setAttrByName dict "User-Name" (ValText "alice@example.com") (Packet CoARequest 10 zeroAuthenticator [psAvp])
                      >>= setAttrByName dict "Event-Timestamp" (ValTime revNowSec)
                coaReqSigned = finaliseRequest dict coaCtrlSec True coaReqBase
            coaReply <- sendUdpOnce coaPort (encodePacket coaReqSigned)
            pktCode coaReply @?= CoAAck
            assertBool "CoA-ACK authenticator valid" (verifyResponseAuth coaCtrlSec (pktAuthenticator coaReqSigned) coaReply)
            getAttrByName dict "Reply-Message" coaReply @?= Right (Just (ValText "reverse-coa-ok"))
            assertBool "CoA-ACK echoed controller Proxy-State" (psAvp `elem` pktAvps coaReply)

            -- 2b. Session-affinity Reverse Disconnect-Request (route has client_id = Nothing!)
            let discReqBase =
                  either (error . show) id $
                    setAttrByName dict "Acct-Session-Id" (ValText "sess-rev-19") (Packet DisconnectRequest 11 zeroAuthenticator [])
                      >>= setAttrByName dict "Event-Timestamp" (ValTime revNowSec)
                discReqSigned = finaliseRequest dict coaCtrlSec True discReqBase
            discReply <- sendUdpOnce coaPort (encodePacket discReqSigned)
            pktCode discReply @?= DisconnectAck
            assertBool "Disconnect-ACK authenticator valid" (verifyResponseAuth coaCtrlSec (pktAuthenticator discReqSigned) discReply)
            getAttrByName dict "Reply-Message" discReply @?= Right (Just (ValText "reverse-disc-ok"))

            -- 2c. Direct programmatic sendReverseCoa API
            Right directReply <- sendReverseCoa srv (ClientId "nas-rev") (Packet CoARequest 0 zeroAuthenticator []) 3000
            pktCode directReply @?= CoAAck

            seenCodes <- readTVarIO receivedRevVar
            seenCodes @?= [CoARequest, DisconnectRequest, CoARequest]

            -- 2d. Disconnect NAS -> subsequent Reverse Disconnect-Request returns Disconnect-NAK with Error-Cause = 502
            closeStreamClientPool nasPool
            waitUntil 2000 ((== 0) <$> serverReverseCoaConnCount srv (ClientId "nas-rev"))
            connCntAfter <- serverReverseCoaConnCount srv (ClientId "nas-rev")
            connCntAfter @?= 0
            let discUnroutable =
                  finaliseRequest dict coaCtrlSec True $
                    either (error . show) id $
                      setAttrByName dict "Acct-Session-Id" (ValText "sess-rev-19") (Packet DisconnectRequest 12 zeroAuthenticator [RawAvp 33 "nak-ps"])
                        >>= setAttrByName dict "Event-Timestamp" (ValTime revNowSec)
            nakReply <- sendUdpOnce coaPort (encodePacket discUnroutable)
            pktCode nakReply @?= DisconnectNak
            assertBool "Disconnect-NAK authenticator valid" (verifyResponseAuth coaCtrlSec (pktAuthenticator discUnroutable) nakReply)
            getAttrByName dict "Error-Cause" nakReply @?= Right (Just (ValWord32 502))
            assertBool "Disconnect-NAK echoed Proxy-State" (RawAvp 33 "nak-ps" `elem` pktAvps nakReply)

            -- 3. Unexpected reverse CoA on a client pool WITHOUT reverse_coa handler is silently discarded
            dropReasonsVar <- newTVarIO ([] :: [Text])
            passivePool <- newRadSecClientPoolDynamicWithReverseCoa "127.0.0.1" radPort 1 65535 ctxVar (\r -> atomically (modifyTVar' dropReasonsVar (<> [r]))) Nothing
            flip finally (closeStreamClientPool passivePool) $ do
              Right _ <-
                sendViaStreamPoolVerified passivePool 3000 (\req resp -> verifyResponseAuth nasSec (pktAuthenticator req) resp) $ \pid ->
                  pure (finaliseRequest dict nasSec True (Packet AccessRequest pid zeroAuthenticator []))
              waitUntil 1000 ((== 1) <$> serverReverseCoaConnCount srv (ClientId "nas-rev"))
              eDropped <- sendReverseCoa srv (ClientId "nas-rev") (Packet DisconnectRequest 0 zeroAuthenticator []) 250
              assertBool ("Expected reverse CoA to time out on non-reverse-CoA peer, got: " <> show eDropped) (either (const True) (const False) eDropped)
              waitUntil 500 (elem "unexpected_reverse_coa" <$> readTVarIO dropReasonsVar)
              reasons <- readTVarIO dropReasonsVar
              assertBool ("Expected unexpected_reverse_coa drop hook, got: " <> show reasons) ("unexpected_reverse_coa" `elem` reasons)

          -- 4. Multi-hop Reverse CoA proxy: Upstream Server -> Proxy (udReverseCoa=True, cdReverseCoa=True) -> NAS
          let upCfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "up-radsec" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls) Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "proxy-hop") "Proxy Hop" "127.0.0.1" nasSec Nothing True Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = [RouteConfig "up-acct" (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty) [] (ActionAccept []) Nothing]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          Right upSrv <- runServerFromConfig upCfg
          flip finally (stopServer upSrv) $ do
            let upPort = serverBoundPorts upSrv Map.! "up-radsec"
                proxyCfg =
                  AirdashConfig
                    { cfgDictionaries = []
                    , cfgListeners = [ListenerConfig "proxy-radsec" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls) Nothing Nothing]
                    , cfgClients = [ClientDef (ClientId "leaf-nas") "Leaf NAS" "127.0.0.1" nasSec Nothing True Nothing Nothing Nothing]
                    , cfgUpstreams =
                        [ UpstreamDef
                            { udId = TargetId "up-radsec-target"
                            , udHost = "127.0.0.1"
                            , udPort = upPort
                            , udTransport = TransportRadSec
                            , udSecret = Nothing
                            , udTimeoutMs = 3000
                            , udRetries = 0
                            , udMinPoolSize = 1
                            , udMaxPoolSize = 1
                            , udTls = Just cliTls
                            , udStatusServerProbe = defaultHealthCheckConfig
                            , udRetransmit = Nothing
                            , udMaxPacketLength = Nothing
                            , udReverseCoa = True
                            , udAttrFilter = Nothing
                            }
                        ]
                    , cfgBackends = []
                    , cfgRoutes =
                        [ RouteConfig
                            "fwd-acct-up"
                            (RouteMatchConfig (Just ["accounting-request"]) Nothing Nothing Nothing [] Map.empty)
                            []
                            (ActionForward (ForwardActionConfig [TargetId "up-radsec-target"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False False True)) Nothing
                        , RouteConfig
                            "proxy-rev-disc"
                            (RouteMatchConfig (Just ["disconnect-request"]) Nothing Nothing Nothing [] Map.empty)
                            []
                            (ActionReverseCoa Nothing 3000) Nothing
                        ]
                    , cfgDedup = defaultDedupConfig
                    , cfgStatePin = defaultStatePinConfig
                    , cfgSecurity = defaultSecurityConfig
                    , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                    , cfgAdmin = Nothing
                    , cfgSessions = defaultSessionConfig
                    , cfgDetailWal = defaultDetailWalConfig
                    , cfgAttrFilters = Map.empty
                    , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                    }
            Right proxySrv <- runServerFromConfig proxyCfg
            flip finally (stopServer proxySrv) $ do
              let proxyPort = serverBoundPorts proxySrv Map.! "proxy-radsec"
              leafSawDisc <- newTVarIO False
              let leafHandler raw =
                    case decodePacket raw of
                      Right revReq | pktCode revReq == DisconnectRequest && verifyRequestAuth nasSec revReq -> do
                        atomically (writeTVar leafSawDisc True)
                        let baseReply =
                              either (const (Packet DisconnectAck (pktId revReq) (pktAuthenticator revReq) [])) id $
                                setAttrByName dict "Reply-Message" (ValText "leaf-multihop-ack") $
                                  Packet DisconnectAck (pktId revReq) (pktAuthenticator revReq) [a | a <- pktAvps revReq, avpType a == 33]
                        pure (Just (encodePacket (finaliseResponse dict nasSec (pktAuthenticator revReq) True baseReply)))
                      _ -> pure Nothing
              Right leafRcc <- buildClientRadSecContext "127.0.0.1" proxyPort (Just cliTls)
              leafCtxVar <- newTVarIO (Right leafRcc)
              leafPool <- newRadSecClientPoolDynamicWithReverseCoa "127.0.0.1" proxyPort 1 65535 leafCtxVar (\_ -> pure ()) (Just leafHandler)
              flip finally (closeStreamClientPool leafPool) $ do
                Right acctReply <-
                  sendViaStreamPoolVerified leafPool 3000 (\req resp -> verifyResponseAuth nasSec (pktAuthenticator req) resp) $ \pid -> do
                    let baseAcct =
                          either (error . show) id $
                            setAttrByName dict "Acct-Session-Id" (ValText "multihop-sess-19") $
                              Packet AccountingRequest pid zeroAuthenticator []
                    pure (finaliseRequest dict nasSec True baseAcct)
                pktCode acctReply @?= AccountingResponse
                waitUntil 1000 ((== 1) <$> serverReverseCoaConnCount upSrv (ClientId "proxy-hop"))
                mhNow <- getCurrentTime
                let mhNowSec = fromIntegral (floor (utcTimeToPOSIXSeconds mhNow) :: Integer) :: Word32
                    mhDisc =
                      either (error . show) id $
                        setAttrByName dict "Acct-Session-Id" (ValText "multihop-sess-19") (Packet DisconnectRequest 0 zeroAuthenticator [])
                          >>= setAttrByName dict "Event-Timestamp" (ValTime mhNowSec)
                Right mhReply <- sendReverseCoa upSrv (ClientId "proxy-hop") mhDisc 3000
                pktCode mhReply @?= DisconnectAck
                getAttrByName dict "Reply-Message" mhReply @?= Right (Just (ValText "leaf-multihop-ack"))
                saw <- readTVarIO leafSawDisc
                assertBool "Expected leaf NAS to receive multi-hop Disconnect-Request" saw
    , testCase "Issue #18: RFC 9765 RADIUS/1.1 over TLS 1.3, 16-byte Token multiplexing, 1.0<->1.1 bridging, and zero-MD5 FIPS mode" $ do
        -- 1. Strict zero-MD5 FIPS mode YAML config validation
        let fipsBadUdp =
              BS8.unlines
                [ "security:"
                , "  fips_mode: true"
                , "listeners:"
                , "  - name: udp-bad"
                , "    host: 127.0.0.1"
                , "    port: 1812"
                , "    transport: udp"
                , "    role: auth"
                ]
        case parseConfigYaml fipsBadUdp of
          Left err -> assertBool ("Expected FIPS UDP error, got: " <> T.unpack err) ("fips" `T.isInfixOf` T.toLower err)
          Right _ -> assertFailure "Expected fips_mode: true to reject UDP listener"

        let fipsBadTls12 =
              BS8.unlines
                [ "security:"
                , "  fips_mode: true"
                , "listeners:"
                , "  - name: radsec-12"
                , "    host: 127.0.0.1"
                , "    port: 2083"
                , "    transport: radsec"
                , "    role: radsec"
                , "    tls:"
                , "      cert_file: /tmp/c.pem"
                , "      key_file: /tmp/k.pem"
                , "      min_version: \"1.2\""
                , "      require_alpn: true"
                , "      alpn_protocols: [\"radius/1.1\"]"
                ]
        case parseConfigYaml fipsBadTls12 of
          Left err -> assertBool ("Expected FIPS TLS 1.3 error, got: " <> T.unpack err) ("1.3" `T.isInfixOf` err)
          Right _ -> assertFailure "Expected fips_mode: true to reject min_version: 1.2"

        let fipsBadNoRequireAlpn =
              BS8.unlines
                [ "security:"
                , "  fips_mode: true"
                , "listeners:"
                , "  - name: radsec-no-req-alpn"
                , "    host: 127.0.0.1"
                , "    port: 2083"
                , "    transport: radsec"
                , "    role: radsec"
                , "    tls:"
                , "      cert_file: /tmp/c.pem"
                , "      key_file: /tmp/k.pem"
                , "      min_version: \"1.3\""
                , "      require_alpn: false"
                , "      alpn_protocols: [\"radius/1.1\"]"
                ]
        case parseConfigYaml fipsBadNoRequireAlpn of
          Left err -> assertBool ("Expected FIPS require_alpn error, got: " <> T.unpack err) ("require_alpn" `T.isInfixOf` T.toLower err)
          Right _ -> assertFailure "Expected fips_mode: true to reject require_alpn: false"

        let fipsBadMixedAlpn =
              BS8.unlines
                [ "security:"
                , "  fips_mode: true"
                , "listeners:"
                , "  - name: radsec-mixed"
                , "    host: 127.0.0.1"
                , "    port: 2083"
                , "    transport: radsec"
                , "    role: radsec"
                , "    tls:"
                , "      cert_file: /tmp/c.pem"
                , "      key_file: /tmp/k.pem"
                , "      min_version: \"1.3\""
                , "      require_alpn: true"
                , "      alpn_protocols: [\"radius/1.1\", \"radius/1.0\"]"
                ]
        case parseConfigYaml fipsBadMixedAlpn of
          Left err -> assertBool ("Expected FIPS radius/1.1-only ALPN error, got: " <> T.unpack err) ("radius/1.1" `T.isInfixOf` T.toLower err)
          Right _ -> assertFailure "Expected fips_mode: true to reject radius/1.0 in alpn_protocols"

        let fipsBadUpstream =
              BS8.unlines
                [ "security:"
                , "  fips_mode: true"
                , "upstreams:"
                , "  - id: bad-tcp-up"
                , "    host: 127.0.0.1"
                , "    port: 1812"
                , "    transport: tcp"
                , "    secret: \"1234567890abcdef\""
                ]
        case parseConfigYaml fipsBadUpstream of
          Left err -> assertBool ("Expected FIPS non-RadSec upstream error, got: " <> T.unpack err) ("fips" `T.isInfixOf` T.toLower err)
          Right _ -> assertFailure "Expected fips_mode: true to reject TCP upstream"

        withSystemTempDirectory "airdash-rfc9765-18" $ \tmpDir -> do
          (caCert, srvCert, srvKey, cliACert, cliAKey, _, _, _, _) <- generateTestCaAndPeers tmpDir Nothing
          let mkSrvTls minV reqAlpn alpns =
                defaultTlsConfig
                  { tlsCertFile = Just srvCert
                  , tlsKeyFile = Just srvKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = True
                  , tlsMinVersion = minV
                  , tlsRequireAlpn = reqAlpn
                  , tlsAlpnProtocols = alpns
                  }
              mkCliTls minV reqAlpn alpns =
                defaultTlsConfig
                  { tlsCertFile = Just cliACert
                  , tlsKeyFile = Just cliAKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = False
                  , tlsServerName = Just "localhost"
                  , tlsMinVersion = minV
                  , tlsRequireAlpn = reqAlpn
                  , tlsAlpnProtocols = alpns
                  }
              srvTls11 = mkSrvTls TlsMin13 True ["radius/1.1"]
              cliTls11 = mkCliTls TlsMin13 True ["radius/1.1"]
              cliTls10 = mkCliTls TlsMin12 True ["radius/1.0"]
              nasSec = SharedSecret "radsec"
              tunPwDef = maybe (error "Tunnel-Password missing from dict") id (lookupByName "Tunnel-Password" dict)
              mppeSendDef = maybe (error "MS-MPPE-Send-Key missing from dict") id (lookupByName "MS-MPPE-Send-Key" dict)

          -- 2. Pure RADIUS/1.1 over TLS 1.3 + strict FIPS mode (MD5-free PAP succeeds, local CHAP-MD5 rejected)
          let usersYaml = tmpDir </> "r11-users.yaml"
          BS8.writeFile
            usersYaml
            ( BS8.unlines
                [ "users:"
                , "  alice@r11.test:"
                , "    password: \"r11-secret-pw\""
                , "    enabled: true"
                , "    reply_attrs:"
                , "      Reply-Message: \"r11-fips-ok\""
                , "      Tunnel-Password: \"vlan-pw-11\""
                ]
            )
          let fipsSrvCfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "radsec-fips" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls11) Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "nas-11") "R11 NAS" "127.0.0.1" nasSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = [BackendFile (BackendId "r11-users") usersYaml]
                  , cfgRoutes =
                      [ RouteConfig
                          "r11-auth"
                          (RouteMatchConfig (Just ["access-request"]) Nothing Nothing Nothing [] Map.empty)
                          []
                          (ActionAuthenticate (BackendId "r11-users") AuthModeLookup []) Nothing
                      ]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig {secFipsMode = True}
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          Right fipsSrv <- runServerFromConfig fipsSrvCfg
          flip finally (stopServer fipsSrv) $ do
            let fipsPort = serverBoundPorts fipsSrv Map.! "radsec-fips"
                target11 = ClientTarget "127.0.0.1" fipsPort nasSec TransportRadSec (Just cliTls11)

            -- 2a. Valid PAP over RADIUS/1.1 + TLS 1.3 succeeds with zero MD5
            ePapRes <-
              sendClientRequest
                dict
                target11
                (singleShotPolicy 3000)
                (Just 42)
                True
                AccessRequest
                [("User-Name", "alice@r11.test"), ("User-Password", "r11-secret-pw")]
                (\_ _ -> pure ())
            papRes <- either (assertFailure . ("Expected RADIUS/1.1 PAP to succeed, got: " <>) . T.unpack) pure ePapRes
            let papResp = cerResponse papRes
                papReq = cerRequest papRes
            pktCode papResp @?= AccessAccept
            pktId papResp @?= 0
            pktAuthenticator papResp @?= pktAuthenticator papReq
            assertBool "RADIUS/1.1 response MUST NOT carry Message-Authenticator" (not (hasMessageAuthenticator dict papResp))
            cerResponseAuthValid papRes @?= True
            cerMessageAuthValid papRes @?= Nothing
            getAttrByName dict "Reply-Message" papResp @?= Right (Just (ValText "r11-fips-ok"))
            case [avpValue a | a <- pktAvps papResp, avpType a == 69] of
              [rawTun] -> decodeRadius11PlainAttr tunPwDef rawTun @?= Right (Nothing, "vlan-pw-11")
              other -> assertFailure ("Expected single plaintext Tunnel-Password in RADIUS/1.1 response, got: " <> show other)

            -- 2b. Wrong PAP password returns MD5-free Access-Reject
            Right badPapRes <-
              sendClientRequest
                dict
                target11
                (singleShotPolicy 3000)
                Nothing
                True
                AccessRequest
                [("User-Name", "alice@r11.test"), ("User-Password", "wrong-pw")]
                (\_ _ -> pure ())
            pktCode (cerResponse badPapRes) @?= AccessReject
            pktId (cerResponse badPapRes) @?= 0
            assertBool "RADIUS/1.1 reject MUST NOT carry Message-Authenticator" (not (hasMessageAuthenticator dict (cerResponse badPapRes)))

            -- 2c. Local CHAP-MD5 MUST be rejected when security.fips_mode == True (even with explicit CHAP-Challenge)
            Right rcc11 <- buildClientRadSecContext "127.0.0.1" fipsPort (Just cliTls11)
            ctxVar11 <- newTVarIO (Right rcc11)
            chapPool <- newRadSecClientPoolDynamicWithContext "127.0.0.1" fipsPort 1 65535 ctxVar11 (\_ -> pure ())
            flip finally (closeStreamClientPool chapPool) $ do
              let chapChal = BS.pack [1 .. 16]
                  chapRespHash = computeChapResponse 7 "r11-secret-pw" chapChal
                  chapAvp = RawAvp 3 (BS.cons 7 chapRespHash)
              Right (ver, chapReply) <-
                sendViaStreamPoolVersioned chapPool 3000 (\_ req resp -> pktAuthenticator req == pktAuthenticator resp) $ \_ _ mTok -> do
                  let tok = maybe zeroAuthenticator id mTok
                  pure $
                    Packet
                      { pktCode = AccessRequest
                      , pktId = 0
                      , pktAuthenticator = tok
                      , pktAvps = [RawAvp 1 "alice@r11.test", chapAvp, RawAvp 60 chapChal]
                      }
              ver @?= Radius11
              pktCode chapReply @?= AccessReject
              pktId chapReply @?= 0
              assertBool "FIPS CHAP reject MUST NOT carry Message-Authenticator" (not (hasMessageAuthenticator dict chapReply))

            -- 2d. RFC 9765 §3.3.1: TLS 1.3 client omitting ALPN against require_alpn + radius/1.1 server
            -- receives a best-effort zero-Token Protocol-Error before connection close
            Right noAlpnParams <- buildClientTlsParams "127.0.0.1" fipsPort (Just (mkCliTls TlsMin13 False []))
            let hints = Sock.defaultHints {addrSocketType = Stream}
            aiFips <- resolveAddrOne hints "127.0.0.1" (show fipsPort)
            mPePkt <-
              bracket (Sock.openSocket aiFips) Sock.close $ \sock -> do
                Sock.connect sock (addrAddress aiFips)
                tlsCtx <- TLS.contextNew sock noAlpnParams
                TLS.handshake tlsCtx
                rawChunk <- timeout 2_000_000 (TLS.recvData tlsCtx) `catch` (\(_ :: SomeException) -> pure Nothing)
                pure $ case rawChunk of
                  Just bs | not (BS.null bs) -> either (const Nothing) Just (decodeRadius11PacketWithMaxLen maxStreamPacketLength bs)
                  _ -> Nothing
            case mPePkt of
              Nothing -> assertFailure "Expected RFC 9765 §3.3.1 zero-Token Protocol-Error when peer omits ALPN"
              Just pePkt -> do
                pktCode pePkt @?= ProtocolError
                pktId pePkt @?= 0
                pktAuthenticator pePkt @?= zeroAuthenticator
                getAttrByName dict "Error-Cause" pePkt @?= Right (Just (ValWord32 404))

          -- 3. Single-connection >256 concurrent in-flight multiplexing via 16-byte Tokens (320 simultaneous requests)
          curInFlightVar <- newTVarIO (0 :: Int)
          peakInFlightVar <- newTVarIO (0 :: Int)
          let muxCfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "radsec-mux" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls11) Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "nas-mux") "Mux NAS" "127.0.0.1" nasSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig {secMaxInFlightRequests = 1024}
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
              slowEchoPol :: PolicyExt IO
              slowEchoPol pkt = do
                liftExt $ do
                  atomically $ do
                    cur <- readTVar curInFlightVar
                    let next = cur + 1
                    writeTVar curInFlightVar next
                    pk <- readTVar peakInFlightVar
                    when (next > pk) (writeTVar peakInFlightVar next)
                  threadDelay 60_000
                  atomically (modifyTVar' curInFlightVar (\n -> max 0 (n - 1)))
                d <- getDictionary
                case getAttrByName d "User-Name" pkt of
                  Right (Just (ValText u)) -> pure (DecisionAccept [RawAvp 18 (TE.encodeUtf8 u)])
                  _ -> pure (DecisionReject [])
          Right muxSrv <- runServerWithPolicyExt muxCfg id slowEchoPol
          flip finally (stopServer muxSrv) $ do
            let muxPort = serverBoundPorts muxSrv Map.! "radsec-mux"
            Right rccMux <- buildClientRadSecContext "127.0.0.1" muxPort (Just cliTls11)
            ctxVarMux <- newTVarIO (Right rccMux)
            muxPool <- newRadSecClientPoolDynamicWithContext "127.0.0.1" muxPort 4 65535 ctxVarMux (\_ -> pure ())
            flip finally (closeStreamClientPool muxPool) $ do
              -- Warm the single TLS 1.3 connection first so all 320 concurrent requests share slot 1
              Right (warmVer, warmResp) <-
                sendViaStreamPoolVersioned muxPool 5000 (\_ req resp -> pktAuthenticator req == pktAuthenticator resp) $ \_ _ mTok ->
                  pure (Packet AccessRequest 0 (maybe zeroAuthenticator id mTok) [RawAvp 1 "warmup"])
              warmVer @?= Radius11
              pktCode warmResp @?= AccessAccept

              results <-
                mapConcurrently
                  ( \(idx :: Int) -> do
                      let uTxt = "user-" <> T.pack (show idx)
                      eRes <-
                        sendViaStreamPoolVersioned muxPool 10000 (\_ req resp -> pktAuthenticator req == pktAuthenticator resp) $ \_ _ mTok ->
                          pure (Packet AccessRequest 0 (maybe zeroAuthenticator id mTok) [RawAvp 1 (TE.encodeUtf8 uTxt)])
                      pure (uTxt, eRes)
                  )
                  [1 .. 320]
              mapM_
                ( \(uTxt, eRes) ->
                    case eRes of
                      Left err -> assertFailure ("Concurrent RADIUS/1.1 request " <> T.unpack uTxt <> " failed: " <> T.unpack err)
                      Right (v, resp) -> do
                        v @?= Radius11
                        pktCode resp @?= AccessAccept
                        pktId resp @?= 0
                        getAttrByName dict "Reply-Message" resp @?= Right (Just (ValText uTxt))
                )
                results
              slotsUsed <- streamPoolSlotCount muxPool
              slotsUsed @?= 1
              peakInFlight <- readTVarIO peakInFlightVar
              assertBool ("Expected >256 simultaneous in-flight RADIUS/1.1 packets on 1 TLS 1.3 conn, observed peak=" <> show peakInFlight) (peakInFlight > 256)

          -- 4. Dual-version ALPN listener (["radius/1.1", "radius/1.0"]) + RFC 9765 §3.4 TLS 1.2 rejection for radius/1.1
          let dualSrvTls = mkSrvTls TlsMin12 True ["radius/1.1", "radius/1.0"]
              dualCfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "radsec-dual" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just dualSrvTls) Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "nas-dual") "Dual NAS" "127.0.0.1" nasSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = [RouteConfig "dual-ok" (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty) [] (ActionAccept [AttrMutation "set" "Reply-Message" (Just "dual-accepted")]) Nothing]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          Right dualSrv <- runServerFromConfig dualCfg
          flip finally (stopServer dualSrv) $ do
            let dualPort = serverBoundPorts dualSrv Map.! "radsec-dual"
            -- 4a. radius/1.1 client over TLS 1.3 succeeds (MD5-free)
            Right d11 <-
              sendClientRequest dict (ClientTarget "127.0.0.1" dualPort nasSec TransportRadSec (Just cliTls11)) (singleShotPolicy 3000) (Just 5) True AccessRequest [("User-Name", "dual11")] (\_ _ -> pure ())
            pktCode (cerResponse d11) @?= AccessAccept
            pktId (cerResponse d11) @?= 0
            assertBool "Dual listener radius/1.1 response must omit Message-Authenticator" (not (hasMessageAuthenticator dict (cerResponse d11)))

            -- 4b. radius/1.0 client over TLS 1.2/1.3 succeeds (legacy MD5 signed)
            Right d10 <-
              sendClientRequest dict (ClientTarget "127.0.0.1" dualPort nasSec TransportRadSec (Just cliTls10)) (singleShotPolicy 3000) (Just 7) True AccessRequest [("User-Name", "dual10")] (\_ _ -> pure ())
            pktCode (cerResponse d10) @?= AccessAccept
            pktId (cerResponse d10) @?= 7
            cerResponseAuthValid d10 @?= True
            assertBool "Dual listener radius/1.0 response must include Message-Authenticator" (hasMessageAuthenticator dict (cerResponse d10))

            -- 4c. RFC 9765 §3.4: TLS 1.2-only client requesting ALPN radius/1.1 MUST be rejected by the server
            Right baseCli12R11 <- buildClientTlsParams "127.0.0.1" dualPort (Just (mkCliTls TlsMin12 True ["radius/1.1"]))
            let tls12R11Params =
                  baseCli12R11
                    { TLS.clientSupported = (TLS.clientSupported baseCli12R11) {TLS.supportedVersions = [TLS.TLS12]}
                    }
                hints = Sock.defaultHints {addrSocketType = Stream}
            aiDual <- resolveAddrOne hints "127.0.0.1" (show dualPort)
            eTls12R11 <-
              try @SomeException $
                bracket (Sock.openSocket aiDual) Sock.close $ \sock -> do
                  Sock.connect sock (addrAddress aiDual)
                  tlsCtx <- TLS.contextNew sock tls12R11Params
                  TLS.handshake tlsCtx
                  let probe = either (error . show) id (encodeRadius11PacketWithMaxLen maxStreamPacketLength (Packet AccessRequest 0 (Authenticator (BS.replicate 16 0x99)) [RawAvp 1 "bad12"]))
                  TLS.sendData tlsCtx (BL.fromStrict probe)
                  chunk <- TLS.recvData tlsCtx
                  if BS.null chunk
                    then fail "server closed connection on TLS 1.2 + radius/1.1"
                    else pure chunk
            assertBool ("Expected server to reject TLS 1.2 + ALPN radius/1.1 per RFC 9765 §3.4, got: " <> show eTls12R11) (either (const True) (const False) eTls12R11)

          -- 5. Transparent 1.0 -> 1.1 Proxying (PAP decryption + CHAP-Challenge materialization + reply encryption)
          let up11Policy :: Policy
              up11Policy pkt = do
                d <- getDictionary
                ctx <- getRequestContext
                if rcProtocolVersion ctx /= Radius11
                  then pure (DecisionReject [RawAvp 18 "expected-radius-11"])
                  else case getAttrByName d "User-Name" pkt of
                    Right (Just (ValText "pap-user")) ->
                      case verifyPapRadius11 d pkt "secret-pap-10-to-11" of
                        Right True -> do
                          let basePkt = Packet AccessAccept 0 (pktAuthenticator pkt) []
                              withAttrs =
                                either (error . show) id $
                                  setRadius11PlainAttr d (adOid tunPwDef) Nothing "tun-from-11" basePkt
                                    >>= setRadius11PlainAttr d (adOid mppeSendDef) Nothing "mppe-key-from-11"
                          pure (DecisionAccept (pktAvps withAttrs))
                        _ -> pure (DecisionReject [RawAvp 18 "pap-11-failed"])
                    Right (Just (ValText "chap-user")) ->
                      if verifyChapStrict d pkt "secret-chap-10-to-11"
                        then pure (DecisionAccept [RawAvp 18 "chap-11-strict-ok"])
                        else pure (DecisionReject [RawAvp 18 "chap-11-failed"])
                    _ -> pure (DecisionReject [])
              up11Cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "up-r11" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls11) Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "proxy-10-11") "Proxy" "127.0.0.1" nasSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          Right up11Srv <- runServerWithPolicy up11Cfg up11Policy
          flip finally (stopServer up11Srv) $ do
            let up11Port = serverBoundPorts up11Srv Map.! "up-r11"
                udpCliSec = SharedSecret "udp-10-client-secret-18"
                proxy10To11Cfg =
                  AirdashConfig
                    { cfgDictionaries = []
                    , cfgListeners = [ListenerConfig "udp-in" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                    , cfgClients = [ClientDef (ClientId "udp-nas") "UDP NAS" "127.0.0.1" udpCliSec Nothing False Nothing Nothing Nothing]
                    , cfgUpstreams =
                        [ UpstreamDef
                            { udId = TargetId "up-11"
                            , udHost = "127.0.0.1"
                            , udPort = up11Port
                            , udTransport = TransportRadSec
                            , udSecret = Nothing
                            , udTimeoutMs = 3000
                            , udRetries = 0
                            , udMinPoolSize = 1
                            , udMaxPoolSize = 2
                            , udTls = Just cliTls11
                            , udStatusServerProbe = defaultHealthCheckConfig
                            , udRetransmit = Nothing
                            , udMaxPacketLength = Nothing
                            , udReverseCoa = False
                            , udAttrFilter = Nothing
                            }
                        ]
                    , cfgBackends = []
                    , cfgRoutes =
                        [ RouteConfig
                            "fwd-10-to-11"
                            (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                            []
                            (ActionForward (ForwardActionConfig [TargetId "up-11"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False False True)) Nothing
                        ]
                    , cfgDedup = defaultDedupConfig
                    , cfgStatePin = defaultStatePinConfig
                    , cfgSecurity = defaultSecurityConfig
                    , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                    , cfgAdmin = Nothing
                    , cfgSessions = defaultSessionConfig
                    , cfgDetailWal = defaultDetailWalConfig
                    , cfgAttrFilters = Map.empty
                    , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                    }
            Right proxy10To11 <- runServerFromConfig proxy10To11Cfg
            flip finally (stopServer proxy10To11) $ do
              let udpInPort = serverBoundPorts proxy10To11 Map.! "udp-in"
              -- 5a. Legacy UDP/1.0 PAP -> RadSec/1.1 -> Legacy UDP/1.0 encrypted Tunnel-Password & MS-MPPE-Send-Key
              let reqAuthPap = Authenticator (BS.pack [101 .. 116])
                  upwDef = maybe (error "User-Password missing from dict") id (lookupByName "User-Password" dict)
                  pap10Req =
                    finaliseRequest dict udpCliSec True $
                      either (error . show) id $
                        setEncryptedAttr dict (adOid upwDef) udpCliSec reqAuthPap (BS.pack [0x80, 0x01]) Nothing "secret-pap-10-to-11" $
                          Packet AccessRequest 21 reqAuthPap [RawAvp 1 "pap-user"]
              pap10Resp <- sendUdpOnce udpInPort (encodePacket pap10Req)
              pktCode pap10Resp @?= AccessAccept
              assertBool "1.0->1.1 PAP response authenticator valid" (verifyResponseAuth udpCliSec reqAuthPap pap10Resp)
              assertBool "1.0->1.1 PAP response has Message-Authenticator" (hasMessageAuthenticator dict pap10Resp)
              getDecryptedAttr dict (adOid tunPwDef) udpCliSec reqAuthPap pap10Resp @?= Right (Just (Just 0, "tun-from-11"))
              getDecryptedAttr dict (adOid mppeSendDef) udpCliSec reqAuthPap pap10Resp @?= Right (Just (Nothing, "mppe-key-from-11"))

              -- 5b. Legacy UDP/1.0 CHAP WITHOUT CHAP-Challenge -> Proxy materialises CHAP-Challenge -> RadSec/1.1 verifyChapStrict succeeds!
              let reqAuthChap = Authenticator (BS.pack [121 .. 136])
                  chapHash = computeChapResponse 9 "secret-chap-10-to-11" (unAuthenticator reqAuthChap)
                  chap10Req =
                    finaliseRequest dict udpCliSec True $
                      Packet AccessRequest 22 reqAuthChap [RawAvp 1 "chap-user", RawAvp 3 (BS.cons 9 chapHash)]
              chap10Resp <- sendUdpOnce udpInPort (encodePacket chap10Req)
              pktCode chap10Resp @?= AccessAccept
              assertBool "1.0->1.1 CHAP response authenticator valid" (verifyResponseAuth udpCliSec reqAuthChap chap10Resp)
              getAttrByName dict "Reply-Message" chap10Resp @?= Right (Just (ValText "chap-11-strict-ok"))

          -- 6. Transparent 1.1 -> 1.0 Proxying (plaintext User-Password -> MD5 1.0 upstream -> plaintext 1.1 Tunnel-Password)
          let up10Sec = SharedSecret "up-udp-10-secret-18"
              up10Policy :: Policy
              up10Policy pkt = do
                d <- getDictionary
                ctx <- getRequestContext
                if rcProtocolVersion ctx /= Radius10
                  then pure (DecisionReject [RawAvp 18 "expected-radius-10"])
                  else
                    if not (hasMessageAuthenticator d pkt)
                      then pure (DecisionReject [RawAvp 18 "missing-ma"])
                      else case verifyPap d up10Sec pkt "secret-11-to-10" of
                        Right True -> do
                          let basePkt = Packet AccessAccept (pktId pkt) (pktAuthenticator pkt) [RawAvp 18 "up10-verified-ok"]
                              withTun =
                                either (error . show) id $
                                  setEncryptedAttr d (adOid tunPwDef) up10Sec (pktAuthenticator pkt) (BS.pack [0x80, 0x05]) Nothing "tun-from-10" basePkt
                          pure (DecisionAccept (pktAvps withTun))
                        _ -> pure (DecisionReject [RawAvp 18 "pap-10-failed"])
              up10Cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "up-udp-10" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "proxy-11-10") "Proxy" "127.0.0.1" up10Sec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          Right up10Srv <- runServerWithPolicy up10Cfg up10Policy
          flip finally (stopServer up10Srv) $ do
            let up10Port = serverBoundPorts up10Srv Map.! "up-udp-10"
                proxy11To10Cfg =
                  AirdashConfig
                    { cfgDictionaries = []
                    , cfgListeners = [ListenerConfig "r11-in" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls11) Nothing Nothing]
                    , cfgClients = [ClientDef (ClientId "r11-nas") "R11 NAS" "127.0.0.1" nasSec Nothing False Nothing Nothing Nothing]
                    , cfgUpstreams =
                        [ UpstreamDef
                            { udId = TargetId "up-10"
                            , udHost = "127.0.0.1"
                            , udPort = up10Port
                            , udTransport = TransportUDP
                            , udSecret = Just up10Sec
                            , udTimeoutMs = 3000
                            , udRetries = 0
                            , udMinPoolSize = 1
                            , udMaxPoolSize = 2
                            , udTls = Nothing
                            , udStatusServerProbe = defaultHealthCheckConfig
                            , udRetransmit = Nothing
                            , udMaxPacketLength = Nothing
                            , udReverseCoa = False
                            , udAttrFilter = Nothing
                            }
                        ]
                    , cfgBackends = []
                    , cfgRoutes =
                        [ RouteConfig
                            "fwd-11-to-10"
                            (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                            []
                            (ActionForward (ForwardActionConfig [TargetId "up-10"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False False True)) Nothing
                        ]
                    , cfgDedup = defaultDedupConfig
                    , cfgStatePin = defaultStatePinConfig
                    , cfgSecurity = defaultSecurityConfig
                    , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                    , cfgAdmin = Nothing
                    , cfgSessions = defaultSessionConfig
                    , cfgDetailWal = defaultDetailWalConfig
                    , cfgAttrFilters = Map.empty
                    , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                    }
            Right proxy11To10 <- runServerFromConfig proxy11To10Cfg
            flip finally (stopServer proxy11To10) $ do
              let r11InPort = serverBoundPorts proxy11To10 Map.! "r11-in"
              Right res11To10 <-
                sendClientRequest
                  dict
                  (ClientTarget "127.0.0.1" r11InPort nasSec TransportRadSec (Just cliTls11))
                  (singleShotPolicy 3000)
                  Nothing
                  True
                  AccessRequest
                  [("User-Name", "bob@r11.test"), ("User-Password", "secret-11-to-10")]
                  (\_ _ -> pure ())
              let resp11 = cerResponse res11To10
              pktCode resp11 @?= AccessAccept
              pktId resp11 @?= 0
              pktAuthenticator resp11 @?= pktAuthenticator (cerRequest res11To10)
              assertBool "1.1->1.0 response MUST NOT carry Message-Authenticator" (not (hasMessageAuthenticator dict resp11))
              getAttrByName dict "Reply-Message" resp11 @?= Right (Just (ValText "up10-verified-ok"))
              case [avpValue a | a <- pktAvps resp11, avpType a == 69] of
                [rawTun] -> decodeRadius11PlainAttr tunPwDef rawTun @?= Right (Nothing, "tun-from-10")
                other -> assertFailure ("Expected single plaintext Tunnel-Password in 1.1->1.0 response, got: " <> show other)
    , testCase "Issue #125: RFC 5176 CoA/Disconnect fail-closed Event-Timestamp and port-independent replay dedup" $ do
        -- 1. Pure unit tests for validateCoaEventTimestampWithCause / validateCoaEventTimestamp
        let nowSec = fromIntegral (floor (utcTimeToPOSIXSeconds sampleTime) :: Integer) :: Word32
            mkCoaWith avps = Packet CoARequest 1 zeroAuthenticator avps
            mkDiscWith avps = Packet DisconnectRequest 2 zeroAuthenticator avps
            tsAvp t = RawAvp 55 (putWord32BE t)
        -- Missing Event-Timestamp fails closed with Error-Cause 402 (Missing Attribute) when window > 0
        case validateCoaEventTimestampWithCause dict 300 sampleTime (mkCoaWith []) of
          Left (402, _) -> pure ()
          other -> assertFailure ("Expected Left (402, _) for missing Event-Timestamp on CoA, got: " <> show other)
        case validateCoaEventTimestampWithCause dict 300 sampleTime (mkDiscWith []) of
          Left (402, _) -> pure ()
          other -> assertFailure ("Expected Left (402, _) for missing Event-Timestamp on Disconnect, got: " <> show other)
        -- Disabled replay window (0) still permits missing Event-Timestamp
        validateCoaEventTimestampWithCause dict 0 sampleTime (mkCoaWith []) @?= Right ()
        -- Non-CoA packets without Event-Timestamp are unaffected
        validateCoaEventTimestampWithCause dict 300 sampleTime (Packet AccessRequest 3 zeroAuthenticator []) @?= Right ()
        -- Malformed Event-Timestamp (wrong length = 2 bytes) fails closed with Error-Cause 404
        case validateCoaEventTimestampWithCause dict 300 sampleTime (mkCoaWith [RawAvp 55 "\x01\x02"]) of
          Left (404, _) -> pure ()
          other -> assertFailure ("Expected Left (404, _) for malformed Event-Timestamp, got: " <> show other)
        -- Duplicate Event-Timestamp AVPs fail closed with Error-Cause 404
        case validateCoaEventTimestampWithCause dict 300 sampleTime (mkCoaWith [tsAvp nowSec, tsAvp nowSec]) of
          Left (404, _) -> pure ()
          other -> assertFailure ("Expected Left (404, _) for duplicate Event-Timestamp, got: " <> show other)
        -- Out-of-window timestamps fail closed with Error-Cause 404; in-window succeeds
        case validateCoaEventTimestampWithCause dict 300 sampleTime (mkCoaWith [tsAvp (nowSec - 600)]) of
          Left (404, _) -> pure ()
          other -> assertFailure ("Expected Left (404, _) for stale Event-Timestamp, got: " <> show other)
        validateCoaEventTimestampWithCause dict 300 sampleTime (mkCoaWith [tsAvp nowSec]) @?= Right ()

        -- 2. Live loopback UDP CoA/Disconnect replay & fail-closed regression tests
        execCountVar <- newTVarIO (0 :: Int)
        let coaSec = SharedSecret "coa-replay-sec-125"
            coaCfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "udp-coa-125" "127.0.0.1" 0 TransportUDP RoleCoA Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "coa-ctrl-125") "CoA Controller" "127.0.0.1" coaSec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes = []
                , cfgDedup = defaultDedupConfig {dcTtlSeconds = 1}
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig {secCoaReplayWindowSec = 4}
                , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
            countingCoaPol :: PolicyExt IO
            countingCoaPol _ = do
              n <- liftExt $ atomically $ do
                cur <- readTVar execCountVar
                let next = cur + 1
                writeTVar execCountVar next
                pure next
              pure (DecisionAccept [RawAvp 18 (BS8.pack ("exec-" <> show n))])
        Right srv <- runServerWithPolicyExt coaCfg id countingCoaPol
        flip finally (stopServer srv) $ do
          let coaPort = serverBoundPorts srv Map.! "udp-coa-125"
              sendFromFreshSocket wire =
                bracket (Sock.socket Sock.AF_INET Sock.Datagram Sock.defaultProtocol) Sock.close $ \sock -> do
                  Sock.connect sock (Sock.SockAddrInet (fromIntegral coaPort) (Sock.tupleToHostAddress (127, 0, 0, 1)))
                  localPort <- Sock.socketPort sock
                  SB.sendAll sock wire
                  mRaw <- timeout 2_000_000 (SB.recv sock 4096)
                  raw <- maybe (assertFailure "Timed out waiting for CoA reply") pure mRaw
                  pkt <- either (assertFailure . show) pure (decodePacket raw)
                  pure (localPort, pkt)

          -- 2a. Missing Event-Timestamp on CoA-Request -> CoA-NAK with Error-Cause 402, action NOT executed
          let missingCoa = finaliseRequest dict coaSec True (Packet CoARequest 10 zeroAuthenticator [RawAvp 33 "ps-missing"])
          (_, missingCoaResp) <- sendFromFreshSocket (encodePacket missingCoa)
          pktCode missingCoaResp @?= CoANak
          assertBool "Missing-TS CoA-NAK auth valid" (verifyResponseAuth coaSec (pktAuthenticator missingCoa) missingCoaResp)
          getAttrByName dict "Error-Cause" missingCoaResp @?= Right (Just (ValWord32 402))
          assertBool "Missing-TS CoA-NAK echoed Proxy-State" (RawAvp 33 "ps-missing" `elem` pktAvps missingCoaResp)

          -- 2b. Missing Event-Timestamp on Disconnect-Request -> Disconnect-NAK with Error-Cause 402
          let missingDisc = finaliseRequest dict coaSec True (Packet DisconnectRequest 11 zeroAuthenticator [])
          (_, missingDiscResp) <- sendFromFreshSocket (encodePacket missingDisc)
          pktCode missingDiscResp @?= DisconnectNak
          getAttrByName dict "Error-Cause" missingDiscResp @?= Right (Just (ValWord32 402))

          -- 2c. Malformed Event-Timestamp (2 bytes instead of 4) -> CoA-NAK with Error-Cause 404
          let malformedCoa = finaliseRequest dict coaSec True (Packet CoARequest 12 zeroAuthenticator [RawAvp 55 "\xaa\xbb"])
          (_, malformedResp) <- sendFromFreshSocket (encodePacket malformedCoa)
          pktCode malformedResp @?= CoANak
          getAttrByName dict "Error-Cause" malformedResp @?= Right (Just (ValWord32 404))

          -- 2d. Duplicate Event-Timestamp -> CoA-NAK with Error-Cause 404
          nowUtc <- getCurrentTime
          let nowEpoch = fromIntegral (floor (utcTimeToPOSIXSeconds nowUtc) :: Integer) :: Word32
              dupTsCoa = finaliseRequest dict coaSec True (Packet CoARequest 13 zeroAuthenticator [tsAvp nowEpoch, tsAvp nowEpoch])
          (_, dupTsResp) <- sendFromFreshSocket (encodePacket dupTsCoa)
          pktCode dupTsResp @?= CoANak
          getAttrByName dict "Error-Cause" dupTsResp @?= Right (Just (ValWord32 404))

          readTVarIO execCountVar >>= (@?= 0)

          -- 2e. Valid CoA-Request executes once; replaying identical bytes from a DIFFERENT UDP source port
          -- returns the cached CoA-ACK without re-executing the action
          let validCoa = finaliseRequest dict coaSec True (Packet CoARequest 41 zeroAuthenticator [tsAvp nowEpoch])
              validCoaWire = encodePacket validCoa
          (port1, ack1) <- sendFromFreshSocket validCoaWire
          pktCode ack1 @?= CoAAck
          getAttrByName dict "Reply-Message" ack1 @?= Right (Just (ValText "exec-1"))
          readTVarIO execCountVar >>= (@?= 1)

          (port2, ack2) <- sendFromFreshSocket validCoaWire
          assertBool "Expected replay from a distinct ephemeral UDP source port" (port1 /= port2)
          pktCode ack2 @?= CoAAck
          getAttrByName dict "Reply-Message" ack2 @?= Right (Just (ValText "exec-1"))
          readTVarIO execCountVar >>= (@?= 1)

          -- 2f. Replay MUST STILL be deduplicated after regular dcTtlSeconds (1s) expires AND after reloadServer flushes srvDedup
          threadDelay 1_300_000
          Right _ <- reloadServer srv coaCfg
          (_, ack3) <- sendFromFreshSocket validCoaWire
          pktCode ack3 @?= CoAAck
          getAttrByName dict "Reply-Message" ack3 @?= Right (Just (ValText "exec-1"))
          readTVarIO execCountVar >>= (@?= 1)

          -- 2g. Distinct valid Disconnect-Request executes once, and port-shifted replay does NOT re-execute
          nowUtc2 <- getCurrentTime
          let nowEpoch2 = fromIntegral (floor (utcTimeToPOSIXSeconds nowUtc2) :: Integer) :: Word32
              validDisc = finaliseRequest dict coaSec True (Packet DisconnectRequest 42 zeroAuthenticator [tsAvp nowEpoch2])
              validDiscWire = encodePacket validDisc
          (dPort1, dAck1) <- sendFromFreshSocket validDiscWire
          pktCode dAck1 @?= DisconnectAck
          getAttrByName dict "Reply-Message" dAck1 @?= Right (Just (ValText "exec-2"))
          readTVarIO execCountVar >>= (@?= 2)

          (dPort2, dAck2) <- sendFromFreshSocket validDiscWire
          assertBool "Expected Disconnect replay from a distinct UDP source port" (dPort1 /= dPort2)
          pktCode dAck2 @?= DisconnectAck
          getAttrByName dict "Reply-Message" dAck2 @?= Right (Just (ValText "exec-2"))
          readTVarIO execCountVar >>= (@?= 2)
    , testCase "Issue #141: Admin HTTP/HTTPS(mTLS) Control API (/healthz, /readyz, /v1/status, /v1/reload, upstream drain/undrain)" $ do
        -- 1. Config validation guardrails & Show redaction
        let unauthPublicYaml =
              BS8.unlines
                [ "admin:"
                , "  listen: \"0.0.0.0:9091\""
                ]
        case parseConfigYaml unauthPublicYaml of
          Left err -> assertBool ("Expected non-loopback auth error, got: " <> T.unpack err) ("non-loopback" `T.isInfixOf` T.toLower err)
          Right _ -> assertFailure "Expected unauthenticated 0.0.0.0 admin.listen to be rejected"

        let bothTokensYaml =
              BS8.unlines
                [ "admin:"
                , "  listen: \"127.0.0.1:9091\""
                , "  bearer_token: \"tok1\""
                , "  bearer_token_file: \"/tmp/tok\""
                ]
        case parseConfigYaml bothTokensYaml of
          Left err -> assertBool ("Expected mutually exclusive bearer token error, got: " <> T.unpack err) ("mutually exclusive" `T.isInfixOf` T.toLower err)
          Right _ -> assertFailure "Expected bearer_token + bearer_token_file to be rejected"

        let authPublicYaml =
              BS8.unlines
                [ "admin:"
                , "  listen: \"0.0.0.0:9091\""
                , "  bearer_token: \"SUPER_SECRET_ADMIN_TOK_141\""
                ]
        case parseConfigYaml authPublicYaml of
          Left err -> assertFailure ("Expected authenticated 0.0.0.0 admin config to parse, got: " <> T.unpack err)
          Right parsed ->
            assertBool "AdminConfig Show must redact bearer_token" (not ("SUPER_SECRET_ADMIN_TOK_141" `T.isInfixOf` T.pack (show parsed)))

        -- Helper for raw HTTP/1.1 request over plain TCP socket
        let parseHttpResp raw =
              let (hdrPart, bodyPart) = BS.breakSubstring "\r\n\r\n" raw
                  body = BS.drop 4 bodyPart
                  statusLine = BS.takeWhile (/= 13) hdrPart
                  code =
                    case BS8.words statusLine of
                      (_ : c : _) -> maybe 0 id (readMaybeInt (BS8.unpack c))
                      _ -> 0
               in (code, body)
            readMaybeInt s = case reads s of [(n, "")] -> Just (n :: Int); _ -> Nothing
            recvAllSock sock acc = do
              c <- SB.recv sock 4096
              if BS.null c then pure acc else recvAllSock sock (acc <> c)
            sendHttp port method path mToken body =
              let hints = Sock.defaultHints {addrSocketType = Stream}
                  authHdr = maybe "" (\t -> "Authorization: Bearer " <> t <> "\r\n") mToken
                  reqWire =
                    method
                      <> " "
                      <> path
                      <> " HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      <> authHdr
                      <> "Content-Length: "
                      <> BS8.pack (show (BS.length body))
                      <> "\r\nConnection: close\r\n\r\n"
                      <> body
               in do
                    ai <- resolveAddrOne hints "127.0.0.1" (show port)
                    bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                      Sock.connect sock (addrAddress ai)
                      SB.sendAll sock reqWire
                      raw <- recvAllSock sock BS.empty
                      pure (parseHttpResp raw)
            recvAllTls ctx acc = do
              c <- TLS.recvData ctx `catch` (\(_ :: SomeException) -> pure BS.empty)
              if BS.null c then pure acc else recvAllTls ctx (acc <> c)
            sendHttps port tlsCfg method path mToken body = do
              Right cliParams <- buildClientTlsParams "127.0.0.1" port (Just (tlsCfg {tlsAlpnProtocols = [], tlsRequireAlpn = False}))
              let hints = Sock.defaultHints {addrSocketType = Stream}
                  authHdr = maybe "" (\t -> "Authorization: Bearer " <> t <> "\r\n") mToken
                  reqWire =
                    method
                      <> " "
                      <> path
                      <> " HTTP/1.1\r\nHost: localhost\r\n"
                      <> authHdr
                      <> "Content-Length: "
                      <> BS8.pack (show (BS.length body))
                      <> "\r\nConnection: close\r\n\r\n"
                      <> body
              ai <- resolveAddrOne hints "127.0.0.1" (show port)
              bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                Sock.connect sock (addrAddress ai)
                tlsCtx <- TLS.contextNew sock cliParams
                TLS.handshake tlsCtx
                TLS.sendData tlsCtx (BL.fromStrict reqWire)
                raw <- recvAllTls tlsCtx BS.empty
                pure (parseHttpResp raw)

        -- 2. Live HTTP Admin API with bearer_token_file, /healthz, /readyz, /v1/status, drain/undrain, reload
        withSystemTempDirectory "airdash-admin141" $ \tmpDir -> do
          let tokFile = tmpDir </> "admin.token"
              upSec = SharedSecret "up-admin-sec-141"
              cliSec = SharedSecret "cli-admin-sec-141"
          BS8.writeFile tokFile "admin-tok-from-file-141\n"
          let upCfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "up-udp" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "proxy-141") "Proxy" "127.0.0.1" upSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = [RouteConfig "ok" (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty) [] (ActionAccept [AttrMutation "set" "Reply-Message" (Just "up-ok-141")]) Nothing]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          Right upSrv <- runServerFromConfig upCfg
          flip finally (stopServer upSrv) $ do
            let upPort = serverBoundPorts upSrv Map.! "up-udp"
                admCfg =
                  defaultAdminConfig
                    { acListen = "127.0.0.1:0"
                    , acBearerTokenFile = Just tokFile
                    }
                srvCfg =
                  AirdashConfig
                    { cfgDictionaries = []
                    , cfgListeners = [ListenerConfig "rad-udp" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                    , cfgClients = [ClientDef (ClientId "nas-141") "NAS" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                    , cfgUpstreams =
                        [ UpstreamDef
                            { udId = TargetId "up-1"
                            , udHost = "127.0.0.1"
                            , udPort = upPort
                            , udTransport = TransportUDP
                            , udSecret = Just upSec
                            , udTimeoutMs = 1500
                            , udRetries = 0
                            , udMinPoolSize = 1
                            , udMaxPoolSize = 2
                            , udTls = Nothing
                            , udStatusServerProbe = defaultHealthCheckConfig
                            , udRetransmit = Nothing
                            , udMaxPacketLength = Nothing
                            , udReverseCoa = False
                            , udAttrFilter = Nothing
                            }
                        ]
                    , cfgBackends = []
                    , cfgRoutes =
                        [ RouteConfig
                            "fwd-up1"
                            (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                            []
                            (ActionForward (ForwardActionConfig [TargetId "up-1"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False False True)) Nothing
                        ]
                    , cfgDedup = defaultDedupConfig
                    , cfgStatePin = defaultStatePinConfig
                    , cfgSecurity = defaultSecurityConfig
                    , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                    , cfgAdmin = Just admCfg
                    , cfgSessions = defaultSessionConfig
                    , cfgDetailWal = defaultDetailWalConfig
                    , cfgAttrFilters = Map.empty
                    , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                    }
            Right srv <- runServerFromConfig srvCfg
            flip finally (stopServer srv) $ do
              let radPort = serverBoundPorts srv Map.! "rad-udp"
              admPort <- maybe (assertFailure "Expected serverAdminPort Just") pure (serverAdminPort srv)

              -- 2a. Unauthenticated /healthz & /readyz succeed
              (cHealth, bHealth) <- sendHttp admPort "GET" "/healthz" Nothing BS.empty
              cHealth @?= 200
              assertBool ("Expected ok status in /healthz: " <> BS8.unpack bHealth) ("\"ok\"" `BS.isInfixOf` bHealth)

              (cReady, _) <- sendHttp admPort "GET" "/readyz" Nothing BS.empty
              cReady @?= 200

              -- 2b. /v1/status enforces bearer token
              (cNoAuth, _) <- sendHttp admPort "GET" "/v1/status" Nothing BS.empty
              cNoAuth @?= 401
              (cBadAuth, _) <- sendHttp admPort "GET" "/v1/status" (Just "wrong-token") BS.empty
              cBadAuth @?= 401
              (cOkAuth, bStatus) <- sendHttp admPort "GET" "/v1/status" (Just "admin-tok-from-file-141") BS.empty
              cOkAuth @?= 200
              assertBool ("Expected generation 1 in /v1/status: " <> BS8.unpack bStatus) ("\"generation\":1" `BS.isInfixOf` bStatus)
              assertBool ("Expected up-1 in /v1/status: " <> BS8.unpack bStatus) ("\"up-1\"" `BS.isInfixOf` bStatus)

              -- 2c. Live RADIUS request succeeds while up-1 is undrained
              let mkReq i = finaliseRequest dict cliSec True (Packet AccessRequest i (Authenticator (BS.replicate 16 i)) [RawAvp 1 "alice"])
              r1 <- sendUdpOnce radPort (encodePacket (mkReq 1))
              pktCode r1 @?= AccessAccept

              -- 2d. Drain up-1 -> /readyz returns 503, live RADIUS skips drained up-1, unknown target returns 404
              (cDrain404, _) <- sendHttp admPort "POST" "/v1/upstreams/no-such-up/drain" (Just "admin-tok-from-file-141") BS.empty
              cDrain404 @?= 404

              (cDrain, bDrain) <- sendHttp admPort "POST" "/v1/upstreams/up-1/drain" (Just "admin-tok-from-file-141") BS.empty
              cDrain @?= 200
              assertBool ("Expected drained:true: " <> BS8.unpack bDrain) ("\"drained\":true" `BS.isInfixOf` bDrain)

              (cNotReady, _) <- sendHttp admPort "GET" "/readyz" Nothing BS.empty
              cNotReady @?= 503

              mDrainedResp <- sendUdpOnceMaybe radPort radPort (encodePacket (mkReq 2))
              mDrainedResp @?= Nothing

              -- 2e. POST /v1/reload bumps generation to 2 AND preserves administrative drain on up-1
              (cReload, bReload) <- sendHttp admPort "POST" "/v1/reload" (Just "admin-tok-from-file-141") BS.empty
              cReload @?= 200
              assertBool ("Expected generation:2 after reload: " <> BS8.unpack bReload) ("\"generation\":2" `BS.isInfixOf` bReload)
              (cStillNotReady, _) <- sendHttp admPort "GET" "/readyz" Nothing BS.empty
              cStillNotReady @?= 503

              -- 2f. Undrain up-1 -> /readyz returns 200 again & live RADIUS succeeds
              (cUndrain, bUndrain) <- sendHttp admPort "POST" "/v1/upstreams/up-1/undrain" (Just "admin-tok-from-file-141") BS.empty
              cUndrain @?= 200
              assertBool ("Expected drained:false: " <> BS8.unpack bUndrain) ("\"drained\":false" `BS.isInfixOf` bUndrain)

              (cReadyAgain, _) <- sendHttp admPort "GET" "/readyz" Nothing BS.empty
              cReadyAgain @?= 200

              r3 <- sendUdpOnce radPort (encodePacket (mkReq 3))
              pktCode r3 @?= AccessAccept

          -- 3. Live HTTPS + mTLS Admin API (valid client cert succeeds, missing client cert rejected, reload-tls rotates Admin TLS)
          (caCert, srvCert, srvKey, cliACert, cliAKey, _, _, _, _) <- generateTestCaAndPeers tmpDir Nothing
          let srvTls =
                defaultTlsConfig
                  { tlsCertFile = Just srvCert
                  , tlsKeyFile = Just srvKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = True
                  }
              cliTlsOk =
                defaultTlsConfig
                  { tlsCertFile = Just cliACert
                  , tlsKeyFile = Just cliAKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = False
                  , tlsServerName = Just "localhost"
                  }
              cliTlsNoCert =
                defaultTlsConfig
                  { tlsCertFile = Nothing
                  , tlsKeyFile = Nothing
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = False
                  , tlsServerName = Just "localhost"
                  }
              httpsSrvCfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "udp-https-141" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "nas-https") "NAS" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Just (defaultAdminConfig {acListen = "127.0.0.1:0", acTls = Just srvTls})
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          Right httpsSrv <- runServerFromConfig httpsSrvCfg
          flip finally (stopServer httpsSrv) $ do
            httpsPort <- maybe (assertFailure "Expected HTTPS admin port") pure (serverAdminPort httpsSrv)
            (cHttps, bHttps) <- sendHttps httpsPort cliTlsOk "GET" "/v1/status" Nothing BS.empty
            cHttps @?= 200
            assertBool ("Expected generation:1 over HTTPS mTLS: " <> BS8.unpack bHttps) ("\"generation\":1" `BS.isInfixOf` bHttps)

            (cTlsRel, bTlsRel) <- sendHttps httpsPort cliTlsOk "POST" "/v1/reload-tls" Nothing BS.empty
            cTlsRel @?= 200
            assertBool ("Expected tls_contexts:1 after reload-tls: " <> BS8.unpack bTlsRel) ("\"tls_contexts\":1" `BS.isInfixOf` bTlsRel)

            eNoCert <- try @SomeException (sendHttps httpsPort cliTlsNoCert "GET" "/v1/status" Nothing BS.empty)
            case eNoCert of
              Left _ -> pure ()
              Right (code, _) -> assertBool ("Expected mTLS handshake failure or empty/0 status without client cert, got: " <> show code) (code == 0)

    , testCase "Issue #115 (#13): live accounting session ingestion, UDP & Reverse-CoA origination, /v1/sessions & /v1/coa/*, and global Authorize-Only enforcement" $ do
        -- 1. Config validation & Show redaction for coa_port / coa_secret
        let validCoaClientYaml =
              BS8.unlines
                [ "clients:"
                , "  - id: nas-coa"
                , "    address: 127.0.0.1"
                , "    secret: main-secret"
                , "    coa_port: 3799"
                , "    coa_secret: TOP_SECRET_COA_115"
                ]
        case parseConfigYaml validCoaClientYaml of
          Left err -> assertFailure ("Expected valid coa_port/coa_secret YAML to parse, got: " <> T.unpack err)
          Right parsed ->
            assertBool "ClientDef Show must redact coa_secret" (not ("TOP_SECRET_COA_115" `T.isInfixOf` T.pack (show parsed)))

        let badCoaPortYaml =
              BS8.unlines
                [ "clients:"
                , "  - id: nas-coa-bad"
                , "    address: 127.0.0.1"
                , "    secret: main-secret"
                , "    coa_port: 70000"
                ]
        case parseConfigYaml badCoaPortYaml of
          Left err -> assertBool ("Expected coa_port range error, got: " <> T.unpack err) ("coa_port" `T.isInfixOf` err)
          Right _ -> assertFailure "Expected out-of-range coa_port to be rejected"

        -- Helpers for Admin HTTP calls
        let readMaybeInt s = case reads s of [(n, "")] -> Just (n :: Int); _ -> Nothing
            parseHttpResp raw =
              let (hdrPart, bodyPart) = BS.breakSubstring "\r\n\r\n" raw
                  body = BS.drop 4 bodyPart
                  statusLine = BS.takeWhile (/= 13) hdrPart
                  code =
                    case BS8.words statusLine of
                      (_ : c : _) -> maybe 0 id (readMaybeInt (BS8.unpack c))
                      _ -> 0
               in (code, body)
            recvAllSock sock acc = do
              c <- SB.recv sock 4096
              if BS.null c then pure acc else recvAllSock sock (acc <> c)
            sendAdminHttp port method path body =
              let hints = Sock.defaultHints {addrSocketType = Stream}
                  reqWire =
                    method
                      <> " "
                      <> path
                      <> " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: "
                      <> BS8.pack (show (BS.length body))
                      <> "\r\nConnection: close\r\n\r\n"
                      <> body
               in do
                    ai <- resolveAddrOne hints "127.0.0.1" (show port)
                    bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                      Sock.connect sock (addrAddress ai)
                      SB.sendAll sock reqWire
                      raw <- recvAllSock sock BS.empty
                      pure (parseHttpResp raw)

        -- 2. Start a mock UDP NAS CoA/Disconnect responder on an ephemeral port using distinct coaSecret
        let cliSec = SharedSecret "nas-main-sec-115"
            coaSec = SharedSecret "nas-coa-sec-115"
            radSecSecret = SharedSecret "radsec"
        receivedUdpCoaVar <- newTVarIO ([] :: [Packet])
        let startMockNasUdpCoa = do
              let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              sock <- Sock.openSocket ai
              Sock.bind sock (addrAddress ai)
              port <- fromIntegral <$> Sock.socketPort sock
              worker <- async $ forever $ do
                (raw, peer) <- SB.recvFrom sock 4096
                case decodePacket raw of
                  Right req | verifyRequestAuth coaSec req && verifyMessageAuthenticator dict coaSec zeroAuthenticator req -> do
                    atomically (modifyTVar' receivedUdpCoaVar (<> [req]))
                    let resp =
                          case pktCode req of
                            DisconnectRequest ->
                              let nak0 = Packet DisconnectNak (pktId req) (pktAuthenticator req) []
                                  nak1 = either (const nak0) id (setAttrByName dict "Error-Cause" (ValWord32 503) nak0)
                               in finaliseResponse dict coaSec (pktAuthenticator req) True nak1
                            _ ->
                              finaliseResponse dict coaSec (pktAuthenticator req) True (Packet CoAAck (pktId req) (pktAuthenticator req) [])
                    SB.sendAllTo sock (encodePacket resp) peer `catch` (\(_ :: SomeException) -> pure ())
                  _ -> pure ()
              pure (port, sock, worker)

        withSystemTempDirectory "airdash-coa115" $ \tmpDir -> do
          (caCert, srvCert, srvKey, cliACert, cliAKey, _, _, _, _) <- generateTestCaAndPeers tmpDir Nothing
          bracket startMockNasUdpCoa (\(_, s, w) -> cancel w >> Sock.close s) $ \(nasCoaPort, _, _) -> do
            let srvTls =
                  defaultTlsConfig
                    { tlsCertFile = Just srvCert
                    , tlsKeyFile = Just srvKey
                    , tlsCaFile = Just caCert
                    , tlsRequireClientCert = True
                    }
                cliTls =
                  defaultTlsConfig
                    { tlsCertFile = Just cliACert
                    , tlsKeyFile = Just cliAKey
                    , tlsCaFile = Just caCert
                    , tlsRequireClientCert = False
                    , tlsServerName = Just "localhost"
                    }
                srvCfg =
                  AirdashConfig
                    { cfgDictionaries = []
                    , cfgListeners =
                        [ ListenerConfig "udp-auth" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                        , ListenerConfig "udp-acct" "127.0.0.1" 0 TransportUDP RoleAcct Nothing Nothing Nothing
                        , ListenerConfig "radsec-any" "127.0.0.1" 0 TransportRadSec RoleRadSec (Just srvTls) Nothing Nothing
                        ]
                    , cfgClients =
                        [ ClientDef (ClientId "nas-radsec-115") "RadSec NAS" "127.0.0.1" radSecSecret (Just (emptyCertMatchConfig {cmSanDns = ["*.partner-a.example"]})) True Nothing Nothing Nothing
                        , ClientDef (ClientId "nas-udp-115") "UDP NAS" "127.0.0.1" cliSec Nothing False (Just nasCoaPort) (Just coaSec) Nothing
                        ]
                    , cfgUpstreams = []
                    , cfgBackends = []
                    , cfgRoutes =
                        [ RouteConfig "accept-all" (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty) [] (ActionAccept [AttrMutation "set" "Reply-Message" (Just "ok-115")]) Nothing
                        ]
                    , cfgDedup = defaultDedupConfig
                    , cfgStatePin = defaultStatePinConfig
                    , cfgSecurity = defaultSecurityConfig {secRequireMessageAuthenticator = False, secRequireMessageAuthenticatorAll = False}
                    , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                    , cfgAdmin = Just (defaultAdminConfig {acListen = "127.0.0.1:0"})
                    , cfgSessions = defaultSessionConfig {scEnabled = True}
                    , cfgDetailWal = defaultDetailWalConfig
                    , cfgAttrFilters = Map.empty
                    , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                    }
            Right srv <- runServerFromConfig srvCfg
            flip finally (stopServer srv) $ do
              let authPort = serverBoundPorts srv Map.! "udp-auth"
                  acctPort = serverBoundPorts srv Map.! "udp-acct"
                  radSecPort = serverBoundPorts srv Map.! "radsec-any"
              admPort <- maybe (assertFailure "Expected serverAdminPort") pure (serverAdminPort srv)

              -- 2a. Send Accounting-Start & Interim-Update & second session & Stop over UDP
              let sendAcct pid pairs = do
                    reqAuth <- generateRequestAuthenticator
                    Right req <- pure (buildClientRequest dict cliSec AccountingRequest pid reqAuth True pairs)
                    mRaw <- sendUdpOnceMaybe dict acctPort (encodePacket req)
                    case mRaw >>= (either (const Nothing) Just . decodePacket) of
                      Just resp -> pktCode resp @?= AccountingResponse
                      Nothing -> assertFailure "Expected Accounting-Response"

              sendAcct
                10
                [ ("Acct-Status-Type", "1")
                , ("Acct-Session-Id", "sess-115-a")
                , ("User-Name", "alice@carrier.example")
                , ("NAS-Identifier", "bng-115")
                , ("NAS-IP-Address", "127.0.0.1")
                , ("Framed-IP-Address", "10.20.30.40")
                ]

              -- Interim-Update omitting Framed-IP-Address must preserve 10.20.30.40
              sendAcct
                11
                [ ("Acct-Status-Type", "3")
                , ("Acct-Session-Id", "sess-115-a")
                , ("User-Name", "alice@carrier.example")
                ]

              sendAcct
                12
                [ ("Acct-Status-Type", "1")
                , ("Acct-Session-Id", "sess-115-b")
                , ("User-Name", "alice@carrier.example")
                , ("NAS-Identifier", "bng-115")
                ]

              -- Verify GET /v1/sessions?user=... and GET /v1/sessions/<id>
              (cList, bList) <- sendAdminHttp admPort "GET" "/v1/sessions?user=alice%40carrier.example" BS.empty
              cList @?= 200
              assertBool ("Expected count:2 for alice: " <> BS8.unpack bList) ("\"count\":2" `BS.isInfixOf` bList)

              (cGetA, bGetA) <- sendAdminHttp admPort "GET" "/v1/sessions/sess-115-a" BS.empty
              cGetA @?= 200
              assertBool ("Expected preserved Framed-IP-Address 10.20.30.40: " <> BS8.unpack bGetA) ("\"10.20.30.40\"" `BS.isInfixOf` bGetA)

              -- Send Accounting-Stop for sess-115-b and verify removal
              sendAcct
                13
                [ ("Acct-Status-Type", "2")
                , ("Acct-Session-Id", "sess-115-b")
                , ("User-Name", "alice@carrier.example")
                ]
              (cGetB, _) <- sendAdminHttp admPort "GET" "/v1/sessions/sess-115-b" BS.empty
              cGetB @?= 404

              -- 2b. Dry-run CoA change preview (must not transmit any packet)
              (cDry, bDry) <-
                sendAdminHttp
                  admPort
                  "POST"
                  "/v1/coa/change"
                  "{\"session_id\":\"sess-115-a\",\"attrs\":[\"Session-Timeout=3600\"],\"dry_run\":true}"
              cDry @?= 200
              assertBool ("Expected dry_run:true: " <> BS8.unpack bDry) ("\"dry_run\":true" `BS.isInfixOf` bDry)
              drySent <- readTVarIO receivedUdpCoaVar
              length drySent @?= 0

              -- 2c. Live UDP CoA change using cdCoaPort & cdCoaSecret
              (cChg, bChg) <-
                sendAdminHttp
                  admPort
                  "POST"
                  "/v1/coa/change"
                  "{\"session_id\":\"sess-115-a\",\"attrs\":[\"Session-Timeout=3600\"]}"
              cChg @?= 200
              assertBool ("Expected acked:1 and transport udp: " <> BS8.unpack bChg) ("\"acked\":1" `BS.isInfixOf` bChg && "\"transport\":\"udp\"" `BS.isInfixOf` bChg)
              chgPkts <- readTVarIO receivedUdpCoaVar
              length chgPkts @?= 1
              case chgPkts of
                (p : _) -> do
                  pktCode p @?= CoARequest
                  getAttrByName dict "Session-Timeout" p @?= Right (Just (ValWord32 3600))
                [] -> assertFailure "Expected CoA-Request packet"

              -- 2d. Live UDP Disconnect by user_name receiving Disconnect-NAK (Error-Cause 503)
              (cDisc, bDisc) <-
                sendAdminHttp
                  admPort
                  "POST"
                  "/v1/coa/disconnect"
                  "{\"user_name\":\"alice@carrier.example\"}"
              cDisc @?= 200
              assertBool ("Expected naked:1 and error_cause:503: " <> BS8.unpack bDisc) ("\"naked\":1" `BS.isInfixOf` bDisc && "\"error_cause\":503" `BS.isInfixOf` bDisc)

              -- Unknown session_id returns 404
              (cUnk, _) <- sendAdminHttp admPort "POST" "/v1/coa/disconnect" "{\"session_id\":\"no-such-session\"}"
              cUnk @?= 404

              -- 2e. POST /v1/coa/authorize-only + global RFC 5176 Authorize-Only enforcement
              (cAz, bAz) <-
                sendAdminHttp
                  admPort
                  "POST"
                  "/v1/coa/authorize-only"
                  "{\"session_id\":\"sess-115-a\"}"
              cAz @?= 200
              assertBool ("Expected acked:1 on authorize-only CoA: " <> BS8.unpack bAz) ("\"acked\":1" `BS.isInfixOf` bAz)
              allUdpPkts <- readTVarIO receivedUdpCoaVar
              let azCoaPkt = last allUdpPkts
              getAttrByName dict "Service-Type" azCoaPkt @?= Right (Just (ValWord32 17))
              stBytes <-
                case getAttrByName dict "State" azCoaPkt of
                  Right (Just (ValOctets bs)) | BS.length bs == 16 -> pure bs
                  other -> assertFailure ("Expected 16-octet State in Authorize-Only CoA, got: " <> show other)

              -- Tracked State token must exist before NAS sends Access-Request
              mBefore <- serverLookupAuthorizeOnlyState srv (ClientId "nas-udp-115") stBytes
              assertBool "Expected Authorize-Only State token to be registered" (isJust mBefore)

              -- Access-Request with Service-Type=17 missing State -> Access-Reject with Error-Cause=402
              reqAuth1 <- generateRequestAuthenticator
              Right reqNoState <- pure (buildClientRequest dict cliSec AccessRequest 21 reqAuth1 True [("User-Name", "alice@carrier.example"), ("Service-Type", "17")])
              mRespNoState <- sendUdpOnceMaybe dict authPort (encodePacket reqNoState)
              case mRespNoState >>= (either (const Nothing) Just . decodePacket) of
                Just resp -> do
                  pktCode resp @?= AccessReject
                  getAttrByName dict "Error-Cause" resp @?= Right (Just (ValWord32 402))
                Nothing -> assertFailure "Expected Access-Reject for Authorize-Only missing State"

              -- Access-Request with Service-Type=17 + State missing Message-Authenticator (RADIUS/1.0) -> Access-Reject with Error-Cause=402
              reqAuth2 <- generateRequestAuthenticator
              let hexState = "0x" <> T.concat [T.pack (showHexByte b) | b <- BS.unpack stBytes]
                  showHexByte b = let digits = "0123456789abcdef" in [digits !! fromIntegral (b `div` 16), digits !! fromIntegral (b `mod` 16)]
              Right reqNoMa <- pure (buildClientRequest dict cliSec AccessRequest 22 reqAuth2 False [("User-Name", "alice@carrier.example"), ("Service-Type", "17"), ("State", hexState)])
              mRespNoMa <- sendUdpOnceMaybe dict authPort (encodePacket reqNoMa)
              case mRespNoMa >>= (either (const Nothing) Just . decodePacket) of
                Just resp -> do
                  pktCode resp @?= AccessReject
                  getAttrByName dict "Error-Cause" resp @?= Right (Just (ValWord32 402))
                Nothing -> assertFailure "Expected Access-Reject for Authorize-Only missing Message-Authenticator"

              -- Valid Access-Request with Service-Type=17 + State + Message-Authenticator -> Access-Accept & consumes State
              reqAuth3 <- generateRequestAuthenticator
              Right reqOkAz <- pure (buildClientRequest dict cliSec AccessRequest 23 reqAuth3 True [("User-Name", "alice@carrier.example"), ("Service-Type", "17"), ("State", hexState)])
              mRespOkAz <- sendUdpOnceMaybe dict authPort (encodePacket reqOkAz)
              case mRespOkAz >>= (either (const Nothing) Just . decodePacket) of
                Just resp -> pktCode resp @?= AccessAccept
                Nothing -> assertFailure "Expected Access-Accept for valid Authorize-Only Access-Request"

              mAfter <- serverLookupAuthorizeOnlyState srv (ClientId "nas-udp-115") stBytes
              mAfter @?= Nothing

              -- 3. Reverse-CoA preferred delivery when NAS is connected over RadSec with cdReverseCoa=True
              Right cliCtx <- buildClientRadSecContext "127.0.0.1" radSecPort (Just cliTls)
              let hints = Sock.defaultHints {addrSocketType = Stream}
              aiRs <- resolveAddrOne hints "127.0.0.1" (show radSecPort)
              bracket (Sock.openSocket aiRs) Sock.close $ \rsSock -> do
                Sock.connect rsSock (addrAddress aiRs)
                bs <- connectRadSecWithContext 5000 cliCtx rsSock "127.0.0.1"
                flip finally (bsClose bs) $ do
                  -- Send Accounting-Start over RadSec so session is ingested with client_id = nas-radsec-115
                  rsAuth <- generateRequestAuthenticator
                  Right rsAcct <-
                    pure $
                      buildClientRequest
                        dict
                        radSecSecret
                        AccountingRequest
                        30
                        rsAuth
                        True
                        [ ("Acct-Status-Type", "1")
                        , ("Acct-Session-Id", "sess-rev-115")
                        , ("User-Name", "bob@radsec.example")
                        ]
                  sendFramedRadius bs (encodePacket rsAcct)
                  Right rawAcctResp <- recvFramedRadius bs
                  Right acctResp <- pure (decodePacket rawAcctResp)
                  pktCode acctResp @?= AccountingResponse

                  -- Spawn NAS responder loop reading Reverse-CoA Disconnect-Request from the RadSec tunnel
                  revHandled <- async $ do
                    Right rawRev <- recvFramedRadius bs
                    Right revReq <- pure (decodePacket rawRev)
                    let revAck = finaliseResponse dict radSecSecret (pktAuthenticator revReq) True (Packet DisconnectAck (pktId revReq) (pktAuthenticator revReq) [])
                    sendFramedRadius bs (encodePacket revAck)
                    pure (pktCode revReq)

                  (cRev, bRev) <-
                    sendAdminHttp
                      admPort
                      "POST"
                      "/v1/coa/disconnect"
                      "{\"session_id\":\"sess-rev-115\"}"
                  cRev @?= 200
                  assertBool
                    ("Expected acked:1 and transport reverse-coa: " <> BS8.unpack bRev)
                    ("\"acked\":1" `BS.isInfixOf` bRev && "\"transport\":\"reverse-coa\"" `BS.isInfixOf` bRev)
                  revCode <- wait revHandled
                  revCode @?= DisconnectRequest

    , testCase "Issue #174: live end-to-end airdash-ctl binary against HTTP+Bearer, HTTPS+mTLS, sessions, CoA, drain/undrain, reload, raw, and Prometheus /metrics" $ do
        let runCtl args = readProcessWithExitCode "airdash-ctl" args ""
            cliSec = SharedSecret "nas-ctl-sec-174"
            coaSec = SharedSecret "nas-coa-sec-174"
            upSec = SharedSecret "up-ctl-sec-174"

        -- Mock UDP NAS CoA/Disconnect responder (CoA-Request -> CoA-ACK; Disconnect-Request -> Disconnect-NAK 503)
        receivedCoaVar <- newTVarIO ([] :: [Packet])
        let startMockNasUdp = do
              let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              sock <- Sock.openSocket ai
              Sock.bind sock (addrAddress ai)
              port <- fromIntegral <$> Sock.socketPort sock
              worker <- async $ forever $ do
                (raw, peer) <- SB.recvFrom sock 4096
                case decodePacket raw of
                  Right req | verifyRequestAuth coaSec req -> do
                    atomically (modifyTVar' receivedCoaVar (<> [req]))
                    let resp =
                          case pktCode req of
                            DisconnectRequest ->
                              let nak0 = Packet DisconnectNak (pktId req) (pktAuthenticator req) []
                                  nak1 = either (const nak0) id (setAttrByName dict "Error-Cause" (ValWord32 503) nak0)
                               in finaliseResponse dict coaSec (pktAuthenticator req) True nak1
                            _ ->
                              finaliseResponse dict coaSec (pktAuthenticator req) True (Packet CoAAck (pktId req) (pktAuthenticator req) [])
                    SB.sendAllTo sock (encodePacket resp) peer `catch` (\(_ :: SomeException) -> pure ())
                  _ -> pure ()
              pure (port, sock, worker)

        withSystemTempDirectory "airdash-ctl174" $ \tmpDir -> do
          let tokFile = tmpDir </> "admin.token"
          BS8.writeFile tokFile "ctl-bearer-secret-174\n"

          -- 1. Live HTTP + Bearer token file + Prometheus + Upstream + Sessions + CoA
          let upCfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "up-udp" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "proxy-174") "Proxy" "127.0.0.1" upSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = [RouteConfig "ok" (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty) [] (ActionAccept [AttrMutation "set" "Reply-Message" (Just "up-ok-174")]) Nothing]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          Right upSrv <- runServerFromConfig upCfg
          flip finally (stopServer upSrv) $
            bracket startMockNasUdp (\(_, s, w) -> cancel w >> Sock.close s) $ \(nasCoaPort, _, _) -> do
              let upPort = serverBoundPorts upSrv Map.! "up-udp"
                  srvCfg =
                    AirdashConfig
                      { cfgDictionaries = []
                      , cfgListeners =
                          [ ListenerConfig "udp-auth" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing
                          , ListenerConfig "udp-acct" "127.0.0.1" 0 TransportUDP RoleAcct Nothing Nothing Nothing
                          ]
                      , cfgClients =
                          [ ClientDef (ClientId "nas-174") "NAS 174" "127.0.0.1" cliSec Nothing False (Just nasCoaPort) (Just coaSec) Nothing
                          ]
                      , cfgUpstreams =
                          [ UpstreamDef
                              { udId = TargetId "up-1"
                              , udHost = "127.0.0.1"
                              , udPort = upPort
                              , udTransport = TransportUDP
                              , udSecret = Just upSec
                              , udTimeoutMs = 1500
                              , udRetries = 0
                              , udMinPoolSize = 1
                              , udMaxPoolSize = 2
                              , udTls = Nothing
                              , udStatusServerProbe = defaultHealthCheckConfig
                              , udRetransmit = Nothing
                              , udMaxPacketLength = Nothing
                              , udReverseCoa = False
                              , udAttrFilter = Nothing
                              }
                          ]
                      , cfgBackends = []
                      , cfgRoutes =
                          [ RouteConfig "accept-all" (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty) [] (ActionAccept [AttrMutation "set" "Reply-Message" (Just "ok-174")]) Nothing
                          ]
                      , cfgDedup = defaultDedupConfig
                      , cfgStatePin = defaultStatePinConfig
                      , cfgSecurity = defaultSecurityConfig
                      , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0, telPrometheusListen = Just "127.0.0.1:0"}
                      , cfgAdmin = Just (defaultAdminConfig {acListen = "127.0.0.1:0", acBearerTokenFile = Just tokFile})
                      , cfgSessions = defaultSessionConfig {scEnabled = True}
                      , cfgDetailWal = defaultDetailWalConfig
                      , cfgAttrFilters = Map.empty
                      , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                      }
              Right srv <- runServerFromConfig srvCfg
              flip finally (stopServer srv) $ do
                let acctPort = serverBoundPorts srv Map.! "udp-acct"
                admPort <- maybe (assertFailure "Expected serverAdminPort") pure (serverAdminPort srv)
                promPort <- maybe (assertFailure "Expected telemetryPrometheusPort") pure (telemetryPrometheusPort (serverTelemetry srv))
                let baseUrl = "http://127.0.0.1:" <> show admPort
                    promUrl = "http://127.0.0.1:" <> show promPort <> "/metrics"
                    authArgs = ["--url", baseUrl, "--token-file", tokFile]

                -- health & ready (unauthenticated)
                (ecH, outH, _) <- runCtl ["--url", baseUrl, "health"]
                ecH @?= ExitSuccess
                assertBool ("Expected ok in health output: " <> outH) ("ok" `T.isInfixOf` T.pack outH)

                (ecR1, outR1, _) <- runCtl ["--url", baseUrl, "ready"]
                ecR1 @?= ExitSuccess
                assertBool ("Expected ready in ready output: " <> outR1) ("ready" `T.isInfixOf` T.pack outR1)

                -- status without token fails with exit 1 (401)
                (ecUnauth, _, errUnauth) <- runCtl ["--url", baseUrl, "status"]
                ecUnauth @?= ExitFailure 1
                assertBool ("Expected 401 in stderr: " <> errUnauth) ("401" `T.isInfixOf` T.pack errUnauth)

                -- status human & --json
                (ecSt, outSt, _) <- runCtl (authArgs <> ["status"])
                ecSt @?= ExitSuccess
                assertBool ("Expected up-1 and Healthy in status table: " <> outSt) ("up-1" `T.isInfixOf` T.pack outSt && "Healthy" `T.isInfixOf` T.pack outSt)

                (ecStJ, outStJ, _) <- runCtl (authArgs <> ["--json", "status"])
                ecStJ @?= ExitSuccess
                assertBool ("Expected JSON generation:1: " <> outStJ) ("\"generation\":1" `T.isInfixOf` T.pack outStJ)

                -- upstream drain -> ready exits 2 (503) -> undrain -> ready exits 0
                (ecDr, _, _) <- runCtl (authArgs <> ["upstream", "drain", "up-1"])
                ecDr @?= ExitSuccess

                (ecR2, _, _) <- runCtl ["--url", baseUrl, "ready"]
                ecR2 @?= ExitFailure 2

                (ecUndr, _, _) <- runCtl (authArgs <> ["upstream", "undrain", "up-1"])
                ecUndr @?= ExitSuccess

                (ecR3, _, _) <- runCtl ["--url", baseUrl, "ready"]
                ecR3 @?= ExitSuccess

                -- draining unknown upstream exits 2 (404)
                (ecDrUnk, _, _) <- runCtl (authArgs <> ["upstream", "drain", "no-such-upstream"])
                ecDrUnk @?= ExitFailure 2

                -- reload increments generation to 2
                (ecRel, outRel, _) <- runCtl (authArgs <> ["--json", "reload"])
                ecRel @?= ExitSuccess
                assertBool ("Expected generation:2 after reload: " <> outRel) ("\"generation\":2" `T.isInfixOf` T.pack outRel)

                -- Ingest live Accounting-Start session
                reqAuth <- generateRequestAuthenticator
                Right acctReq <-
                  pure $
                    buildClientRequest
                      dict
                      cliSec
                      AccountingRequest
                      40
                      reqAuth
                      True
                      [ ("Acct-Status-Type", "1")
                      , ("Acct-Session-Id", "sess-ctl-174")
                      , ("User-Name", "charlie@ctl.example")
                      , ("NAS-Identifier", "bng-174")
                      , ("Framed-IP-Address", "10.99.0.1")
                      ]
                Just rawAcctResp <- sendUdpOnceMaybe dict acctPort (encodePacket acctReq)
                Right acctResp <- pure (decodePacket rawAcctResp)
                pktCode acctResp @?= AccountingResponse

                -- session list & session get (found -> 0, missing -> 2)
                (ecSList, outSList, _) <- runCtl (authArgs <> ["session", "list", "--user", "charlie@ctl.example"])
                ecSList @?= ExitSuccess
                assertBool ("Expected sess-ctl-174 in session list: " <> outSList) ("sess-ctl-174" `T.isInfixOf` T.pack outSList && "charlie@ctl.example" `T.isInfixOf` T.pack outSList)

                (ecSGet, outSGet, _) <- runCtl (authArgs <> ["session", "get", "sess-ctl-174"])
                ecSGet @?= ExitSuccess
                assertBool ("Expected 10.99.0.1 in session get: " <> outSGet) ("10.99.0.1" `T.isInfixOf` T.pack outSGet)

                (ecSMiss, _, _) <- runCtl (authArgs <> ["session", "get", "missing-session"])
                ecSMiss @?= ExitFailure 2

                -- coa change --dry-run (exit 0, 0 packets sent)
                (ecDry, outDry, _) <- runCtl (authArgs <> ["coa", "change", "--session", "sess-ctl-174", "-a", "Session-Timeout=1800", "--dry-run"])
                ecDry @?= ExitSuccess
                assertBool ("Expected DRY-RUN in output: " <> outDry) ("DRY-RUN" `T.isInfixOf` T.pack outDry)
                dryCnt <- length <$> readTVarIO receivedCoaVar
                dryCnt @?= 0

                -- coa change live (CoA-ACK -> exit 0)
                (ecChg, outChg, _) <- runCtl (authArgs <> ["coa", "change", "--session", "sess-ctl-174", "-a", "Session-Timeout=1800"])
                ecChg @?= ExitSuccess
                assertBool ("Expected CoAAck in output: " <> outChg) ("CoAAck" `T.isInfixOf` T.pack outChg)

                -- coa authorize-only live --json (CoA-ACK -> exit 0, includes state_hex)
                (ecAz, outAz, _) <- runCtl (authArgs <> ["--json", "coa", "authorize-only", "--session", "sess-ctl-174"])
                ecAz @?= ExitSuccess
                assertBool ("Expected acked:1 and state_hex: " <> outAz) ("\"acked\":1" `T.isInfixOf` T.pack outAz && "\"state_hex\":" `T.isInfixOf` T.pack outAz)

                -- coa disconnect by --user (Disconnect-NAK 503 -> exit 2!)
                (ecDisc, outDisc, _) <- runCtl (authArgs <> ["coa", "disconnect", "--user", "charlie@ctl.example"])
                ecDisc @?= ExitFailure 2
                assertBool ("Expected DisconnectNak and 503 in output: " <> outDisc) ("DisconnectNak" `T.isInfixOf` T.pack outDisc && "503" `T.isInfixOf` T.pack outDisc)

                -- metrics --metrics-url fetches live Prometheus exposition output
                (ecMet, outMet, _) <- runCtl ["--url", baseUrl, "metrics", "--metrics-url", promUrl]
                ecMet @?= ExitSuccess
                assertBool ("Expected airdash_packets_received in Prometheus metrics: " <> take 200 outMet) ("airdash_packets_received" `T.isInfixOf` T.pack outMet)

                -- raw authenticated escape hatch
                (ecRaw, outRaw, _) <- runCtl (authArgs <> ["raw", "GET", "/v1/status"])
                ecRaw @?= ExitSuccess
                assertBool ("Expected generation:2 in raw /v1/status: " <> outRaw) ("\"generation\":2" `T.isInfixOf` T.pack outRaw)

                -- Plaintext HTTP bearer guardrail refuses non-loopback host without --allow-insecure-http
                (ecGuard, _, errGuard) <- runCtl ["--url", "http://198.51.100.10:9091", "--token", "secret", "status"]
                ecGuard @?= ExitFailure 1
                assertBool ("Expected --allow-insecure-http error: " <> errGuard) ("--allow-insecure-http" `T.isInfixOf` T.pack errGuard)

          -- 2. Live HTTPS + mTLS + TLS 1.3 (--ca-file, --cert-file, --key-file, --server-name, --tls13)
          (caCert, srvCert, srvKey, cliACert, cliAKey, _, _, _, _) <- generateTestCaAndPeers tmpDir Nothing
          let srvTls =
                defaultTlsConfig
                  { tlsCertFile = Just srvCert
                  , tlsKeyFile = Just srvKey
                  , tlsCaFile = Just caCert
                  , tlsRequireClientCert = True
                  }
              httpsSrvCfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "udp-https-174" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "nas-https-174") "NAS" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = []
                  , cfgRoutes = []
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Just (defaultAdminConfig {acListen = "127.0.0.1:0", acTls = Just srvTls})
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                  }
          Right httpsSrv <- runServerFromConfig httpsSrvCfg
          flip finally (stopServer httpsSrv) $ do
            httpsPort <- maybe (assertFailure "Expected HTTPS admin port") pure (serverAdminPort httpsSrv)
            let httpsUrl = "https://127.0.0.1:" <> show httpsPort
                mtlsArgs = ["--url", httpsUrl, "--ca-file", caCert, "--cert-file", cliACert, "--key-file", cliAKey, "--server-name", "localhost", "--tls13"]

            (ecMtls, outMtls, errMtls) <- runCtl (mtlsArgs <> ["--json", "status"])
            assertEqual ("Expected mTLS status exit 0, stderr: " <> errMtls) ExitSuccess ecMtls
            assertBool ("Expected generation:1 over HTTPS mTLS: " <> outMtls) ("\"generation\":1" `T.isInfixOf` T.pack outMtls)

            (ecTlsRel, outTlsRel, errTlsRel) <- runCtl (mtlsArgs <> ["--json", "reload-tls"])
            assertEqual ("Expected mTLS reload-tls exit 0, stderr: " <> errTlsRel) ExitSuccess ecTlsRel
            assertBool ("Expected tls_contexts:1: " <> outTlsRel) ("\"tls_contexts\":1" `T.isInfixOf` T.pack outTlsRel)

            -- Missing client certificate must fail with exit 1
            (ecNoCert, _, _) <- runCtl ["--url", httpsUrl, "--ca-file", caCert, "--server-name", "localhost", "status"]
            ecNoCert @?= ExitFailure 1

    , testCase "Issue #110: RFC 8559 pure CoA/Disconnect target extraction, Error-Cause NAK builders, and routeDynAuthByNas" $ do
        let dummyAuth = Authenticator (BS.replicate 16 0x55)
            mkCoa attrs =
              either (assertFailure . show) pure $
                foldM (\p (k, v) -> setAttrByName dict k v p) (Packet CoARequest 1 dummyAuth []) attrs

        -- 1. RFC 8559 §3 precedence: Operator-NAS-Identifier > Operator-Name > NAS-Identifier > NAS-IP-Address > NAS-IPv6-Address
        pAll <-
          mkCoa
            [ ("Operator-NAS-Identifier", ValText "op-nas-1")
            , ("Operator-Name", ValText "1partner.example")
            , ("NAS-Identifier", ValText "bng-01")
            , ("NAS-IP-Address", ValIPv4 (IPv4 0xc0000201))
            , ("NAS-IPv6-Address", ValIPv6 (IPv6 (BS.pack [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])))
            ]
        extractDynAuthTargetKeys dict pAll
          @?= [ DynAuthOperatorNasId "op-nas-1"
              , DynAuthOperatorName "1partner.example"
              , DynAuthNasIdentifier "bng-01"
              , DynAuthNasIpAddress "192.0.2.1"
              , DynAuthNasIpv6Address "2001:db8:0:0:0:0:0:1"
              ]
        extractDynAuthTargetKey dict pAll @?= Just (DynAuthOperatorNasId "op-nas-1")

        -- 2. Pure routeDynAuthByNas via runPolicyPure
        let baseCtx =
              RequestContext
                { rcClient = ClientDef (ClientId "c-110") "c" "127.0.0.1" "sec" Nothing False Nothing Nothing Nothing
                , rcPeer = PeerAddr "127.0.0.1" 3799
                , rcTransport = TransportUDP
                , rcRole = RoleCoA
                , rcProtocolVersion = Radius10
                , rcFipsMode = False
                }
            env0 = defaultPureEnv dict baseCtx (read "2026-01-01 00:00:00 UTC")
            nasMap =
              Map.fromList
                [ ("op-nas-1", TargetId "hop2-op")
                , ("bng-01", TargetId "hop2-bng")
                ]
            pol = routeDynAuthByNas nasMap Nothing True True

        -- Matches Operator-NAS-Identifier first (over NAS-Identifier)
        case fst (runPolicyPure env0 pol pAll) of
          DecisionMux plan -> do
            mpTargets plan @?= [TargetId "hop2-op"]
            mpAddProxyState plan @?= True
          other -> assertFailure ("Expected DecisionMux to hop2-op, got: " <> show other)

        -- Dead/drained target returns Error-Cause = 506 (Resources Unavailable)
        let envDead = env0 {peTargetHealth = Map.singleton (TargetId "hop2-op") TargetDead}
        case fst (runPolicyPure envDead pol pAll) of
          DecisionReject avps ->
            getAttrByName dict "Error-Cause" (Packet CoANak 1 dummyAuth avps) @?= Right (Just (ValWord32 errorCauseResourcesUnavailable))
          other -> assertFailure ("Expected DecisionReject 506 for dead target, got: " <> show other)

        -- Unknown NAS returns Error-Cause = 503 (Session Context Not Found)
        pUnknown <- mkCoa [("NAS-Identifier", ValText "unknown-bng")]
        case fst (runPolicyPure env0 pol pUnknown) of
          DecisionReject avps ->
            getAttrByName dict "Error-Cause" (Packet CoANak 1 dummyAuth avps) @?= Right (Just (ValWord32 errorCauseSessionNotFound))
          other -> assertFailure ("Expected DecisionReject 503 for unknown target, got: " <> show other)

        -- Fallback to default_target when configured
        let polDefault = routeDynAuthByNas nasMap (Just (TargetId "hop2-default")) True True
        case fst (runPolicyPure env0 polDefault pUnknown) of
          DecisionMux plan -> mpTargets plan @?= [TargetId "hop2-default"]
          other -> assertFailure ("Expected DecisionMux to hop2-default, got: " <> show other)

        -- Non-CoA/Disconnect packet is dropped
        let accessPkt = Packet AccessRequest 2 dummyAuth []
        case fst (runPolicyPure env0 pol accessPkt) of
          DecisionDrop _ -> pure ()
          other -> assertFailure ("Expected DecisionDrop for AccessRequest, got: " <> show other)

    , testCase "Issue #111 (#21): RFC 8559 YAML dyn_auth_proxy config and live 2-hop CoA/Disconnect proxy chain" $ do
        -- 1. YAML parsing & validation
        let badYaml =
              BS8.unlines
                [ "listeners:"
                , "  - name: coa"
                , "    host: 127.0.0.1"
                , "    port: 0"
                , "    transport: udp"
                , "    role: coa"
                , "clients: []"
                , "upstreams: []"
                , "routes:"
                , "  - name: bad-dyn-auth"
                , "    action:"
                , "      type: dyn_auth_proxy"
                , "      nas_targets:"
                , "        bng-1: missing-upstream"
                ]
        case parseConfigYaml badYaml >>= validateConfig of
          Left err -> assertBool ("Expected unknown upstream error, got: " <> T.unpack err) ("unknown upstream" `T.isInfixOf` err)
          Right _ -> assertFailure "Expected dyn_auth_proxy referencing unknown upstream to fail validation"

        -- 2. Live 2-hop CoA/Disconnect proxy chain: Client -> Hop1 (Operator-NAS-Identifier) -> Hop2 (NAS-Identifier) -> Mock NAS
        let secCliHop1 = SharedSecret "sec-cli-hop1-111"
            secHop1Hop2 = SharedSecret "sec-hop1-hop2-111"
            secHop2Nas = SharedSecret "sec-hop2-nas-111"
        seenProxyStates <- newTVarIO (0 :: Int)
        -- Start mock NAS UDP CoA/DM receiver
        nasSock <- Sock.socket Sock.AF_INET Sock.Datagram Sock.defaultProtocol
        Sock.bind nasSock (Sock.SockAddrInet 0 (Sock.tupleToHostAddress (127, 0, 0, 1)))
        nasPort <- fromIntegral <$> Sock.socketPort nasSock
        nasWorker <- async $ forever $ do
          (raw, peerSa) <- SB.recvFrom nasSock 4096
          case decodePacket raw of
            Left _ -> pure ()
            Right req -> do
              let psCount = length [a | a <- pktAvps req, avpType a == 33]
              atomically (writeTVar seenProxyStates psCount)
              let respCode =
                    case pktCode req of
                      CoARequest -> CoAAck
                      DisconnectRequest -> DisconnectNak
                      _ -> CoANak
                  extraAvps =
                    if respCode == DisconnectNak
                      then dynAuthNakAvps dict errorCauseSessionNotFound
                      else []
                  psEcho = [a | a <- pktAvps req, avpType a == 33]
                  resp = finaliseResponse dict secHop2Nas (pktAuthenticator req) True (Packet respCode (pktId req) (pktAuthenticator req) (extraAvps <> psEcho))
              void (SB.sendAllTo nasSock (encodePacket resp) peerSa)

        -- Also allocate a closed UDP port to test 509 Proxy Processing Error on timeout
        deadSock <- Sock.socket Sock.AF_INET Sock.Datagram Sock.defaultProtocol
        Sock.bind deadSock (Sock.SockAddrInet 0 (Sock.tupleToHostAddress (127, 0, 0, 1)))
        deadPort <- (fromIntegral :: Sock.PortNumber -> Int) <$> Sock.socketPort deadSock
        Sock.close deadSock

        let hop2Cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "coa-hop2" "127.0.0.1" 0 TransportUDP RoleCoA Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "hop1") "Hop 1" "127.0.0.1" secHop1Hop2 Nothing False Nothing Nothing Nothing]
                , cfgUpstreams =
                    [ UpstreamDef
                        { udId = TargetId "mock-nas"
                        , udHost = "127.0.0.1"
                        , udPort = nasPort
                        , udTransport = TransportUDP
                        , udSecret = Just secHop2Nas
                        , udTimeoutMs = 2000
                        , udRetries = 0
                        , udMinPoolSize = 1
                        , udMaxPoolSize = 2
                        , udTls = Nothing
                        , udStatusServerProbe = defaultHealthCheckConfig
                        , udRetransmit = Nothing
                        , udMaxPacketLength = Nothing
                        , udReverseCoa = False
                        , udAttrFilter = Nothing
                        }
                    ]
                , cfgBackends = []
                , cfgRoutes =
                    [ RouteConfig
                        "hop2-dyn-auth"
                        (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                        []
                        (ActionDynAuthProxy (DynAuthProxyActionConfig (Map.singleton "bng-edge-01" (TargetId "mock-nas")) Nothing True True)) Nothing
                    ]
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig {secRequireMessageAuthenticator = False, secCoaReplayWindowSec = 0}
                , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                }
        Right hop2Srv <- runServerFromConfig hop2Cfg
        let hop2Port = Map.findWithDefault 0 "coa-hop2" (serverBoundPorts hop2Srv)
            hop1Yaml =
              BS8.unlines
                [ "listeners:"
                , "  - name: coa-hop1"
                , "    host: 127.0.0.1"
                , "    port: 0"
                , "    transport: udp"
                , "    role: coa"
                , "clients:"
                , "  - id: origin-cli"
                , "    name: Origin"
                , "    address: 127.0.0.1/32"
                , "    secret: sec-cli-hop1-111"
                , "upstreams:"
                , "  - id: hop2"
                , "    host: 127.0.0.1"
                , "    port: " <> BS8.pack (show hop2Port)
                , "    transport: udp"
                , "    secret: sec-hop1-hop2-111"
                , "    timeout_ms: 2000"
                , "    retries: 0"
                , "  - id: drained-hop"
                , "    host: 127.0.0.1"
                , "    port: " <> BS8.pack (show hop2Port)
                , "    transport: udp"
                , "    secret: sec-hop1-hop2-111"
                , "    timeout_ms: 500"
                , "    retries: 0"
                , "  - id: dead-hop"
                , "    host: 127.0.0.1"
                , "    port: " <> BS8.pack (show deadPort)
                , "    transport: udp"
                , "    secret: sec-hop1-hop2-111"
                , "    timeout_ms: 150"
                , "    retries: 0"
                , "routes:"
                , "  - name: hop1-dyn-auth"
                , "    action:"
                , "      type: dyn_auth_proxy"
                , "      nas_targets:"
                , "        op-nas-edge: hop2"
                , "        op-nas-drained: drained-hop"
                , "        op-nas-dead: dead-hop"
                , "      health_aware: true"
                , "      proxy_state: true"
                , "security:"
                , "  require_message_authenticator: false"
                , "  coa_replay_window_seconds: 0"
                , "admin:"
                , "  listen: 127.0.0.1:0"
                ]
        hop1Cfg <- either (assertFailure . T.unpack) pure (parseConfigYaml hop1Yaml >>= (\c -> validateConfig c >> Right c))
        Right hop1Srv <- runServerFromConfig hop1Cfg
        let hop1Port = Map.findWithDefault 0 "coa-hop1" (serverBoundPorts hop1Srv)
            hop1Target = ClientTarget "127.0.0.1" hop1Port secCliHop1 TransportUDP Nothing
        ( do
            -- Administratively drain "drained-hop" via Admin API so health_aware returns 506
            adminPort <- maybe (assertFailure "Expected admin port on hop1") pure (serverAdminPort hop1Srv)
            (ecDrain, _, errDrain) <- readProcessWithExitCode "airdash-ctl" ["--url", "http://127.0.0.1:" <> show adminPort, "upstream", "drain", "drained-hop"] ""
            assertEqual ("Expected drain exit 0, stderr: " <> errDrain) ExitSuccess ecDrain

            -- (a) 2-hop CoA-Request -> CoA-ACK, verifying both hops added Proxy-State and stripped them on return
            resAck <-
              sendClientRequest dict hop1Target (singleShotPolicy 2000) (Just 10) True CoARequest
                [ ("Operator-NAS-Identifier", "op-nas-edge")
                , ("NAS-Identifier", "bng-edge-01")
                , ("Proxy-State", "0x636c6931")
                ]
                (\_ _ -> pure ())
                >>= either (assertFailure . T.unpack) pure
            pktCode (cerResponse resAck) @?= CoAAck
            -- Mock NAS must have seen 3 Proxy-State AVPs (client + hop1 + hop2)
            readTVarIO seenProxyStates >>= assertEqual "Expected 3 Proxy-State AVPs at NAS (client + 2 proxy hops)" 3
            -- Client must see only its own Proxy-State echoed back
            length [a | a <- pktAvps (cerResponse resAck), avpType a == 33] @?= 1

            -- (b) 2-hop Disconnect-Request -> Disconnect-NAK (503) propagated from NAS back through both hops
            resDmNak <-
              sendClientRequest dict hop1Target (singleShotPolicy 2000) (Just 11) True DisconnectRequest
                [ ("Operator-NAS-Identifier", "op-nas-edge")
                , ("NAS-Identifier", "bng-edge-01")
                ]
                (\_ _ -> pure ())
                >>= either (assertFailure . T.unpack) pure
            pktCode (cerResponse resDmNak) @?= DisconnectNak
            getAttrByName dict "Error-Cause" (cerResponse resDmNak) @?= Right (Just (ValWord32 503))

            -- (c) Unroutable CoA-Request -> CoA-NAK with Error-Cause = 503 (Session Context Not Found)
            res503 <-
              sendClientRequest dict hop1Target (singleShotPolicy 2000) (Just 12) True CoARequest
                [("Operator-NAS-Identifier", "op-nas-unknown")]
                (\_ _ -> pure ())
                >>= either (assertFailure . T.unpack) pure
            pktCode (cerResponse res503) @?= CoANak
            getAttrByName dict "Error-Cause" (cerResponse res503) @?= Right (Just (ValWord32 503))

            -- (d) Drained upstream -> CoA-NAK with Error-Cause = 506 (Resources Unavailable)
            res506 <-
              sendClientRequest dict hop1Target (singleShotPolicy 2000) (Just 13) True CoARequest
                [("Operator-NAS-Identifier", "op-nas-drained")]
                (\_ _ -> pure ())
                >>= either (assertFailure . T.unpack) pure
            pktCode (cerResponse res506) @?= CoANak
            getAttrByName dict "Error-Cause" (cerResponse res506) @?= Right (Just (ValWord32 506))

            -- (e) Unreachable upstream timeout -> CoA-NAK with Error-Cause = 509 (Proxy Processing Error)
            res509 <-
              sendClientRequest dict hop1Target (singleShotPolicy 2000) (Just 14) True CoARequest
                [("Operator-NAS-Identifier", "op-nas-dead")]
                (\_ _ -> pure ())
                >>= either (assertFailure . T.unpack) pure
            pktCode (cerResponse res509) @?= CoANak
            getAttrByName dict "Error-Cause" (cerResponse res509) @?= Right (Just (ValWord32 509))
          )
          `finally` (stopServer hop1Srv >> stopServer hop2Srv >> cancel nasWorker >> Sock.close nasSock)

    , testCase "Issue #14: RFC 2866 durable accounting WAL (CRC32, rotation, disk cap, crash recovery, Acct-Delay-Time replay)" $ do
        -- 1. Pure binary framing & CRC32 corruption detection
        let samplePkt = Packet AccountingRequest 9 (Authenticator (BS.replicate 16 0xAA)) [RawAvp 1 "wal-user", RawAvp 44 "wal-sess-1"]
            rec0 = WalRecord (TargetId "acct-up") 1700000000 (encodePacket samplePkt)
            frame0 = encodeWalFrame rec0
        decodeWalFrame frame0 @?= Right (rec0, BS.length frame0)
        -- Flip a bit in the payload -> CRC32 mismatch
        let corrupted = BS.take (BS.length frame0 - 1) frame0 <> BS.singleton (BS.last frame0 + 1)
        assertBool "Corrupted WAL frame must fail CRC32" (either (const True) (const False) (decodeWalFrame corrupted))

        -- 2. Segment rotation, disk-space cap, crash recovery, and Acct-Delay-Time recomputation
        withSystemTempDirectory "airdash-wal-14" $ \walDir -> do
          tel <- startTelemetry (defaultTelemetryConfig {telEnableInMemory = True, telSampleRatio = 0.0})
          let walCfg =
                DetailWalConfig
                  { dwcEnabled = True
                  , dwcDir = walDir
                  , dwcMaxSegmentBytes = 90 -- force rotation across small records
                  , dwcMaxDiskBytes = 320 -- cap total disk usage
                  , dwcReplayIntervalMs = 50
                  }
          dw1 <- openDetailWal walCfg tel >>= either (assertFailure . T.unpack) pure
          -- Append 2 records (forces rotation into segment 2)
          appendDetailWalAt dw1 (TargetId "acct-up") 1700000000 samplePkt >>= either (assertFailure . T.unpack) pure
          appendDetailWalAt dw1 (TargetId "acct-up") 1700000010 samplePkt >>= either (assertFailure . T.unpack) pure
          st1 <- getDetailWalStats dw1
          wsQueueDepth st1 @?= 2
          assertBool ("Expected segment rotation (>= 2), got " <> show (wsWriteSegId st1)) (wsWriteSegId st1 >= 2)
          -- Exceeding max_disk_bytes must be rejected cleanly
          let bigPkt = Packet AccountingRequest 10 (Authenticator (BS.replicate 16 0xBB)) [RawAvp 1 (BS.replicate 220 0x41)]
          eCap <- appendDetailWalAt dw1 (TargetId "acct-up") 1700000020 bigPkt
          assertBool "Expected WAL disk cap error" (either ("disk cap" `T.isInfixOf`) (const False) eCap)
          closeDetailWal dw1

          -- Reopen WAL (simulating crash recovery): both pending records must be recovered
          dw2 <- openDetailWal walCfg tel >>= either (assertFailure . T.unpack) pure
          st2 <- getDetailWalStats dw2
          wsQueueDepth st2 @?= 2
          replayedPkts <- newTVarIO ([] :: [Packet])
          let mockDeliver _ p = do
                atomically (modifyTVar' replayedPkts (<> [p]))
                pure (Right (Packet AccountingResponse (pktId p) (pktAuthenticator p) []))
          replayNextWalRecord dw2 dict mockDeliver >>= assertEqual "Replay 1st record" (Right True)
          replayNextWalRecord dw2 dict mockDeliver >>= assertEqual "Replay 2nd record" (Right True)
          replayNextWalRecord dw2 dict mockDeliver >>= assertEqual "WAL now empty" (Right False)
          st3 <- getDetailWalStats dw2
          wsQueueDepth st3 @?= 0
          rPkts <- readTVarIO replayedPkts
          firstReplayed <- case rPkts of
            [p1, _] -> pure p1
            other -> assertFailure ("Expected 2 replayed packets, got " <> show (length other))
          -- Verify RFC 2866 §4.1 Acct-Delay-Time was injected and > 0 (since receipt ts was 1700000000)
          case getAttrByName dict "Acct-Delay-Time" firstReplayed of
            Right (Just (ValWord32 d)) -> assertBool ("Expected Acct-Delay-Time > 0, got " <> show d) (d > 0)
            other -> assertFailure ("Expected Acct-Delay-Time in replayed packet, got: " <> show other)
          closeDetailWal dw2
          shutdownTelemetry tel

        -- 3. Live end-to-end outage + store-and-forward replay via YAML type: acct_spool (mode: fallback)
        withSystemTempDirectory "airdash-wal-live-14" $ \liveWalDir -> do
          -- Reserve a free UDP port for the accounting upstream, then close it so the upstream is initially DOWN
          tmpSock <- Sock.socket Sock.AF_INET Sock.Datagram Sock.defaultProtocol
          Sock.bind tmpSock (Sock.SockAddrInet 0 (Sock.tupleToHostAddress (127, 0, 0, 1)))
          upAcctPort <- (fromIntegral :: Sock.PortNumber -> Int) <$> Sock.socketPort tmpSock
          Sock.close tmpSock

          let cliSec = SharedSecret "cli-acct-wal-14"
              upSec = SharedSecret "up-acct-wal-14"
              walYaml =
                BS8.unlines
                  [ "listeners:"
                  , "  - name: acct-in"
                  , "    host: 127.0.0.1"
                  , "    port: 0"
                  , "    transport: udp"
                  , "    role: acct"
                  , "clients:"
                  , "  - id: nas-wal"
                  , "    name: NAS"
                  , "    address: 127.0.0.1/32"
                  , "    secret: cli-acct-wal-14"
                  , "upstreams:"
                  , "  - id: acct-backend"
                  , "    host: 127.0.0.1"
                  , "    port: " <> BS8.pack (show upAcctPort)
                  , "    transport: udp"
                  , "    secret: up-acct-wal-14"
                  , "    timeout_ms: 150"
                  , "    retries: 0"
                  , "routes:"
                  , "  - name: acct-fallback-spool"
                  , "    action:"
                  , "      type: acct_spool"
                  , "      target: acct-backend"
                  , "      mode: fallback"
                  , "detail_wal:"
                  , "  enabled: true"
                  , "  dir: " <> BS8.pack liveWalDir
                  , "  replay_interval_ms: 50"
                  , "security:"
                  , "  require_message_authenticator: false"
                  ]
          liveCfg <- either (assertFailure . T.unpack) pure (parseConfigYaml walYaml >>= (\c -> validateConfig c >> Right c))
          Right liveSrv <- runServerFromConfig liveCfg
          let acctPort = Map.findWithDefault 0 "acct-in" (serverBoundPorts liveSrv)
              acctTarget = ClientTarget "127.0.0.1" acctPort cliSec TransportUDP Nothing
          flip finally (stopServer liveSrv) $ do
            -- Send Accounting-Request while upstream is DOWN -> must spool and still reply Accounting-Response!
            resSpool <-
              sendClientRequest dict acctTarget (singleShotPolicy 2000) (Just 41) False AccountingRequest
                [ ("User-Name", "offline-user@example.com")
                , ("Acct-Status-Type", "Start")
                , ("Acct-Session-Id", "sess-wal-41")
                , ("Acct-Delay-Time", "5")
                ]
                (\_ _ -> pure ())
                >>= either (assertFailure . T.unpack) pure
            pktCode (cerResponse resSpool) @?= AccountingResponse
            dw <- maybe (assertFailure "Expected serverDetailWal to be Just") pure (serverDetailWal liveSrv)
            stPending <- getDetailWalStats dw
            wsQueueDepth stPending @?= 1

            -- Now bring the upstream accounting server ONLINE on upAcctPort and verify automatic replay!
            receivedVar <- newTVarIO ([] :: [Packet])
            upSock <- Sock.socket Sock.AF_INET Sock.Datagram Sock.defaultProtocol
            Sock.setSocketOption upSock Sock.ReuseAddr 1
            Sock.bind upSock (Sock.SockAddrInet (fromIntegral upAcctPort) (Sock.tupleToHostAddress (127, 0, 0, 1)))
            upWorker <- async $ forever $ do
              (raw, peerSa) <- SB.recvFrom upSock 4096
              case decodePacket raw of
                Left _ -> pure ()
                Right req ->
                  when (verifyRequestAuth upSec req) $ do
                    atomically (modifyTVar' receivedVar (<> [req]))
                    let resp = finaliseResponse dict upSec (pktAuthenticator req) False (Packet AccountingResponse (pktId req) (pktAuthenticator req) [])
                    void (SB.sendAllTo upSock (encodePacket resp) peerSa)
            flip finally (cancel upWorker >> Sock.close upSock) $ do
              waitUntil 3000 ((== 0) . wsQueueDepth <$> getDetailWalStats dw)
              stDrained <- getDetailWalStats dw
              wsQueueDepth stDrained @?= 0
              rxList <- readTVarIO receivedVar
              replayed <- case rxList of
                [p] -> pure p
                other -> assertFailure ("Expected 1 replayed packet, got " <> show (length other))
              getAttrByName dict "User-Name" replayed @?= Right (Just (ValText "offline-user@example.com"))
              getAttrByName dict "Acct-Session-Id" replayed @?= Right (Just (ValText "sess-wal-41"))
              case getAttrByName dict "Acct-Delay-Time" replayed of
                Right (Just (ValWord32 d)) -> assertBool ("Expected Acct-Delay-Time >= 5, got " <> show d) (d >= 5)
                other -> assertFailure ("Expected Acct-Delay-Time >= 5, got: " <> show other)
    ]
  where
    sendUdpOnceMaybe _ port wire =
      bracket (Sock.socket Sock.AF_INET Sock.Datagram Sock.defaultProtocol) Sock.close $ \sock -> do
        Sock.connect sock (Sock.SockAddrInet (fromIntegral port) (Sock.tupleToHostAddress (127, 0, 0, 1)))
        SB.sendAll sock wire
        timeout 250_000 (SB.recv sock 4096)

-- | Create a temporary OpenSSL CA database (supporting CRL and delegated OCSP signing)
-- along with server cert, delegated OCSPSigning cert, and three client certs (cliA, cliB, cliRogue).
generateTestCaAndPeers ::
  FilePath ->
  Maybe Text ->
  IO (FilePath, FilePath, FilePath, FilePath, FilePath, FilePath, FilePath, FilePath, FilePath)
generateTestCaAndPeers tmpDir mOcspUrl = do
  let caCnf = tmpDir </> "ca.cnf"
      caKey = tmpDir </> "ca.key"
      caCert = tmpDir </> "ca.crt"
      ocspKey = tmpDir </> "ocsp.key"
      ocspCsr = tmpDir </> "ocsp.csr"
      ocspCert = tmpDir </> "ocsp.crt"
      ocspExt = tmpDir </> "ocsp.ext"
      srvKey = tmpDir </> "srv.key"
      srvCsr = tmpDir </> "srv.csr"
      srvCert = tmpDir </> "srv.crt"
      srvExt = tmpDir </> "srv.ext"
      cliAKey = tmpDir </> "cliA.key"
      cliACsr = tmpDir </> "cliA.csr"
      cliACert = tmpDir </> "cliA.crt"
      cliAExt = tmpDir </> "cliA.ext"
      cliBKey = tmpDir </> "cliB.key"
      cliBCsr = tmpDir </> "cliB.csr"
      cliBCert = tmpDir </> "cliB.crt"
      cliBExt = tmpDir </> "cliB.ext"
      cliRKey = tmpDir </> "cliR.key"
      cliRCsr = tmpDir </> "cliR.csr"
      cliRCert = tmpDir </> "cliR.crt"
      cliRExt = tmpDir </> "cliR.ext"
      aiaLine = maybe "" (\u -> "authorityInfoAccess = OCSP;URI:" <> T.unpack u) mOcspUrl
  callProcess "mkdir" ["-p", tmpDir </> "newcerts"]
  writeFile (tmpDir </> "index.txt") ""
  writeFile (tmpDir </> "serial") "1000\n"
  writeFile (tmpDir </> "crlnumber") "1000\n"
  writeFile caCnf $
    unlines
      [ "[ca]"
      , "default_ca = CA_default"
      , "[CA_default]"
      , "dir = " <> tmpDir
      , "database = " <> (tmpDir </> "index.txt")
      , "new_certs_dir = " <> (tmpDir </> "newcerts")
      , "certificate = " <> caCert
      , "private_key = " <> caKey
      , "serial = " <> (tmpDir </> "serial")
      , "crlnumber = " <> (tmpDir </> "crlnumber")
      , "default_md = sha256"
      , "policy = policy_anything"
      , "default_days = 1"
      , "default_crl_days = 1"
      , "unique_subject = no"
      , "[policy_anything]"
      , "commonName = supplied"
      ]
  -- Root CA
  callProcess "openssl" ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey, "-out", caCert, "-days", "2", "-subj", "/CN=Airdash-Test-CA"]
  -- Delegated OCSP responder cert (extendedKeyUsage = OCSPSigning)
  writeFile ocspExt $ unlines ["basicConstraints = CA:FALSE", "keyUsage = digitalSignature", "extendedKeyUsage = OCSPSigning"]
  callProcess "openssl" ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", ocspKey, "-out", ocspCsr, "-subj", "/CN=ocsp-responder.test"]
  callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-in", ocspCsr, "-out", ocspCert, "-extfile", ocspExt]
  -- Server cert
  writeFile srvExt $ unlines ["basicConstraints = CA:FALSE", "extendedKeyUsage = serverAuth", "subjectAltName = DNS:localhost,IP:127.0.0.1"]
  callProcess "openssl" ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", srvKey, "-out", srvCsr, "-subj", "/CN=localhost"]
  callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-in", srvCsr, "-out", srvCert, "-extfile", srvExt]
  -- Client A (partner-a)
  writeFile cliAExt $ unlines (["basicConstraints = CA:FALSE", "extendedKeyUsage = clientAuth", "subjectAltName = DNS:rad1.partner-a.example,URI:urn:radius:partner-a"] <> [aiaLine | not (null aiaLine)])
  callProcess "openssl" ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", cliAKey, "-out", cliACsr, "-subj", "/CN=partner-a.example"]
  callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-in", cliACsr, "-out", cliACert, "-extfile", cliAExt]
  -- Client B (partner-b)
  writeFile cliBExt $ unlines (["basicConstraints = CA:FALSE", "extendedKeyUsage = clientAuth", "subjectAltName = DNS:rad1.partner-b.example"] <> [aiaLine | not (null aiaLine)])
  callProcess "openssl" ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", cliBKey, "-out", cliBCsr, "-subj", "/CN=partner-b.example"]
  callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-in", cliBCsr, "-out", cliBCert, "-extfile", cliBExt]
  -- Rogue client (valid CA cert, non-matching identity)
  writeFile cliRExt $ unlines ["basicConstraints = CA:FALSE", "extendedKeyUsage = clientAuth", "subjectAltName = DNS:rogue.example"]
  callProcess "openssl" ["req", "-newkey", "rsa:2048", "-nodes", "-keyout", cliRKey, "-out", cliRCsr, "-subj", "/CN=rogue.example"]
  callProcess "openssl" ["ca", "-batch", "-config", caCnf, "-in", cliRCsr, "-out", cliRCert, "-extfile", cliRExt]
  pure (caCert, srvCert, srvKey, cliACert, cliAKey, cliBCert, cliBKey, cliRCert, cliRKey)

-- | Minimal loopback HTTP/1.1 OCSP responder backed by @openssl ocsp@ signing with
-- the delegated @ocsp.crt@ / @ocsp.key@ inside @tmpDir@.
startMockOcspHttpServer :: FilePath -> TVar Int -> IO (Int, Socket, Async ())
startMockOcspHttpServer tmpDir hitsVar = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  ai <- resolveAddrOne hints "127.0.0.1" "0"
  sock <- Sock.openSocket ai
  Sock.setSocketOption sock Sock.ReuseAddr 1
  Sock.bind sock (addrAddress ai)
  Sock.listen sock 64
  port <- fromIntegral <$> Sock.socketPort sock
  reqSeq <- newTVarIO (0 :: Int)
  worker <- async (acceptLoop sock reqSeq)
  pure (port, sock, worker)
  where
    acceptLoop sock reqSeq = do
      (cSock, _) <- Sock.accept sock
      _ <- async ((handleConn cSock reqSeq `catch` (\(_ :: SomeException) -> pure ())) `finally` (Sock.close cSock `catch` (\(_ :: SomeException) -> pure ())))
      acceptLoop sock reqSeq

    handleConn cSock reqSeq = do
      (hdrs, remBody) <- readHttpHeaders cSock BS.empty
      let contentLen = parseContentLength hdrs
      body <- readExactBody cSock remBody contentLen
      seqId <- atomically $ do
        modifyTVar' hitsVar (+ 1)
        n <- readTVar reqSeq
        writeTVar reqSeq (n + 1)
        pure n
      let reqPath = tmpDir </> ("ocsp-" <> show seqId <> ".req")
          respPath = tmpDir </> ("ocsp-" <> show seqId <> ".resp")
      BS.writeFile reqPath body
      callProcess
        "openssl"
        [ "ocsp"
        , "-index"
        , tmpDir </> "index.txt"
        , "-CA"
        , tmpDir </> "ca.crt"
        , "-rsigner"
        , tmpDir </> "ocsp.crt"
        , "-rkey"
        , tmpDir </> "ocsp.key"
        , "-reqin"
        , reqPath
        , "-respout"
        , respPath
        , "-nmin"
        , "5"
        ]
      respDer <- BS.readFile respPath
      SB.sendAll
        cSock
        ( "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: "
            <> BS8.pack (show (BS.length respDer))
            <> "\r\nConnection: close\r\n\r\n"
            <> respDer
        )

    readHttpHeaders cSock acc =
      case BS.breakSubstring "\r\n\r\n" acc of
        (hdr, rest)
          | not (BS.null rest) -> pure (hdr, BS.drop 4 rest)
          | otherwise -> do
              chunk <- SB.recv cSock 4096
              if BS.null chunk
                then pure (acc, BS.empty)
                else readHttpHeaders cSock (acc <> chunk)

    parseContentLength hdrs =
      let ls = BS8.lines hdrs
          go [] = 0
          go (l : rest) =
            let cleaned = BS8.filter (/= '\r') l
                (k, v) = BS8.break (== ':') cleaned
             in if T.toLower (T.strip (TE.decodeUtf8Lenient k)) == "content-length"
                  then
                    case reads (BS8.unpack (BS8.dropWhile (\c -> c == ':' || c == ' ') v)) of
                      [(n, _)] -> n
                      _ -> 0
                  else go rest
       in go ls

    readExactBody cSock acc targetLen
      | BS.length acc >= targetLen = pure (BS.take targetLen acc)
      | otherwise = do
          chunk <- SB.recv cSock (targetLen - BS.length acc)
          if BS.null chunk
            then pure acc
            else readExactBody cSock (acc <> chunk) targetLen

waitUntil :: Int -> IO Bool -> IO ()
waitUntil maxMs cond = go 0
  where
    go elapsed
      | elapsed >= maxMs = pure ()
      | otherwise = do
          ok <- cond
          if ok then pure () else threadDelay 25_000 >> go (elapsed + 25)

resolveAddrOne :: AddrInfo -> String -> String -> IO AddrInfo
resolveAddrOne hints host port = do
  addrs <- Sock.getAddrInfo (Just hints) (Just host) (Just port)
  case addrs of
    (a : _) -> pure a
    [] -> fail ("Failed to resolve " <> host <> ":" <> port)

sendUdpOnce :: Int -> ByteString -> IO Packet
sendUdpOnce port wire = do
  let hints = Sock.defaultHints {addrSocketType = Datagram}
  ai <- resolveAddrOne hints "127.0.0.1" (show port)
  bracket (Sock.openSocket ai) Sock.close $ \sock -> do
    Sock.connect sock (addrAddress ai)
    SB.sendAll sock wire
    mResp <- timeout 5_000_000 (SB.recv sock 4096)
    resp <- maybe (fail ("sendUdpOnce timed out waiting for UDP reply on port " <> show port)) pure mResp
    either (fail . show) pure (decodePacket resp)

sendTcpOnce :: Int -> ByteString -> IO Packet
sendTcpOnce port wire = do
  let hints = Sock.defaultHints {addrSocketType = Stream}
  ai <- resolveAddrOne hints "127.0.0.1" (show port)
  bracket (Sock.openSocket ai) Sock.close $ \sock -> do
    Sock.connect sock (addrAddress ai)
    bs <- socketToByteStream sock "127.0.0.1"
    sendFramedRadius bs wire
    mRaw <- timeout 5_000_000 (recvFramedRadius bs)
    eRaw <- maybe (fail ("sendTcpOnce timed out waiting for TCP reply on port " <> show port)) pure mRaw
    raw <- either (fail . T.unpack) pure eRaw
    either (fail . show) pure (decodePacket raw)

sendRadSecOnce :: Int -> ByteString -> IO Packet
sendRadSecOnce port wire = do
  Right tlsParams <- buildClientTlsParams "127.0.0.1" port (Just (mkTls Nothing Nothing Nothing False True (Just "127.0.0.1")))
  let hints = Sock.defaultHints {addrSocketType = Stream}
  ai <- resolveAddrOne hints "127.0.0.1" (show port)
  sock <- Sock.openSocket ai
  Sock.connect sock (addrAddress ai)
  bs <- connectRadSec tlsParams sock "127.0.0.1"
  sendFramedRadius bs wire
  mRaw <- timeout 5_000_000 (recvFramedRadius bs)
  bsClose bs
  eRaw <- maybe (fail ("sendRadSecOnce timed out waiting for RadSec reply on port " <> show port)) pure mRaw
  raw <- either (fail . T.unpack) pure eRaw
  either (fail . show) pure (decodePacket raw)

mockReplyFor :: Dictionary -> SharedSecret -> Bool -> Text -> Packet -> Packet
mockReplyFor dict secret sendChallenge msg req =
  let code =
        case pktCode req of
          CoARequest -> CoAAck
          DisconnectRequest -> DisconnectAck
          AccountingRequest -> AccountingResponse
          _ -> if sendChallenge then AccessChallenge else AccessAccept
      psEcho = [a | a <- pktAvps req, avpType a == 33]
      avps = [RawAvp 18 (TE.encodeUtf8 msg)] <> ([RawAvp 24 "pin-state-xyz" | sendChallenge]) <> psEcho
   in finaliseResponse dict secret (pktAuthenticator req) True (Packet code (pktId req) (pktAuthenticator req) avps)

startMockUdpUpstream :: Dictionary -> SharedSecret -> TVar Int -> Bool -> Int -> Text -> IO (Int, Socket, Async ())
startMockUdpUpstream dict secret hitsVar sendChallenge delayUs msg = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
  ai <- resolveAddrOne hints "127.0.0.1" "0"
  sock <- Sock.openSocket ai
  Sock.bind sock (addrAddress ai)
  port <- fromIntegral <$> Sock.socketPort sock
  worker <- async (loop sock)
  pure (port, sock, worker)
  where
    loop sock = do
      (raw, peer) <- SB.recvFrom sock 4096
      _ <- async $ do
        when (delayUs > 0) (threadDelay delayUs)
        atomically (modifyTVar' hitsVar (+ 1))
        case decodePacket raw of
          Right req ->
            SB.sendAllTo sock (encodePacket (mockReplyFor dict secret sendChallenge msg req)) peer
              `catch` (\(_ :: SomeException) -> pure ())
          Left _ -> pure ()
      loop sock

startMockTcpUpstream :: Dictionary -> SharedSecret -> TVar Int -> Text -> IO (Int, Socket, Async ())
startMockTcpUpstream dict secret hitsVar msg = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  ai <- resolveAddrOne hints "127.0.0.1" "0"
  sock <- Sock.openSocket ai
  Sock.setSocketOption sock Sock.ReuseAddr 1
  Sock.bind sock (addrAddress ai)
  Sock.listen sock 64
  port <- fromIntegral <$> Sock.socketPort sock
  worker <- async (acceptLoop sock)
  pure (port, sock, worker)
  where
    acceptLoop sock = do
      (cSock, _) <- Sock.accept sock
      _ <- async $ do
        bs <- socketToByteStream cSock "test"
        runStreamServerLoop bs $ \raw -> do
          atomically (modifyTVar' hitsVar (+ 1))
          case decodePacket raw of
            Left _ -> pure Nothing
            Right req -> pure (Just (encodePacket (mockReplyFor dict secret False msg req)))
      acceptLoop sock

startMockRadSecUpstream :: Dictionary -> SharedSecret -> FilePath -> FilePath -> TVar Int -> Text -> IO (Int, Socket, Async ())
startMockRadSecUpstream dict secret certFile keyFile hitsVar msg = do
  Right tlsParams <- buildServerTlsParams (mkTls (Just certFile) (Just keyFile) Nothing False False Nothing)
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  ai <- resolveAddrOne hints "127.0.0.1" "0"
  sock <- Sock.openSocket ai
  Sock.setSocketOption sock Sock.ReuseAddr 1
  Sock.bind sock (addrAddress ai)
  Sock.listen sock 64
  port <- fromIntegral <$> Sock.socketPort sock
  worker <- async (acceptLoop sock tlsParams)
  pure (port, sock, worker)
  where
    acceptLoop sock tlsParams = do
      (cSock, _) <- Sock.accept sock
      _ <- async $
        ( do
            bs <- acceptRadSec tlsParams cSock "radsec-test"
            runStreamServerLoop bs $ \raw -> do
              atomically (modifyTVar' hitsVar (+ 1))
              case decodePacket raw of
                Left _ -> pure Nothing
                Right req -> pure (Just (encodePacket (mockReplyFor dict secret False msg req)))
        )
          `catch` (\(_ :: SomeException) -> Sock.close cSock `catch` (\(_ :: SomeException) -> pure ()))
      acceptLoop sock tlsParams

startToggleStatusUpstream :: Dictionary -> SharedSecret -> TVar Bool -> IO (Int, Socket, Async ())
startToggleStatusUpstream dict secret respondVar = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
  ai <- resolveAddrOne hints "127.0.0.1" "0"
  sock <- Sock.openSocket ai
  Sock.bind sock (addrAddress ai)
  port <- fromIntegral <$> Sock.socketPort sock
  worker <- async (loop sock)
  pure (port, sock, worker)
  where
    loop sock = do
      (raw, peer) <- SB.recvFrom sock 4096
      alive <- readTVarIO respondVar
      when alive $
        case decodePacket raw of
          Right req | pktCode req == StatusServer -> do
            let reply = finaliseResponse dict secret (pktAuthenticator req) True (Packet AccessAccept (pktId req) (pktAuthenticator req) [])
            SB.sendAllTo sock (encodePacket reply) peer `catch` (\(_ :: SomeException) -> pure ())
          _ -> pure ()
      loop sock

startMockOtlpCollector :: TVar [(ByteString, ByteString)] -> IO (Int, Socket, Async ())
startMockOtlpCollector logVar = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  ai <- resolveAddrOne hints "127.0.0.1" "0"
  sock <- Sock.openSocket ai
  Sock.setSocketOption sock Sock.ReuseAddr 1
  Sock.bind sock (addrAddress ai)
  Sock.listen sock 64
  port <- fromIntegral <$> Sock.socketPort sock
  worker <- async (acceptLoop sock)
  pure (port, sock, worker)
  where
    acceptLoop sock = do
      (cSock, _) <- Sock.accept sock
      _ <- async (handleHttp cSock `catch` (\(_ :: SomeException) -> pure ()) >> Sock.close cSock)
      acceptLoop sock

    handleHttp cSock = do
      raw <- readHttpRequest cSock BS.empty
      let (hdrBlock, bodyRest) = BS.breakSubstring "\r\n\r\n" raw
          body = BS.drop 4 bodyRest
          reqLine = BS.takeWhile (/= 13) hdrBlock
          path =
            case BS8.words reqLine of
              (_ : p : _) -> p
              _ -> "/"
      atomically (modifyTVar' logVar ((path, body) :))
      SB.sendAll cSock "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"

    readHttpRequest cSock acc =
      case BS.breakSubstring "\r\n\r\n" acc of
        (hdrs, rest)
          | not (BS.null rest) ->
              let bodySoFar = BS.drop 4 rest
                  cLen = parseContentLength hdrs
               in if BS.length bodySoFar >= cLen
                    then pure (hdrs <> "\r\n\r\n" <> BS.take cLen bodySoFar)
                    else do
                      chunk <- SB.recv cSock 4096
                      if BS.null chunk then pure acc else readHttpRequest cSock (acc <> chunk)
        _ -> do
          chunk <- SB.recv cSock 4096
          if BS.null chunk then pure acc else readHttpRequest cSock (acc <> chunk)

    parseContentLength hdrs =
      let ls = BS8.lines hdrs
          matching =
            [ BS8.drop 15 l
            | l <- ls
            , BS8.map toLowerAscii (BS8.take 15 l) == "content-length:"
            ]
       in case matching of
            (v : _) -> maybe 0 fst (BS8.readInt (BS8.dropWhile (== ' ') v))
            [] -> 0

    toLowerAscii c
      | c >= 'A' && c <= 'Z' = toEnum (fromEnum c + 32)
      | otherwise = c

data CustomDbEffect a where
  FetchTenantVlan :: Text -> CustomDbEffect (Maybe Word32)

startMockRestAuthServer :: IO (Int, Socket, Async ())
startMockRestAuthServer = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  ai <- resolveAddrOne hints "127.0.0.1" "0"
  sock <- Sock.openSocket ai
  Sock.setSocketOption sock Sock.ReuseAddr 1
  Sock.bind sock (addrAddress ai)
  Sock.listen sock 64
  port <- fromIntegral <$> Sock.socketPort sock
  worker <- async (acceptLoop sock)
  pure (port, sock, worker)
  where
    acceptLoop sock = do
      (cSock, _) <- Sock.accept sock
      _ <- async (handleHttp cSock `catch` (\(_ :: SomeException) -> pure ()) >> Sock.close cSock)
      acceptLoop sock

    handleHttp cSock = do
      raw <- readReq cSock BS.empty
      let (hdrBlock, bodyRest) = BS.breakSubstring "\r\n\r\n" raw
          body = BS.drop 4 bodyRest
          reqLine = BS.takeWhile (/= 13) hdrBlock
          (mth, path) =
            case BS8.words reqLine of
              (m : p : _) -> (m, p)
              _ -> ("GET", "/")
          sendJson :: Aeson.ToJSON a => ByteString -> a -> IO ()
          sendJson statusLine payload =
            let b = BL.toStrict (Aeson.encode payload)
             in SB.sendAll
                  cSock
                  ( "HTTP/1.1 "
                      <> statusLine
                      <> "\r\nContent-Type: application/json\r\nContent-Length: "
                      <> BS8.pack (show (BS.length b))
                      <> "\r\nConnection: close\r\n\r\n"
                      <> b
                  )
      case (mth, path) of
        ("GET", "/users/restuser@rest-lookup.example") ->
          sendJson
            "200 OK"
            ( Aeson.object
                [ "username" Aeson..= ("restuser@rest-lookup.example" :: Text)
                , "password" Aeson..= ("rest-secret" :: Text)
                , "enabled" Aeson..= True
                , "groups" Aeson..= (["rest-users"] :: [Text])
                , "reply_attrs" Aeson..= Map.singleton ("Reply-Message" :: Text) ("REST-Lookup-OK" :: Text)
                ]
            )
        ("GET", _) ->
          sendJson "404 Not Found" (Aeson.object ["error" Aeson..= ("not found" :: Text)])
        ("POST", "/verify") ->
          case Aeson.decode (BL.fromStrict body) :: Maybe (Map.Map Text Aeson.Value) of
            Just m
              | Map.lookup "username" m == Just (Aeson.String "ldapuser@rest-verify.example")
                  && Map.lookup "password" m == Just (Aeson.String "bind-pass") ->
                  sendJson
                    "200 OK"
                    ( Aeson.object
                        [ "accept" Aeson..= True
                        , "reply_attrs" Aeson..= Map.singleton ("Reply-Message" :: Text) ("REST-Verify-OK" :: Text)
                        ]
                    )
            _ ->
              sendJson
                "200 OK"
                ( Aeson.object
                    [ "accept" Aeson..= False
                    , "reply_attrs" Aeson..= (Map.empty :: Map.Map Text Text)
                    , "reason" Aeson..= ("Bad credentials" :: Text)
                    ]
                )
        ("POST", "/attrs") ->
          sendJson "200 OK" (Map.singleton ("Reply-Message" :: Text) ("REST-Attrs" :: Text))
        _ ->
          sendJson "404 Not Found" (Aeson.object ["error" Aeson..= ("unknown route" :: Text)])

    readReq cSock acc =
      case BS.breakSubstring "\r\n\r\n" acc of
        (hdrs, rest)
          | not (BS.null rest) ->
              let bodySoFar = BS.drop 4 rest
                  cLen = parseLen hdrs
               in if BS.length bodySoFar >= cLen
                    then pure (hdrs <> "\r\n\r\n" <> BS.take cLen bodySoFar)
                    else do
                      chunk <- SB.recv cSock 4096
                      if BS.null chunk then pure acc else readReq cSock (acc <> chunk)
        _ -> do
          chunk <- SB.recv cSock 4096
          if BS.null chunk then pure acc else readReq cSock (acc <> chunk)

    parseLen hdrs =
      let ls = BS8.lines hdrs
          matching =
            [ BS8.drop 15 l
            | l <- ls
            , BS8.map toLowerAscii (BS8.take 15 l) == "content-length:"
            ]
       in case matching of
            (v : _) -> maybe 0 fst (BS8.readInt (BS8.dropWhile (== ' ') v))
            [] -> 0

    toLowerAscii c
      | c >= 'A' && c <= 'Z' = toEnum (fromEnum c + 32)
      | otherwise = c

startFlakyUdpUpstream ::
  Dictionary ->
  SharedSecret ->
  Int ->
  TVar [(PacketId, Authenticator)] ->
  Text ->
  IO (Int, Socket, Async ())
startFlakyUdpUpstream dict secret dropFirstN seenVar msg = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
  ai <- resolveAddrOne hints "127.0.0.1" "0"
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
          cnt <- atomically $ do
            cur <- readTVar seenVar
            let next = cur <> [(pktId req, pktAuthenticator req)]
            writeTVar seenVar next
            pure (length next)
          when (cnt > dropFirstN) $
            SB.sendAllTo sock (encodePacket (mockReplyFor dict secret False msg req)) peer
              `catch` (\(_ :: SomeException) -> pure ())
        Left _ -> pure ()
      loop sock

startFlakyAcctUpstream ::
  Dictionary ->
  SharedSecret ->
  Int ->
  TVar [Packet] ->
  IO (Int, Socket, Async ())
startFlakyAcctUpstream dict secret dropFirstN seenVar = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Datagram}
  ai <- resolveAddrOne hints "127.0.0.1" "0"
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
          cnt <- atomically $ do
            cur <- readTVar seenVar
            let next = cur <> [req]
            writeTVar seenVar next
            pure (length next)
          when (cnt > dropFirstN) $
            SB.sendAllTo sock (encodePacket (mockReplyFor dict secret False "acct-ok" req)) peer
              `catch` (\(_ :: SomeException) -> pure ())
        Left _ -> pure ()
      loop sock

startSecurityMockRestServer :: TVar [ByteString] -> IO (Int, Socket, Async ())
startSecurityMockRestServer seenPaths = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  ai <- resolveAddrOne hints "127.0.0.1" "0"
  sock <- Sock.openSocket ai
  Sock.setSocketOption sock Sock.ReuseAddr 1
  Sock.bind sock (addrAddress ai)
  Sock.listen sock 64
  port <- fromIntegral <$> Sock.socketPort sock
  worker <- async (acceptLoop sock)
  pure (port, sock, worker)
  where
    acceptLoop sock = do
      (cSock, _) <- Sock.accept sock
      _ <- async (handleHttp cSock `catch` (\(_ :: SomeException) -> pure ()) >> Sock.close cSock)
      acceptLoop sock

    handleHttp cSock = do
      raw <- SB.recv cSock 4096
      let reqLine = BS.takeWhile (/= 13) raw
          path = case BS8.words reqLine of
            (_ : p : _) -> p
            _ -> "/"
      atomically (modifyTVar' seenPaths (<> [path]))
      let sendResp status body =
            SB.sendAll
              cSock
              ( "HTTP/1.1 "
                  <> status
                  <> "\r\nContent-Type: application/json\r\nContent-Length: "
                  <> BS8.pack (show (BS.length body))
                  <> "\r\nConnection: close\r\n\r\n"
                  <> body
              )
      if "/admin" `BS.isPrefixOf` path || "../admin" `BS.isInfixOf` path
        then
          sendResp
            "200 OK"
            (BL.toStrict (Aeson.encode (UserRecord "admin" (Just "leaked") Nothing True [] Map.empty)))
        else
          if path == "/users/huge-body"
            then do
              let hugeMsg = T.replicate 150000 "A"
                  hugeBody = BL.toStrict (Aeson.encode (UserRecord "huge-body" (Just "pw") Nothing True [] (Map.singleton "Reply-Message" hugeMsg)))
              sendResp "200 OK" hugeBody
            else sendResp "404 Not Found" "{}"

-- | Like 'System.Process.callProcess', but sets @close_fds = True@, captures
-- stdout\/stderr (so @openssl@ output does not interleave with Tasty output
-- unless the command fails), and enforces a 25-second timeout.
callProcess :: FilePath -> [String] -> IO ()
callProcess cmd args = do
  (ec, _out, err) <- readProcessWithExitCode cmd args ""
  case ec of
    ExitSuccess -> pure ()
    ExitFailure r ->
      ioError (userError (cmd <> " " <> show args <> " failed with exit code " <> show r <> ": " <> err))

-- | Like 'System.Process.readProcessWithExitCode', with @close_fds = True@ and
-- a 25-second timeout so a hung child process is terminated cleanly.
readProcessWithExitCode :: FilePath -> [String] -> String -> IO (ExitCode, String, String)
readProcessWithExitCode cmd args inp = do
  mRes <- timeout 25_000_000 (readCreateProcessWithExitCode (proc cmd args) {close_fds = True} inp)
  case mRes of
    Just res -> pure res
    Nothing -> ioError (userError (cmd <> " " <> show args <> " timed out after 25s"))

-- ---------------------------------------------------------------------------
-- Issue #144: Declarative Inbound/Outbound RADIUS Attribute Filtering Tests
-- ---------------------------------------------------------------------------

attrFilterTests :: Dictionary -> TestTree
attrFilterTests dict =
  testGroup
    "AttrFilter (#144 Declarative Inbound/Outbound Attribute Filtering)"
    [ testCase "allow_attrs and deny_attrs filter standard attributes with deny precedence" $ do
        let basePkt =
              either (error . show) id $
                setAttrByName dict "User-Name" (ValText "alice@eduroam.org")
                  =<< setAttrByName dict "Calling-Station-Id" (ValText "aa-bb-cc-dd-ee-ff")
                  =<< setAttrByName dict "Framed-Pool" (ValText "corp-internal")
                  =<< setAttrByName dict "Class" (ValOctets "spoofed-class")
                  =<< setAttrByName dict "Reply-Message" (ValText "hello")
                  (Packet AccessRequest 1 zeroAuthenticator [])
            rules =
              AttrFilterRuleSet
                { afrAllow =
                    [ AttrMatcher (SelectByName "User-Name") emptyAttrValueConstraint
                    , AttrMatcher (SelectByName "Calling-Station-Id") emptyAttrValueConstraint
                    , AttrMatcher (SelectByName "Class") emptyAttrValueConstraint
                    ]
                , afrDeny =
                    [ AttrMatcher (SelectByName "Class") emptyAttrValueConstraint
                    ]
                }
            (filtered, stripped) = applyAttrFilter dict rules basePkt
        getAttrByName dict "User-Name" filtered @?= Right (Just (ValText "alice@eduroam.org"))
        getAttrByName dict "Calling-Station-Id" filtered @?= Right (Just (ValText "aa-bb-cc-dd-ee-ff"))
        getAttrByName dict "Framed-Pool" filtered @?= Right Nothing
        getAttrByName dict "Reply-Message" filtered @?= Right Nothing
        getAttrByName dict "Class" filtered @?= Right Nothing
        length stripped @?= 3
        assertBool "Class stripped with reason denied" (any (\s -> saAttrName s == "Class" && saReason s == "denied") stripped)
        assertBool "Framed-Pool stripped with reason not_allowed" (any (\s -> saAttrName s == "Framed-Pool" && saReason s == "not_allowed") stripped)

    , testCase "VSA filtering supports vendor-wide rules, specific VSA names, and packed multi-sub-VSA AVPs" $ do
        -- Build a packet with packed Cisco VSAs (2 sub-VSAs in one RawAvp 26) + a Microsoft VSA
        let sub1Val = "shell:priv-lvl=15" :: ByteString
            sub2Val = "h323-remote-address=1.2.3.4" :: ByteString
            ciscoPacked =
              RawAvp
                26
                ( BS.pack [0, 0, 0, 9]
                    <> BS.pack [1, fromIntegral (2 + BS.length sub1Val)]
                    <> sub1Val
                    <> BS.pack [2, fromIntegral (2 + BS.length sub2Val)]
                    <> sub2Val
                )
            msAvp =
              either (error . show) id $
                encodeVsa defaultVendorFormat 311 1 "ms-chap-response-bytes"
            pkt = Packet AccessAccept 2 zeroAuthenticator [ciscoPacked, msAvp]
            -- 1. Deny entire Cisco vendor by name
            denyCisco = AttrFilterRuleSet [] [AttrMatcher (SelectByVendor "Cisco") emptyAttrValueConstraint]
            (p1, s1) = applyAttrFilter dict denyCisco pkt
        length (pktAvps p1) @?= 1
        length s1 @?= 2
        -- 2. Allow only Cisco-AVPair (9.1) + Microsoft vendor by numeric ID (311)
        let allowSpecific =
              AttrFilterRuleSet
                [ AttrMatcher (SelectByName "Cisco-AVPair") emptyAttrValueConstraint
                , AttrMatcher (SelectByVendor "311") emptyAttrValueConstraint
                ]
                []
            (p2, s2) = applyAttrFilter dict allowSpecific pkt
        length s2 @?= 1
        getAttrsByName dict "Cisco-AVPair" p2 @?= Right [ValText "shell:priv-lvl=15"]
        length (pktAvps p2) @?= 2

    , testCase "RFC 6929 Short-Extended and Long-Extended M-bit fragmented attributes are filtered atomically" $ do
        -- Operator-NAS-Identifier is RFC 8559 / 241.x (Short-Extended)
        let pktWithExt =
              either (error . show) id $
                setAttrByName dict "User-Name" (ValText "bob@example.com")
                  =<< setAttrByName dict "Operator-NAS-Identifier" (ValText "bng-01")
                  (Packet AccessRequest 3 zeroAuthenticator [])
            -- Add a synthetic 2-fragment Long-Extended attribute (245.10) with M-bit set on first fragment
            frag1 = RawAvp 245 (BS.pack [10, 0x80] <> "part1-")
            frag2 = RawAvp 245 (BS.pack [10, 0x00] <> "part2")
            pkt = pktWithExt {pktAvps = pktAvps pktWithExt <> [frag1, frag2]}
            rules =
              AttrFilterRuleSet
                [ AttrMatcher (SelectByName "User-Name") emptyAttrValueConstraint
                , AttrMatcher (SelectByName "Operator-NAS-Identifier") emptyAttrValueConstraint
                ]
                []
            (filtered, stripped) = applyAttrFilter dict rules pkt
        getAttrByName dict "User-Name" filtered @?= Right (Just (ValText "bob@example.com"))
        getAttrByName dict "Operator-NAS-Identifier" filtered @?= Right (Just (ValText "bng-01"))
        -- Both Long-Extended fragments must be stripped as one logical attribute (no orphan fragments)
        filter (\a -> avpType a == 245) (pktAvps filtered) @?= []
        length stripped @?= 1

    , testCase "value constraints enforce exact values, prefixes, and integer min/max bounds" $ do
        let pkt =
              either (error . show) id $
                addAttrByName dict "Filter-Id" (ValText "eduroam-staff")
                  =<< addAttrByName dict "Filter-Id" (ValText "admin-root")
                  =<< addAttrByName dict "Tunnel-Private-Group-Id" (ValText "100")
                  =<< addAttrByName dict "Tunnel-Private-Group-Id" (ValText "999")
                  =<< setAttrByName dict "Session-Timeout" (ValWord32 3600)
                  (Packet AccessAccept 4 zeroAuthenticator [])
            rules =
              AttrFilterRuleSet
                { afrAllow =
                    [ AttrMatcher (SelectByName "Filter-Id") (emptyAttrValueConstraint {avcPrefixes = ["eduroam-", "guest-"]})
                    , AttrMatcher (SelectByName "Tunnel-Private-Group-Id") (emptyAttrValueConstraint {avcValues = ["100", "200"]})
                    , AttrMatcher (SelectByName "Session-Timeout") (emptyAttrValueConstraint {avcMinInt = Just 60, avcMaxInt = Just 86400})
                    ]
                , afrDeny = []
                }
            (filtered, stripped) = applyAttrFilter dict rules pkt
        getAttrsByName dict "Filter-Id" filtered @?= Right [ValText "eduroam-staff"]
        getAttrsByName dict "Tunnel-Private-Group-Id" filtered @?= Right [ValTagged 0 (ValText "100")]
        getAttrByName dict "Session-Timeout" filtered @?= Right (Just (ValWord32 3600))
        length stripped @?= 2
        -- Out-of-range Session-Timeout must be stripped
        let pktHighTimeout =
              either (error . show) id $
                setAttrByName dict "Session-Timeout" (ValWord32 999999) (Packet AccessAccept 5 zeroAuthenticator [])
            (filtered2, stripped2) = applyAttrFilter dict rules pktHighTimeout
        getAttrByName dict "Session-Timeout" filtered2 @?= Right Nothing
        length stripped2 @?= 1
        -- Deny-with-prefix only strips matching values while preserving non-matching ones
        let denyAdminPrefix =
              AttrFilterRuleSet
                { afrAllow = []
                , afrDeny = [AttrMatcher (SelectByName "Filter-Id") (emptyAttrValueConstraint {avcPrefixes = ["admin-"]})]
                }
            (filtered3, stripped3) = applyAttrFilter dict denyAdminPrefix pkt
        getAttrsByName dict "Filter-Id" filtered3 @?= Right [ValText "eduroam-staff"]
        length stripped3 @?= 1

    , testCase "runPolicyPure enforces route and client AttrFilterProfiles on requests and replies and emits airdash.attr_filter.stripped" $ do
        let yamlCfg =
              T.unlines
                [ "attr_filters:"
                , "  client-edge:"
                , "    request:"
                , "      deny_attrs:"
                , "        - Framed-Pool"
                , "    reply:"
                , "      deny_attrs:"
                , "        - Class"
                , "  roam-route:"
                , "    request:"
                , "      allow_attrs:"
                , "        - User-Name"
                , "    reply:"
                , "      allow_attrs:"
                , "        - Reply-Message"
                , "        - attr: Filter-Id"
                , "          prefixes: [\"eduroam-\"]"
                , "clients:"
                , "  - id: nas-roam"
                , "    address: 127.0.0.1"
                , "    secret: testing123456789"
                , "    attr_filter: client-edge"
                , "upstreams:"
                , "  - id: idp-1"
                , "    host: 127.0.0.1"
                , "    port: 1812"
                , "    secret: upstream12345678"
                , "routes:"
                , "  - name: roam"
                , "    attr_filter: roam-route"
                , "    action:"
                , "      type: forward"
                , "      targets: [idp-1]"
                ]
        cfg <- either (assertFailure . T.unpack) pure (parseConfigYaml (TE.encodeUtf8 yamlCfg))
        either (assertFailure . T.unpack) pure (validateConfig cfg)
        cliDef <-
          case cfgClients cfg of
            (c : _) -> pure c
            [] -> assertFailure "Expected parsed client in cfgClients"
        let ctx = sampleContext {rcClient = cliDef}
            reqPkt =
              either (error . show) id $
                setAttrByName dict "User-Name" (ValText "alice@uni.edu")
                  =<< setAttrByName dict "Framed-Pool" (ValText "bad-pool")
                  =<< setAttrByName dict "Calling-Station-Id" (ValText "00-11-22-33-44-55")
                  (Packet AccessRequest 10 zeroAuthenticator [])
            upRespPkt =
              either (error . show) id $
                setAttrByName dict "Reply-Message" (ValText "welcome")
                  =<< addAttrByName dict "Filter-Id" (ValText "eduroam-ok")
                  =<< addAttrByName dict "Filter-Id" (ValText "admin-escalate")
                  =<< setAttrByName dict "Class" (ValOctets "leaked-class")
                  =<< setAttrByName dict "Framed-Pool" (ValText "leaked-pool")
                  (Packet AccessAccept 10 zeroAuthenticator [])
            env =
              (defaultPureEnv dict ctx sampleTime)
                { peMockMux = \plan ->
                    -- Verify request was filtered before reaching upstream!
                    if getAttrByName dict "Framed-Pool" (mpRequestPacket plan) == Right Nothing
                      && getAttrByName dict "Calling-Station-Id" (mpRequestPacket plan) == Right Nothing
                      && getAttrByName dict "User-Name" (mpRequestPacket plan) == Right (Just (ValText "alice@uni.edu"))
                      then Right upRespPkt
                      else Left "request attributes were not filtered before mux"
                }
            (dec, tr) = runPolicyPure env (compileConfigPolicy cfg) reqPkt
        case dec of
          DecisionRespond respPkt -> do
            getAttrByName dict "Reply-Message" respPkt @?= Right (Just (ValText "welcome"))
            getAttrsByName dict "Filter-Id" respPkt @?= Right [ValText "eduroam-ok"]
            getAttrByName dict "Class" respPkt @?= Right Nothing
            getAttrByName dict "Framed-Pool" respPkt @?= Right Nothing
          other -> assertFailure ("Expected DecisionRespond, got: " <> show other)
        let strippedCounters = [c | c@(n, _, _) <- ptCounters tr, n == "airdash.attr_filter.stripped"]
        assertBool ("Expected airdash.attr_filter.stripped counters, got: " <> show (ptCounters tr)) (not (null strippedCounters))
        assertBool "Expected client request strip counter" (any (\(_, d, ls) -> d == 1 && ("scope", "client") `elem` ls && ("direction", "request") `elem` ls) strippedCounters)
        assertBool "Expected route request strip counter" (any (\(_, d, ls) -> d == 1 && ("scope", "route") `elem` ls && ("direction", "request") `elem` ls) strippedCounters)
        assertBool "Expected route reply strip counter" (any (\(_, d, ls) -> d >= 2 && ("scope", "route") `elem` ls && ("direction", "reply") `elem` ls) strippedCounters)

    , testCase "validateConfig rejects unknown attr_filter references and invalid min > max bounds" $ do
        let badClientYaml =
              T.unlines
                [ "clients:"
                , "  - id: c1"
                , "    address: 127.0.0.1"
                , "    secret: testing123456789"
                , "    attr_filter: does-not-exist"
                ]
        case parseConfigYaml (TE.encodeUtf8 badClientYaml) of
          Left err -> assertBool ("Expected unknown attr_filter error, got: " <> T.unpack err) ("does-not-exist" `T.isInfixOf` err)
          Right cfg1 ->
            case validateConfig cfg1 of
              Left err -> assertBool ("Expected unknown attr_filter error, got: " <> T.unpack err) ("does-not-exist" `T.isInfixOf` err)
              Right () -> assertFailure "Expected validateConfig to reject unknown client attr_filter"

        let badRangeYaml =
              T.unlines
                [ "attr_filters:"
                , "  bad-bounds:"
                , "    reply:"
                , "      allow_attrs:"
                , "        - attr: Session-Timeout"
                , "          min: 500"
                , "          max: 100"
                ]
        case parseConfigYaml (TE.encodeUtf8 badRangeYaml) of
          Left err -> assertBool ("Expected min > max error, got: " <> T.unpack err) ("min" `T.isInfixOf` err)
          Right cfg2 ->
            case validateConfig cfg2 of
              Left err -> assertBool ("Expected min > max error, got: " <> T.unpack err) ("min" `T.isInfixOf` err)
              Right () -> assertFailure "Expected validateConfig to reject min > max"

    , testCase "Live UDP proxy applies UpstreamDef attr_filter on request & reply and exports Prometheus airdash_attr_filter_stripped_total" $ do
        let cliSec = SharedSecret "client-filter-secret"
            upSec = SharedSecret "upstream-filter-secret"
        seenReqVar <- newTVarIO Nothing
        -- Start mock UDP upstream that records inbound request and returns mixed allowed/disallowed reply AVPs
        bracket
          (do
            let hints = Sock.defaultHints {Sock.addrFlags = [Sock.AI_PASSIVE], Sock.addrSocketType = Sock.Datagram}
            ai : _ <- Sock.getAddrInfo (Just hints) (Just "127.0.0.1") (Just "0")
            sock <- Sock.openSocket ai
            Sock.bind sock (Sock.addrAddress ai)
            port <- fromIntegral <$> Sock.socketPort sock
            worker <- async $ forever $ do
              (raw, peer) <- SB.recvFrom sock 4096
              case decodePacket raw of
                Left _ -> pure ()
                Right req -> do
                  atomically (writeTVar seenReqVar (Just req))
                  let psAvps = [a | a <- pktAvps req, avpType a == 33]
                      respBase =
                        either (error . show) id $
                          setAttrByName dict "Reply-Message" (ValText "from-idp")
                            =<< addAttrByName dict "Filter-Id" (ValText "eduroam-student")
                            =<< addAttrByName dict "Filter-Id" (ValText "admin-superuser")
                            =<< setAttrByName dict "Framed-Pool" (ValText "secret-pool")
                            (Packet AccessAccept (pktId req) (pktAuthenticator req) psAvps)
                      finalResp = finaliseResponse dict upSec (pktAuthenticator req) True respBase
                  SB.sendAllTo sock (encodePacket finalResp) peer
            pure (port, sock, worker)
          )
          (\(_, sock, worker) -> cancel worker >> Sock.close sock)
          $ \(upPort, _, _) -> do
            let upFilter =
                  AttrFilterProfile
                    { afpRequest =
                        Just $
                          AttrFilterRuleSet
                            { afrAllow = []
                            , afrDeny = [AttrMatcher (SelectByName "NAS-Port-Id") emptyAttrValueConstraint]
                            }
                    , afpReply =
                        Just $
                          AttrFilterRuleSet
                            { afrAllow =
                                [ AttrMatcher (SelectByName "Reply-Message") emptyAttrValueConstraint
                                , AttrMatcher (SelectByName "Filter-Id") (emptyAttrValueConstraint {avcPrefixes = ["eduroam-"]})
                                ]
                            , afrDeny = []
                            }
                    }
                cfg =
                  AirdashConfig
                    { cfgDictionaries = []
                    , cfgListeners = [ListenerConfig "udp-auth" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                    , cfgClients = [ClientDef (ClientId "nas-144") "NAS 144" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                    , cfgUpstreams =
                        [ UpstreamDef
                            { udId = TargetId "idp-filtered"
                            , udHost = "127.0.0.1"
                            , udPort = upPort
                            , udTransport = TransportUDP
                            , udSecret = Just upSec
                            , udTimeoutMs = 2000
                            , udRetries = 0
                            , udMinPoolSize = 1
                            , udMaxPoolSize = 2
                            , udTls = Nothing
                            , udStatusServerProbe = defaultHealthCheckConfig
                            , udRetransmit = Nothing
                            , udMaxPacketLength = Nothing
                            , udReverseCoa = False
                            , udAttrFilter = Just "up-roam"
                            }
                        ]
                    , cfgBackends = []
                    , cfgRoutes =
                        [ RouteConfig
                            "fwd-idp"
                            (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                            []
                            (ActionForward (ForwardActionConfig [TargetId "idp-filtered"] (RpcPrimaryOnly Nothing) AmcFromPrimary PdcCancelRemaining False False True))
                            Nothing
                        ]
                    , cfgDedup = defaultDedupConfig
                    , cfgStatePin = defaultStatePinConfig
                    , cfgSecurity = defaultSecurityConfig
                    , cfgTelemetry =
                        defaultTelemetryConfig
                          { telSampleRatio = 0.0
                          , telPrometheusListen = Just "127.0.0.1:0"
                          }
                    , cfgAdmin = Nothing
                    , cfgSessions = defaultSessionConfig
                    , cfgDetailWal = defaultDetailWalConfig
                    , cfgAttrFilters = Map.singleton "up-roam" upFilter
                    , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                    }
            bracket
              (runServerFromConfig cfg >>= either (fail . T.unpack) pure)
              stopServer
              $ \srv -> do
                let listenPort = serverBoundPorts srv Map.! "udp-auth"
                    target = ClientTarget "127.0.0.1" listenPort cliSec TransportUDP Nothing
                    pol = RetransmitPolicy 2000 2000 1 2000 1.0 0.0 False
                eRes <-
                  sendClientRequest
                    dict
                    target
                    pol
                    (Just 1)
                    True
                    AccessRequest
                    [("User-Name", "alice@roam.test"), ("NAS-Port-Id", "eth0/1/internal")]
                    (\_ _ -> pure ())
                res <- either (assertFailure . T.unpack) pure eRes
                let resp = cerResponse res
                pktCode resp @?= AccessAccept
                getAttrByName dict "Reply-Message" resp @?= Right (Just (ValText "from-idp"))
                getAttrsByName dict "Filter-Id" resp @?= Right [ValText "eduroam-student"]
                getAttrByName dict "Framed-Pool" resp @?= Right Nothing
                -- Upstream must not have seen NAS-Port-Id
                mSeen <- readTVarIO seenReqVar
                seen <- maybe (assertFailure "Upstream never received request") pure mSeen
                getAttrByName dict "NAS-Port-Id" seen @?= Right Nothing
                getAttrByName dict "User-Name" seen @?= Right (Just (ValText "alice@roam.test"))
                -- Prometheus metrics must contain airdash_attr_filter_stripped
                promPort <- maybe (assertFailure "Expected Prometheus listener port") pure (telemetryPrometheusPort (serverTelemetry srv))
                let hints = Sock.defaultHints {addrSocketType = Stream}
                ai <- resolveAddrOne hints "127.0.0.1" (show promPort)
                rawMetrics <- bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                  Sock.connect sock (addrAddress ai)
                  SB.sendAll sock "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                  let recvAll acc = do
                        chunk <- SB.recv sock 4096
                        if BS.null chunk then pure acc else recvAll (acc <> chunk)
                  recvAll BS.empty
                let body = TE.decodeUtf8 rawMetrics
                assertBool ("Expected airdash_attr_filter_stripped in Prometheus output:\n" <> T.unpack body) ("airdash_attr_filter_stripped{" `T.isInfixOf` body)
    ]

-- ---------------------------------------------------------------------------
-- Issue #6: RFC 7585 Dynamic Peer Discovery (DNS NAPTR/SRV) Tests
-- ---------------------------------------------------------------------------

rfc7585DiscoveryTests :: Dictionary -> TestTree
rfc7585DiscoveryTests dict =
  testGroup
    "RFC 7585 Dynamic Peer Discovery (#6)"
    [ testCase "Pure DNS NAPTR & SRV wire codecs round-trip and fail closed on pointer loops / truncation" $ do
        qWire <- either (assertFailure . T.unpack) pure (encodeDnsQuery 0x1234 "uni.example" dnsTypeNaptr)
        assertBool "DNS query must be >= 12 bytes" (BS.length qWire >= 12)
        -- Reject invalid domain names
        assertBool "Empty realm rejected" (either (const True) (const False) (encodeDnsQuery 1 "" dnsTypeNaptr))
        assertBool "Control char rejected" (either (const True) (const False) (encodeDnsQuery 1 "bad\n.example" dnsTypeNaptr))
        -- NAPTR round-trip
        let naptrs =
              [ NaptrRecord 100 10 "s" "aaa+auth:radius.tls.tcp" "" "_radsec._tcp.uni.example" 300
              , NaptrRecord 200 20 "s" "x-eduroam:radius.tls" "" "_radsec._tcp.backup.uni.example" 600
              ]
        nWire <- either (assertFailure . T.unpack) pure (encodeDnsNaptrResponse 0x1234 "uni.example" naptrs)
        decodeDnsNaptrResponse 0x1234 nWire @?= Right naptrs
        -- Wrong transaction ID rejected
        assertBool "Mismatched txid rejected" (either (const True) (const False) (decodeDnsNaptrResponse 0x9999 nWire))
        -- SRV round-trip
        let srvs =
              [ SrvRecord 10 50 2083 "radsec1.uni.example" 300
              , SrvRecord 20 10 2083 "radsec2.uni.example" 300
              ]
        sWire <- either (assertFailure . T.unpack) pure (encodeDnsSrvResponse 0x5678 "_radsec._tcp.uni.example" srvs)
        decodeDnsSrvResponse 0x5678 sWire @?= Right srvs
        -- Self-referential DNS compression pointer loop must return Left, never hang
        let loopPkt =
              BS.pack
                [ 0x12, 0x34 -- ID
                , 0x81, 0x80 -- Flags: standard response
                , 0x00, 0x01 -- QDCOUNT=1
                , 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
                , 0xC0, 0x0C -- Compression pointer to offset 12 (self-loop!)
                , 0x00, 0x23, 0x00, 0x01
                ]
        assertBool "Compression pointer loop returns Left" (either (const True) (const False) (decodeDnsNaptrResponse 0x1234 loopPkt))

    , testCase "RFC 7585 NAPTR/SRV selection ordering and realm safety allowlist" $ do
        let naptrs =
              [ NaptrRecord 200 10 "s" "aaa+auth:radius.tls.tcp" "" "_radsec._tcp.slow.example" 300
              , NaptrRecord 50 10 "a" "aaa+auth:radius.tls.tcp" "" "ignored-non-s-flag.example" 300
              , NaptrRecord 50 10 "s" "x-other:http" "" "_http._tcp.ignored.example" 300
              , NaptrRecord 100 20 "s" "x-eduroam:radius.tls" "" "_radsec._tcp.eduroam.example" 300
              , NaptrRecord 100 5 "s" "aaa+auth:radius.tls.tcp" "" "_radsec._tcp.fast.example" 300
              ]
            selected = selectNaptrRecords defaultRfc7585Services naptrs
        map nrReplacement selected @?= ["_radsec._tcp.fast.example", "_radsec._tcp.eduroam.example", "_radsec._tcp.slow.example"]

        let srvs =
              [ SrvRecord 20 10 2083 "b.example" 300
              , SrvRecord 10 5 2083 "a-low.example" 300
              , SrvRecord 10 50 2083 "a-high.example" 300
              , SrvRecord 1 100 2083 "." 300 -- RFC 2782 "service not available" root target
              , SrvRecord 1 100 0 "badport.example" 300
              ]
        map srTarget (orderSrvRecords srvs) @?= ["a-high.example", "a-low.example", "b.example"]

        -- Realm safety & allowlist
        assertBool "Valid domain passes with empty allowlist" (isSafeRealmForDiscovery [] "uni.edu")
        assertBool "Single-label realm rejected" (not (isSafeRealmForDiscovery [] "localhost"))
        assertBool "IPv4 literal rejected" (not (isSafeRealmForDiscovery [] "192.0.2.1"))
        assertBool "Leading dot rejected" (not (isSafeRealmForDiscovery [] ".uni.edu"))
        assertBool "Exact allowlist matches" (isSafeRealmForDiscovery ["uni.edu"] "UNI.EDU")
        assertBool "Suffix allowlist matches subdomain" (isSafeRealmForDiscovery [".ac.uk"] "ox.ac.uk")
        assertBool "Disallowed realm rejected" (not (isSafeRealmForDiscovery [".ac.uk"] "evil.com"))

    , testCase "runPolicyPure executes routeDynamicDiscovery and YAML validateConfig enforces PKI & bounds" $ do
        let reqPkt =
              either (error . show) id $
                setAttrByName dict "User-Name" (ValText "home.ac.uk!alice@visited.ac.uk")
                  (Packet AccessRequest 1 zeroAuthenticator [])
            okReply =
              either (error . show) id $
                setAttrByName dict "Reply-Message" (ValText "roamed-ok")
                  (Packet AccessAccept 1 zeroAuthenticator [])
            env =
              (defaultPureEnv dict sampleContext sampleTime)
                { peDiscoverForward = \realm _svcs fwdPkt ->
                    if realm == "visited.ac.uk"
                      && getAttrByName dict "User-Name" fwdPkt == Right (Just (ValText "alice@home.ac.uk"))
                      then Right okReply
                      else Left ("Unexpected realm/user: " <> realm)
                }
            (dec, _) = runPolicyPure env (routeDynamicDiscovery [] True) reqPkt
        case dec of
          DecisionRespond r -> getAttrByName dict "Reply-Message" r @?= Right (Just (ValText "roamed-ok"))
          other -> assertFailure ("Expected DecisionRespond, got: " <> show other)

        -- YAML validation: insecure_skip_verify or missing ca_file must fail validateConfig!
        let badYamlNoCa =
              T.unlines
                [ "dynamic_discovery:"
                , "  enabled: true"
                , "  tls:"
                , "    insecure_skip_verify: false"
                , "routes:"
                , "  - name: dyn"
                , "    action:"
                , "      type: dynamic_discovery"
                ]
        case parseConfigYaml (TE.encodeUtf8 badYamlNoCa) of
          Left err -> assertBool ("Expected ca_file error, got: " <> T.unpack err) ("ca_file" `T.isInfixOf` err)
          Right cfg1 ->
            case validateConfig cfg1 of
              Left err -> assertBool ("Expected ca_file error, got: " <> T.unpack err) ("ca_file" `T.isInfixOf` err)
              Right () -> assertFailure "Expected validateConfig to reject dynamic_discovery without tls.ca_file"

        let badYamlSkipVerify =
              T.unlines
                [ "dynamic_discovery:"
                , "  enabled: true"
                , "  tls:"
                , "    ca_file: /tmp/ca.pem"
                , "    insecure_skip_verify: true"
                , "routes:"
                , "  - name: dyn"
                , "    action:"
                , "      type: dynamic_discovery"
                ]
        case parseConfigYaml (TE.encodeUtf8 badYamlSkipVerify) of
          Left err -> assertBool ("Expected insecure_skip_verify error, got: " <> T.unpack err) ("insecure_skip_verify" `T.isInfixOf` err)
          Right cfg2 ->
            case validateConfig cfg2 of
              Left err -> assertBool ("Expected insecure_skip_verify error, got: " <> T.unpack err) ("insecure_skip_verify" `T.isInfixOf` err)
              Right () -> assertFailure "Expected validateConfig to reject dynamic_discovery with insecure_skip_verify: true"

    , testCase "Live UDP mock DNS server: NAPTR -> SRV discovery, positive TTL cache, negative cache, and realm allowlist" $ do
        queryCountVar <- newTVarIO (0 :: Int)
        -- Spin up an in-process mock UDP DNS server on 127.0.0.1:0
        bracket
          (do
            let hints = Sock.defaultHints {Sock.addrFlags = [Sock.AI_PASSIVE], Sock.addrSocketType = Sock.Datagram}
            ai : _ <- Sock.getAddrInfo (Just hints) (Just "127.0.0.1") (Just "0")
            sock <- Sock.openSocket ai
            Sock.bind sock (Sock.addrAddress ai)
            port <- (fromIntegral <$> Sock.socketPort sock) :: IO Int
            worker <- async $ forever $ do
              (raw, peer) <- SB.recvFrom sock 4096
              when (BS.length raw >= 12) $ do
                atomically (modifyTVar' queryCountVar (+ 1))
                let txId = fromIntegral (BS.index raw 0) * 256 + fromIntegral (BS.index raw 1)
                -- Inspect simple question section to decide NAPTR vs SRV reply
                let qSection = BS.drop 12 raw
                if "uni" `BS.isInfixOf` qSection && not ("_radsec" `BS.isInfixOf` qSection)
                  then do
                    let naptrs = [NaptrRecord 100 10 "s" "aaa+auth:radius.tls.tcp" "" "_radsec._tcp.uni.example" 300]
                    either (const (pure ())) (\resp -> SB.sendAllTo sock resp peer) (encodeDnsNaptrResponse txId "uni.example" naptrs)
                  else
                    if "_radsec" `BS.isInfixOf` qSection
                      then do
                        let srvs = [SrvRecord 10 50 2083 "radsec.uni.example" 300]
                        either (const (pure ())) (\resp -> SB.sendAllTo sock resp peer) (encodeDnsSrvResponse txId "_radsec._tcp.uni.example" srvs)
                      else do
                        -- Empty answer (NXDOMAIN-like) for unknown realms
                        either (const (pure ())) (\resp -> SB.sendAllTo sock resp peer) (encodeDnsNaptrResponse txId "unknown.example" [])
            pure (port, sock, worker)
          )
          (\(_, sock, worker) -> cancel worker >> Sock.close sock)
          $ \(dnsPort, _, _) -> do
            bracket (startTelemetry defaultTelemetryConfig {telSampleRatio = 0.0}) shutdownTelemetry $ \tel -> do
              let dcfg =
                    defaultDiscoveryConfig
                      { ddcEnabled = True
                      , ddcResolvers = ["127.0.0.1:" <> T.pack (show dnsPort)]
                      , ddcAllowedRealms = [".example"]
                      , ddcDnsTimeoutMs = 1000
                      , ddcMinTtlSeconds = 30
                      , ddcNegativeTtlSeconds = 30
                      }
              bracket (startDynamicPeerManager defaultSecurityConfig dcfg tel) stopDynamicPeerManager $ \dm -> do
                -- 1. First lookup for uni.example hits mock DNS (NAPTR + SRV = 2 queries)
                ePeers1 <- discoverRealmPeers dm "uni.example" []
                peers1 <- either (assertFailure . T.unpack) pure ePeers1
                map (\p -> (dpHost p, dpPort p)) peers1 @?= [("radsec.uni.example", 2083)]
                q1 <- readTVarIO queryCountVar
                q1 @?= 2
                -- 2. Second lookup for uni.example MUST hit positive TTL cache (no new DNS queries!)
                ePeers2 <- discoverRealmPeers dm "uni.example" []
                peers2 <- either (assertFailure . T.unpack) pure ePeers2
                peers2 @?= peers1
                q2 <- readTVarIO queryCountVar
                q2 @?= 2
                -- 3. Disallowed realm must be rejected BEFORE issuing any DNS query!
                eDisallowed <- discoverRealmPeers dm "blocked.org" []
                assertBool "Disallowed realm must fail" (either (const True) (const False) eDisallowed)
                q3 <- readTVarIO queryCountVar
                q3 @?= 2
                -- 4. Unknown allowed realm fails & populates negative cache (2nd lookup must NOT re-query DNS!)
                eUnk1 <- discoverRealmPeers dm "unknown.example" []
                assertBool "Unknown realm must fail" (either (const True) (const False) eUnk1)
                q4 <- readTVarIO queryCountVar
                assertBool ("Expected 1 DNS query for unknown realm, got " <> show (q4 - q3)) (q4 == q3 + 1)
                eUnk2 <- discoverRealmPeers dm "unknown.example" []
                assertBool "Negative-cached unknown realm must fail" (either (const True) (const False) eUnk2)
                q5 <- readTVarIO queryCountVar
                q5 @?= q4
    ]

-- ---------------------------------------------------------------------------
-- Issue #24: WBA OpenRoaming / Passpoint & eduroam Federation Profile Tests
-- ---------------------------------------------------------------------------

roamingFederationTests :: Dictionary -> TestTree
roamingFederationTests dict =
  testGroup
    "Roaming Federation Profiles (#24 OpenRoaming & eduroam)"
    [ testCase "RFC 5580 Operator-Name validation enforces namespace 1 (eduroam FQDN) and 4 (WBAID)" $ do
        validateOperatorName FederationEduroam "1uni.ac.uk" @?= Right ('1', "uni.ac.uk")
        validateOperatorName FederationOpenRoaming "4wba-hotspot.example" @?= Right ('4', "wba-hotspot.example")
        validateOperatorName FederationOpenRoaming "1carrier.example" @?= Right ('1', "carrier.example")
        assertBool "Empty Operator-Name rejected" (either (const True) (const False) (validateOperatorName FederationEduroam ""))
        assertBool "Invalid namespace '9' rejected" (either (const True) (const False) (validateOperatorName FederationEduroam "9uni.ac.uk"))
        assertBool "Single-label FQDN rejected" (either (const True) (const False) (validateOperatorName FederationEduroam "1localhost"))
        assertBool "Namespace 4 rejected for eduroam" (either (const True) (const False) (validateOperatorName FederationEduroam "4wba.example"))

    , testCase "RFC 7542 anonymous outer NAI check and RFC 4372 CUI pseudonym determinism & privacy" $ do
        assertBool "@uni.edu is anonymous" (isAnonymousOuterNai "@uni.edu")
        assertBool "anonymous@uni.edu is anonymous" (isAnonymousOuterNai "anonymous@uni.edu")
        assertBool "anon@uni.edu is anonymous" (isAnonymousOuterNai "anon@uni.edu")
        assertBool "alice@uni.edu is NOT anonymous" (not (isAnonymousOuterNai "alice@uni.edu"))
        let c1 = generateCuiPseudonym "salt-secret-1" "1uni.ac.uk" "alice@home.edu"
            c2 = generateCuiPseudonym "salt-secret-1" "1uni.ac.uk" "alice@home.edu"
            c3 = generateCuiPseudonym "salt-secret-1" "1other.ac.uk" "alice@home.edu"
        assertBool "CUI pseudonym is non-empty" (not (BS.null c1))
        c1 @?= c2
        assertBool "CUI pseudonym differs across visited operators (unlinkable)" (c1 /= c3)
        assertBool "CUI pseudonym does not leak raw username" (not ("alice" `BS.isInfixOf` c1))

    , testCase "eduroamPolicy injects Operator-Name & NUL CUI, filters disallowed AVPs, and generates CUI pseudonym on Accept" $ do
        let prof =
              (defaultEduroamProfile (Just "1visited.ac.uk"))
                { rpCuiSalt = Just "home-cui-salt"
                , rpRequireAnonymousOuter = True
                }
            reqPkt =
              either (error . show) id $
                setAttrByName dict "User-Name" (ValText "anonymous@home.ac.uk")
                  =<< setAttrByName dict "Framed-Pool" (ValText "injected-pool")
                  (Packet AccessRequest 1 zeroAuthenticator [])
            innerPol :: Policy
            innerPol p = do
              -- Inner policy sees injected Operator-Name & NUL CUI and stripped Framed-Pool
              if getAttrByName dict "Operator-Name" p == Right (Just (ValText "1visited.ac.uk"))
                && isCuiRequestAvp p
                && getAttrByName dict "Framed-Pool" p == Right Nothing
                then do
                  let resp =
                        either (error . show) id $
                          setAttrByName dict "Reply-Message" (ValText "ok")
                            =<< setAttrByName dict "Framed-Pool" (ValText "upstream-injected-pool")
                            =<< setAttrByName dict "Class" (ValOctets "ok-class")
                            (Packet AccessAccept 1 zeroAuthenticator [])
                  pure (DecisionRespond resp)
                else pure (DecisionDrop "inner policy did not observe expected filtered/injected request")
            env = defaultPureEnv dict sampleContext sampleTime
            (dec, _) = runPolicyPure env (applyRoamingProfile prof innerPol) reqPkt
        case dec of
          DecisionRespond r -> do
            getAttrByName dict "Class" r @?= Right (Just (ValOctets "ok-class"))
            getAttrByName dict "Framed-Pool" r @?= Right Nothing
            -- CUI pseudonym must be generated on Access-Accept because CUI was requested!
            case getAttrByName dict "Chargeable-User-Identity" r of
              Right (Just (ValOctets cui)) -> assertBool "Generated CUI must not be NUL" (cui /= BS.singleton 0 && not (BS.null cui))
              other -> assertFailure ("Expected generated CUI on Access-Accept, got: " <> show other)
          other -> assertFailure ("Expected DecisionRespond, got: " <> show other)

        -- Non-anonymous outer identity must be rejected when rpRequireAnonymousOuter = True
        let personalReq =
              either (error . show) id $
                setAttrByName dict "User-Name" (ValText "alice@home.ac.uk")
                  (Packet AccessRequest 2 zeroAuthenticator [])
            (dec2, _) = runPolicyPure env (applyRoamingProfile prof innerPol) personalReq
        case dec2 of
          DecisionReject _ -> pure ()
          other -> assertFailure ("Expected DecisionReject for non-anonymous outer NAI, got: " <> show other)

    , testCase "openRoamingPolicy strips unsolicited CUI on Access-Accept and preserves RFC 5580 location attributes" $ do
        let prof =
              (defaultOpenRoamingProfile (Just "4wba-venue.example"))
                { rpRequestCui = False
                }
            reqPkt =
              either (error . show) id $
                setAttrByName dict "User-Name" (ValText "anonymous@idp.openroaming.org")
                  =<< setAttrByName dict "Location-Information" (ValOctets "loc-info-bytes")
                  (Packet AccessRequest 3 zeroAuthenticator [])
            innerPol :: Policy
            innerPol p =
              if getAttrByName dict "Operator-Name" p == Right (Just (ValText "4wba-venue.example"))
                && getAttrByName dict "Location-Information" p == Right (Just (ValOctets "loc-info-bytes"))
                then do
                  let resp =
                        either (error . show) id $
                          setAttrByName dict "Chargeable-User-Identity" (ValOctets "unsolicited-cui")
                            =<< setAttrByName dict "Session-Timeout" (ValWord32 3600)
                            (Packet AccessAccept 3 zeroAuthenticator [])
                  pure (DecisionRespond resp)
                else pure (DecisionDrop "missing Operator-Name or Location-Information")
            env = defaultPureEnv dict sampleContext sampleTime
            (dec, _) = runPolicyPure env (applyRoamingProfile prof innerPol) reqPkt
        case dec of
          DecisionRespond r -> do
            getAttrByName dict "Session-Timeout" r @?= Right (Just (ValWord32 3600))
            -- Unsolicited CUI must be stripped per RFC 4372!
            getAttrByName dict "Chargeable-User-Identity" r @?= Right Nothing
          other -> assertFailure ("Expected DecisionRespond, got: " <> show other)

    , testCase "Example eduroam-proxy.yaml and openroaming-proxy.yaml parse and pass validateConfig" $ do
        edRaw <- BS.readFile "../../examples/eduroam-proxy.yaml"
        edCfg <- either (assertFailure . T.unpack) pure (parseConfigYaml edRaw)
        either (assertFailure . T.unpack) pure (validateConfig edCfg)
        orRaw <- BS.readFile "../../examples/openroaming-proxy.yaml"
        orCfg <- either (assertFailure . T.unpack) pure (parseConfigYaml orRaw)
        either (assertFailure . T.unpack) pure (validateConfig orCfg)

    , testCase "Issue #181: Admin API GET /v1/acct-wal and POST /v1/acct-wal/flush inspect and replay spooled WAL records" $ do
        withSystemTempDirectory "airdash-wal-admin" $ \walDir -> do
          let cliSec = SharedSecret "wal-admin-cli-sec"
              upSec = SharedSecret "wal-admin-up-sec"
              admToken = "wal-admin-token"
          replayedVar <- newTVarIO (0 :: Int)
          -- Mock UDP accounting upstream that ACKs Accounting-Request
          bracket
            (do
              let hints = Sock.defaultHints {Sock.addrFlags = [Sock.AI_PASSIVE], Sock.addrSocketType = Sock.Datagram}
              ai : _ <- Sock.getAddrInfo (Just hints) (Just "127.0.0.1") (Just "0")
              sock <- Sock.openSocket ai
              Sock.bind sock (Sock.addrAddress ai)
              port <- (fromIntegral <$> Sock.socketPort sock) :: IO Int
              worker <- async $ forever $ do
                (raw, peer) <- SB.recvFrom sock 4096
                case decodePacket raw of
                  Right req | pktCode req == AccountingRequest -> do
                    atomically (modifyTVar' replayedVar (+ 1))
                    let resp = finaliseResponse dict upSec (pktAuthenticator req) False (Packet AccountingResponse (pktId req) (pktAuthenticator req) [])
                    SB.sendAllTo sock (encodePacket resp) peer
                  _ -> pure ()
              pure (port, sock, worker)
            )
            (\(_, sock, worker) -> cancel worker >> Sock.close sock)
            $ \(upPort, _, _) -> do
              let cfg =
                    AirdashConfig
                      { cfgDictionaries = []
                      , cfgListeners = [ListenerConfig "udp-acct" "127.0.0.1" 0 TransportUDP RoleAcct Nothing Nothing Nothing]
                      , cfgClients = [ClientDef (ClientId "nas-wal-181") "NAS WAL" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                      , cfgUpstreams =
                          [ UpstreamDef
                              { udId = TargetId "acct-up"
                              , udHost = "127.0.0.1"
                              , udPort = upPort
                              , udTransport = TransportUDP
                              , udSecret = Just upSec
                              , udTimeoutMs = 1500
                              , udRetries = 0
                              , udMinPoolSize = 1
                              , udMaxPoolSize = 2
                              , udTls = Nothing
                              , udStatusServerProbe = defaultHealthCheckConfig
                              , udRetransmit = Nothing
                              , udMaxPacketLength = Nothing
                              , udReverseCoa = False
                              , udAttrFilter = Nothing
                              }
                          ]
                      , cfgBackends = []
                      , cfgRoutes =
                          [ RouteConfig
                              "spool-acct"
                              (RouteMatchConfig (Just ["accounting-request"]) Nothing Nothing Nothing [] Map.empty)
                              []
                              (ActionAcctSpool (TargetId "acct-up") SpoolImmediate False)
                              Nothing
                          ]
                      , cfgDedup = defaultDedupConfig
                      , cfgStatePin = defaultStatePinConfig
                      , cfgSecurity = defaultSecurityConfig
                      , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                      , cfgAdmin = Just (defaultAdminConfig {acListen = "127.0.0.1:0", acBearerToken = Just admToken})
                      , cfgSessions = defaultSessionConfig
                      , cfgDetailWal = defaultDetailWalConfig {dwcEnabled = True, dwcDir = walDir, dwcReplayIntervalMs = 60000}
                      , cfgAttrFilters = Map.empty
                      , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                      }
              bracket (runServerFromConfig cfg >>= either (fail . T.unpack) pure) stopServer $ \srv -> do
                let acctPort = serverBoundPorts srv Map.! "udp-acct"
                admPort <- maybe (assertFailure "Expected admin port") pure (serverAdminPort srv)
                -- Send an Accounting-Request so it spools to WAL
                let target = ClientTarget "127.0.0.1" acctPort cliSec TransportUDP Nothing
                    pol = RetransmitPolicy 1500 1500 1 1500 1.0 0.0 False
                eRes <- sendClientRequest dict target pol (Just 7) False AccountingRequest [("Acct-Status-Type", "1"), ("Acct-Session-Id", "wal-181-sess")] (\_ _ -> pure ())
                res <- either (assertFailure . T.unpack) pure eRes
                pktCode (cerResponse res) @?= AccountingResponse
                -- Helper for authenticated Admin HTTP request
                let adminReq method path = do
                      let hints = Sock.defaultHints {addrSocketType = Stream}
                      ai <- resolveAddrOne hints "127.0.0.1" (show admPort)
                      bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                        Sock.connect sock (addrAddress ai)
                        SB.sendAll sock (method <> " " <> path <> " HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer " <> TE.encodeUtf8 admToken <> "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        let recvAll acc = do
                              chunk <- SB.recv sock 4096
                              if BS.null chunk then pure acc else recvAll (acc <> chunk)
                        TE.decodeUtf8 <$> recvAll BS.empty
                -- 1. GET /v1/acct-wal must show enabled=true and queue_depth >= 1
                stBody <- adminReq "GET" "/v1/acct-wal"
                assertBool ("GET /v1/acct-wal expected 200 OK:\n" <> T.unpack stBody) ("HTTP/1.1 200 OK" `T.isPrefixOf` stBody)
                assertBool ("GET /v1/acct-wal expected enabled:true:\n" <> T.unpack stBody) ("\"enabled\":true" `T.isInfixOf` stBody)
                -- 2. POST /v1/acct-wal/flush must flush queued record(s) and drain queue_depth to 0
                flBody <- adminReq "POST" "/v1/acct-wal/flush"
                assertBool ("POST /v1/acct-wal/flush expected 200 OK:\n" <> T.unpack flBody) ("HTTP/1.1 200 OK" `T.isPrefixOf` flBody)
                assertBool ("POST /v1/acct-wal/flush expected queue_depth:0:\n" <> T.unpack flBody) ("\"queue_depth\":0" `T.isInfixOf` flBody)
                replayed <- readTVarIO replayedVar
                assertBool ("Expected >= 1 replayed accounting packet, got " <> show replayed) (replayed >= 1)
          , testCase "Issue #168: ClientStore dynamic TTL/negative cache, dual-secret expiry, and redaction" $ do
              now <- getCurrentTime
              let past = addUTCTime (-60 :: NominalDiffTime) now
                  future = addUTCTime (300 :: NominalDiffTime) now
                  secPrimary = SharedSecret "primary-secret-168-very-strong"
                  secSecondary = SharedSecret "secondary-secret-168-very-strong"
                  cdef = ClientDef (ClientId "dyn-168") "Dynamic NAS" "10.99.0.1" secPrimary Nothing False Nothing Nothing Nothing
                  mc = ManagedClient cdef (Just (SecondarySecret secSecondary (Just future))) ClientRuntime
                  redactedJson = TE.decodeUtf8 (BL.toStrict (Aeson.encode (redactManagedClient mc)))
              assertBool "redactManagedClient must never leak primary secret" (not ("primary-secret-168" `T.isInfixOf` redactedJson))
              assertBool "redactManagedClient must never leak secondary secret" (not ("secondary-secret-168" `T.isInfixOf` redactedJson))
              assertBool "redactManagedClient must report has_secondary_secret:true" ("\"has_secondary_secret\":true" `T.isInfixOf` redactedJson)
              -- Dual-secret verification: unexpired secondary works, expired secondary rejected
              reqAuth <- generateRequestAuthenticator
              let pktOld = finaliseRequest dict secSecondary True (Packet AccessRequest 1 reqAuth [RawAvp 1 "alice@example.com"])
                  pktNew = finaliseRequest dict secPrimary True (Packet AccessRequest 2 reqAuth [RawAvp 1 "alice@example.com"])
              selectClientSecret dict defaultSecurityConfig now cdef (Just (SecondarySecret secSecondary (Just future))) pktNew @?= Just (secPrimary, False)
              selectClientSecret dict defaultSecurityConfig now cdef (Just (SecondarySecret secSecondary (Just future))) pktOld @?= Just (secSecondary, True)
              selectClientSecret dict defaultSecurityConfig now cdef (Just (SecondarySecret secSecondary (Just past))) pktOld @?= Nothing
              -- Negative-lookup cache bounds external resolver calls for unknown IPs
              callsVar <- newTVarIO (0 :: Int)
              let resolver peer = do
                    atomically (modifyTVar' callsVar (+ 1))
                    if paHost peer == "10.99.0.1"
                      then pure (Just (ManagedClient cdef Nothing ClientDynamic))
                      else pure Nothing
              store <- newDynamicClientStore [] (defaultDynamicClientCacheConfig {dccMaxEntries = 8}) resolver
              r1 <- csLookupClient store Nothing (PeerAddr "10.99.0.1" 1812) TransportUDP RoleAuth
              r2 <- csLookupClient store Nothing (PeerAddr "10.99.0.1" 1812) TransportUDP RoleAuth
              n1 <- csLookupClient store Nothing (PeerAddr "10.99.0.99" 1812) TransportUDP RoleAuth
              n2 <- csLookupClient store Nothing (PeerAddr "10.99.0.99" 1812) TransportUDP RoleAuth
              assertBool "Expected dynamic hit" (isJust r1 && isJust r2)
              assertBool "Expected dynamic miss" (not (isJust n1) && not (isJust n2))
              calls <- readTVarIO callsVar
              calls @?= 2
              met <- csGetMetrics store
              csmCacheHits met @?= 1
              csmNegativeHits met @?= 1
          , testCase "Issue #168: Admin API /v1/clients CRUD, opt-in 403 guard, and live dual-secret rotation" $ do
              let admToken = "test-admin-token-168"
                  secV1 = SharedSecret "client-secret-v1-168-strong"
                  secV2 = SharedSecret "client-secret-v2-168-strong"
                  mkCfg allowMut =
                    AirdashConfig
                      { cfgDictionaries = []
                      , cfgListeners = [ListenerConfig "udp-auth" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                      , cfgClients = []
                      , cfgUpstreams = []
                      , cfgBackends = []
                      , cfgRoutes =
                          [ RouteConfig
                              { rcName = "accept-all"
                              , rcMatch = RouteMatchConfig (Just ["access-request"]) Nothing Nothing Nothing [] Map.empty
                              , rcTransforms = []
                              , rcAction = ActionAccept []
                              , rcAttrFilter = Nothing
                              }
                          ]
                      , cfgDedup = defaultDedupConfig
                      , cfgStatePin = defaultStatePinConfig
                      , cfgSecurity = defaultSecurityConfig
                      , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                      , cfgAdmin = Just (defaultAdminConfig {acListen = "127.0.0.1:0", acBearerToken = Just admToken, acAllowClientMutations = allowMut})
                      , cfgSessions = defaultSessionConfig
                      , cfgDetailWal = defaultDetailWalConfig
                      , cfgAttrFilters = Map.empty
                      , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = defaultClusterConfig
                      }
                  adminReqWithBody admPort method path bodyBs = do
                    let hints = Sock.defaultHints {addrSocketType = Stream}
                    ai <- resolveAddrOne hints "127.0.0.1" (show admPort)
                    bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                      Sock.connect sock (addrAddress ai)
                      SB.sendAll
                        sock
                        ( method
                            <> " "
                            <> path
                            <> " HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer "
                            <> TE.encodeUtf8 admToken
                            <> "\r\nContent-Type: application/json\r\nContent-Length: "
                            <> BS8.pack (show (BS.length bodyBs))
                            <> "\r\nConnection: close\r\n\r\n"
                            <> bodyBs
                        )
                      let recvAll acc = do
                            chunk <- SB.recv sock 4096
                            if BS.null chunk then pure acc else recvAll (acc <> chunk)
                      TE.decodeUtf8 <$> recvAll BS.empty
              -- 1. Opt-in guard: mutations return 403 when allow_client_mutations = False
              bracket (runServerFromConfig (mkCfg False) >>= either (fail . T.unpack) pure) stopServer $ \srv -> do
                admPort <- maybe (assertFailure "Expected admin port") pure (serverAdminPort srv)
                resp403 <- adminReqWithBody admPort "PUT" "/v1/clients/dyn-nas" "{\"address\":\"127.0.0.1\",\"secret\":\"client-secret-v1-168-strong\"}"
                assertBool ("Expected 403 Forbidden when mutations disabled:\n" <> T.unpack resp403) ("HTTP/1.1 403" `T.isPrefixOf` resp403)
              -- 2. Full runtime CRUD + live dual-secret rotation overlap
              bracket (runServerFromConfig (mkCfg True) >>= either (fail . T.unpack) pure) stopServer $ \srv -> do
                let authPort = serverBoundPorts srv Map.! "udp-auth"
                admPort <- maybe (assertFailure "Expected admin port") pure (serverAdminPort srv)
                -- Create client at runtime
                resp201 <- adminReqWithBody admPort "PUT" "/v1/clients/dyn-nas" "{\"name\":\"Dynamic NAS\",\"address\":\"127.0.0.1\",\"secret\":\"client-secret-v1-168-strong\"}"
                assertBool ("Expected 201 Created:\n" <> T.unpack resp201) ("HTTP/1.1 201" `T.isPrefixOf` resp201)
                assertBool "PUT response must redact secret" (not ("client-secret-v1-168-strong" `T.isInfixOf` resp201))
                -- Authenticate live over UDP with secret v1
                let pol = RetransmitPolicy 1000 1000 0 1000 1.0 0.0 False
                    tV1 = ClientTarget "127.0.0.1" authPort secV1 TransportUDP Nothing
                    tV2 = ClientTarget "127.0.0.1" authPort secV2 TransportUDP Nothing
                e1 <- sendClientRequest dict tV1 pol (Just 10) True AccessRequest [("User-Name", "alice@example.com")] (\_ _ -> pure ())
                res1 <- either (assertFailure . T.unpack) pure e1
                pktCode (cerResponse res1) @?= AccessAccept
                -- Rotate secret to v2 with 300s grace window
                respRot <- adminReqWithBody admPort "POST" "/v1/clients/dyn-nas/rotate-secret" "{\"secret\":\"client-secret-v2-168-strong\",\"grace_seconds\":300}"
                assertBool ("Expected 200 OK on rotate:\n" <> T.unpack respRot) ("HTTP/1.1 200" `T.isPrefixOf` respRot)
                assertBool "Rotate response must show has_secondary_secret:true" ("\"has_secondary_secret\":true" `T.isInfixOf` respRot)
                assertBool "Rotate response must redact new secret" (not ("client-secret-v2-168-strong" `T.isInfixOf` respRot))
                -- Both v1 (secondary) and v2 (primary) must succeed live!
                e1b <- sendClientRequest dict tV1 pol (Just 11) True AccessRequest [("User-Name", "alice@example.com")] (\_ _ -> pure ())
                res1b <- either (assertFailure . T.unpack) pure e1b
                pktCode (cerResponse res1b) @?= AccessAccept
                e2 <- sendClientRequest dict tV2 pol (Just 12) True AccessRequest [("User-Name", "alice@example.com")] (\_ _ -> pure ())
                res2 <- either (assertFailure . T.unpack) pure e2
                pktCode (cerResponse res2) @?= AccessAccept
                -- Delete client at runtime and confirm UDP request is now rejected/dropped
                respDel <- adminReqWithBody admPort "DELETE" "/v1/clients/dyn-nas" ""
                assertBool ("Expected 200 OK on delete:\n" <> T.unpack respDel) ("HTTP/1.1 200" `T.isPrefixOf` respDel)
                let fastPol = RetransmitPolicy 300 300 0 300 1.0 0.0 False
                eAfterDel <- sendClientRequest dict tV2 fastPol (Just 13) True AccessRequest [("User-Name", "alice@example.com")] (\_ _ -> pure ())
                case eAfterDel of
                  Left _ -> pure ()
                  Right r -> assertFailure ("Expected timeout/drop after DELETE, got: " <> show (pktCode (cerResponse r)))
          , testCase "Issue #169: Pure RESP2 codec round-trip and partial-frame handling" $ do
              let cmd = encodeRespCommand ["SET", "airdash:pin:c1:deadbeef", "idp-1", "EX", "60"]
              decodeRespValue cmd
                @?= Right
                  ( Just
                      ( RespArray (Just [RespBulk (Just "SET"), RespBulk (Just "airdash:pin:c1:deadbeef"), RespBulk (Just "idp-1"), RespBulk (Just "EX"), RespBulk (Just "60")])
                      , BS.empty
                      )
                  )
              decodeRespValue "+OK\r\n" @?= Right (Just (RespSimple "OK", BS.empty))
              decodeRespValue "-ERR boom\r\n" @?= Right (Just (RespError "ERR boom", BS.empty))
              decodeRespValue ":42\r\n" @?= Right (Just (RespInt 42, BS.empty))
              decodeRespValue "$-1\r\n" @?= Right (Just (RespBulk Nothing, BS.empty))
              decodeRespValue "$5\r\nhel" @?= Right Nothing
          , testCase "Issue #169: Multi-node shared ChallengePin & SessionTable via Redis/Valkey + fail-open fallback" $ do
              -- Spin up an in-process pure-Haskell RESP2 mock Redis/Valkey server
              kvVar <- newTVarIO (Map.empty :: Map.Map ByteString ByteString)
              connsVar <- newTVarIO ([] :: [Socket])
              let hints = Sock.defaultHints {addrSocketType = Stream, addrFlags = [Sock.AI_PASSIVE]}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              listenSock <- Sock.openSocket ai
              Sock.setSocketOption listenSock Sock.ReuseAddr 1
              Sock.bind listenSock (addrAddress ai)
              Sock.listen listenSock 16
              redisPort <- fromIntegral <$> Sock.socketPort listenSock
              let serveConn connSock =
                    let loop buf = do
                          case decodeRespValue buf of
                            Right (Just (RespArray (Just elems), rest)) -> do
                              let args = [b | RespBulk (Just b) <- elems]
                              reply <-
                                case args of
                                  ["PING"] -> pure "+PONG\r\n"
                                  ("SET" : k : v : _) -> do
                                    atomically (modifyTVar' kvVar (Map.insert k v))
                                    pure "+OK\r\n"
                                  ["GET", k] -> do
                                    m <- readTVarIO kvVar
                                    pure $ case Map.lookup k m of
                                      Nothing -> "$-1\r\n"
                                      Just v -> "$" <> BS8.pack (show (BS.length v)) <> "\r\n" <> v <> "\r\n"
                                  ["DEL", k] -> do
                                    existed <- atomically $ do
                                      m <- readTVar kvVar
                                      writeTVar kvVar (Map.delete k m)
                                      pure (Map.member k m)
                                    pure (if existed then ":1\r\n" else ":0\r\n")
                                  ["INCR", k] -> do
                                    n <- atomically $ do
                                      m <- readTVar kvVar
                                      let cur = maybe 0 (either (const 0) id . readIntBs) (Map.lookup k m)
                                          nxt = cur + 1
                                      writeTVar kvVar (Map.insert k (BS8.pack (show nxt)) m)
                                      pure nxt
                                    pure (":" <> BS8.pack (show n) <> "\r\n")
                                  ("EXPIRE" : _) -> pure ":1\r\n"
                                  _ -> pure "-ERR unsupported\r\n"
                              SB.sendAll connSock reply
                              loop rest
                            _ -> do
                              chunk <- SB.recv connSock 4096
                              unless (BS.null chunk) (loop (buf <> chunk))
                     in (loop BS.empty `catch` (\(_ :: SomeException) -> pure ())) `finally` Sock.close connSock
                  readIntBs :: ByteString -> Either () Int
                  readIntBs bs =
                    case reads (BS8.unpack bs) of
                      [(n, "")] -> Right n
                      _ -> Left ()
                  acceptLoop = forever $ do
                    (cSock, _) <- Sock.accept listenSock
                    atomically (modifyTVar' connsVar (cSock :))
                    void (async (serveConn cSock))
                  killMockRedis = do
                    Sock.close listenSock `catch` (\(_ :: SomeException) -> pure ())
                    cs <- readTVarIO connsVar
                    mapM_ (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) cs
              redisWorker <- async (acceptLoop `catch` (\(_ :: SomeException) -> pure ()))
              let clusterCfg =
                    defaultClusterConfig
                      { ccEnabled = True
                      , ccHost = "127.0.0.1"
                      , ccPort = redisPort
                      , ccTimeoutMs = 150
                      , ccCircuitCooldownMs = 5000
                      }
                  mkNodeCfg =
                    AirdashConfig
                      { cfgDictionaries = []
                      , cfgListeners = [ListenerConfig "udp-auth" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                      , cfgClients = []
                      , cfgUpstreams = []
                      , cfgBackends = []
                      , cfgRoutes = []
                      , cfgDedup = defaultDedupConfig
                      , cfgStatePin = defaultStatePinConfig
                      , cfgSecurity = defaultSecurityConfig
                      , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                      , cfgAdmin = Nothing
                      , cfgSessions = defaultSessionConfig {scEnabled = True}
                      , cfgDetailWal = defaultDetailWalConfig
                      , cfgAttrFilters = Map.empty
                      , cfgDynamicDiscovery = defaultDiscoveryConfig
                      , cfgCluster = clusterCfg
                      }
              ( do
                  bracket (runServerFromConfig mkNodeCfg >>= either (fail . T.unpack) pure) stopServer $ \nodeA ->
                    bracket (runServerFromConfig mkNodeCfg >>= either (fail . T.unpack) pure) stopServer $ \nodeB -> do
                      -- 1. Cross-node Access-Challenge State pinning
                      insertChallengePinForClient (serverChallengePinCache nodeA) (ClientId "nas-1") "state-token-169" (TargetId "idp-east")
                      mPinB <- lookupChallengePinForClient (serverChallengePinCache nodeB) (ClientId "nas-1") "state-token-169"
                      mPinB @?= Just (TargetId "idp-east")
                      -- 2. Cross-node SessionTable replication & deletion
                      now <- getCurrentTime
                      let rec =
                            SessionRecord
                              { srAcctSessionId = "sess-cluster-169"
                              , srAcctMultiSessionId = Nothing
                              , srClientId = ClientId "nas-1"
                              , srPeer = PeerAddr "10.0.0.5" 1813
                              , srUserName = Just "alice@example.com"
                              , srNasIdentifier = Just "ap-1"
                              , srNasIpAddress = Just "10.0.0.5"
                              , srNasIpv6Address = Nothing
                              , srFramedIpAddress = Just "192.0.2.10"
                              , srFramedIpv6Prefix = Nothing
                              , srStartedAt = now
                              , srLastSeenAt = now
                              }
                      upsertSession (serverSessionTable nodeA) rec
                      mSessB <- lookupSession (serverSessionTable nodeB) "sess-cluster-169"
                      fmap srUserName mSessB @?= Just (Just "alice@example.com")
                      _ <- deleteSession (serverSessionTable nodeB) "sess-cluster-169"
                      -- 3. Fault-injection: kill mock Redis and verify bounded-latency fail-open to local STM
                      cancel redisWorker
                      killMockRedis
                      t0 <- getMonotonicTimeNSec
                      insertChallengePinForClient (serverChallengePinCache nodeA) (ClientId "nas-1") "state-after-outage" (TargetId "idp-local")
                      mLocalPin <- lookupChallengePinForClient (serverChallengePinCache nodeA) (ClientId "nas-1") "state-after-outage"
                      t1 <- getMonotonicTimeNSec
                      mLocalPin @?= Just (TargetId "idp-local")
                      let elapsedMs = fromIntegral (t1 - t0) / (1_000_000.0 :: Double)
                      assertBool ("Expected bounded fail-open latency < 500ms, got " <> show elapsedMs <> "ms") (elapsedMs < 500.0)
                      healthyAfterOutage <- cssIsHealthy (serverClusterStore nodeA)
                      assertBool "Circuit breaker should be open after Redis outage" (not healthyAfterOutage)
                )
                `finally` (cancel redisWorker >> killMockRedis)
          , testCase "Issue #140: Pure LDAP RFC 4514/4515 escaping, BER codec, and Postgres v3 codec + secret redaction" $ do
              -- RFC 4515 filter escaping prevents injection
              escapeLdapFilter "admin)(|(uid=*)" @?= "admin\\29\\28|\\28uid=\\2a\\29"
              escapeLdapFilter "a\\b\NULc" @?= "a\\5cb\\00c"
              -- RFC 4514 DN value escaping
              escapeLdapDnValue " alice,cn=admin " @?= "\\ alice\\,cn\\=admin\\ "
              escapeLdapDnValue "#lead+semi;quote\"" @?= "\\#lead\\+semi\\;quote\\\""
              -- BER TLV round-trip
              let tlv = encodeBerTlv 0x04 "hello-ldap"
              decodeBerTlv tlv @?= Right (Just (0x04, "hello-ldap", BS.empty))
              decodeBerTlv (BS.take 3 tlv) @?= Right Nothing
              -- Secret redaction in Show
              let lcfg = defaultLdapBackendConfig {lbcBindPassword = Just "SUPER_LDAP_PW_140"}
                  pcfg = defaultPostgresBackendConfig {pbcPassword = Just "SUPER_PG_PW_140"}
              assertBool "LdapBackendConfig Show must redact bind_password" (not ("SUPER_LDAP_PW_140" `T.isInfixOf` T.pack (show lcfg)))
              assertBool "PostgresBackendConfig Show must redact password" (not ("SUPER_PG_PW_140" `T.isInfixOf` T.pack (show pcfg)))
              -- PostgreSQL v3 wire codec round-trip
              let pgAuthOk = BS.pack [82, 0, 0, 0, 8, 0, 0, 0, 0]
                  pgReady = BS.pack [90, 0, 0, 0, 5, 73]
              decodePgMessage pgAuthOk @?= Right (Just (PgAuthOk, BS.empty))
              decodePgMessage pgReady @?= Right (Just (PgReadyForQuery 73, BS.empty))
          , testCase "Issue #140: Live pure-Haskell LDAPv3 driver (LookupUser, VerifyExternal simple bind, QueryAttrs)" $ do
              -- Minimal in-process mock LDAPv3 server
              let hints = Sock.defaultHints {addrSocketType = Stream, addrFlags = [Sock.AI_PASSIVE]}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              listenSock <- Sock.openSocket ai
              Sock.setSocketOption listenSock Sock.ReuseAddr 1
              Sock.bind listenSock (addrAddress ai)
              Sock.listen listenSock 16
              ldapPort <- fromIntegral <$> Sock.socketPort listenSock
              let mkBerInt :: Int -> ByteString
                  mkBerInt n = encodeBerTlv 0x02 (BS.singleton (fromIntegral n))
                  mkBerEnum :: Int -> ByteString
                  mkBerEnum n = encodeBerTlv 0x0A (BS.singleton (fromIntegral n))
                  mkLdapMsg mid op = encodeBerTlv 0x30 (mkBerInt mid <> op)
                  mkBindResp mid rc =
                    mkLdapMsg mid (encodeBerTlv 0x61 (mkBerEnum rc <> encodeBerTlv 0x04 "" <> encodeBerTlv 0x04 ""))
                  mkSearchEntry mid dn attrs =
                    let encAttr (k, vs) =
                          encodeBerTlv 0x30 (encodeBerTlv 0x04 k <> encodeBerTlv 0x31 (BS.concat (map (encodeBerTlv 0x04) vs)))
                     in mkLdapMsg mid (encodeBerTlv 0x64 (encodeBerTlv 0x04 dn <> encodeBerTlv 0x30 (BS.concat (map encAttr attrs))))
                  mkSearchDone mid rc =
                    mkLdapMsg mid (encodeBerTlv 0x65 (mkBerEnum rc <> encodeBerTlv 0x04 "" <> encodeBerTlv 0x04 ""))
                  serveLdap cSock =
                    let loop buf =
                          case decodeBerTlv buf of
                            Right (Just (0x30, body, rest)) ->
                              case decodeBerTlv body of
                                Right (Just (0x02, idBs, afterId)) ->
                                  let mid = if BS.null idBs then 1 else fromIntegral (BS.index idBs 0)
                                   in case decodeBerTlv afterId of
                                        Right (Just (0x60, bindBody, _)) -> do
                                          -- Accept service bind or alice's correct password
                                          let ok = "svc-secret" `BS.isInfixOf` bindBody || "alice-ldap-pw" `BS.isInfixOf` bindBody
                                          SB.sendAll cSock (mkBindResp mid (if ok then 0 else 49))
                                          loop rest
                                        Right (Just (0x63, searchBody, _)) -> do
                                          when ("alice" `BS.isInfixOf` searchBody) $
                                            SB.sendAll
                                              cSock
                                              ( mkSearchEntry
                                                  mid
                                                  "uid=alice,ou=users,dc=example,dc=com"
                                                  [ ("userPassword", ["$argon2id$mockhash"])
                                                  , ("radiusFilterId", ["ldap-vlan-200"])
                                                  ]
                                              )
                                          SB.sendAll cSock (mkSearchDone mid 0)
                                          loop rest
                                        _ -> pure ()
                                _ -> pure ()
                            _ -> do
                              chunk <- SB.recv cSock 4096
                              unless (BS.null chunk) (loop (buf <> chunk))
                     in (loop BS.empty `catch` (\(_ :: SomeException) -> pure ())) `finally` Sock.close cSock
                  acceptLoop = forever $ do
                    (cSock, _) <- Sock.accept listenSock
                    void (async (serveLdap cSock))
              ldapWorker <- async (acceptLoop `catch` (\(_ :: SomeException) -> pure ()))
              ( do
                  let lcfg =
                        defaultLdapBackendConfig
                          { lbcHost = "127.0.0.1"
                          , lbcPort = ldapPort
                          , lbcUseTls = False
                          , lbcBindDn = Just "cn=svc,dc=example,dc=com"
                          , lbcBindPassword = Just "svc-secret"
                          , lbcBaseDn = "ou=users,dc=example,dc=com"
                          , lbcAttrMap = Map.fromList [("radiusFilterId", "Filter-Id")]
                          }
                  drv <- newLdapAuthBackend lcfg
                  -- 1. LookupUser
                  eRec <- abdLookupUser drv "alice"
                  case eRec of
                    Right (Just ur) -> do
                      urPasswordHash ur @?= Just "$argon2id$mockhash"
                      Map.lookup "Filter-Id" (urReplyAttrs ur) @?= Just "ldap-vlan-200"
                    other -> assertFailure ("Expected Just UserRecord from LDAP, got: " <> show other)
                  -- 2. VerifyExternal (valid + invalid password)
                  eOk <- abdVerifyExternal drv (CheckPapPassword "alice" "alice-ldap-pw")
                  eOk @?= Right (AuthAccepted (Map.fromList [("Filter-Id", "ldap-vlan-200")]))
                  eBad <- abdVerifyExternal drv (CheckPapPassword "alice" "wrong-pw")
                  case eBad of
                    Right (AuthRejected _) -> pure ()
                    other -> assertFailure ("Expected AuthRejected on bad LDAP password, got: " <> show other)
                  -- 3. QueryAttrs
                  eAttrs <- abdQueryAttrs drv "alice" []
                  eAttrs @?= Right (Map.fromList [("Filter-Id", "ldap-vlan-200")])
                )
                `finally` (cancel ldapWorker >> (Sock.close listenSock `catch` (\(_ :: SomeException) -> pure ())))
          , testCase "Issue #140: Live pure-Haskell PostgreSQL v3 driver (LookupUser & QueryAttrs parameterized queries)" $ do
              -- Minimal in-process mock PostgreSQL v3 server
              let hints = Sock.defaultHints {addrSocketType = Stream, addrFlags = [Sock.AI_PASSIVE]}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              listenSock <- Sock.openSocket ai
              Sock.setSocketOption listenSock Sock.ReuseAddr 1
              Sock.bind listenSock (addrAddress ai)
              Sock.listen listenSock 16
              pgPort <- fromIntegral <$> Sock.socketPort listenSock
              let mkBe32 :: Int -> ByteString
                  mkBe32 n = BS.pack [fromIntegral ((n `div` 16777216) `mod` 256), fromIntegral ((n `div` 65536) `mod` 256), fromIntegral ((n `div` 256) `mod` 256), fromIntegral (n `mod` 256)]
                  mkBe16 :: Int -> ByteString
                  mkBe16 n = BS.pack [fromIntegral ((n `div` 256) `mod` 256), fromIntegral (n `mod` 256)]
                  mkDataRow cols =
                    let encCol c = mkBe32 (BS.length c) <> c
                        body = mkBe16 (length cols) <> BS.concat (map encCol cols)
                     in BS.cons 68 (mkBe32 (BS.length body + 4)) <> body
                  pgAuthClear = BS.pack [82, 0, 0, 0, 8, 0, 0, 0, 3]
                  pgAuthOk = BS.pack [82, 0, 0, 0, 8, 0, 0, 0, 0]
                  pgReady = BS.pack [90, 0, 0, 0, 5, 73]
                  servePg cSock =
                    ( do
                        -- Read StartupMessage
                        _ <- SB.recv cSock 4096
                        SB.sendAll cSock pgAuthClear
                        -- Read PasswordMessage
                        pwMsg <- SB.recv cSock 4096
                        when ("pg-secret-140" `BS.isInfixOf` pwMsg) $ do
                          SB.sendAll cSock (pgAuthOk <> pgReady)
                          let qLoop = do
                                qMsg <- SB.recv cSock 4096
                                unless (BS.null qMsg || BS.index qMsg 0 == 88) $ do
                                  if "radius_users" `BS.isInfixOf` qMsg && "bob" `BS.isInfixOf` qMsg
                                    then SB.sendAll cSock (mkDataRow ["$scrypt$mockhash"] <> pgReady)
                                    else
                                      if "radius_reply_attrs" `BS.isInfixOf` qMsg && "bob" `BS.isInfixOf` qMsg
                                        then SB.sendAll cSock (mkDataRow ["Session-Timeout", "7200"] <> pgReady)
                                        else SB.sendAll cSock pgReady
                                  qLoop
                          qLoop
                    )
                      `catch` (\(_ :: SomeException) -> pure ())
                      `finally` Sock.close cSock
                  acceptLoop = forever $ do
                    (cSock, _) <- Sock.accept listenSock
                    void (async (servePg cSock))
              pgWorker <- async (acceptLoop `catch` (\(_ :: SomeException) -> pure ()))
              ( do
                  let pcfg =
                        defaultPostgresBackendConfig
                          { pbcHost = "127.0.0.1"
                          , pbcPort = pgPort
                          , pbcPassword = Just "pg-secret-140"
                          }
                  drv <- newPostgresAuthBackend pcfg
                  eRec <- abdLookupUser drv "bob"
                  case eRec of
                    Right (Just ur) -> do
                      urPasswordHash ur @?= Just "$scrypt$mockhash"
                      Map.lookup "Session-Timeout" (urReplyAttrs ur) @?= Just "7200"
                    other -> assertFailure ("Expected Just UserRecord from Postgres, got: " <> show other)
                  eAttrs <- abdQueryAttrs drv "bob" []
                  eAttrs @?= Right (Map.fromList [("Session-Timeout", "7200")])
                )
                `finally` (cancel pgWorker >> (Sock.close listenSock `catch` (\(_ :: SomeException) -> pure ())))
          , testCase "PostgreSQL SCRAM-SHA-256: RFC 7677 vector, wire codec, and live mock server handshake" $ do
              -- 1. RFC 7677 §3 official SCRAM-SHA-256 test vector
              let cFirstBare = "n=user,r=rOprNGfwEbeRWgbNEkqO"
                  sFirst = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
                  expectedCFinal =
                    "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
                  expectedServerSig = "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
              scramSha256ClientFinal "pencil" cFirstBare sFirst @?= Right (expectedCFinal, expectedServerSig)
              -- Rejects server nonce that does not extend client nonce
              case scramSha256ClientFinal "pencil" cFirstBare "r=wrongprefix,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096" of
                Left _ -> pure ()
                Right _ -> assertFailure "Expected nonce prefix mismatch rejection"
              -- 2. Wire decoder coverage for AuthenticationSASL (10), SASLContinue (11), SASLFinal (12)
              let mkBe32 :: Int -> ByteString
                  mkBe32 n =
                    BS.pack
                      [ fromIntegral ((n `div` 16777216) `mod` 256)
                      , fromIntegral ((n `div` 65536) `mod` 256)
                      , fromIntegral ((n `div` 256) `mod` 256)
                      , fromIntegral (n `mod` 256)
                      ]
                  mkBe16 :: Int -> ByteString
                  mkBe16 n = BS.pack [fromIntegral ((n `div` 256) `mod` 256), fromIntegral (n `mod` 256)]
                  mkAuthMsg code payload =
                    let body = mkBe32 code <> payload
                     in BS.cons 82 (mkBe32 (BS.length body + 4)) <> body
                  mkErrMsg msg =
                    let body = "SERROR\0M" <> msg <> "\0\0"
                     in BS.cons 69 (mkBe32 (BS.length body + 4)) <> body
                  mkDataRow cols =
                    let encCol c = mkBe32 (BS.length c) <> c
                        body = mkBe16 (length cols) <> BS.concat (map encCol cols)
                     in BS.cons 68 (mkBe32 (BS.length body + 4)) <> body
                  pgAuthSaslMsg = mkAuthMsg 10 "SCRAM-SHA-256\0SCRAM-SHA-256-PLUS\0\0"
                  pgAuthOk = mkAuthMsg 0 BS.empty
                  pgReady = BS.pack [90, 0, 0, 0, 5, 73]
              decodePgMessage pgAuthSaslMsg @?= Right (Just (PgAuthSasl ["SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"], BS.empty))
              decodePgMessage (mkAuthMsg 11 sFirst) @?= Right (Just (PgAuthSaslContinue sFirst, BS.empty))
              decodePgMessage (mkAuthMsg 12 ("v=" <> expectedServerSig)) @?= Right (Just (PgAuthSaslFinal ("v=" <> expectedServerSig), BS.empty))
              -- 3. Live mock PostgreSQL v3 server requiring SCRAM-SHA-256
              let hints = Sock.defaultHints {addrSocketType = Stream, addrFlags = [Sock.AI_PASSIVE]}
              ai <- resolveAddrOne hints "127.0.0.1" "0"
              listenSock <- Sock.openSocket ai
              Sock.setSocketOption listenSock Sock.ReuseAddr 1
              Sock.bind listenSock (addrAddress ai)
              Sock.listen listenSock 16
              pgPort <- fromIntegral <$> Sock.socketPort listenSock
              let serveScramPg cSock =
                    ( do
                        -- Read StartupMessage
                        startup <- SB.recv cSock 4096
                        let tamperSig = "tamper_db" `BS.isInfixOf` startup
                        SB.sendAll cSock pgAuthSaslMsg
                        -- Read SASLInitialResponse ('p' + len + "SCRAM-SHA-256\0" + int32 len + "n,,n=,r=<nonce>")
                        initMsg <- SB.recv cSock 4096
                        let body = BS.drop 5 initMsg
                            (mech, afterMech) = BS.break (== 0) body
                            clientFirst = BS.drop 5 afterMech -- skip '\0' + 4-byte length
                        when (mech == "SCRAM-SHA-256" && "n,," `BS.isPrefixOf` clientFirst) $ do
                          let clientFirstBare = BS.drop 3 clientFirst
                              cNonce = BS.drop 5 clientFirstBare -- drop "n=,r="
                              serverFirst = "r=" <> cNonce <> "srvNonce42,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
                          SB.sendAll cSock (mkAuthMsg 11 serverFirst)
                          -- Read SASLResponse ('p' + len + clientFinal)
                          respMsg <- SB.recv cSock 4096
                          let clientFinal = BS.drop 5 respMsg
                          case scramSha256ClientFinal "pg-scram-secret" clientFirstBare serverFirst of
                            Right (expectedFinal, expectedSrvSig)
                              | clientFinal == expectedFinal -> do
                                  let srvSig = if tamperSig then "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" else expectedSrvSig
                                  SB.sendAll cSock (mkAuthMsg 12 ("v=" <> srvSig) <> pgAuthOk <> pgReady)
                                  let qLoop = do
                                        qMsg <- SB.recv cSock 4096
                                        unless (BS.null qMsg || BS.index qMsg 0 == 88) $ do
                                          if "radius_users" `BS.isInfixOf` qMsg && "carol" `BS.isInfixOf` qMsg
                                            then SB.sendAll cSock (mkDataRow ["$argon2id$scramhash"] <> pgReady)
                                            else
                                              if "radius_reply_attrs" `BS.isInfixOf` qMsg && "carol" `BS.isInfixOf` qMsg
                                                then SB.sendAll cSock (mkDataRow ["Filter-Id", "scram-vlan-300"] <> pgReady)
                                                else SB.sendAll cSock pgReady
                                          qLoop
                                  qLoop
                            _ ->
                              SB.sendAll cSock (mkErrMsg "password authentication failed for user \"airdash\"")
                    )
                      `catch` (\(_ :: SomeException) -> pure ())
                      `finally` Sock.close cSock
                  acceptLoop = forever $ do
                    (cSock, _) <- Sock.accept listenSock
                    void (async (serveScramPg cSock))
              pgWorker <- async (acceptLoop `catch` (\(_ :: SomeException) -> pure ()))
              ( do
                  -- 3a. Valid SCRAM-SHA-256 password succeeds
                  let pcfg =
                        defaultPostgresBackendConfig
                          { pbcHost = "127.0.0.1"
                          , pbcPort = pgPort
                          , pbcPassword = Just "pg-scram-secret"
                          }
                  drv <- newPostgresAuthBackend pcfg
                  eRec <- abdLookupUser drv "carol"
                  case eRec of
                    Right (Just ur) -> do
                      urPasswordHash ur @?= Just "$argon2id$scramhash"
                      Map.lookup "Filter-Id" (urReplyAttrs ur) @?= Just "scram-vlan-300"
                    other -> assertFailure ("Expected Just UserRecord over SCRAM-SHA-256, got: " <> show other)
                  -- 3b. Wrong password fails cleanly
                  drvBad <- newPostgresAuthBackend pcfg {pbcPassword = Just "wrong-secret"}
                  eBad <- abdLookupUser drvBad "carol"
                  case eBad of
                    Left err -> assertBool ("Expected auth failure message, got: " <> T.unpack err) ("authentication failed" `T.isInfixOf` err)
                    Right ok -> assertFailure ("Expected Left on wrong SCRAM password, got: " <> show ok)
                  -- 3c. Tampered ServerSignature (v=) is rejected by client
                  drvTamper <- newPostgresAuthBackend pcfg {pbcDatabase = "tamper_db"}
                  eTamper <- abdLookupUser drvTamper "carol"
                  case eTamper of
                    Left err -> assertBool ("Expected signature failure, got: " <> T.unpack err) ("server signature" `T.isInfixOf` err)
                    Right ok -> assertFailure ("Expected Left on tampered SCRAM ServerSignature, got: " <> show ok)
                )
                `finally` (cancel pgWorker >> (Sock.close listenSock `catch` (\(_ :: SomeException) -> pure ())))
    , testCase "Issue #170: SO_REUSEPORT multi-worker UDP listener scales across sockets and drains cleanly" $ do
        -- 1. Direct SO_REUSEPORT socket fan-out test
        inFlight <- newTVarIO (0 :: Int)
        (rawPort, socks, workers) <-
          startUdpListenerReusePort Nothing 4 (\_ -> pure True) inFlight "127.0.0.1" 0 (\_ bs -> pure (Just ("echo:" <> bs)))
        ( do
            let expectedSockets = if Sock.isSupportedSocketOption Sock.ReusePort then 4 else 1
            length socks @?= expectedSockets
            length workers @?= expectedSockets
            replies <-
              mapConcurrently
                ( \i -> do
                    let hints = Sock.defaultHints {addrSocketType = Datagram}
                    addrs <- Sock.getAddrInfo (Just hints) (Just "127.0.0.1") (Just (show rawPort))
                    case addrs of
                      [] -> assertFailure "Failed to resolve 127.0.0.1"
                      (ai : _) ->
                        bracket (Sock.openSocket ai) Sock.close $ \cSock -> do
                          Sock.connect cSock (addrAddress ai)
                          let msg = BS8.pack ("ping-" <> show (i :: Int))
                          SB.sendAll cSock msg
                          SB.recv cSock 256
                )
                [1 .. 16 :: Int]
            replies @?= [BS8.pack ("echo:ping-" <> show i) | i <- [1 .. 16 :: Int]]
          )
          `finally` do
            mapM_ (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) socks
            mapM_ cancel workers

        -- 2. Live AirdashServer with secUdpListenerWorkers = 4
        let cliSec = SharedSecret "reuseport-secret-170"
            cfg =
              AirdashConfig
                { cfgDictionaries = []
                , cfgListeners = [ListenerConfig "udp-rp" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                , cfgClients = [ClientDef (ClientId "rp-nas") "RP NAS" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                , cfgUpstreams = []
                , cfgBackends = []
                , cfgRoutes =
                    [ RouteConfig
                        "rp-accept"
                        (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                        []
                        (ActionAccept [])
                        Nothing
                    ]
                , cfgDedup = defaultDedupConfig
                , cfgStatePin = defaultStatePinConfig
                , cfgSecurity = defaultSecurityConfig {secUdpListenerWorkers = 4}
                , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                , cfgAdmin = Nothing
                , cfgSessions = defaultSessionConfig
                , cfgDetailWal = defaultDetailWalConfig
                , cfgAttrFilters = Map.empty
                , cfgDynamicDiscovery = defaultDiscoveryConfig
                , cfgCluster = defaultClusterConfig
                }
        eSrv <- runServerFromConfig cfg
        srv <- either (\e -> assertFailure ("Server start failed: " <> T.unpack e)) pure eSrv
        ( do
            let srvPort = serverBoundPorts srv Map.! "udp-rp"
            results <-
              mapConcurrently
                ( \i -> do
                    let hints = Sock.defaultHints {addrSocketType = Datagram}
                    addrs <- Sock.getAddrInfo (Just hints) (Just "127.0.0.1") (Just (show srvPort))
                    case addrs of
                      [] -> assertFailure "Failed to resolve 127.0.0.1"
                      (ai : _) ->
                        bracket (Sock.openSocket ai) Sock.close $ \cSock -> do
                          Sock.connect cSock (addrAddress ai)
                          let auth = Authenticator (putWord32BE (fromIntegral (i :: Int)) <> BS.replicate 12 0x70)
                              pkt = finaliseRequest dict cliSec True (Packet AccessRequest (fromIntegral i) auth [])
                          SB.sendAll cSock (encodePacket pkt)
                          rawResp <- SB.recv cSock 4096
                          pure (decodePacket rawResp)
                )
                [1 .. 32 :: Int]
            assertBool
              "All 32 concurrent Access-Requests succeeded across SO_REUSEPORT workers"
              (all (\r -> case r of Right p -> pktCode p == AccessAccept; Left _ -> False) results)
          )
          `finally` stopServer srv
    , testCase "Issue #10: Live UDP MS-CHAPv2 (NT-hash & cleartext), MS-CHAPv1, and encrypted MPPE key delivery" $
        withSystemTempDirectory "airdash-mschap10" $ \tmpDir -> do
          let usersYaml = tmpDir </> "users.yaml"
              cliSec = SharedSecret "mschap10-secret"
              bobHash = formatNtHash (ntPasswordHash "bob-secret-pw")
          BS8.writeFile
            usersYaml
            ( BS8.unlines
                [ "users:"
                , "  bob@mschap.example:"
                , "    password_hash: \"" <> TE.encodeUtf8 bobHash <> "\""
                , "    enabled: true"
                , "    reply_attrs:"
                , "      Session-Timeout: \"3600\""
                , "  alice@mschap.example:"
                , "    password: \"alice-secret-pw\""
                , "    enabled: true"
                ]
            )
          let cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "udp-mschap" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "mschap-nas") "MSCHAP NAS" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = [BackendFile (BackendId "mschap-users") usersYaml]
                  , cfgRoutes =
                      [ RouteConfig
                          "mschap-auth"
                          (RouteMatchConfig Nothing Nothing Nothing Nothing [] Map.empty)
                          []
                          (ActionAuthenticate (BackendId "mschap-users") AuthModeLookup [])
                          Nothing
                      ]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                  , cfgCluster = defaultClusterConfig
                  }
          eSrv <- runServerFromConfig cfg
          srv <- either (\e -> assertFailure ("Server start failed: " <> T.unpack e)) pure eSrv
          ( do
              let srvPort = serverBoundPorts srv Map.! "udp-mschap"
                  sendUdp pkt = do
                    let hints = Sock.defaultHints {addrSocketType = Datagram}
                    addrs <- Sock.getAddrInfo (Just hints) (Just "127.0.0.1") (Just (show srvPort))
                    case addrs of
                      [] -> assertFailure "Failed to resolve 127.0.0.1"
                      (ai : _) ->
                        bracket (Sock.openSocket ai) Sock.close $ \cSock -> do
                          Sock.connect cSock (addrAddress ai)
                          SB.sendAll cSock (encodePacket pkt)
                          rawResp <- SB.recv cSock 4096
                          either (assertFailure . show) pure (decodePacket rawResp)

              -- 1. MS-CHAPv2 against stored nt-hash:<32-hex>
              let auth1 = Authenticator (BS.pack [11 .. 26])
                  authChal16 = BS.pack [0x31 .. 0x40]
                  peerChal16 = BS.pack [0x51 .. 0x60]
                  bobNtResp = generateNtResponse authChal16 peerChal16 "bob@mschap.example" (ntPasswordHash "bob-secret-pw")
                  resp2Wire = BS.pack [0x01, 0x00] <> peerChal16 <> BS.replicate 8 0x00 <> bobNtResp
                  reqV2Ok =
                    finaliseRequest dict cliSec True $
                      either (error . show) id $
                        setAttrByName dict "MS-CHAP2-Response" (ValOctets resp2Wire)
                          =<< setAttrByName dict "MS-CHAP-Challenge" (ValOctets authChal16)
                          =<< setAttrByName dict "User-Name" (ValText "bob@mschap.example")
                          (Packet AccessRequest 1 auth1 [])
              r1 <- sendUdp reqV2Ok
              pktCode r1 @?= AccessAccept
              assertBool "Valid response authenticator" (verifyResponseAuth cliSec auth1 r1)
              case getAttrByName dict "MS-CHAP2-Success" r1 of
                Right (Just (ValOctets sBytes)) ->
                  assertBool "MS-CHAP2-Success present" ("S=" `BS.isPrefixOf` BS.drop 1 sBytes)
                other -> assertFailure ("Expected MS-CHAP2-Success, got: " <> show other)
              case getDecryptedAttrs dict (VsaAttr 311 16) cliSec auth1 r1 of
                Right [(_, plainSend)] -> BS.length plainSend @?= 17
                other -> assertFailure ("Expected decrypted MS-MPPE-Send-Key, got: " <> show other)
              case getDecryptedAttrs dict (VsaAttr 311 17) cliSec auth1 r1 of
                Right [(_, plainRecv)] -> BS.length plainRecv @?= 17
                other -> assertFailure ("Expected decrypted MS-MPPE-Recv-Key, got: " <> show other)

              -- 2. MS-CHAPv2 bad password -> Access-Reject with MS-CHAP-Error
              let auth2 = Authenticator (BS.pack [31 .. 46])
                  badResp2 = BS.pack [0x02, 0x00] <> peerChal16 <> BS.replicate 8 0x00 <> BS.replicate 24 0xFF
                  reqV2Bad =
                    finaliseRequest dict cliSec True $
                      either (error . show) id $
                        setAttrByName dict "MS-CHAP2-Response" (ValOctets badResp2)
                          =<< setAttrByName dict "MS-CHAP-Challenge" (ValOctets authChal16)
                          =<< setAttrByName dict "User-Name" (ValText "bob@mschap.example")
                          (Packet AccessRequest 2 auth2 [])
              r2 <- sendUdp reqV2Bad
              pktCode r2 @?= AccessReject
              case getAttrByName dict "MS-CHAP-Error" r2 of
                Right (Just (ValText errTxt)) -> assertBool "MS-CHAP-Error present" ("E=691" `T.isInfixOf` errTxt)
                other -> assertFailure ("Expected MS-CHAP-Error, got: " <> show other)

              -- 3. Legacy MS-CHAPv1 against cleartext user
              let auth3 = Authenticator (BS.pack [51 .. 66])
                  chal8 = BS.pack [0xB1 .. 0xB8]
                  aliceNtResp = challengeResponse chal8 (ntPasswordHash "alice-secret-pw")
                  resp1Wire = BS.pack [0x03, 0x01] <> BS.replicate 24 0x00 <> aliceNtResp
                  reqV1Ok =
                    finaliseRequest dict cliSec True $
                      either (error . show) id $
                        setAttrByName dict "MS-CHAP-Response" (ValOctets resp1Wire)
                          =<< setAttrByName dict "MS-CHAP-Challenge" (ValOctets chal8)
                          =<< setAttrByName dict "User-Name" (ValText "alice@mschap.example")
                          (Packet AccessRequest 3 auth3 [])
              r3 <- sendUdp reqV1Ok
              pktCode r3 @?= AccessAccept
              case getDecryptedAttrs dict (VsaAttr 311 16) cliSec auth3 r3 of
                Right [(_, plainSend)] -> BS.length plainSend @?= 17
                other -> assertFailure ("Expected decrypted MS-CHAPv1 MPPE key, got: " <> show other)
            )
            `finally` stopServer srv
    , testCase "Issue #9: EAP wire codecs, TLS-EAP framing, RFC 5931 P-256 EAP-PWD crypto, and Diameter AVPs" $ do
        -- 1. RFC 3748 EAP encode/decode & RFC 3579 chunking
        let bigPayload = BS.replicate 600 0x42
            eapReq = EapPacket EapRequest 7 (Just EapTls) bigPayload
            enc = encodeEapPacket eapReq
        decodeEapPacket enc @?= Right eapReq
        let chunks = chunkEapMessage enc
        length chunks @?= 3
        extractEapMessage (Packet AccessChallenge 1 (Authenticator (BS.replicate 16 0)) chunks) @?= Just enc

        -- 2. TLS-EAP flags & length framing
        let fl = EapTlsFlags True True False 0
            framed = encodeEapTlsPayload fl (Just 1234) "hello-tls"
        decodeEapTlsPayload framed @?= Right (fl, Just 1234, "hello-tls")

        -- 3. RFC 5931 EAP-PWD P-256 key agreement symmetry
        let tok4 = BS.pack [0xAA, 0xBB, 0xCC, 0xDD]
        pwe <- either (assertFailure . T.unpack) pure (derivePwdElement tok4 "alice@eap.example" "airdash" "pwd-secret-9")
        let sCommit = pwdGenerateCommit pwe 123456789 987654321
            pCommit = pwdGenerateCommit pwe 555666777 111222333
        decodePwdCommit (encodePwdCommit sCommit) @?= Right sCommit
        kS <- either (assertFailure . T.unpack) pure (pwdComputeSharedKey pwe 123456789 pCommit)
        kP <- either (assertFailure . T.unpack) pure (pwdComputeSharedKey pwe 555666777 sCommit)
        kS @?= kP
        let confS = pwdComputeConfirm kS sCommit pCommit
            confP = pwdComputeConfirm kP pCommit sCommit
            msk = derivePwdMsk kS confP confS tok4
        BS.length msk @?= 64

        -- 4. RFC 5281 Diameter AVP encode/decode with 4-byte padding & vendor flag
        let dAvps =
              [ DiameterAvp 1 Nothing "alice@eap.example"
              , DiameterAvp 2 Nothing "ttls-pw"
              , DiameterAvp 11 (Just 311) (BS.replicate 16 0x11)
              ]
        decodeDiameterAvps (BS.concat (map encodeDiameterAvp dAvps)) @?= Right dAvps
    , testCase "Issue #9: Live UDP Local EAP termination for EAP-TLS (mTLS), EAP-TTLS (PAP & MS-CHAPv2), PEAPv0 (EAP-MSCHAPv2), and EAP-PWD" $
        withSystemTempDirectory "airdash-eap9" $ \tmpDir -> do
          let caKey = tmpDir </> "ca.key"
              caCert = tmpDir </> "ca.crt"
              srvKey = tmpDir </> "srv.key"
              srvCert = tmpDir </> "srv.crt"
              cliKey = tmpDir </> "cli.key"
              cliCert = tmpDir </> "cli.crt"
              srvExt = tmpDir </> "srv.ext"
              usersYaml = tmpDir </> "users.yaml"
              cliSec = SharedSecret "eap9-radius-secret"
          writeFile srvExt "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
          let cliExt = tmpDir </> "cli.ext"
          writeFile cliExt "extendedKeyUsage=clientAuth\n"
          callProcess "openssl" ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey, "-out", caCert, "-days", "1", "-subj", "/CN=Airdash-EAP-CA"]
          callProcess "openssl" ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", srvKey, "-out", tmpDir </> "srv.csr", "-subj", "/CN=localhost"]
          callProcess "openssl" ["x509", "-req", "-in", tmpDir </> "srv.csr", "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", srvCert, "-days", "1", "-extfile", srvExt]
          callProcess "openssl" ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", cliKey, "-out", tmpDir </> "cli.csr", "-subj", "/CN=eap-client-9"]
          callProcess "openssl" ["x509", "-req", "-in", tmpDir </> "cli.csr", "-CA", caCert, "-CAkey", caKey, "-CAcreateserial", "-out", cliCert, "-days", "1", "-extfile", cliExt]
          BS8.writeFile
            usersYaml
            ( BS8.unlines
                [ "users:"
                , "  alice@eap.example:"
                , "    password: \"eap-secret-pw\""
                , "    enabled: true"
                , "    reply_attrs:"
                , "      Session-Timeout: \"7200\""
                ]
            )
          let eapTlsCfg =
                defaultTlsConfig
                  { tlsCertFile = Just srvCert
                  , tlsKeyFile = Just srvKey
                  , tlsCaFile = Just caCert
                  }
              eapCfg =
                defaultEapConfig
                  { ecDefaultMethod = EapMethodTls
                  , ecAllowedMethods = [EapMethodTls, EapMethodTtls, EapMethodPeap, EapMethodPwd]
                  , ecTls = Just eapTlsCfg
                  , ecBackend = Just (BackendId "eap-users")
                  , ecRequireClientCert = True
                  }
              cfg =
                AirdashConfig
                  { cfgDictionaries = []
                  , cfgListeners = [ListenerConfig "udp-eap" "127.0.0.1" 0 TransportUDP RoleAuth Nothing Nothing Nothing]
                  , cfgClients = [ClientDef (ClientId "eap-nas") "EAP NAS" "127.0.0.1" cliSec Nothing False Nothing Nothing Nothing]
                  , cfgUpstreams = []
                  , cfgBackends = [BackendFile (BackendId "eap-users") usersYaml]
                  , cfgRoutes =
                      [ RouteConfig
                          "local-eap"
                          (RouteMatchConfig (Just ["access-request"]) Nothing Nothing Nothing [] Map.empty)
                          []
                          (ActionEap eapCfg)
                          Nothing
                      ]
                  , cfgDedup = defaultDedupConfig
                  , cfgStatePin = defaultStatePinConfig
                  , cfgSecurity = defaultSecurityConfig
                  , cfgTelemetry = defaultTelemetryConfig {telSampleRatio = 0.0}
                  , cfgAdmin = Nothing
                  , cfgSessions = defaultSessionConfig
                  , cfgDetailWal = defaultDetailWalConfig
                  , cfgAttrFilters = Map.empty
                  , cfgDynamicDiscovery = defaultDiscoveryConfig
                  , cfgCluster = defaultClusterConfig
                  }
          eSrv <- runServerFromConfig cfg
          srv <- either (\e -> assertFailure ("Server start failed: " <> T.unpack e)) pure eSrv
          ( do
              let srvPort = serverBoundPorts srv Map.! "udp-eap"
              seqRef <- newTVarIO (1 :: Int)
              let sendEapStep :: Text -> Maybe ByteString -> EapPacket -> IO (Packet, Authenticator, Maybe ByteString, EapPacket)
                  sendEapStep uname mSt eapP = do
                    seqN <- atomically $ do
                      n <- readTVar seqRef
                      writeTVar seqRef (n + 1)
                      pure n
                    let auth = Authenticator (putWord32BE (fromIntegral seqN) <> BS.replicate 12 0x99)
                        avps =
                          [RawAvp 1 (TE.encodeUtf8 uname)]
                            <> chunkEapMessage (encodeEapPacket eapP)
                            <> maybe [] (\s -> [RawAvp 24 s]) mSt
                        req = finaliseRequest dict cliSec True (Packet AccessRequest (fromIntegral (seqN `mod` 256)) auth avps)
                        hints = Sock.defaultHints {addrSocketType = Datagram}
                    addrs <- Sock.getAddrInfo (Just hints) (Just "127.0.0.1") (Just (show srvPort))
                    case addrs of
                      [] -> assertFailure "Failed to resolve 127.0.0.1"
                      (ai : _) ->
                        bracket (Sock.openSocket ai) Sock.close $ \cSock -> do
                          Sock.connect cSock (addrAddress ai)
                          SB.sendAll cSock (encodePacket req)
                          rawResp <- SB.recv cSock 4096
                          resp <- either (assertFailure . show) pure (decodePacket rawResp)
                          let mRespSt =
                                case getAttrByName dict "State" resp of
                                  Right (Just (ValOctets st)) -> Just st
                                  _ -> Nothing
                          rawEap <- maybe (assertFailure "Missing EAP-Message in response") pure (extractEapMessage resp)
                          decEap <- either (assertFailure . T.unpack) pure (decodeEapPacket rawEap)
                          pure (resp, auth, mRespSt, decEap)

                  assertMppe32 :: Packet -> Authenticator -> IO ()
                  assertMppe32 resp auth = do
                    case getDecryptedAttrs dict (VsaAttr 311 16) cliSec auth resp of
                      Right [(_, plainSend)] -> do
                        BS.length plainSend @?= 33
                        BS.index plainSend 0 @?= 32
                      other -> assertFailure ("Expected 32-byte MS-MPPE-Send-Key, got: " <> show other)
                    case getDecryptedAttrs dict (VsaAttr 311 17) cliSec auth resp of
                      Right [(_, plainRecv)] -> do
                        BS.length plainRecv @?= 33
                        BS.index plainRecv 0 @?= 32
                      other -> assertFailure ("Expected 32-byte MS-MPPE-Recv-Key, got: " <> show other)

                  -- In-memory TLS supplicant helper for EAP-TLS, EAP-TTLS, and PEAPv0
                  mkClientTlsTunnel :: Bool -> IO (TLS.Context, TVar (ByteString, Bool), TVar ByteString, TVar (Maybe (Either SomeException ())), Async ())
                  mkClientTlsTunnel sendCliCert = do
                    let cliTlsCfg =
                          defaultTlsConfig
                            { tlsCertFile = if sendCliCert then Just cliCert else Nothing
                            , tlsKeyFile = if sendCliCert then Just cliKey else Nothing
                            , tlsCaFile = Just caCert
                            , tlsServerName = Just "localhost"
                            }
                    cParams <- either (assertFailure . T.unpack) pure =<< buildClientTlsParams "localhost" 443 (Just cliTlsCfg)
                    inV <- newTVarIO (BS.empty, False)
                    outV <- newTVarIO BS.empty
                    doneV <- newTVarIO Nothing
                    let bk =
                          TLS.Backend
                            { TLS.backendFlush = pure ()
                            , TLS.backendClose = atomically (modifyTVar' inV (\(b, _) -> (b, True)))
                            , TLS.backendSend = \bs -> atomically (modifyTVar' outV (<> bs))
                            , TLS.backendRecv = \n ->
                                atomically $ do
                                  (b, cl) <- readTVar inV
                                  if BS.length b >= n
                                    then do
                                      let (h, t) = BS.splitAt n b
                                      writeTVar inV (t, cl)
                                      pure h
                                    else if cl then writeTVar inV (BS.empty, True) >> pure b else retry
                            }
                    ctx <- TLS.contextNew bk cParams
                    w <- async $ do
                      r <- try (TLS.handshake ctx)
                      atomically (writeTVar doneV (Just r))
                    pure (ctx, inV, outV, doneV, w)

                  drainCliOut :: TVar ByteString -> TVar (Maybe (Either SomeException ())) -> IO ByteString
                  drainCliOut outV doneV = do
                    _ <- timeout 500_000 $
                      atomically $ do
                        o <- readTVar outV
                        d <- readTVar doneV
                        when (BS.null o && maybe True (const False) d) retry
                    threadDelay 2000
                    atomically $ do
                      o <- readTVar outV
                      writeTVar outV BS.empty
                      pure o

                  runTlsHandshakeLoop ::
                    Text ->
                    EapType ->
                    TVar (ByteString, Bool) ->
                    TVar ByteString ->
                    TVar (Maybe (Either SomeException ())) ->
                    Maybe ByteString ->
                    Word8 ->
                    IO (Packet, Authenticator, Maybe ByteString, EapPacket)
                  runTlsHandshakeLoop uname eapTy inV outV doneV initSt initEid = go initSt initEid BS.empty
                    where
                      go mSt eid rxBuf = do
                        cliOut <- drainCliOut outV doneV
                        let payload = encodeEapTlsPayload (EapTlsFlags False False False 0) Nothing cliOut
                        (resp, auth, mSt', decEap) <- sendEapStep uname mSt (EapPacket EapResponse eid (Just eapTy) payload)
                        case pktCode resp of
                          AccessAccept -> pure (resp, auth, mSt', decEap)
                          AccessReject -> pure (resp, auth, mSt', decEap)
                          _ ->
                            case decodeEapTlsPayload (eapData decEap) of
                              Left err -> assertFailure ("Bad server TLS-EAP payload: " <> T.unpack err)
                              Right (fl, _, frag) ->
                                if etfMoreFragments fl
                                  then do
                                    -- Send empty ACK to collect remaining server fragments
                                    (resp2, auth2, mSt2, decEap2) <- sendEapStep uname mSt' (EapPacket EapResponse (eapId decEap) (Just eapTy) (encodeEapTlsPayload (EapTlsFlags False False False 0) Nothing BS.empty))
                                    case decodeEapTlsPayload (eapData decEap2) of
                                      Right (fl2, _, frag2) -> do
                                        let acc = rxBuf <> frag <> frag2
                                        if etfMoreFragments fl2
                                          then collectMore mSt2 (eapId decEap2) acc
                                          else feedAndContinue mSt2 (eapId decEap2) acc (resp2, auth2, mSt2, decEap2)
                                      Left err -> assertFailure (T.unpack err)
                                  else feedAndContinue mSt' (eapId decEap) (rxBuf <> frag) (resp, auth, mSt', decEap)
                      collectMore mSt eid acc = do
                        (resp, auth, mSt', decEap) <- sendEapStep uname mSt (EapPacket EapResponse eid (Just eapTy) (encodeEapTlsPayload (EapTlsFlags False False False 0) Nothing BS.empty))
                        case decodeEapTlsPayload (eapData decEap) of
                          Right (fl, _, frag) ->
                            let acc' = acc <> frag
                             in if etfMoreFragments fl
                                  then collectMore mSt' (eapId decEap) acc'
                                  else feedAndContinue mSt' (eapId decEap) acc' (resp, auth, mSt', decEap)
                          Left err -> assertFailure (T.unpack err)
                      feedAndContinue mSt eid fullSrvBytes lastTuple = do
                        when (not (BS.null fullSrvBytes)) $
                          atomically (modifyTVar' inV (\(b, c) -> (b <> fullSrvBytes, c)))
                        -- Wait briefly to see if client TLS handshake finished
                        threadDelay 5000
                        d <- readTVarIO doneV
                        case d of
                          Just (Right ()) -> do
                            remOut <- atomically $ do
                              o <- readTVar outV
                              writeTVar outV BS.empty
                              pure o
                            if BS.null remOut
                              then
                                if eapTy == EapTls
                                  then go mSt eid BS.empty
                                  else pure lastTuple
                              else do
                                -- Send client Finished record
                                let pFin = encodeEapTlsPayload (EapTlsFlags False False False 0) Nothing remOut
                                (respF, authF, mStF, decF) <- sendEapStep uname mSt (EapPacket EapResponse eid (Just eapTy) pFin)
                                if eapTy == EapTls && pktCode respF == AccessAccept
                                  then pure (respF, authF, mStF, decF)
                                  else pure (respF, authF, mStF, decF)
                          Just (Left ex) -> assertFailure ("Client TLS handshake failed: " <> show ex)
                          Nothing -> go mSt eid BS.empty

              -- ============================================================
              -- 1. EAP-TLS (mTLS) end-to-end over live UDP RADIUS
              -- ============================================================
              (r0, _, mSt0, e0) <- sendEapStep "alice@eap.example" Nothing (EapPacket EapResponse 1 (Just EapIdentity) "alice@eap.example")
              pktCode r0 @?= AccessChallenge
              eapType e0 @?= Just EapTls
              bracket (mkClientTlsTunnel True) (\(_, iv, _, _, w) -> atomically (modifyTVar' iv (\(b, _) -> (b, True))) >> cancel w) $ \(_, iv, ov, dv, _) -> do
                (rFin, authFin, _, eFin) <- runTlsHandshakeLoop "alice@eap.example" EapTls iv ov dv mSt0 (eapId e0)
                when (pktCode rFin /= AccessAccept) (assertFailure ("EAP-TLS expected AccessAccept, got: " <> show rFin))
                eapCode eFin @?= EapSuccess
                assertMppe32 rFin authFin

              -- ============================================================
              -- 2. EAP-TTLSv0 (inner PAP) via EAP-NAK negotiation
              -- ============================================================
              (t0, _, mT0, et0) <- sendEapStep "anonymous@eap.example" Nothing (EapPacket EapResponse 10 (Just EapIdentity) "anonymous@eap.example")
              pktCode t0 @?= AccessChallenge
              -- Send EAP-NAK requesting EAP-TTLS (21)
              (t1, _, mT1, et1) <- sendEapStep "anonymous@eap.example" mT0 (EapPacket EapResponse (eapId et0) (Just EapNak) (BS.singleton 21))
              pktCode t1 @?= AccessChallenge
              eapType et1 @?= Just EapTtls
              bracket (mkClientTlsTunnel False) (\(_, iv, _, _, w) -> atomically (modifyTVar' iv (\(b, _) -> (b, True))) >> cancel w) $ \(cCtx, iv, ov, dv, _) -> do
                (_, _, mT2, et2) <- runTlsHandshakeLoop "anonymous@eap.example" EapTtls iv ov dv mT1 (eapId et1)
                -- Send inner Diameter PAP AVPs inside the TLS tunnel
                let innerAvps = BS.concat [encodeDiameterAvp (DiameterAvp 1 Nothing "alice@eap.example"), encodeDiameterAvp (DiameterAvp 2 Nothing "eap-secret-pw")]
                TLS.sendData cCtx (BL.fromStrict innerAvps)
                encInner <- atomically (readTVar ov <* writeTVar ov BS.empty)
                let pInner = encodeEapTlsPayload (EapTlsFlags False False False 0) Nothing encInner
                (tFin, authTFin, _, etFin) <- sendEapStep "anonymous@eap.example" mT2 (EapPacket EapResponse (eapId et2) (Just EapTtls) pInner)
                pktCode tFin @?= AccessAccept
                eapCode etFin @?= EapSuccess
                assertMppe32 tFin authTFin

              -- ============================================================
              -- 3. PEAPv0 (inner EAP-MSCHAPv2) via EAP-NAK negotiation
              -- ============================================================
              (p0, _, mP0, ep0) <- sendEapStep "anonymous@eap.example" Nothing (EapPacket EapResponse 20 (Just EapIdentity) "anonymous@eap.example")
              pktCode p0 @?= AccessChallenge
              (p1, _, mP1, ep1) <- sendEapStep "anonymous@eap.example" mP0 (EapPacket EapResponse (eapId ep0) (Just EapNak) (BS.singleton 25))
              pktCode p1 @?= AccessChallenge
              eapType ep1 @?= Just EapPeap
              bracket (mkClientTlsTunnel False) (\(_, iv, _, _, w) -> atomically (modifyTVar' iv (\(b, _) -> (b, True))) >> cancel w) $ \(cCtx, iv, ov, dv, _) -> do
                (_, _, mP2, ep2) <- runTlsHandshakeLoop "anonymous@eap.example" EapPeap iv ov dv mP1 (eapId ep1)
                -- Server sent inner EAP-MSCHAPv2 Challenge encrypted in ep2
                Right (_, _, srvInnerEnc) <- pure (decodeEapTlsPayload (eapData ep2))
                atomically (modifyTVar' iv (\(b, c) -> (b <> srvInnerEnc, c)))
                innerChalBytes <- TLS.recvData cCtx
                Right (EapPacket EapRequest innerEid (Just EapMsChapV2) msChalData) <- pure (decodeEapPacket innerChalBytes)
                let authChal16 = BS.take 16 (BS.drop 5 msChalData)
                    peerChal16 = BS.pack [0x71 .. 0x80]
                    ntResp24 = generateNtResponse authChal16 peerChal16 "alice@eap.example" (ntPasswordHash "eap-secret-pw")
                    unameB = "alice@eap.example"
                    msRespLen = 4 + 1 + 49 + BS.length unameB
                    msRespBody = BS.pack [2, innerEid] <> putWord16BE (fromIntegral msRespLen) <> BS.singleton 49 <> peerChal16 <> BS.replicate 8 0x00 <> ntResp24 <> BS.singleton 0 <> unameB
                    innerRespEap = encodeEapPacket (EapPacket EapResponse innerEid (Just EapMsChapV2) msRespBody)
                TLS.sendData cCtx (BL.fromStrict innerRespEap)
                encResp <- atomically (readTVar ov <* writeTVar ov BS.empty)
                (p3, _, mP3, ep3) <- sendEapStep "anonymous@eap.example" mP2 (EapPacket EapResponse (eapId ep2) (Just EapPeap) (encodeEapTlsPayload (EapTlsFlags False False False 0) Nothing encResp))
                pktCode p3 @?= AccessChallenge
                -- Decrypt inner EAP-MSCHAPv2 Success & send Success Ack (OpCode 3)
                Right (_, _, srvSuccEnc) <- pure (decodeEapTlsPayload (eapData ep3))
                atomically (modifyTVar' iv (\(b, c) -> (b <> srvSuccEnc, c)))
                innerSuccBytes <- TLS.recvData cCtx
                Right (EapPacket EapRequest succEid (Just EapMsChapV2) succData) <- pure (decodeEapPacket innerSuccBytes)
                BS.index succData 0 @?= 3
                let ackInner = encodeEapPacket (EapPacket EapResponse succEid (Just EapMsChapV2) (BS.singleton 3))
                TLS.sendData cCtx (BL.fromStrict ackInner)
                encAck <- atomically (readTVar ov <* writeTVar ov BS.empty)
                (pFin, authPFin, _, epFin) <- sendEapStep "anonymous@eap.example" mP3 (EapPacket EapResponse (eapId ep3) (Just EapPeap) (encodeEapTlsPayload (EapTlsFlags False False False 0) Nothing encAck))
                pktCode pFin @?= AccessAccept
                eapCode epFin @?= EapSuccess
                assertMppe32 pFin authPFin

              -- ============================================================
              -- 4. EAP-PWD (RFC 5931 Group 19 P-256) via EAP-NAK negotiation
              -- ============================================================
              (w0, _, mW0, ew0) <- sendEapStep "alice@eap.example" Nothing (EapPacket EapResponse 30 (Just EapIdentity) "alice@eap.example")
              pktCode w0 @?= AccessChallenge
              (w1, _, mW1, ew1) <- sendEapStep "alice@eap.example" mW0 (EapPacket EapResponse (eapId ew0) (Just EapNak) (BS.singleton 52))
              pktCode w1 @?= AccessChallenge
              eapType ew1 @?= Just EapPwd
              Right (PwdPayload PwdId idBody) <- pure (decodePwdPayload (eapData ew1))
              let srvTok4 = BS.take 4 (BS.drop 4 idBody)
                  srvIdBytes = BS.drop 9 idBody
                  peerIdBody = pwdGroup19Descriptor <> srvTok4 <> BS.singleton 0x00 <> "alice@eap.example"
              (w2, _, mW2, ew2) <- sendEapStep "alice@eap.example" mW1 (EapPacket EapResponse (eapId ew1) (Just EapPwd) (encodePwdPayload (PwdPayload PwdId peerIdBody)))
              pktCode w2 @?= AccessChallenge
              Right (PwdPayload PwdCommit srvCommitBytes) <- pure (decodePwdPayload (eapData ew2))
              Right srvCommit <- pure (decodePwdCommit srvCommitBytes)
              Right pwe <- pure (derivePwdElement srvTok4 "alice@eap.example" srvIdBytes "eap-secret-pw")
              (pRand, _, peerCommit) <- pwdGenerateCommitIO pwe
              (w3, _, mW3, ew3) <- sendEapStep "alice@eap.example" mW2 (EapPacket EapResponse (eapId ew2) (Just EapPwd) (encodePwdPayload (PwdPayload PwdCommit (encodePwdCommit peerCommit))))
              pktCode w3 @?= AccessChallenge
              Right (PwdPayload PwdConfirm srvConfirm) <- pure (decodePwdPayload (eapData ew3))
              Right sharedK <- pure (pwdComputeSharedKey pwe pRand srvCommit)
              srvConfirm @?= pwdComputeConfirm sharedK srvCommit peerCommit
              let peerConfirm = pwdComputeConfirm sharedK peerCommit srvCommit
              (wFin, authWFin, _, ewFin) <- sendEapStep "alice@eap.example" mW3 (EapPacket EapResponse (eapId ew3) (Just EapPwd) (encodePwdPayload (PwdPayload PwdConfirm peerConfirm)))
              pktCode wFin @?= AccessAccept
              eapCode ewFin @?= EapSuccess
              assertMppe32 wFin authWFin
            )
            `finally` stopServer srv
    ]
