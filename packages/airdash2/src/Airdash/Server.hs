{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}

module Airdash.Server
  ( AirdashServer (..)
  , runServerFromConfig
  , runServerWithPolicy
  , runServerWithPolicyExt
  , startServer
  , stopServer
  , reloadServer
  , reloadServerFromFile
  , serverBoundPorts
  , serverTelemetry
  , serverHealthTracker
  , serverConfigStore
  , serverPoolManager
  , serverBackendRegistry
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async, cancel)
import Control.Concurrent.STM (TVar)
import Control.Exception (SomeException, catch, onException)
import Data.ByteString (ByteString)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Crypto
import Network.Radius'.Types
import Network.Radius'.Wire (decodePacket, encodePacket)
import Network.Socket (Socket)
import Network.Socket qualified as Sock
import Airdash.Auth.Backend
import Airdash.Config
import Airdash.Mux
import Airdash.Mux.ChallengePin
import Airdash.Mux.Dedup
import Airdash.Policy (Policy, PolicyExt)
import Airdash.StatusServer
import Airdash.Telemetry
import Airdash.Telemetry.Types (SpanContext, SpanKind (..))
import Airdash.Transport
import Airdash.Transport.RadSec (startRadSecListener)
import Airdash.Transport.TCP (startTcpListener)
import Airdash.Transport.UDP (startUdpListener)
import Airdash.Types

type PolicyRunner =
  RuntimeConfig ->
  MuxRuntime ->
  BackendRegistry ->
  RequestContext ->
  SpanContext ->
  TVar [(Text, Text)] ->
  Packet ->
  IO PacketDecision

data AirdashServer = AirdashServer
  { srvConfigStore :: !ConfigStore
  , srvDedup :: !DedupCache
  , srvChallengePin :: !ChallengePinCache
  , srvPoolMgr :: !UpstreamPoolManager
  , srvBackends :: !BackendRegistry
  , srvHealth :: !HealthTracker
  , srvMux :: !MuxRuntime
  , srvTelemetry :: !TelemetryHandle
  , srvBoundPorts :: !(Map Text Int)
  , srvSockets :: ![Socket]
  , srvWorkers :: ![Async ()]
  }

serverBoundPorts :: AirdashServer -> Map Text Int
serverBoundPorts = srvBoundPorts

serverTelemetry :: AirdashServer -> TelemetryHandle
serverTelemetry = srvTelemetry

serverHealthTracker :: AirdashServer -> HealthTracker
serverHealthTracker = srvHealth

serverConfigStore :: AirdashServer -> ConfigStore
serverConfigStore = srvConfigStore

serverPoolManager :: AirdashServer -> UpstreamPoolManager
serverPoolManager = srvPoolMgr

serverBackendRegistry :: AirdashServer -> BackendRegistry
serverBackendRegistry = srvBackends

-- | Start an Airdash2 server using the routes compiled from an 'AirdashConfig'.
runServerFromConfig :: AirdashConfig -> IO (Either Text AirdashServer)
runServerFromConfig cfg = startServer cfg Nothing

-- | Start an Airdash2 server with a custom pure Haskell 'Policy'.
runServerWithPolicy :: AirdashConfig -> Policy -> IO (Either Text AirdashServer)
runServerWithPolicy cfg customPol = startServer cfg (Just customPol)

-- | Start an Airdash2 server with an extensible pure Haskell 'PolicyExt'
-- and an IO interpreter for its custom domain effect GADT @ext@.
runServerWithPolicyExt ::
  AirdashConfig ->
  (forall x. ext x -> IO x) ->
  PolicyExt ext ->
  IO (Either Text AirdashServer)
runServerWithPolicyExt cfg runExt extPolicy =
  let runner rcfg muxRt reg ctx spanCtx attrsVar pkt =
        runPolicyIOWith
          runExt
          (rcfgDictionary rcfg)
          (rcfgUpstreams rcfg)
          muxRt
          reg
          ctx
          spanCtx
          attrsVar
          (extPolicy pkt)
   in startServerWithRunner cfg Nothing runner

startServer :: AirdashConfig -> Maybe Policy -> IO (Either Text AirdashServer)
startServer cfg mCustomPolicy =
  let defaultRunner rcfg muxRt reg ctx spanCtx attrsVar pkt =
        runPolicyIO
          (rcfgDictionary rcfg)
          (rcfgUpstreams rcfg)
          muxRt
          reg
          ctx
          spanCtx
          attrsVar
          (rcfgPolicy rcfg pkt)
   in startServerWithRunner cfg mCustomPolicy defaultRunner

startServerWithRunner ::
  AirdashConfig ->
  Maybe Policy ->
  PolicyRunner ->
  IO (Either Text AirdashServer)
startServerWithRunner cfg mCustomPolicy runner =
  case validateConfig cfg of
    Left err -> pure (Left err)
    Right () -> do
      eDict <- loadConfiguredDictionaries cfg
      case eDict of
        Left err -> pure (Left err)
        Right dict -> startServerWithDict dict cfg mCustomPolicy runner

startServerWithDict ::
  Dictionary ->
  AirdashConfig ->
  Maybe Policy ->
  PolicyRunner ->
  IO (Either Text AirdashServer)
startServerWithDict dict cfg mCustomPolicy runner = do
  backendReg <- newBackendRegistry
  eBackends <- loadConfiguredBackends backendReg (cfgBackends cfg)
  case eBackends of
    Left err -> do
      closeBackendRegistry backendReg
      pure (Left err)
    Right () -> do
      store <- newConfigStore dict cfg mCustomPolicy
      dedup <- newDedupCache (dcShards (cfgDedup cfg)) (dcTtlSeconds (cfgDedup cfg)) (dcMaxEntriesPerShard (cfgDedup cfg))
      pinCache <- newChallengePinCache (spShards (cfgStatePin cfg)) (spTtlSeconds (cfgStatePin cfg))
      tel <- startTelemetry (cfgTelemetry cfg)
      poolMgr <- newUpstreamPoolManager (cfgUpstreams cfg)
      health <- startHealthTracker dict poolMgr tel (cfgUpstreams cfg)
      muxRt <- newMuxRuntime poolMgr health pinCache tel

      sweeper <- async (cacheSweeperLoop dedup pinCache)

      eListeners <- startAllListeners store dedup muxRt backendReg tel runner (cfgListeners cfg)
      case eListeners of
        Left err -> do
          cancel sweeper
          stopHealthTracker health
          closeUpstreamPoolManager poolMgr
          closeBackendRegistry backendReg
          shutdownTelemetry tel
          pure (Left err)
        Right (portsMap, socks, listenerAsyncs) ->
          pure $
            Right
              AirdashServer
                { srvConfigStore = store
                , srvDedup = dedup
                , srvChallengePin = pinCache
                , srvPoolMgr = poolMgr
                , srvBackends = backendReg
                , srvHealth = health
                , srvMux = muxRt
                , srvTelemetry = tel
                , srvBoundPorts = portsMap
                , srvSockets = socks
                , srvWorkers = sweeper : listenerAsyncs
                }

stopServer :: AirdashServer -> IO ()
stopServer srv = do
  mapM_ cancel (srvWorkers srv)
  mapM_ (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) (srvSockets srv)
  stopHealthTracker (srvHealth srv)
  closeUpstreamPoolManager (srvPoolMgr srv)
  closeBackendRegistry (srvBackends srv)
  shutdownTelemetry (srvTelemetry srv)

reloadServer :: AirdashServer -> AirdashConfig -> IO (Either Text Int)
reloadServer srv newCfg = do
  eBackends <- loadConfiguredBackends (srvBackends srv) (cfgBackends newCfg)
  case eBackends of
    Left err -> pure (Left err)
    Right () -> do
      res <- reloadConfigStore (srvConfigStore srv) newCfg
      case res of
        Left err -> pure (Left err)
        Right gen -> do
          syncUpstreamPools (srvPoolMgr srv) (cfgUpstreams newCfg)
          pure (Right gen)

reloadServerFromFile :: AirdashServer -> FilePath -> IO (Either Text Int)
reloadServerFromFile srv fp = do
  eCfg <- loadConfigFile fp
  case eCfg of
    Left err -> pure (Left err)
    Right cfg -> reloadServer srv cfg

cacheSweeperLoop :: DedupCache -> ChallengePinCache -> IO ()
cacheSweeperLoop dedup pinCache = go
  where
    go = do
      threadDelay 5_000_000
      _ <- sweepDedup dedup `catch` (\(_ :: SomeException) -> pure 0)
      _ <- sweepChallengePinCache pinCache `catch` (\(_ :: SomeException) -> pure 0)
      go

startAllListeners ::
  ConfigStore ->
  DedupCache ->
  MuxRuntime ->
  BackendRegistry ->
  TelemetryHandle ->
  PolicyRunner ->
  [ListenerConfig] ->
  IO (Either Text (Map Text Int, [Socket], [Async ()]))
startAllListeners store dedup muxRt reg tel runner = go Map.empty [] []
  where
    go ports socks workers [] = pure (Right (ports, socks, workers))
    go ports socks workers (lc : rest) = do
      eOne <- startOneListener store dedup muxRt reg tel runner lc
      case eOne of
        Left err -> do
          mapM_ cancel workers
          mapM_ (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) socks
          pure (Left err)
        Right (boundPort, sock, worker) ->
          go (Map.insert (lcName lc) boundPort ports) (sock : socks) (worker : workers) rest

startOneListener ::
  ConfigStore ->
  DedupCache ->
  MuxRuntime ->
  BackendRegistry ->
  TelemetryHandle ->
  PolicyRunner ->
  ListenerConfig ->
  IO (Either Text (Int, Socket, Async ()))
startOneListener store dedup muxRt reg tel runner lc =
  let handler peer raw = handleRawPacket store dedup muxRt reg tel runner (lcTransport lc) (lcRole lc) peer raw
   in case lcTransport lc of
        TransportUDP -> Right <$> startUdpListener (lcHost lc) (lcPort lc) handler
        TransportTCP -> Right <$> startTcpListener (lcHost lc) (lcPort lc) handler
        TransportRadSec ->
          case lcTls lc of
            Nothing -> pure (Left ("RadSec listener " <> lcName lc <> " missing tls configuration"))
            Just tlsCfg -> startRadSecListener (lcHost lc) (lcPort lc) tlsCfg handler

-- | Shared hot-path packet pipeline for UDP, TCP (RFC 6613), and RadSec (RFC 6614).
handleRawPacket ::
  ConfigStore ->
  DedupCache ->
  MuxRuntime ->
  BackendRegistry ->
  TelemetryHandle ->
  PolicyRunner ->
  TransportKind ->
  ListenerRole ->
  PeerAddr ->
  ByteString ->
  IO (Maybe ByteString)
handleRawPacket store dedup muxRt reg tel runner transport role peer raw = do
  tStart <- getMonotonicTimeNSec
  rcfg <- readConfigStore store
  let dict = rcfgDictionary rcfg
      clients = cfgClients (rcfgRaw rcfg)
  case matchClient clients peer transport role of
    Nothing -> do
      recordCounter tel "airdash.packets.unknown_client" 1 [("peer", paHost peer)]
      pure Nothing
    Just ctx ->
      case decodePacket raw of
        Left _ -> do
          recordCounter tel "airdash.packets.malformed" 1 [("client", unClientId (cdId (rcClient ctx)))]
          pure Nothing
        Right pkt ->
          withSpan
            tel
            Nothing
            "radius.handle_packet"
            SpanKindServer
            [ ("radius.code", T.pack (show (pktCode pkt)))
            , ("radius.client", unClientId (cdId (rcClient ctx)))
            , ("radius.transport", T.pack (show transport))
            ]
            $ \spanCtx attrsVar -> do
              recordCounter tel "airdash.packets.received" 1 [("code", T.pack (show (pktCode pkt)))]
              if pktCode pkt == StatusServer
                then case handleStatusServer dict ctx pkt of
                  Nothing -> do
                    recordCounter tel "airdash.status_server.rejected" 1 []
                    pure Nothing
                  Just replyPkt -> do
                    recordCounter tel "airdash.status_server.ok" 1 []
                    pure (Just (encodePacket replyPkt))
                else do
                  let secret = cdSecret (rcClient ctx)
                      authOk = verifyRequestAuth secret pkt
                      authForHmac =
                        if usesZeroAuthRequestHash (pktCode pkt)
                          then zeroAuthenticator
                          else pktAuthenticator pkt
                      maOk =
                        case validateEapSecurity dict secret authForHmac pkt of
                          Right () -> True
                          Left _ -> False
                  if not (authOk && maOk)
                    then do
                      recordCounter tel "airdash.packets.auth_failed" 1 [("client", unClientId (cdId (rcClient ctx)))]
                      emitLog tel (Just spanCtx) LogWarn "Packet failed authenticator or Message-Authenticator check" []
                      pure Nothing
                    else do
                      let dKey =
                            DedupKey
                              { dkClientAddr = paHost peer
                              , dkClientPort = paPort peer
                              , dkPacketCode = codeToWord8 (pktCode pkt)
                              , dkPacketId = pktId pkt
                              , dkAuthenticator = unAuthenticator (pktAuthenticator pkt)
                              }
                      dRes <- checkAndRegister dedup dKey
                      case dRes of
                        DedupDuplicateInFlight -> do
                          recordCounter tel "airdash.dedup.inflight_drop" 1 []
                          pure Nothing
                        DedupCachedReply cached -> do
                          recordCounter tel "airdash.dedup.cache_hit" 1 []
                          pure (Just cached)
                        DedupNew ->
                          ( do
                              decision <- runner rcfg muxRt reg ctx spanCtx attrsVar pkt
                              mReplyPkt <- realizeDecision dict (rcfgUpstreams rcfg) muxRt ctx spanCtx pkt decision
                              tEnd <- getMonotonicTimeNSec
                              let latMs = if tEnd >= tStart then fromIntegral (tEnd - tStart) / 1_000_000.0 else 0.0
                              recordHistogram tel "airdash.request.duration_ms" latMs [("client", unClientId (cdId (rcClient ctx)))]
                              case mReplyPkt of
                                Nothing -> do
                                  cancelDedup dedup dKey
                                  pure Nothing
                                Just replyPkt -> do
                                  let encoded = encodePacket replyPkt
                                  completeDedup dedup dKey encoded
                                  recordCounter tel "airdash.packets.sent" 1 [("code", T.pack (show (pktCode replyPkt)))]
                                  pure (Just encoded)
                          )
                            `onException` cancelDedup dedup dKey
