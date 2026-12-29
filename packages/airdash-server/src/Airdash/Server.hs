{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}
{-# OPTIONS_GHC -O2 #-}

-- |
-- Module      : Airdash.Server
-- Description : Top-level RADIUS server lifecycle, hot-reload, and packet pipeline
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Orchestrates UDP, TCP (RFC 6613), and RadSec (RFC 6614) listeners,
-- per-client token-bucket rate limiting, RFC 5080 deduplication,
-- Blast-RADIUS / RFC 5176 security validation, policy execution, and
-- zero-downtime configuration and TLS certificate reloads.
module Airdash.Server
  ( AirdashServer
  , runServerFromConfig
  , runServerWithPolicy
  , runServerWithPolicyExt
  , startServer
  , stopServer
  , stopServerWithTimeout
  , isServerDraining
  , serverInFlightCount
  , sdNotify
  , reloadServer
  , reloadServerFromFile
  , reloadTlsCertificates
  , serverBoundPorts
  , serverAdminPort
  , serverSessionTable
  , serverChallengePinCache
  , serverClusterStore
  , serverClientStore
  , serverDetailWal
  , serverTelemetry
  , serverHealthTracker
  , serverConfigStore
  , serverPoolManager
  , serverBackendRegistry
  , setServerConfigPath
  , setServerAdminExtraRoute
  , serverDrainUpstream
  , serverUndrainUpstream
  , sendReverseCoa
  , serverReverseCoaConnCount

    -- * RFC 5176 CoA\/Disconnect Origination & Authorize-Only State
  , CoaOriginateKind (..)
  , CoaOriginateResult (..)
  , originateCoaForSession
  , originateCoaForUser
  , serverLookupAuthorizeOnlyState
  , serverConsumeAuthorizeOnlyState

    -- * Pure RFC Validation Helpers
  , isPacketAllowedForRole
  , validateCoaEventTimestamp
  , validateCoaEventTimestampWithCause
  , detectProxyLoop
  , isValidRealmSyntax
  , isRealmAllowed
  , checkPacketRealmAllowlist
  ) where

import Airdash.ClientStore
  ( ClientStore
  , SecondarySecret (..)
  , csDeleteClient
  , csGetClient
  , csListClientDefs
  , csListClients
  , csLookupClient
  , csRotateClientSecret
  , csSetStaticClients
  , csUpsertClient
  , newClientStore
  , redactManagedClient
  , selectClientSecret
  )
import Airdash.Cluster.State
  ( ClusterStateStore (..)
  , localOnlyClusterStore
  , newRedisClusterStateStore
  )
import Control.Concurrent (MVar, newMVar, threadDelay, withMVar)
import Control.Concurrent.Async (Async, async, uninterruptibleCancel, waitCatch)
import Control.Concurrent.STM (TVar, atomically, modifyTVar', newTVarIO, readTVar, readTVarIO, retry, writeTVar)
import Control.Exception (IOException, SomeAsyncException, SomeException, bracket, bracketOnError, catch, finally, fromException, mask, mask_, onException, throwIO, try)
import Control.Monad (unless, when)
import Data.Aeson (FromJSON (..), ToJSON (..), Value (..), eitherDecodeStrict', object, withObject, (.!=), (.:), (.:?), (.=))
import Data.Aeson.Key qualified as AKey
import Data.Aeson.KeyMap qualified as AKM
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Char (isAscii, isAsciiLower, isAsciiUpper, isDigit)
import Data.Hashable (hash)
import Data.IntMap.Strict (IntMap)
import Data.IntMap.Strict qualified as IntMap
import Data.List (find)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe, isJust)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Time (NominalDiffTime, UTCTime, addUTCTime, getCurrentTime)
import Data.Time.Clock.POSIX (posixSecondsToUTCTime, utcTimeToPOSIXSeconds)
import Data.Vector qualified as V
import Data.Word (Word32, Word64)
import Data.X509 qualified as X509
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict.Compile (lookupByName)
import Network.ProtoDict.Types (AttrDef (..), AttrOid (..), Dictionary)
import Network.Radius'.Attribute (getAttrByName, getAttrsByName, setAttrByName)
import Network.Radius'.Crypto
import Network.Radius'.NAI (naiRoutingRealm, normaliseNai, parseNai)
import Network.Radius'.Types
import Network.Radius'.Wire
  ( decodePacketWithMaxLen
  , decodeRadius11PacketWithMaxLen
  , encodePacketWithMaxLen
  , encodeRadius11PacketWithMaxLen
  , maxPacketLength
  , maxStreamPacketLength
  )
import Network.Socket (Socket)
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import System.Environment (lookupEnv)
import System.Timeout (timeout)
import Text.Printf (printf)
import Text.Read (readMaybe)
import Airdash.Accounting.Detail
import Airdash.Accounting.Session
import Airdash.Admin
import Airdash.Auth.Backend
import Airdash.Client (ClientExchangeResult (..), ClientTarget (..), buildClientRequestWithMaxLen, sendClientRequest)
import Airdash.Config
import Airdash.EAP.Server
  ( EapSessionStore
  , EapStepOutcome (..)
  , closeEapSessionStore
  , handleEapPacket
  , newEapSessionStore
  , sweepEapSessions
  )
import Airdash.Mux
import Airdash.Mux.ChallengePin
import Airdash.Mux.Dedup
import Airdash.Policy (Policy, PolicyExt)
import Airdash.Retransmit (RetransmitPolicy (..), defaultRfc5080Policy, singleShotPolicy)
import Airdash.StatusServer
import Airdash.Telemetry
import Airdash.Telemetry.Prometheus (packetCodeMetricLabel)
import Airdash.Telemetry.Types (SpanContext, SpanKind (..), TelemetryConfig (..))
import Airdash.Transport
import Airdash.Transport.RadSec
  ( RadSecServerContext
  , RadSecSessionInfo (..)
  , buildServerRadSecContext
  , radSecProtocolVersion
  , startRadSecListenerBidirectional
  )
import Airdash.Transport.ReverseCoa
  ( recordSessionAffinity
  , registerReverseCoaConn
  , reverseCoaActiveConnCount
  , sendReverseCoaPacket
  , unregisterReverseCoaConn
  )
import Airdash.Transport.Stream (StreamListenerLimits (..))
import Airdash.Transport.TCP (startTcpListenerWithLimits)
import Airdash.Transport.UDP
  ( ShardedCounter
  , newShardedCounter
  , shardedReadTotal
  , shardedRelease
  , shardedTryAcquire
  , startUdpListenerReusePortResolved
  )
import Airdash.Transport.Discovery
  ( DynamicPeerManager
  , discoverAndSendRadSec
  , startDynamicPeerManager
  , stopDynamicPeerManager
  )
import Airdash.Types

data ClientTokenBucket = ClientTokenBucket
  { ctbTokens :: !Double
  , ctbLastNs :: !Word64
  }

data ShardedBuckets = ShardedBuckets
  { sbShards :: !(IntMap (TVar (Map (ClientId, Text) ClientTokenBucket)))
  , sbCount :: !Int
  }

newShardedBuckets :: Int -> IO ShardedBuckets
newShardedBuckets rawN = do
  let n = max 1 rawN
  pairs <- traverse (\i -> (i,) <$> newTVarIO Map.empty) [0 .. n - 1]
  pure (ShardedBuckets (IntMap.fromList pairs) n)

shardFor :: ShardedBuckets -> (ClientId, Text) -> TVar (Map (ClientId, Text) ClientTokenBucket)
shardFor sb key =
  let idx = abs (hash key) `mod` sbCount sb
   in case IntMap.lookup idx (sbShards sb) of
        Just tv -> tv
        Nothing -> snd (IntMap.findMin (sbShards sb))

data TrafficControl = TrafficControl
  { tcRateLimiter :: !ShardedBuckets
  , tcAuthFail :: !ShardedBuckets
  , tcDelayedRejects :: !(TVar Int)
  }

newTrafficControl :: IO TrafficControl
newTrafficControl =
  TrafficControl
    <$> newShardedBuckets 16
    <*> newShardedBuckets 16
    <*> newTVarIO 0

type PolicyRunner =
  RuntimeConfig ->
  MuxRuntime ->
  BackendRegistry ->
  RequestContext ->
  SpanContext ->
  TVar [(Text, Text)] ->
  Packet ->
  IO PacketDecision

-- | Opaque handle to a running Airdash RADIUS server instance.
data AirdashServer = AirdashServer
  { srvConfigStore :: !ConfigStore
  , srvClientStore :: !ClientStore
  , srvCluster :: !ClusterStateStore
  , srvEapStore :: !EapSessionStore
  , srvDedup :: !DedupCache
  , srvCoaDedup :: !DedupCache
  , srvChallengePin :: !ChallengePinCache
  , srvSessions :: !SessionTable
  , srvAuthzOnly :: !AuthorizeOnlyStore
  , srvPoolMgr :: !UpstreamPoolManager
  , srvBackends :: !BackendRegistry
  , srvHealth :: !HealthTracker
  , srvMux :: !MuxRuntime
  , srvTelemetry :: !TelemetryHandle
  , srvTrafficControl :: !TrafficControl
  , srvInFlight :: !ShardedCounter
  , srvUdpInFlight :: !ShardedCounter
  , srvListenerStopping :: !(TVar Bool)
  , srvDraining :: !(TVar Bool)
  , srvForceClose :: !(TVar Bool)
  , srvRadSecTls :: !(Map Text (TVar RadSecServerContext))
  , srvBoundPorts :: !(Map Text Int)
  , srvUdpSockets :: ![Socket]
  , srvStreamSockets :: ![Socket]
  , srvUdpWorkers :: ![Async ()]
  , srvStreamWorkers :: ![Async ()]
  , srvSweeper :: !(Async ())
  , srvReloadLock :: !(MVar ())
  , srvHasUdpListeners :: !Bool
  , srvAdmin :: !(Maybe AdminHandle)
  , srvDetailWal :: !(Maybe DetailWal)
  , srvDiscovery :: !(Maybe DynamicPeerManager)
  , srvConfigPath :: !(TVar (Maybe FilePath))
  , srvAdminExtraRoute :: !(TVar (ByteString -> [Text] -> [(Text, Text)] -> ByteString -> IO (Maybe (Int, Value))))
  }

-- | Return the map from configured listener name to bound OS port number.
serverBoundPorts :: AirdashServer -> Map Text Int
serverBoundPorts = srvBoundPorts

-- | Return the OS-bound TCP port of the optional Admin HTTP(S) API listener, if enabled.
serverAdminPort :: AirdashServer -> Maybe Int
serverAdminPort = fmap adminBoundPort . srvAdmin

-- | Return the server's sharded RFC 5176 accounting 't:SessionTable'.
serverSessionTable :: AirdashServer -> SessionTable
serverSessionTable = srvSessions

-- | Return the server's sharded @Access-Challenge@ @State@ pinning cache.
serverChallengePinCache :: AirdashServer -> ChallengePinCache
serverChallengePinCache = srvChallengePin

-- | Return the server's active 't:ClusterStateStore' (local-only or Redis\/Valkey; Issue #169).
serverClusterStore :: AirdashServer -> ClusterStateStore
serverClusterStore = srvCluster

-- | Return the server's runtime NAS 't:ClientStore' (Issue #168).
serverClientStore :: AirdashServer -> ClientStore
serverClientStore = srvClientStore

-- | Return the server's optional durable disk-backed RFC 2866 accounting WAL ('t:DetailWal').
serverDetailWal :: AirdashServer -> Maybe DetailWal
serverDetailWal = srvDetailWal

-- | Non-destructively look up an active server-originated @Authorize-Only@ @State@ token.
serverLookupAuthorizeOnlyState :: AirdashServer -> ClientId -> ByteString -> IO (Maybe SessionRecord)
serverLookupAuthorizeOnlyState srv = lookupAuthorizeOnlyState (srvAuthzOnly srv)

-- | Atomically look up and consume a one-time server-originated @Authorize-Only@ @State@ token.
serverConsumeAuthorizeOnlyState :: AirdashServer -> ClientId -> ByteString -> IO (Maybe SessionRecord)
serverConsumeAuthorizeOnlyState srv = consumeAuthorizeOnlyState (srvAuthzOnly srv)

-- | Return the server's active 't:TelemetryHandle'.
serverTelemetry :: AirdashServer -> TelemetryHandle
serverTelemetry = srvTelemetry

-- | Return the server's upstream 'HealthTracker'.
serverHealthTracker :: AirdashServer -> HealthTracker
serverHealthTracker = srvHealth

-- | Return the server's atomic 't:ConfigStore'.
serverConfigStore :: AirdashServer -> ConfigStore
serverConfigStore = srvConfigStore

-- | Return the server's 'UpstreamPoolManager'.
serverPoolManager :: AirdashServer -> UpstreamPoolManager
serverPoolManager = srvPoolMgr

-- | Return the server's 'BackendRegistry' for dynamic backend inspection or registration.
serverBackendRegistry :: AirdashServer -> BackendRegistry
serverBackendRegistry = srvBackends

-- | Associate a YAML configuration file path with this running server so
-- @POST \/v1\/reload@ on the Admin HTTP API reloads from disk via 'reloadServerFromFile'.
setServerConfigPath :: AirdashServer -> FilePath -> IO ()
setServerConfigPath srv fp = atomically (writeTVar (srvConfigPath srv) (Just fp))

-- | Register an extension route handler on the server's Admin HTTP(S) listener
-- (invoked for routes not handled by built-in @\/healthz@, @\/readyz@, or @\/v1\/*@ handlers).
setServerAdminExtraRoute ::
  AirdashServer ->
  (ByteString -> [Text] -> [(Text, Text)] -> ByteString -> IO (Maybe (Int, Value))) ->
  IO ()
setServerAdminExtraRoute srv fn = atomically (writeTVar (srvAdminExtraRoute srv) fn)

-- | Administratively drain (quarantine) an upstream 't:TargetId' so new requests
-- skip it while in-flight requests finish. Returns @False@ if unknown.
serverDrainUpstream :: AirdashServer -> TargetId -> IO Bool
serverDrainUpstream srv = drainTarget (srvHealth srv)

-- | Clear administrative drain on an upstream 't:TargetId'. Returns @False@ if unknown.
serverUndrainUpstream :: AirdashServer -> TargetId -> IO Bool
serverUndrainUpstream srv = undrainTarget (srvHealth srv)

-- | Send a server-originated @CoA-Request@ or @Disconnect-Request@ backwards
-- over an active peer-initiated RadSec TLS connection for @cid@
-- (@draft-ietf-radext-reverse-coa-08@).
sendReverseCoa ::
  AirdashServer ->
  ClientId ->
  Packet ->
  Int ->
  IO (Either Text Packet)
sendReverseCoa srv cid reqPkt timeoutMs = do
  rcfg <- readConfigStore (srvConfigStore srv)
  case find (\c -> cdId c == cid) (cfgClients (rcfgRaw rcfg)) of
    Nothing -> pure (Left ("Unknown reverse-CoA client: " <> unClientId cid))
    Just client ->
      sendReverseCoaPacket (mrReverseCoa (srvMux srv)) (rcfgDictionary rcfg) client reqPkt timeoutMs

-- | Return the number of active reverse-CoA-capable RadSec connections registered
-- for @cid@.
serverReverseCoaConnCount :: AirdashServer -> ClientId -> IO Int
serverReverseCoaConnCount srv = reverseCoaActiveConnCount (mrReverseCoa (srvMux srv))

-- | Kind of server-originated RFC 5176 Dynamic Authorization request.
data CoaOriginateKind
  = CoaKindDisconnect
  -- ^ RFC 5176 @Disconnect-Request@ (code 40) to terminate an active session.
  | CoaKindChange
  -- ^ RFC 5176 @CoA-Request@ (code 43) to update session attributes in place.
  | CoaKindAuthorizeOnly
  -- ^ RFC 5176 @CoA-Request@ (code 43) carrying @Service-Type = Authorize-Only@ (17)
  -- and a tracked 16-octet CSPRNG @State@ token to trigger NAS re-authorization.
  deriving stock (Eq, Ord, Show)

coaKindLabel :: CoaOriginateKind -> Text
coaKindLabel CoaKindDisconnect = "disconnect"
coaKindLabel CoaKindChange = "change"
coaKindLabel CoaKindAuthorizeOnly = "authorize-only"

coaKindRequestCode :: CoaOriginateKind -> PacketCode
coaKindRequestCode CoaKindDisconnect = DisconnectRequest
coaKindRequestCode CoaKindChange = CoARequest
coaKindRequestCode CoaKindAuthorizeOnly = CoARequest

-- | Outcome of a single server-originated RFC 5176 CoA or Disconnect transaction.
data CoaOriginateResult = CoaOriginateResult
  { corSessionId :: !Text
  -- ^ Targeted @Acct-Session-Id@.
  , corClientId :: !ClientId
  -- ^ NAS 't:ClientId' associated with the session.
  , corTransport :: !Text
  -- ^ Selected delivery transport (@\"reverse-coa\"@ or @\"udp\"@).
  , corTarget :: !Text
  -- ^ Target NAS address or Reverse-CoA tunnel identifier.
  , corRequestCode :: !PacketCode
  -- ^ Originated RADIUS request code ('DisconnectRequest' or 'CoARequest').
  , corResponseCode :: !(Maybe PacketCode)
  -- ^ Received NAS response code, or @Nothing@ on dry-run or transport error.
  , corAck :: !Bool
  -- ^ @True@ if the NAS responded with 'DisconnectAck' or 'CoAAck'.
  , corErrorCause :: !(Maybe Word32)
  -- ^ Optional RFC 5176 @Error-Cause@ code extracted from a NAK response.
  , corError :: !(Maybe Text)
  -- ^ Optional local validation, configuration, or transport error message.
  , corStateHex :: !(Maybe Text)
  -- ^ Hex-encoded @State@ token when originating 'CoaKindAuthorizeOnly'.
  , corDryRun :: !Bool
  -- ^ @True@ if no packet was transmitted (preview only).
  , corAttrs :: ![(Text, Text)]
  -- ^ Ordered attribute name\/value pairs included in the originated packet.
  }
  deriving stock (Eq, Show)

instance ToJSON CoaOriginateResult where
  toJSON r =
    object
      [ "session_id" .= corSessionId r
      , "client_id" .= unClientId (corClientId r)
      , "transport" .= corTransport r
      , "target" .= corTarget r
      , "request_code" .= show (corRequestCode r)
      , "response_code" .= fmap show (corResponseCode r)
      , "ack" .= corAck r
      , "error_cause" .= corErrorCause r
      , "error" .= corError r
      , "state_hex" .= corStateHex r
      , "dry_run" .= corDryRun r
      , "attrs" .= [k <> "=" <> v | (k, v) <- corAttrs r]
      ]

bytesToHexText :: ByteString -> Text
bytesToHexText = T.concat . map (\b -> T.pack (printf "%02x" b)) . BS.unpack

-- | Originate an RFC 5176 @Disconnect-Request@ or @CoA-Request@ toward the NAS
-- owning @rec@. Prefers an active Reverse-CoA RadSec tunnel when the client has
-- 'cdReverseCoa' enabled and at least one live connection; otherwise falls back
-- to RFC 5176 UDP CoA on 'cdCoaPort' (default @3799@) using 'cdCoaSecret'
-- (fallback 'cdSecret').
originateCoaForSession ::
  AirdashServer ->
  CoaOriginateKind ->
  SessionRecord ->
  [(Text, Text)] ->
  Int ->
  Bool ->
  IO CoaOriginateResult
originateCoaForSession srv kind rec extraAttrs rawTimeoutMs dryRun = do
  rcfg <- readConfigStore (srvConfigStore srv)
  let dict = rcfgDictionary rcfg
      reqCode = coaKindRequestCode kind
      cid = srClientId rec
      mClient = find (\c -> cdId c == cid) (cfgClients (rcfgRaw rcfg))
      timeoutMs = max 250 (if rawTimeoutMs <= 0 then 3000 else rawTimeoutMs)
  nowUtc <- getCurrentTime
  let nowEpoch :: Word32
      nowEpoch = fromIntegral (max (0 :: Integer) (floor (utcTimeToPOSIXSeconds nowUtc)))
  mStateHex <-
    case kind of
      CoaKindAuthorizeOnly
        | dryRun -> pure (Just "00000000000000000000000000000000")
        | otherwise -> do
            stBytes <- issueAuthorizeOnlyState (srvAuthzOnly srv) cid rec
            pure (Just (bytesToHexText stBytes))
      _ -> pure Nothing
  let baseAttrs =
        [("Acct-Session-Id", srAcctSessionId rec)]
          <> maybe [] (\u -> [("User-Name", u)]) (srUserName rec)
          <> maybe [] (\n -> [("NAS-Identifier", n)]) (srNasIdentifier rec)
          <> maybe [] (\ip -> [("NAS-IP-Address", ip)]) (srNasIpAddress rec)
          <> maybe [] (\ip -> [("Framed-IP-Address", ip)]) (srFramedIpAddress rec)
          <> [("Event-Timestamp", T.pack (show nowEpoch))]
          <> case mStateHex of
            Just hex -> [("Service-Type", "17"), ("State", "0x" <> hex)]
            Nothing -> []
          <> extraAttrs
      mkResult trans tgt mResp ack mCause mErr =
        CoaOriginateResult
          { corSessionId = srAcctSessionId rec
          , corClientId = cid
          , corTransport = trans
          , corTarget = tgt
          , corRequestCode = reqCode
          , corResponseCode = mResp
          , corAck = ack
          , corErrorCause = mCause
          , corError = mErr
          , corStateHex = mStateHex
          , corDryRun = dryRun
          , corAttrs = baseAttrs
          }
  case mClient of
    Nothing -> do
      let errMsg = "No configured client found for session client_id=" <> unClientId cid
      recordCounter (srvTelemetry srv) "airdash.coa.originated" 1 [("kind", coaKindLabel kind), ("transport", "none"), ("outcome", "error")]
      pure (mkResult "none" "" Nothing False Nothing (Just errMsg))
    Just client -> do
      revConns <-
        if cdReverseCoa client
          then serverReverseCoaConnCount srv cid
          else pure 0
      let useReverseCoa = cdReverseCoa client && revConns > 0
          udpHost =
            let ph = paHost (srPeer rec)
             in if not (T.null ph)
                  then ph
                  else fromMaybe (fromMaybe "" (srNasIpv6Address rec)) (srNasIpAddress rec)
          udpPort = fromMaybe 3799 (cdCoaPort client)
          udpSecret = fromMaybe (cdSecret client) (cdCoaSecret client)
          transLabel = if useReverseCoa then "reverse-coa" else "udp"
          targetLabel =
            if useReverseCoa
              then "reverse-coa:" <> unClientId cid
              else udpHost <> ":" <> T.pack (show udpPort)
      reqAuth <- generateRequestAuthenticator
      let pid = if BS.null (unAuthenticator reqAuth) then 1 else BS.index (unAuthenticator reqAuth) 0
          maxLen = if useReverseCoa then maxStreamPacketLength else maxPacketLength
          pktSecret = if useReverseCoa then cdSecret client else udpSecret
      case buildClientRequestWithMaxLen maxLen dict pktSecret reqCode pid reqAuth True baseAttrs of
        Left buildErr -> do
          recordCounter (srvTelemetry srv) "airdash.coa.originated" 1 [("kind", coaKindLabel kind), ("transport", transLabel), ("outcome", "error")]
          pure (mkResult transLabel targetLabel Nothing False Nothing (Just buildErr))
        Right builtPkt
          | dryRun ->
              pure (mkResult transLabel targetLabel Nothing False Nothing Nothing)
          | useReverseCoa -> do
              eResp <- sendReverseCoa srv cid builtPkt timeoutMs
              finaliseCoaOutcome dict transLabel targetLabel mkResult eResp
          | T.null udpHost -> do
              let errMsg = "Session has no reachable NAS IP/peer host for UDP CoA origination"
              recordCounter (srvTelemetry srv) "airdash.coa.originated" 1 [("kind", coaKindLabel kind), ("transport", "udp"), ("outcome", "error")]
              pure (mkResult "udp" targetLabel Nothing False Nothing (Just errMsg))
          | otherwise -> do
              let target =
                    ClientTarget
                      { ctHost = T.unpack udpHost
                      , ctPort = udpPort
                      , ctSecret = udpSecret
                      , ctTransport = TransportUDP
                      , ctTls = Nothing
                      }
                  policy =
                    defaultRfc5080Policy
                      { rpInitialTimeoutMs = min 1000 timeoutMs
                      , rpMaxTimeoutMs = timeoutMs
                      , rpMaxCount = 2
                      , rpMaxDurationMs = timeoutMs
                      , rpUpdateAcctDelayTime = False
                      }
              eEx <- sendClientRequest dict target policy (Just pid) True reqCode baseAttrs (\_ _ -> pure ())
              case eEx of
                Left err -> finaliseCoaOutcome dict "udp" targetLabel mkResult (Left err)
                Right cer -> finaliseCoaOutcome dict "udp" targetLabel mkResult (Right (cerResponse cer))
  where
    finaliseCoaOutcome dict transLabel targetLabel mkResult eResp =
      case eResp of
        Left err -> do
          recordCounter (srvTelemetry srv) "airdash.coa.originated" 1 [("kind", coaKindLabel kind), ("transport", transLabel), ("outcome", "error")]
          pure (mkResult transLabel targetLabel Nothing False Nothing (Just err))
        Right respPkt -> do
          let isAck = pktCode respPkt == DisconnectAck || pktCode respPkt == CoAAck
              mCause =
                case getAttrByName dict "Error-Cause" respPkt of
                  Right (Just (ValWord32 w)) -> Just w
                  _ -> Nothing
              outcomeLbl = if isAck then "ack" else "nak"
          recordCounter (srvTelemetry srv) "airdash.coa.originated" 1 [("kind", coaKindLabel kind), ("transport", transLabel), ("outcome", outcomeLbl)]
          pure (mkResult transLabel targetLabel (Just (pktCode respPkt)) isAck mCause Nothing)

-- | Originate an RFC 5176 CoA or Disconnect request against every active session
-- belonging to @uname@ in the server's 't:SessionTable'.
originateCoaForUser ::
  AirdashServer ->
  CoaOriginateKind ->
  Text ->
  [(Text, Text)] ->
  Int ->
  Bool ->
  IO [CoaOriginateResult]
originateCoaForUser srv kind uname extraAttrs timeoutMs dryRun = do
  recs <- lookupSessionsByUser (srvSessions srv) uname
  mapM (\rec -> originateCoaForSession srv kind rec extraAttrs timeoutMs dryRun) recs

-- | Start an Airdash server using the routes compiled from an 't:AirdashConfig'.
runServerFromConfig :: AirdashConfig -> IO (Either Text AirdashServer)
runServerFromConfig cfg = startServer cfg Nothing

-- | Start an Airdash server with a custom pure Haskell 'Policy'.
runServerWithPolicy :: AirdashConfig -> Policy -> IO (Either Text AirdashServer)
runServerWithPolicy cfg customPol = startServer cfg (Just customPol)

-- | Start an Airdash server with an extensible pure Haskell 'PolicyExt'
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

-- | Start an Airdash server from an 't:AirdashConfig', optionally overriding
-- the YAML-compiled routes with a custom 'Policy'.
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
startServerWithDict dict cfg mCustomPolicy runner =
  bracketOnError newBackendRegistry closeBackendRegistry $ \backendReg -> do
    eBackends <- loadConfiguredBackends backendReg (cfgBackends cfg)
    case eBackends of
      Left err -> do
        closeBackendRegistry backendReg
        pure (Left err)
      Right () -> do
        store <- newConfigStore dict cfg mCustomPolicy
        dedup <- newDedupCache (dcShards (cfgDedup cfg)) (dcTtlSeconds (cfgDedup cfg)) (dcMaxEntriesPerShard (cfgDedup cfg))
        let coaDedupTtl = max (dcTtlSeconds (cfgDedup cfg)) (2 * max 1 (secCoaReplayWindowSec (cfgSecurity cfg)))
        clientStore <- newClientStore (cfgClients cfg)
        coaDedup <- newDedupCache (dcShards (cfgDedup cfg)) coaDedupTtl (dcMaxEntriesPerShard (cfgDedup cfg))
        pinCache <- newChallengePinCacheBounded (spShards (cfgStatePin cfg)) (spTtlSeconds (cfgStatePin cfg)) (spMaxEntriesPerShard (cfgStatePin cfg))
        sessionTbl <- newSessionTableBounded (scShards (cfgSessions cfg)) (scTtlSeconds (cfgSessions cfg)) (scMaxEntriesPerShard (cfgSessions cfg))
        authzStore <- newAuthorizeOnlyStore defaultAuthorizeOnlyTtlSec defaultMaxAuthorizeOnlyEntries
        clusterStore <-
          if ccEnabled (cfgCluster cfg)
            then newRedisClusterStateStore (cfgCluster cfg)
            else pure localOnlyClusterStore
        bracketOnError (startTelemetry (cfgTelemetry cfg)) shutdownTelemetry $ \tel -> do
          when (ccEnabled (cfgCluster cfg)) $ do
            let onFallback op = recordCounter tel "airdash.cluster.fallback" 1 [("op", op)]
            attachChallengePinCluster
              pinCache
              ( Just
                  ChallengePinClusterHooks
                    { cpchPut = \cid st tid ttl -> do
                        e <- cssPutChallengePin clusterStore cid st tid ttl
                        case e of
                          Left _ -> onFallback "put_challenge_pin"
                          Right () -> recordCounter tel "airdash.cluster.ops" 1 [("op", "put_challenge_pin")]
                    , cpchLookup = \cid st -> do
                        e <- cssLookupChallengePin clusterStore cid st
                        case e of
                          Left _ -> onFallback "lookup_challenge_pin" >> pure Nothing
                          Right m -> recordCounter tel "airdash.cluster.ops" 1 [("op", "lookup_challenge_pin")] >> pure m
                    }
              )
            attachSessionCluster
              sessionTbl
              ( Just
                  SessionClusterHooks
                    { schPut = \rec ttl -> do
                        e <- cssPutSession clusterStore rec ttl
                        case e of
                          Left _ -> onFallback "put_session"
                          Right () -> recordCounter tel "airdash.cluster.ops" 1 [("op", "put_session")]
                    , schLookup = \sid -> do
                        e <- cssLookupSession clusterStore sid
                        case e of
                          Left _ -> onFallback "lookup_session" >> pure Nothing
                          Right m -> recordCounter tel "airdash.cluster.ops" 1 [("op", "lookup_session")] >> pure m
                    , schDelete = \sid -> do
                        e <- cssDeleteSession clusterStore sid
                        case e of
                          Left _ -> onFallback "delete_session"
                          Right () -> recordCounter tel "airdash.cluster.ops" 1 [("op", "delete_session")]
                    }
              )
          bracketOnError
            ( newUpstreamPoolManagerWithConfig
                (cfgSecurity cfg)
                (\tid reason -> recordCounter tel "airdash.upstream.packets_dropped" 1 [("target", unTargetId tid), ("reason", reason)])
                (cfgUpstreams cfg)
            )
            closeUpstreamPoolManager
            $ \poolMgr ->
              bracketOnError (startHealthTracker dict poolMgr tel (cfgUpstreams cfg)) stopHealthTracker $ \health -> do
                muxRt <- newMuxRuntime poolMgr health pinCache tel
                setMuxSecurity muxRt (cfgSecurity cfg)
                setMuxClients muxRt (cfgClients cfg)
                setMuxAttrFilters muxRt (cfgAttrFilters cfg)
                eapStore <- newEapSessionStore
                setMuxEapHandler muxRt $ \d ecfg c p -> do
                  outcome <- handleEapPacket d eapStore backendReg ecfg c p
                  pure $ case outcome of
                    EapStepChallenge avps -> DecisionRespond (Packet AccessChallenge (pktId p) (pktAuthenticator p) avps)
                    EapStepAccept avps -> DecisionAccept avps
                    EapStepReject avps -> DecisionReject avps

                inFlightVar <- newShardedCounter
                udpInFlightVar <- newShardedCounter
                listenerStoppingVar <- newTVarIO False
                drainingVar <- newTVarIO False
                forceCloseVar <- newTVarIO False
                trafficCtl <- newTrafficControl
                setUpstreamReverseCoaHandler poolMgr $ \ud raw ->
                  let upPeer = PeerAddr (T.pack (udHost ud)) (udPort ud)
                      upClient =
                        ClientDef
                          { cdId = ClientId ("upstream:" <> unTargetId (udId ud))
                          , cdName = "Upstream " <> unTargetId (udId ud)
                          , cdAddress = "*"
                          , cdSecret = upstreamSecret ud
                          , cdCertMatch = Nothing
                          , cdReverseCoa = True
                          , cdCoaPort = Nothing
                          , cdCoaSecret = Nothing
                          , cdAttrFilter = Nothing
                          }
                      upCtx =
                        RequestContext
                          { rcClient = upClient
                          , rcPeer = upPeer
                          , rcTransport = TransportRadSec
                          , rcRole = RoleCoA
                          , rcProtocolVersion = Radius10
                          , rcFipsMode = secFipsMode (cfgSecurity cfg)
                          }
                      upLc =
                        ListenerConfig
                          { lcName = "upstream-reverse-coa:" <> unTargetId (udId ud)
                          , lcHost = udHost ud
                          , lcPort = udPort ud
                          , lcTransport = TransportRadSec
                          , lcRole = RoleCoA
                          , lcTls = udTls ud
                          , lcIpv6Only = Nothing
                          , lcMaxPacketLength = udMaxPacketLength ud
                          }
                   in handleRawPacketWithContext store clientStore dedup coaDedup sessionTbl authzStore muxRt backendReg tel inFlightVar trafficCtl runner upLc upPeer Nothing Radius10 (Just (upCtx, Nothing)) raw
                startNs <- getMonotonicTimeNSec
                bracketOnError (async (cacheSweeperLoop tel startNs dedup coaDedup pinCache sessionTbl authzStore eapStore)) uninterruptibleCancel $ \sweeper -> do
                  eListeners <-
                    startAllListeners
                      store
                      clientStore
                      dedup
                      coaDedup
                      sessionTbl
                      authzStore
                      muxRt
                      backendReg
                      tel
                      inFlightVar
                      udpInFlightVar
                      (listenerStoppingVar, forceCloseVar)
                      trafficCtl
                      runner
                      (cfgListeners cfg)
                  case eListeners of
                    Left err -> do
                      uninterruptibleCancel sweeper
                      stopHealthTracker health
                      closeUpstreamPoolManager poolMgr
                      closeBackendRegistry backendReg
                      shutdownTelemetry tel
                      pure (Left err)
                    Right (portsMap, radSecTlsMap, udpSocks, streamSocks, udpWorkers, streamWorkers) -> do
                      reloadLock <- newMVar ()
                      cfgPathVar <- newTVarIO Nothing
                      extraRouteVar <- newTVarIO (\_ _ _ _ -> pure Nothing)
                      srvRef <- newTVarIO (Nothing :: Maybe AirdashServer)
                      let hasUdp = any (\l -> lcTransport l == TransportUDP) (cfgListeners cfg)
                          buildBaseServer mAdmin mWal mDisc =
                            AirdashServer
                              { srvConfigStore = store
                              , srvClientStore = clientStore
                              , srvCluster = clusterStore
                              , srvEapStore = eapStore
                              , srvDedup = dedup
                              , srvCoaDedup = coaDedup
                              , srvChallengePin = pinCache
                              , srvSessions = sessionTbl
                              , srvAuthzOnly = authzStore
                              , srvPoolMgr = poolMgr
                              , srvBackends = backendReg
                              , srvHealth = health
                              , srvMux = muxRt
                              , srvTelemetry = tel
                              , srvTrafficControl = trafficCtl
                              , srvInFlight = inFlightVar
                              , srvUdpInFlight = udpInFlightVar
                              , srvListenerStopping = listenerStoppingVar
                              , srvDraining = drainingVar
                              , srvForceClose = forceCloseVar
                              , srvRadSecTls = radSecTlsMap
                              , srvBoundPorts = portsMap
                              , srvUdpSockets = udpSocks
                              , srvStreamSockets = streamSocks
                              , srvUdpWorkers = udpWorkers
                              , srvStreamWorkers = streamWorkers
                              , srvSweeper = sweeper
                              , srvReloadLock = reloadLock
                              , srvHasUdpListeners = hasUdp
                              , srvAdmin = mAdmin
                              , srvDetailWal = mWal
                              , srvDiscovery = mDisc
                              , srvConfigPath = cfgPathVar
                              , srvAdminExtraRoute = extraRouteVar
                              }
                          adminHandlers =
                            AdminHandlers
                              { ahIsReady = do
                                  draining <- readTVarIO drainingVar
                                  stopping <- readTVarIO listenerStoppingVar
                                  if draining || stopping
                                    then pure (False, "server is shutting down")
                                    else do
                                      rcfg <- readConfigStore store
                                      let ups = cfgUpstreams (rcfgRaw rcfg)
                                      if null ups
                                        then pure (True, "ready")
                                        else do
                                          hMap <- getAllTargetHealth health
                                          drainedSet <- getDrainedTargets health
                                          let anyUsable =
                                                any
                                                  ( \u ->
                                                      not (Set.member (udId u) drainedSet)
                                                        && Map.findWithDefault TargetHealthy (udId u) hMap /= TargetDead
                                                  )
                                                  ups
                                          if anyUsable
                                            then pure (True, "ready")
                                            else pure (False, "all configured upstreams are dead or drained")
                              , ahGetStatus = do
                                  rcfg <- readConfigStore store
                                  let rawCfg = rcfgRaw rcfg
                                  draining <- readTVarIO drainingVar
                                  inflight <- shardedReadTotal inFlightVar
                                  hMap <- getAllTargetHealth health
                                  drainedSet <- getDrainedTargets health
                                  upObjs <-
                                    mapM
                                      ( \u -> do
                                          let tid = udId u
                                              h = Map.findWithDefault TargetHealthy tid hMap
                                              dr = Set.member tid drainedSet
                                          slots <- upstreamPoolSlotCount poolMgr tid
                                          pure $
                                            object
                                              [ "id" .= unTargetId tid
                                              , "host" .= udHost u
                                              , "port" .= udPort u
                                              , "transport" .= udTransport u
                                              , "health" .= show h
                                              , "drained" .= dr
                                              , "pool_slots" .= slots
                                              ]
                                      )
                                      (cfgUpstreams rawCfg)
                                  dCnt <- dedupEntryCount dedup
                                  cdCnt <- dedupEntryCount coaDedup
                                  pCnt <- challengePinEntryCount pinCache
                                  sCnt <- sessionTableEntryCount sessionTbl
                                  aCnt <- authorizeOnlyStoreEntryCount authzStore
                                  mSrv <- readTVarIO srvRef
                                  pure $
                                    object
                                      [ "generation" .= rcfgGeneration rcfg
                                      , "draining" .= draining
                                      , "inflight_requests" .= inflight
                                      , "listeners" .= portsMap
                                      , "admin_port" .= (mSrv >>= serverAdminPort)
                                      , "sessions_enabled" .= scEnabled (cfgSessions rawCfg)
                                      , "upstreams" .= upObjs
                                      , "caches"
                                          .= object
                                            [ "dedup_entries" .= dCnt
                                            , "coa_dedup_entries" .= cdCnt
                                            , "challenge_pin_entries" .= pCnt
                                            , "session_entries" .= sCnt
                                            , "authorize_only_entries" .= aCnt
                                            ]
                                      ]
                              , ahReload = do
                                  mSrv <- readTVarIO srvRef
                                  case mSrv of
                                    Nothing -> pure (Left "Server is still starting")
                                    Just srv -> do
                                      mFp <- readTVarIO cfgPathVar
                                      case mFp of
                                        Just fp -> reloadServerFromFile srv fp
                                        Nothing -> do
                                          rcfg <- readConfigStore store
                                          reloadServer srv (rcfgRaw rcfg)
                              , ahReloadTls = do
                                  mSrv <- readTVarIO srvRef
                                  case mSrv of
                                    Nothing -> pure (Left "Server is still starting")
                                    Just srv -> reloadTlsCertificates srv
                              , ahDrainUpstream = drainTarget health
                              , ahUndrainUpstream = undrainTarget health
                              , ahExtraRoute = \method segs query body -> do
                                  mSrv <- readTVarIO srvRef
                                  mBuiltin <-
                                    case mSrv of
                                      Nothing -> pure Nothing
                                      Just srv -> handleAdminSessionCoaRoute srv method segs query body
                                  case mBuiltin of
                                    Just resp -> pure (Just resp)
                                    Nothing -> do
                                      fn <- readTVarIO extraRouteVar
                                      fn method segs query body
                              }
                      eWal <-
                        if dwcEnabled (cfgDetailWal cfg)
                          then fmap Just <$> openDetailWal (cfgDetailWal cfg) tel
                          else pure (Right Nothing)
                      case eWal of
                        Left err -> do
                          atomically $ do
                            writeTVar listenerStoppingVar True
                            writeTVar forceCloseVar True
                          mapM_ (\s -> Sock.close s `catchSync` (\_ -> pure ())) (udpSocks <> streamSocks)
                          mapM_ uninterruptibleCancel (udpWorkers <> streamWorkers)
                          uninterruptibleCancel sweeper
                          stopHealthTracker health
                          closeUpstreamPoolManager poolMgr
                          closeBackendRegistry backendReg
                          shutdownTelemetry tel
                          pure (Left err)
                        Right mWal -> do
                          mDisc <-
                            if ddcEnabled (cfgDynamicDiscovery cfg)
                              then do
                                dm <- startDynamicPeerManager (cfgSecurity cfg) (cfgDynamicDiscovery cfg) tel
                                setMuxDiscoverForward muxRt (discoverAndSendRadSec dm)
                                pure (Just dm)
                              else pure Nothing
                          case mWal of
                            Nothing -> pure ()
                            Just dw -> do
                              setMuxSpoolAccounting muxRt (appendDetailWal dw)
                              let deliverWal tid pkt = do
                                    rcfgNow <- readConfigStore store
                                    case Map.lookup tid (rcfgUpstreams rcfgNow) of
                                      Nothing -> pure (Left ("Unknown accounting WAL target: " <> unTargetId tid))
                                      Just ud -> do
                                        drained <- isTargetDrained health tid
                                        h <- getTargetHealth health tid `catchSync` (\_ -> pure TargetHealthy)
                                        if drained || h == TargetDead
                                          then pure (Left ("Accounting WAL target unavailable: " <> unTargetId tid))
                                          else do
                                            let upDict = rcfgDictionary rcfgNow
                                                upSec = upstreamSecret ud
                                                retx = singleShotPolicy (max 250 (udTimeoutMs ud))
                                                buildOut ver pid mTok _ =
                                                  pure $
                                                    case ver of
                                                      Radius11 ->
                                                        let tok = maybe (pktAuthenticator pkt) id mTok
                                                         in pkt {pktId = 0, pktAuthenticator = tok, pktAvps = filter (\a -> avpType a /= 80) (pktAvps pkt)}
                                                      Radius10 ->
                                                        finaliseRequest upDict upSec False (pkt {pktId = pid})
                                            eOut <- sendToUpstreamWithRetransmitVersioned poolMgr tid retx (\_ _ -> pure ()) buildOut
                                            pure (fmap (\(_, p, _) -> p) eOut)
                              startDetailWalReplayer dw (rcfgDictionary <$> readConfigStore store) deliverWal
                          eAdmin <-
                            case cfgAdmin cfg of
                              Nothing -> pure (Right Nothing)
                              Just ac -> fmap Just <$> startAdminServer ac adminHandlers
                          case eAdmin of
                            Left err -> do
                              maybe (pure ()) closeDetailWal mWal
                              maybe (pure ()) stopDynamicPeerManager mDisc
                              atomically $ do
                                writeTVar listenerStoppingVar True
                                writeTVar forceCloseVar True
                              mapM_ (\s -> Sock.close s `catchSync` (\_ -> pure ())) (udpSocks <> streamSocks)
                              mapM_ uninterruptibleCancel (udpWorkers <> streamWorkers)
                              uninterruptibleCancel sweeper
                              stopHealthTracker health
                              closeUpstreamPoolManager poolMgr
                              closeBackendRegistry backendReg
                              shutdownTelemetry tel
                              pure (Left err)
                            Right mAdmin -> do
                              let srv = buildBaseServer mAdmin mWal mDisc
                              atomically (writeTVar srvRef (Just srv))
                              recordGauge tel "airdash.config.generation" 1.0 []
                              emitRuntimeGauges tel startNs dedup pinCache sessionTbl authzStore
                              pure (Right srv)

-- | Return @True@ once graceful shutdown draining has begun on this server.
-- Suitable for readiness probes (e.g., @\/readyz@) to shed traffic during deploys.
isServerDraining :: AirdashServer -> IO Bool
isServerDraining srv = readTVarIO (srvDraining srv)

-- | Return the current number of in-flight RADIUS requests being processed.
serverInFlightCount :: AirdashServer -> IO Int
serverInFlightCount srv = shardedReadTotal (srvInFlight srv)

-- | Send a readiness, reload, or shutdown notification datagram to @systemd@
-- over the Unix domain datagram socket named by the @NOTIFY_SOCKET@
-- environment variable (supporting both filesystem paths and Linux abstract
-- namespace sockets prefixed with @\'@\'@). No-op when @NOTIFY_SOCKET@ is
-- unset or empty; socket errors are swallowed so notification failures never
-- disrupt server startup or shutdown.
sdNotify :: Text -> IO ()
sdNotify msg = do
  mPath <- lookupEnv "NOTIFY_SOCKET"
  case mPath of
    Nothing -> pure ()
    Just "" -> pure ()
    Just rawPath -> do
      let addrPath =
            case rawPath of
              '@' : rest -> '\0' : rest
              _ -> rawPath
          closeQuietly s = Sock.close s `catch` (\(_ :: SomeException) -> pure ())
      ( bracket
          (Sock.socket Sock.AF_UNIX Sock.Datagram Sock.defaultProtocol)
          closeQuietly
          (\sock -> SB.sendAllTo sock (TE.encodeUtf8 msg) (Sock.SockAddrUnix addrPath))
        )
        `catch` (\(_ :: SomeException) -> pure ())

-- | Gracefully shut down a running 't:AirdashServer' using the configured
-- @security.shutdown_drain_timeout_ms@ deadline.
--
-- Stops admitting new connections and datagrams, waits up to the drain timeout
-- for in-flight requests and outbound responses to flush cleanly (sending
-- bounded @TLS.bye@ on RadSec streams), and then forcefully tears down any
-- remaining workers, sockets, upstream pools, backends, and telemetry.
stopServer :: AirdashServer -> IO ()
stopServer srv = do
  rcfg <- readConfigStore (srvConfigStore srv)
  let drainMs = secShutdownDrainTimeoutMs (cfgSecurity (rcfgRaw rcfg))
  stopServerWithTimeout drainMs srv

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

-- | Like 'stopServer', overriding the graceful drain deadline in milliseconds
-- (@0@ skips waiting and performs immediate teardown).
stopServerWithTimeout :: Int -> AirdashServer -> IO ()
stopServerWithTimeout drainMs srv = do
  let closeQuietly s = Sock.close s `catchSync` (\_ -> pure ())
      shutdownAndClose s = do
        Sock.shutdown s Sock.ShutdownBoth `catchSync` (\_ -> pure ())
        closeQuietly s
  -- Phase 1: Stop admitting new work before advertising draining state.
  -- Signal listeners to stop accepting (so accept loops exit without backoff
  -- and idle stream connections begin clean EOF/TLS.bye), shut down and close
  -- stream listening sockets so no new TCP/RadSec connections are accepted
  -- (shutdown(SHUT_RDWR) immediately tears down TCP_LISTEN on Linux even if a
  -- child process inherited the FD; active client sockets stay open to drain),
  -- cancel UDP recv loops while keeping UDP sockets open so in-flight datagram
  -- handlers can send replies, and only then mark srvDraining = True so
  -- isServerDraining strictly implies listeners are already closed.
  atomically (writeTVar (srvListenerStopping srv) True)
  mapM_ shutdownAndClose (srvStreamSockets srv)
  mapM_ uninterruptibleCancel (srvUdpWorkers srv)
  atomically (writeTVar (srvDraining srv) True)

  -- Phase 2: Drain in-flight requests, pending mux drainers, delayed rejects,
  -- and active stream connections (flushing replies and sending bounded TLS.bye).
  when (drainMs > 0) $ do
    _ <- timeout (drainMs * 1000) $ do
      let waitRefsZero = do
            inFl <- shardedReadTotal (srvInFlight srv)
            udpFl <- shardedReadTotal (srvUdpInFlight srv)
            when (inFl > 0 || udpFl > 0) $ do
              threadDelay 1000
              waitRefsZero
      waitRefsZero
      atomically $ do
        delRej <- readTVar (tcDelayedRejects (srvTrafficControl srv))
        drainers <- readTVar (mrActiveDrainers (srvMux srv))
        unless (delRej == 0 && drainers == 0) retry
      waitRefsZero
      mapM_ waitCatch (srvStreamWorkers srv)
    pure ()

  -- Phase 3: Stop Admin listener before acquiring srvReloadLock (preventing
  -- lock-order contention with in-flight /v1/reload or /v1/reload-tls), then
  -- force teardown of remaining connections, sockets, health probers, pools,
  -- backends, and telemetry.
  maybe (pure ()) stopAdminServer (srvAdmin srv)
  withMVar (srvReloadLock srv) $ \_ -> mask_ $ do
    atomically (writeTVar (srvForceClose srv) True)
    maybe (pure ()) closeDetailWal (srvDetailWal srv)
    maybe (pure ()) stopDynamicPeerManager (srvDiscovery srv)
    cssClose (srvCluster srv) `catchSync` (\_ -> pure ())
    closeEapSessionStore (srvEapStore srv) `catchSync` (\_ -> pure ())
    uninterruptibleCancel (srvSweeper srv)
    mapM_ uninterruptibleCancel (srvStreamWorkers srv)
    mapM_ closeQuietly (srvUdpSockets srv)
    mapM_ closeQuietly (srvStreamSockets srv)
    stopHealthTracker (srvHealth srv)
    closeUpstreamPoolManager (srvPoolMgr srv)
    closeBackendRegistry (srvBackends srv)
    shutdownTelemetry (srvTelemetry srv)

-- | Validate and atomically hot-reload configuration, RadSec TLS parameters,
-- upstream pools, health prober workers, local backends, and security controls
-- without downtime. Serialised against concurrent reloads and TLS refreshes.
-- Returns the new configuration generation number on success.
reloadServer :: AirdashServer -> AirdashConfig -> IO (Either Text Int)
reloadServer srv newCfg = withMVar (srvReloadLock srv) $ \_ -> reloadServerLocked srv newCfg

reloadServerLocked :: AirdashServer -> AirdashConfig -> IO (Either Text Int)
reloadServerLocked srv newCfg = do
  stopping <- readTVarIO (srvListenerStopping srv)
  if stopping
    then pure (Left "Server is shutting down")
    else
      -- Phase 0: Validate the new configuration and live-listener invariants before
      -- loading any external files, TLS contexts, or backends.
      case validateConfig newCfg of
        Left err -> pure (Left err)
        Right ()
          | secDisableUdp (cfgSecurity newCfg) && srvHasUdpListeners srv ->
              pure (Left "Cannot enable security.disable_udp on hot-reload while UDP listeners remain bound; restart required")
          | otherwise -> do
              -- Phase 1: Eagerly build all inbound RadSec TLS.ServerParams, outbound
              -- RadSec TLS.ClientParams, and local auth backends before mutating any state.
              eSrvTls <- buildRadSecListenerTlsUpdates (srvRadSecTls srv) (cfgListeners newCfg)
              case eSrvTls of
                Left err -> do
                  recordCounter (srvTelemetry srv) "airdash.tls.reload_failed" 1 []
                  pure (Left err)
                Right srvTlsUpdates -> do
                  eCliTls <- buildUpstreamTlsMap (cfgUpstreams newCfg)
                  case eCliTls of
                    Left err -> do
                      recordCounter (srvTelemetry srv) "airdash.tls.reload_failed" 1 []
                      pure (Left err)
                    Right cliTlsMap ->
                      mask $ \restore -> do
                        eNewBackends <- restore (buildConfiguredBackends (cfgBackends newCfg))
                        case eNewBackends of
                          Left err -> pure (Left err)
                          Right newBackendsMap -> do
                            let closeBuiltBackends =
                                  mapM_ (\d -> abdClose d `catchSync` (\_ -> pure ())) (Map.elems newBackendsMap)
                            res <- reloadConfigStore (srvConfigStore srv) newCfg `onException` closeBuiltBackends
                            case res of
                              Left err -> do
                                closeBuiltBackends
                                pure (Left err)
                              Right gen -> do
                                -- Phase 2 (masked): Atomically commit TLS ServerParams, backends, security controls,
                                -- upstream pools + ClientParams, Status-Server health probers, dedup flush,
                                -- and rate-limiter client table.
                                atomically $ mapM_ (uncurry writeTVar) srvTlsUpdates
                                replaceBackendRegistry (srvBackends srv) newBackendsMap
                                csSetStaticClients (srvClientStore srv) (cfgClients newCfg)
                                activeClients <- csListClientDefs (srvClientStore srv)
                                setMuxSecurity (srvMux srv) (cfgSecurity newCfg)
                                setMuxClients (srvMux srv) activeClients
                                setMuxAttrFilters (srvMux srv) (cfgAttrFilters newCfg)
                                syncUpstreamPoolsWithConfig (srvPoolMgr srv) (cfgSecurity newCfg) (cfgUpstreams newCfg) cliTlsMap
                                syncHealthTracker (srvHealth srv) (cfgUpstreams newCfg)
                                flushDedup (srvDedup srv)
                                let activeClientIds = Map.fromList [(cdId c, ()) | c <- activeClients]
                                    pruneShards sb =
                                      mapM_
                                        (\tv -> atomically (modifyTVar' tv (Map.filterWithKey (\(cid, _) _ -> Map.member cid activeClientIds))))
                                        (IntMap.elems (sbShards sb))
                                pruneShards (tcRateLimiter (srvTrafficControl srv))
                                pruneShards (tcAuthFail (srvTrafficControl srv))
                                let tlsCount = length srvTlsUpdates + Map.size cliTlsMap
                                when (tlsCount > 0) $
                                  recordCounter (srvTelemetry srv) "airdash.tls.reloaded" (fromIntegral tlsCount) []
                                recordGauge (srvTelemetry srv) "airdash.config.generation" (fromIntegral gen) []
                                pure (Right gen)

-- | Load an 't:AirdashConfig' YAML file from disk and apply it via 'reloadServer',
-- serialised under the server reload lock so concurrent SIGHUPs cannot apply stale files out of order.
reloadServerFromFile :: AirdashServer -> FilePath -> IO (Either Text Int)
reloadServerFromFile srv fp =
  withMVar (srvReloadLock srv) $ \_ -> do
    stopping <- readTVarIO (srvListenerStopping srv)
    if stopping
      then pure (Left "Server is shutting down")
      else do
        eCfg <- loadConfigFile fp
        case eCfg of
          Left err -> pure (Left err)
          Right cfg -> reloadServerLocked srv cfg

-- | Re-read PEM certificates, private keys, and CA trust stores from disk for
-- the server's currently active configuration and swap all RadSec listener
-- 'TLS.ServerParams', Admin HTTPS TLS contexts, and RadSec upstream
-- 'TLS.ClientParams' atomically with zero downtime. Serialised against
-- concurrent 'reloadServer' calls. Returns the number of TLS contexts refreshed.
reloadTlsCertificates :: AirdashServer -> IO (Either Text Int)
reloadTlsCertificates srv = withMVar (srvReloadLock srv) $ \_ -> do
  stopping <- readTVarIO (srvListenerStopping srv)
  if stopping
    then pure (Left "Server is shutting down")
    else do
      cfg <- rcfgRaw <$> readConfigStore (srvConfigStore srv)
      eSrvTls <- buildRadSecListenerTlsUpdates (srvRadSecTls srv) (cfgListeners cfg)
      case eSrvTls of
        Left err -> do
          recordCounter (srvTelemetry srv) "airdash.tls.reload_failed" 1 []
          pure (Left err)
        Right srvTlsUpdates -> do
          eCliTls <- buildUpstreamTlsMap (cfgUpstreams cfg)
          case eCliTls of
            Left err -> do
              recordCounter (srvTelemetry srv) "airdash.tls.reload_failed" 1 []
              pure (Left err)
            Right cliTlsMap -> do
              eAdmTls <-
                case (srvAdmin srv, cfgAdmin cfg) of
                  (Just ah, Just ac) -> reloadAdminTls ah (acTls ac)
                  _ -> pure (Right False)
              case eAdmTls of
                Left err -> do
                  recordCounter (srvTelemetry srv) "airdash.tls.reload_failed" 1 []
                  pure (Left err)
                Right admReloaded -> mask_ $ do
                  atomically $ mapM_ (uncurry writeTVar) srvTlsUpdates
                  syncUpstreamPoolsWithTls (srvPoolMgr srv) (cfgUpstreams cfg) cliTlsMap
                  let tlsCount = length srvTlsUpdates + Map.size cliTlsMap + if admReloaded then 1 else 0
                  when (tlsCount > 0) $
                    recordCounter (srvTelemetry srv) "airdash.tls.reloaded" (fromIntegral tlsCount) []
                  pure (Right tlsCount)

buildRadSecListenerTlsUpdates ::
  Map Text (TVar RadSecServerContext) ->
  [ListenerConfig] ->
  IO (Either Text [(TVar RadSecServerContext, RadSecServerContext)])
buildRadSecListenerTlsUpdates activeVars newListeners = go [] (Map.toList activeVars)
  where
    go acc [] = pure (Right (reverse acc))
    go acc ((lName, tlsVar) : rest) =
      case find (\lc -> lcName lc == lName && lcTransport lc == TransportRadSec) newListeners of
        Nothing -> go acc rest
        Just lc ->
          case lcTls lc of
            Nothing -> pure (Left ("RadSec listener " <> lName <> " missing tls configuration"))
            Just tlsCfg -> do
              eCtx <- buildServerRadSecContext tlsCfg
              case eCtx of
                Left err -> pure (Left ("RadSec listener " <> lName <> ": " <> err))
                Right ctx -> go ((tlsVar, ctx) : acc) rest

emitRuntimeGauges :: TelemetryHandle -> Word64 -> DedupCache -> ChallengePinCache -> SessionTable -> AuthorizeOnlyStore -> IO ()
emitRuntimeGauges tel startNs dedup pinCache sessionTbl authzStore = do
  dCount <- dedupEntryCount dedup `catchSync` (\_ -> pure 0)
  pCount <- challengePinEntryCount pinCache `catchSync` (\_ -> pure 0)
  sCount <- sessionTableEntryCount sessionTbl `catchSync` (\_ -> pure 0)
  aCount <- authorizeOnlyStoreEntryCount authzStore `catchSync` (\_ -> pure 0)
  nowNs <- getMonotonicTimeNSec
  let upSec = if nowNs >= startNs then fromIntegral (nowNs - startNs) / 1.0e9 else 0.0
  recordGauge tel "airdash.cache.entries" (fromIntegral dCount) [("cache", "dedup")]
  recordGauge tel "airdash.cache.entries" (fromIntegral pCount) [("cache", "challenge_pin")]
  recordGauge tel "airdash.cache.entries" (fromIntegral sCount) [("cache", "sessions")]
  recordGauge tel "airdash.cache.entries" (fromIntegral aCount) [("cache", "authorize_only")]
  recordGauge tel "airdash.server.uptime_seconds" upSec []

cacheSweeperLoop :: TelemetryHandle -> Word64 -> DedupCache -> DedupCache -> ChallengePinCache -> SessionTable -> AuthorizeOnlyStore -> EapSessionStore -> IO ()
cacheSweeperLoop tel startNs dedup coaDedup pinCache sessionTbl authzStore eapStore = go
  where
    go = do
      threadDelay 5_000_000
      _ <- sweepDedup dedup `catchSync` (\_ -> pure 0)
      _ <- sweepDedup coaDedup `catchSync` (\_ -> pure 0)
      _ <- sweepChallengePinCache pinCache `catchSync` (\_ -> pure 0)
      _ <- sweepSessionTable sessionTbl `catchSync` (\_ -> pure 0)
      _ <- sweepAuthorizeOnlyStore authzStore `catchSync` (\_ -> pure 0)
      nowNs <- getMonotonicTimeNSec
      _ <- sweepEapSessions eapStore nowNs `catchSync` (\_ -> pure 0)
      emitRuntimeGauges tel startNs dedup pinCache sessionTbl authzStore `catchSync` (\_ -> pure ())
      go

startAllListeners ::
  ConfigStore ->
  ClientStore ->
  DedupCache ->
  DedupCache ->
  SessionTable ->
  AuthorizeOnlyStore ->
  MuxRuntime ->
  BackendRegistry ->
  TelemetryHandle ->
  ShardedCounter ->
  ShardedCounter ->
  (TVar Bool, TVar Bool) ->
  TrafficControl ->
  PolicyRunner ->
  [ListenerConfig] ->
  IO (Either Text (Map Text Int, Map Text (TVar RadSecServerContext), [Socket], [Socket], [Async ()], [Async ()]))
startAllListeners store clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel inFlightVar udpInFlightVar shutdownVars@(stopVar, forceVar) trafficCtl runner lcs =
  mask $ \restore -> go restore Map.empty Map.empty [] [] [] [] lcs
  where
    cleanupPartial udpSocks streamSocks udpWorkers streamWorkers = do
      atomically $ do
        writeTVar stopVar True
        writeTVar forceVar True
      mapM_ (\s -> Sock.close s `catchSync` (\_ -> pure ())) (udpSocks <> streamSocks)
      mapM_ uninterruptibleCancel (udpWorkers <> streamWorkers)

    go _ ports tlsVars udpSocks streamSocks udpWorkers streamWorkers [] =
      pure (Right (ports, tlsVars, udpSocks, streamSocks, udpWorkers, streamWorkers))
    go restore ports tlsVars udpSocks streamSocks udpWorkers streamWorkers (lc : rest) = do
      eOne <-
        restore (startOneListener store clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel inFlightVar udpInFlightVar shutdownVars trafficCtl runner lc)
          `onException` cleanupPartial udpSocks streamSocks udpWorkers streamWorkers
      case eOne of
        Left err -> do
          cleanupPartial udpSocks streamSocks udpWorkers streamWorkers
          pure (Left err)
        Right (boundPort, socks, workers, mTlsVar) ->
          let tlsVars' = maybe tlsVars (\v -> Map.insert (lcName lc) v tlsVars) mTlsVar
              ports' = Map.insert (lcName lc) boundPort ports
           in case lcTransport lc of
                TransportUDP ->
                  go restore ports' tlsVars' (socks <> udpSocks) streamSocks (workers <> udpWorkers) streamWorkers rest
                _ ->
                  go restore ports' tlsVars' udpSocks (socks <> streamSocks) udpWorkers (workers <> streamWorkers) rest

startOneListener ::
  ConfigStore ->
  ClientStore ->
  DedupCache ->
  DedupCache ->
  SessionTable ->
  AuthorizeOnlyStore ->
  MuxRuntime ->
  BackendRegistry ->
  TelemetryHandle ->
  ShardedCounter ->
  ShardedCounter ->
  (TVar Bool, TVar Bool) ->
  TrafficControl ->
  PolicyRunner ->
  ListenerConfig ->
  IO (Either Text (Int, [Socket], [Async ()], Maybe (TVar RadSecServerContext)))
startOneListener store clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel inFlightVar udpInFlightVar shutdownVars@(drainingVar, _) trafficCtl runner lc =
  let handler peer raw = handleRawPacketWithCert store clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel inFlightVar trafficCtl runner lc peer Nothing raw
      udpHandler peer resolved raw = handleRawPacketWithContext store clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel inFlightVar trafficCtl runner lc peer Nothing Radius10 (Just resolved) raw
      radSecHandler peer sessInfo raw =
        handleRawPacketWithContext store clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel inFlightVar trafficCtl runner lc peer (rsiPeerLeafCert sessInfo) (radSecProtocolVersion sessInfo) Nothing raw
      transportLabel :: Text
      transportLabel =
        case lcTransport lc of
          TransportRadSec -> "radsec"
          _ -> "tcp"
      resolveUdpPeer peer = do
        draining <- readTVarIO drainingVar
        if draining
          then pure Nothing
          else do
            mFound <- csLookupClient clientStore Nothing peer TransportUDP (lcRole lc)
            case mFound of
              Nothing -> do
                recordCounter tel "airdash.packets.unknown_client" 1 [("transport", "TransportUDP"), ("role", T.pack (show (lcRole lc)))]
                recordCounter tel "airdash.packets.dropped" 1 [("client", "unknown"), ("code", "unknown"), ("reason", "unknown_client")]
                pure Nothing
              Just found -> pure (Just found)
      allowRadSecPeerSession peer sessInfo = do
        ok <- isJust <$> csLookupClient clientStore (rsiPeerLeafCert sessInfo) peer TransportRadSec (lcRole lc)
        when (not ok) $ recordCounter tel "airdash.connections.unauthorised" 1 []
        pure ok
      onRadSecSession peer sessInfo handle = do
        mMatched <- csLookupClient clientStore (rsiPeerLeafCert sessInfo) peer TransportRadSec (lcRole lc)
        case mMatched of
          Just (rc, _) | cdReverseCoa (rcClient rc) -> do
            let cid = cdId (rcClient rc)
            connId <- registerReverseCoaConn (mrReverseCoa muxRt) cid handle
            recordUpDownCounter tel "airdash.reverse_coa.connections" 1 [("client", unClientId cid)]
            pure $ do
              unregisterReverseCoaConn (mrReverseCoa muxRt) cid connId
              recordUpDownCounter tel "airdash.reverse_coa.connections" (-1) [("client", unClientId cid)]
          _ -> pure (pure ())
      getLimits = do
        rcfg <- readConfigStore store
        clients <- csListClientDefs clientStore
        let sec = cfgSecurity (rcfgRaw rcfg)
            activeLc = maybe lc id (find (\l -> lcName l == lcName lc) (cfgListeners (rcfgRaw rcfg)))
        pure
          StreamListenerLimits
            { sllMaxConnections = secMaxTcpConnections sec
            , sllMaxConnectionsPerIp = secMaxTcpConnectionsPerIp sec
            , sllReadTimeoutMs = secStreamReadTimeoutMs sec
            , sllWriteTimeoutMs = secStreamWriteTimeoutMs sec
            , sllTlsHandshakeTimeoutMs = secTlsHandshakeTimeoutMs sec
            , sllMaxPacketLength = effectiveListenerMaxPacketLen sec activeLc
            , sllIpv6Only = lcIpv6Only lc
            , sllShutdown = Just shutdownVars
            , sllAllowPeer = \peer -> do
                ok <-
                  case lcTransport lc of
                    -- On RadSec, allow any peer whose IP matches at least one ClientDef
                    -- (including cert-matched clients with address: "*") so the TLS
                    -- handshake can proceed; full certificate-identity authorization
                    -- runs immediately post-handshake in allowRadSecPeerSession.
                    TransportRadSec -> pure (any (\c -> addressMatches (cdAddress c) (paHost peer)) clients)
                    _ -> isJust <$> csLookupClient clientStore Nothing peer (lcTransport lc) (lcRole lc)
                when (not ok) $ recordCounter tel "airdash.connections.unauthorised" 1 []
                pure ok
            , sllOnConnOpen =
                recordUpDownCounter tel "airdash.connections.active" 1 [("transport", transportLabel)]
            , sllOnConnClose =
                recordUpDownCounter tel "airdash.connections.active" (-1) [("transport", transportLabel)]
            , sllOnConnRejected = \reason ->
                recordCounter tel "airdash.connections.rejected" 1 [("transport", transportLabel), ("reason", reason)]
            }
   in case lcTransport lc of
        TransportUDP -> do
          rcfg <- readConfigStore store
          let udpWorkers = secUdpListenerWorkers (cfgSecurity (rcfgRaw rcfg))
          eRes <- try @IOException (startUdpListenerReusePortResolved (lcIpv6Only lc) udpWorkers resolveUdpPeer udpInFlightVar (lcHost lc) (lcPort lc) udpHandler)
          pure $ case eRes of
            Left ex -> Left ("UDP listener " <> lcName lc <> " failed to start: " <> T.pack (show ex))
            Right (p, socks, ws) -> Right (p, socks, ws, Nothing)
        TransportTCP -> do
          eRes <- try @IOException (startTcpListenerWithLimits (lcHost lc) (lcPort lc) getLimits handler)
          pure $ case eRes of
            Left ex -> Left ("TCP listener " <> lcName lc <> " failed to start: " <> T.pack (show ex))
            Right (p, s, w) -> Right (p, [s], [w], Nothing)
        TransportRadSec ->
          case lcTls lc of
            Nothing -> pure (Left ("RadSec listener " <> lcName lc <> " missing tls configuration"))
            Just tlsCfg -> do
              eCtx <- buildServerRadSecContext tlsCfg
              case eCtx of
                Left err -> pure (Left err)
                Right initCtx -> do
                  tlsVar <- newTVarIO initCtx
                  eStarted <-
                    startRadSecListenerBidirectional (lcHost lc) (lcPort lc) tlsVar getLimits allowRadSecPeerSession onRadSecSession radSecHandler
                      `catch` (\(ex :: IOException) -> pure (Left ("RadSec listener " <> lcName lc <> " failed to start: " <> T.pack (show ex))))
                  pure (fmap (\(p, s, w) -> (p, [s], [w], Just tlsVar)) eStarted)

maxBucketsPerShard :: Int
maxBucketsPerShard = 4096

pruneStaleBuckets :: Word64 -> Map (ClientId, Text) ClientTokenBucket -> Map (ClientId, Text) ClientTokenBucket
pruneStaleBuckets nowNs m
  | Map.size m < maxBucketsPerShard = m
  | otherwise =
      let staleCutoffNs = 60_000_000_000 -- 60s
       in Map.filter (\b -> nowNs >= ctbLastNs b && nowNs - ctbLastNs b < staleCutoffNs) m

-- | Sharded per-(ClientId, peer-IP) token bucket rate limiter.
-- Performs a read-only STM transaction when rejecting packets under flood to
-- avoid unnecessary TVar write contention.
allowClientPacket :: ShardedBuckets -> SecurityConfig -> ClientId -> Text -> Word64 -> IO Bool
allowClientPacket sb secCfg cid peerIp nowNs
  | secMaxClientPps secCfg <= 0 = pure True
  | otherwise =
      let key = (cid, peerIp)
          shardVar = shardFor sb key
          rate :: Double
          rate = fromIntegral (secMaxClientPps secCfg)
          burst :: Double
          burst =
            fromIntegral $
              if secClientBurst secCfg > 0
                then secClientBurst secCfg
                else secMaxClientPps secCfg
       in atomically $ do
            buckets <- readTVar shardVar
            case Map.lookup key buckets of
              Nothing -> do
                let cleaned = pruneStaleBuckets nowNs buckets
                    remTokens = max 0.0 (burst - 1.0)
                writeTVar shardVar (Map.insert key (ClientTokenBucket remTokens nowNs) cleaned)
                pure True
              Just b -> do
                let elapsedSec :: Double
                    elapsedSec =
                      if nowNs >= ctbLastNs b
                        then fromIntegral (nowNs - ctbLastNs b) / 1.0e9
                        else 0.0
                    refilled = min burst (ctbTokens b + elapsedSec * rate)
                if refilled >= 1.0
                  then do
                    writeTVar shardVar (Map.insert key (ClientTokenBucket (refilled - 1.0) nowNs) buckets)
                    pure True
                  else pure False

-- | Read-only check whether @(ClientId, User-Name)@ has exhausted its per-minute
-- authentication failure budget ('secAuthFailMaxPerMin').
isAuthFailThrottled :: ShardedBuckets -> SecurityConfig -> ClientId -> Text -> Word64 -> IO Bool
isAuthFailThrottled sb secCfg cid userTxt nowNs
  | secAuthFailMaxPerMin secCfg <= 0 = pure False
  | otherwise =
      let key = (cid, userTxt)
          shardVar = shardFor sb key
          burst :: Double
          burst = fromIntegral (secAuthFailMaxPerMin secCfg)
          ratePerSec :: Double
          ratePerSec = burst / 60.0
       in atomically $ do
            buckets <- readTVar shardVar
            case Map.lookup key buckets of
              Nothing -> pure False
              Just b ->
                let elapsedSec :: Double
                    elapsedSec =
                      if nowNs >= ctbLastNs b
                        then fromIntegral (nowNs - ctbLastNs b) / 1.0e9
                        else 0.0
                    refilled = min burst (ctbTokens b + elapsedSec * ratePerSec)
                 in pure (refilled < 1.0)

-- | Consume one authentication failure token for @(ClientId, User-Name)@.
recordAuthFailure :: ShardedBuckets -> SecurityConfig -> ClientId -> Text -> Word64 -> IO ()
recordAuthFailure sb secCfg cid userTxt nowNs
  | secAuthFailMaxPerMin secCfg <= 0 = pure ()
  | otherwise =
      let key = (cid, userTxt)
          shardVar = shardFor sb key
          burst :: Double
          burst = fromIntegral (secAuthFailMaxPerMin secCfg)
          ratePerSec :: Double
          ratePerSec = burst / 60.0
       in atomically $ do
            buckets <- readTVar shardVar
            let cleaned = pruneStaleBuckets nowNs buckets
                curTokens =
                  case Map.lookup key cleaned of
                    Nothing -> burst
                    Just b ->
                      let elapsedSec :: Double
                          elapsedSec =
                            if nowNs >= ctbLastNs b
                              then fromIntegral (nowNs - ctbLastNs b) / 1.0e9
                              else 0.0
                       in min burst (ctbTokens b + elapsedSec * ratePerSec)
                remTokens = max 0.0 (curTokens - 1.0)
            writeTVar shardVar (Map.insert key (ClientTokenBucket remTokens nowNs) cleaned)

-- | Apply configured 'secRejectDelayMs' OUTSIDE the @inFlightVar@ concurrency
-- cap (bounded by a separate waiter cap) so invalid @Access-Request@ floods
-- cannot pin or exhaust @max_inflight_requests@.
applyNonBlockingRejectDelay :: TVar Int -> Int -> IO ()
applyNonBlockingRejectDelay delayedVar delayMs
  | delayMs <= 0 = pure ()
  | otherwise =
      let maxDelayedWaiters :: Int
          maxDelayedWaiters = 4096
       in mask $ \restore -> do
            admitted <- atomically $ do
              cur <- readTVar delayedVar
              if cur >= maxDelayedWaiters
                then pure False
                else do
                  writeTVar delayedVar (cur + 1)
                  pure True
            when admitted $
              restore (threadDelay (delayMs * 1000))
                `finally` atomically (modifyTVar' delayedVar (\n -> max 0 (n - 1)))

-- | Shared hot-path packet pipeline for UDP, TCP (RFC 6613), RadSec (RFC 6614), and RADIUS/1.1 (RFC 9765).
handleRawPacketWithCert ::
  ConfigStore ->
  ClientStore ->
  DedupCache ->
  DedupCache ->
  SessionTable ->
  AuthorizeOnlyStore ->
  MuxRuntime ->
  BackendRegistry ->
  TelemetryHandle ->
  ShardedCounter ->
  TrafficControl ->
  PolicyRunner ->
  ListenerConfig ->
  PeerAddr ->
  Maybe X509.SignedCertificate ->
  ByteString ->
  IO (Maybe ByteString)
handleRawPacketWithCert store clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel inFlightVar trafficCtl runner lc peer mLeafCert =
  handleRawPacketWithContext store clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel inFlightVar trafficCtl runner lc peer mLeafCert Radius10 Nothing

handleRawPacketWithContext ::
  ConfigStore ->
  ClientStore ->
  DedupCache ->
  DedupCache ->
  SessionTable ->
  AuthorizeOnlyStore ->
  MuxRuntime ->
  BackendRegistry ->
  TelemetryHandle ->
  ShardedCounter ->
  TrafficControl ->
  PolicyRunner ->
  ListenerConfig ->
  PeerAddr ->
  Maybe X509.SignedCertificate ->
  RadiusProtocolVersion ->
  Maybe (RequestContext, Maybe SecondarySecret) ->
  ByteString ->
  IO (Maybe ByteString)
handleRawPacketWithContext store clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel inFlightVar trafficCtl runner lc peer mLeafCert protoVer mExplicitCtx raw = do
  rcfg <- readConfigStore store
  let secCfg = cfgSecurity (rcfgRaw rcfg)
      maxInFlight = secMaxInFlightRequests secCfg
      rejectDelayMs = secRejectDelayMs secCfg
  mResult <- mask $ \restore -> do
    mShard <- shardedTryAcquire inFlightVar maxInFlight
    case mShard of
      Nothing -> restore $ do
        recordCounter tel "airdash.packets.overloaded" 1 []
        recordCounter tel "airdash.packets.dropped" 1 [("client", "unknown"), ("code", "unknown"), ("reason", "overloaded")]
        pure Nothing
      Just shardIdx ->
        ( do
            recordUpDownCounter tel "airdash.server.inflight_requests" 1 []
            restore (handleRawPacketBody rcfg clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel trafficCtl runner lc peer mLeafCert protoVer mExplicitCtx raw)
              `finally` recordUpDownCounter tel "airdash.server.inflight_requests" (-1) []
        )
          `finally` shardedRelease inFlightVar shardIdx
  case mResult of
    Nothing -> pure Nothing
    Just (wireBytes, shouldDelayReject) -> do
      when (shouldDelayReject && rejectDelayMs > 0) $
        applyNonBlockingRejectDelay (tcDelayedRejects trafficCtl) rejectDelayMs
      pure (Just wireBytes)

epochZeroUtc :: UTCTime
epochZeroUtc = posixSecondsToUTCTime 0

transportMetricText :: TransportKind -> Text
transportMetricText TransportUDP = "TransportUDP"
transportMetricText TransportTCP = "TransportTCP"
transportMetricText TransportRadSec = "TransportRadSec"

handleRawPacketBody ::
  RuntimeConfig ->
  ClientStore ->
  DedupCache ->
  DedupCache ->
  SessionTable ->
  AuthorizeOnlyStore ->
  MuxRuntime ->
  BackendRegistry ->
  TelemetryHandle ->
  TrafficControl ->
  PolicyRunner ->
  ListenerConfig ->
  PeerAddr ->
  Maybe X509.SignedCertificate ->
  RadiusProtocolVersion ->
  Maybe (RequestContext, Maybe SecondarySecret) ->
  ByteString ->
  IO (Maybe (ByteString, Bool))
handleRawPacketBody rcfg clientStore dedup coaDedup sessionTbl authzStore muxRt reg tel trafficCtl runner lc peer mLeafCert protoVer mExplicitCtx raw = do
  tStart <- getMonotonicTimeNSec
  let dict = rcfgDictionary rcfg
      secCfg = cfgSecurity (rcfgRaw rcfg)
      transport = lcTransport lc
      transportTxt = transportMetricText transport
      role = lcRole lc
      activeLc = maybe lc id (find (\l -> lcName l == lcName lc) (cfgListeners (rcfgRaw rcfg)))
      maxPktLen = effectiveListenerMaxPacketLen secCfg activeLc
      allowProtocolError = transport /= TransportUDP && secEnableProtocolError secCfg
  resolvedPair <-
    case mExplicitCtx of
      Just (explicitCtx, mSec) ->
        pure (Just (explicitCtx {rcProtocolVersion = protoVer, rcFipsMode = secFipsMode secCfg}, mSec))
      Nothing -> do
        mFound <- csLookupClient clientStore mLeafCert peer transport role
        pure $ fmap (\(c, mSec) -> (c {rcProtocolVersion = protoVer, rcFipsMode = secFipsMode secCfg}, mSec)) mFound
  case resolvedPair of
    Nothing -> do
      recordCounter tel "airdash.packets.unknown_client" 1 [("transport", transportTxt), ("role", T.pack (show role))]
      recordCounter tel "airdash.packets.dropped" 1 [("client", "unknown"), ("code", "unknown"), ("reason", "unknown_client")]
      pure Nothing
    Just (ctx0, mSecondary) -> do
      let cid = cdId (rcClient ctx0)
          cidTxt = unClientId cid
          isR11 = rcProtocolVersion ctx0 == Radius11
          decodeIn =
            if isR11
              then decodeRadius11PacketWithMaxLen maxPktLen
              else decodePacketWithMaxLen maxPktLen
          encodeOut =
            if isR11
              then encodeRadius11PacketWithMaxLen maxPktLen
              else encodePacketWithMaxLen maxPktLen
      withinRate <- allowClientPacket (tcRateLimiter trafficCtl) secCfg cid (paHost peer) tStart
      if not withinRate
        then do
          recordCounter tel "airdash.packets.rate_limited" 1 [("client", cidTxt)]
          recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", "unknown"), ("reason", "rate_limited")]
          pure Nothing
        else case decodeIn raw of
          Left _ -> do
            recordCounter tel "airdash.packets.malformed" 1 [("client", cidTxt)]
            recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", "unknown"), ("reason", "malformed")]
            pure Nothing
          Right rawPkt -> do
            nowAuth <-
              if isJust mSecondary && not isR11
                then getCurrentTime
                else pure epochZeroUtc
            let maxAvps = secMaxAvpsPerPacket secCfg
                pkt = if isR11 then stripMessageAuthenticator dict rawPkt else rawPkt
                reqCodeTxt = packetCodeMetricLabel (pktCode pkt)
                mAuthMatch =
                  if isR11
                    then Just (cdSecret (rcClient ctx0), False)
                    else selectClientSecret dict secCfg nowAuth (rcClient ctx0) mSecondary pkt
                (secret, usedSecondary, isReqAuthOk) =
                  case mAuthMatch of
                    Just (secUsed, isSec) -> (secUsed, isSec, True)
                    Nothing -> (cdSecret (rcClient ctx0), False, False)
                ctx = ctx0 {rcClient = (rcClient ctx0) {cdSecret = secret}}
                finaliseOut needMa reqPkt respPkt =
                  if isR11
                    then finaliseRadius11Response dict (pktAuthenticator reqPkt) respPkt
                    else finaliseResponse dict secret (pktAuthenticator reqPkt) needMa respPkt
                isRequestAuthenticated _ = isReqAuthOk
                emitProtocolError spanCtx errorCause =
                  let pePkt =
                        if isR11
                          then buildRadius11ProtocolError dict (pktAuthenticator pkt) (Just (pktCode pkt)) errorCause (echoInboundProxyState dict pkt [])
                          else buildProtocolError dict secret pkt errorCause []
                   in case encodeOut pePkt of
                        Left _ -> pure Nothing
                        Right encodedPe -> do
                          recordCounter tel "airdash.packets.protocol_error" 1 [("client", cidTxt), ("error_cause", T.pack (show errorCause))]
                          recordCounter tel "airdash.packets.sent" 1 [("client", cidTxt), ("code", packetCodeMetricLabel ProtocolError)]
                          tEnd <- getMonotonicTimeNSec
                          let latMs = if tEnd >= tStart then fromIntegral (tEnd - tStart) / 1_000_000.0 else 0.0
                          emitAccessLog tel (cfgTelemetry (rcfgRaw rcfg)) dict ctx spanCtx pkt ProtocolError latMs Nothing
                          pure (Just encodedPe)
            when usedSecondary $
              recordCounter tel "airdash.client_store.secondary_secret_used" 1 [("client", cidTxt)]
            if maxAvps > 0 && length (pktAvps rawPkt) > maxAvps
              then do
                recordCounter tel "airdash.packets.too_many_avps" 1 [("client", cidTxt)]
                recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "too_many_avps")]
                pure Nothing
              else
                withSpan
                  tel
                  Nothing
                  "radius.handle_packet"
                  SpanKindServer
                  [ ("radius.code", reqCodeTxt)
                  , ("radius.client", cidTxt)
                  , ("radius.transport", transportTxt)
                  ]
                  $ \spanCtx attrsVar -> do
              recordCounter tel "airdash.packets.received" 1 [("client", cidTxt), ("code", reqCodeTxt)]
              if not (isPacketAllowedForRole role (pktCode pkt))
                then do
                  recordCounter tel "airdash.packets.invalid_code" 1 [("code", reqCodeTxt), ("role", T.pack (show role))]
                  if allowProtocolError && isRequestAuthenticated pkt
                    then do
                      emitLog tel (Just spanCtx) LogDebug ("Disallowed packet code " <> reqCodeTxt <> " on " <> T.pack (show role) <> "; returning RFC 7930 Protocol-Error (404)") []
                      fmap (,False) <$> emitProtocolError spanCtx 404
                    else do
                      recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "invalid_code")]
                      emitLog tel (Just spanCtx) LogDebug ("Discarded disallowed packet code " <> reqCodeTxt <> " on " <> T.pack (show role)) []
                      pure Nothing
                else
                  if pktCode pkt == StatusServer
                    then case handleStatusServer dict ctx pkt of
                      Nothing -> do
                        recordCounter tel "airdash.status_server.rejected" 1 []
                        recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "auth_failed")]
                        pure Nothing
                      Just replyPkt -> do
                        case encodeOut replyPkt of
                          Left _ -> do
                            recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "oversized_response")]
                            pure Nothing
                          Right encoded -> do
                            recordCounter tel "airdash.status_server.ok" 1 []
                            recordCounter tel "airdash.packets.sent" 1 [("client", cidTxt), ("code", packetCodeMetricLabel (pktCode replyPkt))]
                            tEnd <- getMonotonicTimeNSec
                            let latMs = if tEnd >= tStart then fromIntegral (tEnd - tStart) / 1_000_000.0 else 0.0
                            emitAccessLog tel (cfgTelemetry (rcfgRaw rcfg)) dict ctx spanCtx pkt (pktCode replyPkt) latMs Nothing
                            pure (Just (encoded, False))
                    else do
                      if not (isRequestAuthenticated pkt)
                        then do
                          recordCounter tel "airdash.packets.auth_failed" 1 [("client", cidTxt)]
                          recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "auth_failed")]
                          emitLog tel (Just spanCtx) LogWarn "Packet failed authenticator or Blast-RADIUS Message-Authenticator check" []
                          pure Nothing
                        else case validateAuthorizeOnlyRequest dict (rcProtocolVersion ctx) pkt of
                          Left (errCause, reason) -> do
                            recordCounter tel "airdash.coa.authorize_only_rejected" 1 [("client", cidTxt)]
                            emitLog tel (Just spanCtx) LogWarn reason []
                            let baseRej0 =
                                  Packet AccessReject (pktId pkt) (pktAuthenticator pkt) $
                                    echoInboundProxyState dict pkt [RawAvp 18 (TE.encodeUtf8 reason)]
                                baseRej =
                                  either (const baseRej0) id $
                                    setAttrByName dict "Error-Cause" (ValWord32 errCause) baseRej0
                                needRejMa = hasMessageAuthenticator dict pkt || secRequireMessageAuthenticator secCfg || secRequireMessageAuthenticatorAll secCfg
                                signedRej = finaliseOut needRejMa pkt baseRej
                            case encodeOut signedRej of
                              Left _ -> do
                                recordCounter tel "airdash.packets.oversized_response" 1 []
                                recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "oversized_response")]
                                pure Nothing
                              Right encodedRej -> do
                                recordCounter tel "airdash.packets.sent" 1 [("client", cidTxt), ("code", packetCodeMetricLabel AccessReject)]
                                tEnd <- getMonotonicTimeNSec
                                let latMs = if tEnd >= tStart then fromIntegral (tEnd - tStart) / 1_000_000.0 else 0.0
                                emitAccessLog tel (cfgTelemetry (rcfgRaw rcfg)) dict ctx spanCtx pkt AccessReject latMs Nothing
                                pure (Just (encodedRej, False))
                          Right () -> do
                            coaCheck <-
                              if pktCode pkt == CoARequest || pktCode pkt == DisconnectRequest
                                then do
                                  nowUtc <- getCurrentTime
                                  pure (validateCoaEventTimestampWithCause dict (secCoaReplayWindowSec secCfg) nowUtc pkt)
                                else pure (Right ())
                            case coaCheck of
                              Left (errCause, reason) -> do
                                recordCounter tel "airdash.coa.replay_rejected" 1 [("client", cidTxt)]
                                emitLog tel (Just spanCtx) LogWarn reason []
                                let nakCode = if pktCode pkt == DisconnectRequest then DisconnectNak else CoANak
                                    baseNak =
                                      either (const (Packet nakCode (pktId pkt) (pktAuthenticator pkt) [])) id $
                                        setAttrByName dict "Error-Cause" (ValWord32 errCause) $
                                          Packet nakCode (pktId pkt) (pktAuthenticator pkt) (echoInboundProxyState dict pkt [])
                                    needNakMa = hasMessageAuthenticator dict pkt || secRequireMessageAuthenticatorAll secCfg
                                case encodeOut baseNak of
                                  Left _ -> do
                                    recordCounter tel "airdash.packets.oversized_response" 1 []
                                    recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "oversized_response")]
                                    pure Nothing
                                  Right _ -> do
                                    let signedNak = finaliseOut needNakMa pkt baseNak
                                    case encodeOut signedNak of
                                      Left _ -> do
                                        recordCounter tel "airdash.packets.oversized_response" 1 []
                                        recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "oversized_response")]
                                        pure Nothing
                                      Right encodedNak -> do
                                        recordCounter tel "airdash.packets.sent" 1 [("client", cidTxt), ("code", packetCodeMetricLabel (pktCode signedNak))]
                                        recordCoaNakMetric tel dict cidTxt signedNak
                                        pure (Just (encodedNak, False))
                              Right () ->
                                case detectProxyLoop dict (mrInstanceTag muxRt) (secMaxProxyHops secCfg) pkt of
                                  Just loopMsg -> do
                                    recordCounter tel "airdash.packets.proxy_loop" 1 [("client", cidTxt)]
                                    emitLog tel (Just spanCtx) LogWarn loopMsg []
                                    if pktCode pkt == AccessRequest
                                      then do
                                        let rejAvps = echoInboundProxyState dict pkt [RawAvp 18 "RADIUS proxy loop detected"]
                                            needMa = hasMessageAuthenticator dict pkt || secRequireMessageAuthenticator secCfg || secRequireMessageAuthenticatorAll secCfg
                                            baseRej = Packet AccessReject (pktId pkt) (pktAuthenticator pkt) rejAvps
                                        case encodeOut baseRej of
                                          Left _ -> do
                                            recordCounter tel "airdash.packets.oversized_response" 1 []
                                            recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "oversized_response")]
                                            pure Nothing
                                          Right _ -> do
                                            let rejPkt = finaliseOut needMa pkt baseRej
                                            case encodeOut rejPkt of
                                              Left _ -> do
                                                recordCounter tel "airdash.packets.oversized_response" 1 []
                                                recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "oversized_response")]
                                                pure Nothing
                                              Right encodedRej -> do
                                                recordCounter tel "airdash.packets.sent" 1 [("client", cidTxt), ("code", T.pack (show AccessReject))]
                                                pure (Just (encodedRej, False))
                                      else do
                                        recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "proxy_loop")]
                                        when (pktCode pkt == AccountingRequest) $
                                          recordCounter tel "airdash.acct.no_records" 1 [("client", cidTxt)]
                                        pure Nothing
                                  Nothing ->
                                    case checkPacketRealmAllowlist dict (secAllowedRealms secCfg) pkt of
                                      Left realmErr -> do
                                        recordCounter tel "airdash.packets.realm_rejected" 1 [("client", cidTxt)]
                                        recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "realm_rejected")]
                                        when (pktCode pkt == AccountingRequest) $
                                          recordCounter tel "airdash.acct.no_records" 1 [("client", cidTxt)]
                                        emitLog tel (Just spanCtx) LogWarn realmErr []
                                        pure Nothing
                                      Right () -> do
                                        when
                                          ( transport == TransportRadSec
                                              && mExplicitCtx == Nothing
                                              && cdReverseCoa (rcClient ctx)
                                              && pktCode pkt `elem` [AccessRequest, AccountingRequest]
                                          )
                                          $ case getAttrByName dict "Acct-Session-Id" pkt of
                                            Right (Just (ValText sid)) | not (T.null sid) ->
                                              recordSessionAffinity (mrReverseCoa muxRt) sid cid
                                            _ -> pure ()
                                        let isCoaPkt = pktCode pkt == CoARequest || pktCode pkt == DisconnectRequest
                                            activeDedup = if isCoaPkt then coaDedup else dedup
                                            coaReplayTtlSec =
                                              max
                                                (dcTtlSeconds (cfgDedup (rcfgRaw rcfg)))
                                                (2 * max 1 (secCoaReplayWindowSec secCfg))
                                            dKey =
                                              if isCoaPkt
                                                then
                                                  DedupKey
                                                    { dkClientAddr = cidTxt
                                                    , dkClientPort = 0
                                                    , dkPacketCode = codeToWord8 (pktCode pkt)
                                                    , dkPacketId = if isR11 then 0 else pktId pkt
                                                    , dkAuthenticator = unAuthenticator (pktAuthenticator pkt)
                                                    }
                                                else
                                                  DedupKey
                                                    { dkClientAddr = paHost peer
                                                    , dkClientPort = paPort peer
                                                    , dkPacketCode = codeToWord8 (pktCode pkt)
                                                    , dkPacketId = if isR11 then 0 else pktId pkt
                                                    , dkAuthenticator = unAuthenticator (pktAuthenticator pkt)
                                                    }
                                        (dRes, mTok) <-
                                          if isCoaPkt
                                            then checkAndRegisterWithTokenTtl activeDedup coaReplayTtlSec dKey
                                            else checkAndRegisterWithToken activeDedup dKey
                                        case dRes of
                                          DedupDuplicateInFlight -> do
                                            recordCounter tel "airdash.dedup.inflight_drop" 1 [("client", cidTxt), ("code", reqCodeTxt)]
                                            recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "dedup_inflight")]
                                            pure Nothing
                                          DedupCachedReply cached -> do
                                            recordCounter tel "airdash.dedup.cache_hit" 1 [("client", cidTxt), ("code", reqCodeTxt)]
                                            tEnd <- getMonotonicTimeNSec
                                            let latMs = if tEnd >= tStart then fromIntegral (tEnd - tStart) / 1_000_000.0 else 0.0
                                                cachedCode =
                                                  either
                                                    (const (UnknownCode 0))
                                                    pktCode
                                                    ((if isR11 then decodeRadius11PacketWithMaxLen else decodePacketWithMaxLen) maxStreamPacketLength cached)
                                            recordCounter tel "airdash.packets.sent" 1 [("client", cidTxt), ("code", packetCodeMetricLabel cachedCode)]
                                            emitAccessLog tel (cfgTelemetry (rcfgRaw rcfg)) dict ctx spanCtx pkt cachedCode latMs (Just "cache_hit")
                                            pure (Just (cached, False))
                                          DedupNew ->
                                            let cancelOwn = maybe (cancelDedup activeDedup dKey) (cancelDedupWithToken activeDedup dKey) mTok
                                                completeOwn bs =
                                                  case mTok of
                                                    Nothing -> completeDedup activeDedup dKey bs
                                                    Just tok ->
                                                      if isCoaPkt
                                                        then completeDedupWithTokenTtl activeDedup coaReplayTtlSec dKey tok bs
                                                        else completeDedupWithToken activeDedup dKey tok bs
                                                mAuthUser =
                                                  if pktCode pkt == AccessRequest
                                                    then case getAttrByName dict "User-Name" pkt of
                                                      Right (Just (ValText u)) -> Just u
                                                      _ -> Nothing
                                                    else Nothing
                                             in ( do
                                                    throttled <-
                                                      case mAuthUser of
                                                        Just u -> isAuthFailThrottled (tcAuthFail trafficCtl) secCfg cid u tStart
                                                        Nothing -> pure False
                                                    decision <-
                                                      if throttled
                                                        then do
                                                          recordCounter tel "airdash.auth.throttled" 1 [("client", cidTxt)]
                                                          pure (DecisionReject [RawAvp 18 "Authentication failed"])
                                                        else runner rcfg muxRt reg ctx spanCtx attrsVar pkt
                                                    mReplyPkt <- realiseDecision dict (rcfgUpstreams rcfg) muxRt ctx spanCtx pkt decision
                                                    tEnd <- getMonotonicTimeNSec
                                                    let latMs = if tEnd >= tStart then fromIntegral (tEnd - tStart) / 1_000_000.0 else 0.0
                                                    recordHistogram tel "airdash.request.duration_ms" latMs [("client", cidTxt)]
                                                    case mReplyPkt of
                                                      Nothing -> do
                                                        cancelOwn
                                                        when (pktCode pkt == AccountingRequest) $
                                                          recordCounter tel "airdash.acct.no_records" 1 [("client", cidTxt)]
                                                        pure Nothing
                                                      Just replyPkt ->
                                                        case encodeOut replyPkt of
                                                          Left (CodecPacketTooLong _) -> do
                                                            recordCounter tel "airdash.packets.oversized_response" 1 []
                                                            if allowProtocolError
                                                              then do
                                                                mPe <- emitProtocolError spanCtx 601
                                                                case mPe of
                                                                  Nothing -> do
                                                                    cancelOwn
                                                                    recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "oversized_response")]
                                                                    pure Nothing
                                                                  Just encodedPe -> do
                                                                    completeOwn encodedPe
                                                                    pure (Just (encodedPe, False))
                                                              else do
                                                                cancelOwn
                                                                recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "oversized_response")]
                                                                pure Nothing
                                                          Left _ -> do
                                                            cancelOwn
                                                            recordCounter tel "airdash.packets.dropped" 1 [("client", cidTxt), ("code", reqCodeTxt), ("reason", "encode_error")]
                                                            pure Nothing
                                                          Right encoded -> do
                                                            when (not throttled && pktCode replyPkt == AccessReject) $
                                                              case mAuthUser of
                                                                Just u -> recordAuthFailure (tcAuthFail trafficCtl) secCfg cid u tEnd
                                                                Nothing -> pure ()
                                                            when
                                                              ( pktCode pkt == AccountingRequest
                                                                  && pktCode replyPkt == AccountingResponse
                                                                  && scEnabled (cfgSessions (rcfgRaw rcfg))
                                                              )
                                                              $ do
                                                                acctNow <- getCurrentTime
                                                                mEvt <- ingestAccountingPacket dict sessionTbl ctx acctNow pkt
                                                                case mEvt of
                                                                  Just evt -> recordCounter tel "airdash.sessions.events" 1 [("client", cidTxt), ("event", evt)]
                                                                  Nothing -> pure ()
                                                            when
                                                              ( isAuthorizeOnlyRequest dict pkt
                                                                  && (pktCode replyPkt == AccessAccept || pktCode replyPkt == AccessReject)
                                                              )
                                                              $ case getAttrByName dict "State" pkt of
                                                                Right (Just (ValOctets stBytes)) -> do
                                                                  mConsumed <- consumeAuthorizeOnlyState authzStore cid stBytes
                                                                  when (isJust mConsumed) $
                                                                    recordCounter tel "airdash.coa.authorize_only_completed" 1 [("client", cidTxt)]
                                                                _ -> pure ()
                                                            completeOwn encoded
                                                            recordCounter tel "airdash.packets.sent" 1 [("client", cidTxt), ("code", packetCodeMetricLabel (pktCode replyPkt))]
                                                            when (pktCode pkt == AccountingRequest && pktCode replyPkt /= AccountingResponse) $
                                                              recordCounter tel "airdash.acct.no_records" 1 [("client", cidTxt)]
                                                            recordCoaNakMetric tel dict cidTxt replyPkt
                                                            emitAccessLog tel (cfgTelemetry (rcfgRaw rcfg)) dict ctx spanCtx pkt (pktCode replyPkt) latMs Nothing
                                                            pure (Just (encoded, pktCode replyPkt == AccessReject))
                                                )
                                                  `onException` cancelOwn

recordCoaNakMetric :: TelemetryHandle -> Dictionary -> Text -> Packet -> IO ()
recordCoaNakMetric tel dict cidTxt replyPkt
  | pktCode replyPkt /= CoANak && pktCode replyPkt /= DisconnectNak = pure ()
  | otherwise =
      let causeTxt =
            case getAttrByName dict "Error-Cause" replyPkt of
              Right (Just (ValWord32 w))
                | w >= 200 && w <= 600 -> T.pack (show w)
                | otherwise -> "other"
              _ -> "none"
       in recordCounter
            tel
            "airdash.coa.nak"
            1
            [ ("client", cidTxt)
            , ("code", packetCodeMetricLabel (pktCode replyPkt))
            , ("error_cause", causeTxt)
            ]

emitAccessLog ::
  TelemetryHandle ->
  TelemetryConfig ->
  Dictionary ->
  RequestContext ->
  SpanContext ->
  Packet ->
  PacketCode ->
  Double ->
  Maybe Text ->
  IO ()
emitAccessLog tel telCfg dict ctx spanCtx reqPkt respCode latMs mDedup =
  when (telLogRequests telCfg) $ do
    let reqCodeTxt = T.pack (show (pktCode reqPkt))
        respCodeTxt = T.pack (show respCode)
        clientTxt = unClientId (cdId (rcClient ctx))
        peerTxt = paHost (rcPeer ctx) <> ":" <> T.pack (show (paPort (rcPeer ctx)))
        transportTxt = T.pack (show (rcTransport ctx))
        roleTxt = T.pack (show (rcRole ctx))
        durTxt = T.pack (printf "%.2f" latMs)
        mUser =
          case getAttrByName dict "User-Name" reqPkt of
            Right (Just (ValText u)) -> Just u
            _ -> Nothing
        sanitise = telemetryPiiSanitiser tel
        body =
          reqCodeTxt
            <> " -> "
            <> respCodeTxt
            <> " (client="
            <> clientTxt
            <> maybe "" (\u -> " user=" <> sanitise u) mUser
            <> maybe "" (\d -> " dedup=" <> d) mDedup
            <> " duration_ms="
            <> durTxt
            <> ")"
        attrs =
          [ ("radius.request.code", reqCodeTxt)
          , ("radius.response.code", respCodeTxt)
          , ("radius.packet.id", T.pack (show (pktId reqPkt)))
          , ("radius.client", clientTxt)
          , ("radius.peer", peerTxt)
          , ("radius.transport", transportTxt)
          , ("radius.role", roleTxt)
          , ("radius.duration_ms", durTxt)
          ]
            <> maybe [] (\u -> [("radius.user", u)]) mUser
            <> maybe [] (\d -> [("radius.dedup", d)]) mDedup
    emitLog tel (Just spanCtx) LogInfo body attrs

-- | RFC 2865 §4 / RFC 2866 / RFC 5176 / RFC 6614 listener-role to packet-code validation.
-- Silently rejects response codes on server listeners and mismatched request codes per port role.
isPacketAllowedForRole :: ListenerRole -> PacketCode -> Bool
isPacketAllowedForRole RoleAuth code = code `elem` [AccessRequest, StatusServer]
isPacketAllowedForRole RoleAcct code = code `elem` [AccountingRequest, StatusServer]
isPacketAllowedForRole RoleCoA code = code `elem` [DisconnectRequest, CoARequest, StatusServer]
isPacketAllowedForRole RoleRadSec code =
  code `elem` [AccessRequest, AccountingRequest, StatusServer, DisconnectRequest, CoARequest]

-- | RFC 5176 §2.3 replay protection: when @windowSec > 0@, a @CoA-Request@ or
-- @Disconnect-Request@ MUST carry a single valid @Event-Timestamp@ (Attr 55)
-- lying within ±@windowSec@ of @nowUtc@. Fails closed on missing, malformed,
-- duplicate, or out-of-window @Event-Timestamp@ attributes.
validateCoaEventTimestamp :: Dictionary -> Int -> UTCTime -> Packet -> Either Text ()
validateCoaEventTimestamp dict windowSec nowUtc pkt =
  either (Left . snd) Right (validateCoaEventTimestampWithCause dict windowSec nowUtc pkt)

-- | Like 'validateCoaEventTimestamp', also returning the RFC 5176 @Error-Cause@
-- code (@402@ Missing Attribute when @Event-Timestamp@ is absent; @404@ Invalid
-- Request when malformed, duplicated, or outside ±@windowSec@).
validateCoaEventTimestampWithCause :: Dictionary -> Int -> UTCTime -> Packet -> Either (Word32, Text) ()
validateCoaEventTimestampWithCause dict windowSec nowUtc pkt
  | windowSec <= 0 = Right ()
  | pktCode pkt /= CoARequest && pktCode pkt /= DisconnectRequest = Right ()
  | otherwise =
      case getAttrsByName dict "Event-Timestamp" pkt of
        Left err ->
          Left (404, "Malformed Event-Timestamp attribute in CoA/Disconnect request: " <> T.pack (show err))
        Right [] ->
          Left (402, "RFC 5176 §2.3 missing mandatory Event-Timestamp attribute")
        Right [ValTime ts] -> checkWindow ts
        Right [ValWord32 ts] -> checkWindow ts
        Right [_] ->
          Left (404, "Malformed non-timestamp Event-Timestamp attribute in CoA/Disconnect request")
        Right (_ : _ : _) ->
          Left (404, "Duplicate Event-Timestamp attributes rejected in CoA/Disconnect request")
  where
    nowSec :: Integer
    nowSec = floor (utcTimeToPOSIXSeconds nowUtc)
    checkWindow ts =
      let diff = abs (nowSec - fromIntegral ts)
       in if diff <= fromIntegral windowSec
            then Right ()
            else
              Left
                ( 404
                , "RFC 5176 Event-Timestamp outside ±"
                    <> T.pack (show windowSec)
                    <> "s replay window (delta="
                    <> T.pack (show diff)
                    <> "s)"
                )

-- | Detect RADIUS proxy routing loops by checking whether any inbound @Proxy-State@
-- carries our own server-instance tag or whether the @Proxy-State@ hop count exceeds @maxHops@.
detectProxyLoop :: Dictionary -> ByteString -> Int -> Packet -> Maybe Text
detectProxyLoop dict instanceTag maxHops pkt =
  let psCode =
        case lookupByName "Proxy-State" dict of
          Just AttrDef {adOid = StandardAttr w} -> w
          _ -> 33
      psVals = [avpValue a | a <- pktAvps pkt, avpType a == psCode]
   in if any (instanceTag `BS.isPrefixOf`) psVals
        then Just "Proxy loop detected: inbound Proxy-State matches local server instance tag"
        else
          if maxHops > 0 && length psVals > maxHops
            then Just ("Proxy loop detected: Proxy-State hop count (" <> T.pack (show (length psVals)) <> ") exceeds max_proxy_hops (" <> T.pack (show maxHops) <> ")")
            else Nothing

-- | Validate RFC 1035 / RFC 7542 DNS-style realm syntax prior to routing or dynamic
-- peer discovery (RFC 7585 / @draft-ietf-radext-deprecating-radius@) to prevent DNS
-- amplification and realm probing with malformed labels.
isValidRealmSyntax :: Text -> Bool
isValidRealmSyntax raw =
  let r = T.toLower raw
      labels = T.splitOn "." r
   in not (T.null r)
        && T.length r <= 253
        && not ("." `T.isPrefixOf` r)
        && not ("." `T.isSuffixOf` r)
        && all isValidLabel labels
  where
    isValidLabel lbl =
      let n = T.length lbl
       in n >= 1
            && n <= 63
            && T.all isLabelChar lbl
            && isAlphaNumAscii (T.head lbl)
            && isAlphaNumAscii (T.last lbl)
    isAlphaNumAscii c = isAscii c && (isAsciiLower c || isAsciiUpper c || isDigit c)
    isLabelChar c = isAlphaNumAscii c || c == '-'

-- | Check whether a realm satisfies an allowlist of exact domains (e.g. @\"example.com\"@)
-- or suffix wildcards (e.g. @\".example.com\"@ matching both @\"example.com\"@ and
-- subdomains like @\"sub.example.com\"@). Always validates syntax via 'isValidRealmSyntax'.
-- An empty allowlist permits all syntactically valid realms.
isRealmAllowed :: [Text] -> Text -> Bool
isRealmAllowed allowlist rawRealm
  | not (isValidRealmSyntax rawRealm) = False
  | null allowlist = True
  | otherwise =
      let r = T.toLower rawRealm
       in any (matchesRule r . T.toLower) allowlist
  where
    matchesRule r rule
      | "." `T.isPrefixOf` rule =
          let bare = T.drop 1 rule
           in r == bare || rule `T.isSuffixOf` r
      | otherwise = r == rule

-- | Enforce @security.allowed_realms@ against an inbound RADIUS packet.
-- Fails closed on undecodable @User-Name@ attributes (e.g., invalid UTF-8),
-- duplicate @User-Name@ AVPs, missing @User-Name@ on @Access-Request@, malformed
-- NAIs, bare usernames without a realm, and realms outside @allowlist@.
checkPacketRealmAllowlist :: Dictionary -> [Text] -> Packet -> Either Text ()
checkPacketRealmAllowlist _ [] _ = Right ()
checkPacketRealmAllowlist dict allowlist pkt =
  case getAttrsByName dict "User-Name" pkt of
    Left err ->
      Left ("Malformed User-Name attribute while security.allowed_realms is enforced: " <> T.pack (show err))
    Right [] ->
      if pktCode pkt == AccessRequest
        then Left "Missing User-Name on Access-Request while security.allowed_realms is enforced"
        else Right ()
    Right [ValText uname] ->
      case parseNai uname of
        Left err -> Left ("Malformed NAI in User-Name: " <> T.pack (show err))
        Right nai ->
          case naiRoutingRealm (normaliseNai nai) of
            Nothing -> Left "User-Name has no realm while security.allowed_realms is enforced"
            Just realm
              | isRealmAllowed allowlist realm -> Right ()
              | otherwise -> Left ("Realm '" <> realm <> "' is not permitted by security.allowed_realms")
    Right [_] ->
      Left "Non-text User-Name attribute while security.allowed_realms is enforced"
    Right (_ : _ : _) ->
      Left "Duplicate User-Name attributes are rejected while security.allowed_realms is enforced"

data CoaRequestBody = CoaRequestBody
  { crbSessionId :: !(Maybe Text)
  , crbUserName :: !(Maybe Text)
  , crbAttrs :: !(Maybe Value)
  , crbDryRun :: !Bool
  , crbTimeoutMs :: !Int
  }

instance FromJSON CoaRequestBody where
  parseJSON = withObject "CoaRequestBody" $ \o ->
    CoaRequestBody
      <$> o .:? "session_id"
      <*> o .:? "user_name"
      <*> o .:? "attrs"
      <*> o .:? "dry_run" .!= False
      <*> o .:? "timeout_ms" .!= 3000

parseAttrTextPair :: Text -> Either Text (Text, Text)
parseAttrTextPair raw =
  let (k, rest) = T.breakOn "=" raw
   in if T.null rest || T.null (T.strip k)
        then Left ("Invalid attribute specification (expected 'Name=Value'): " <> raw)
        else Right (T.strip k, T.drop 1 rest)

parseCoaAttrsValue :: Maybe Value -> Either Text [(Text, Text)]
parseCoaAttrsValue Nothing = Right []
parseCoaAttrsValue (Just Null) = Right []
parseCoaAttrsValue (Just (Array vec)) = traverse parseElem (V.toList vec)
  where
    parseElem (String s) = parseAttrTextPair s
    parseElem other = Left ("Expected 'Name=Value' string in attrs array, got: " <> T.pack (show other))
parseCoaAttrsValue (Just (Object obj)) =
  traverse parseEntry (AKM.toList obj)
  where
    parseEntry (k, String v) = Right (AKey.toText k, v)
    parseEntry (k, Number n) = Right (AKey.toText k, T.pack (show n))
    parseEntry (k, Bool b) = Right (AKey.toText k, if b then "true" else "false")
    parseEntry (k, other) = Left ("Unsupported JSON value for attribute " <> AKey.toText k <> ": " <> T.pack (show other))
parseCoaAttrsValue (Just other) =
  Left ("Expected attrs to be a JSON array of 'Name=Value' strings or an object, got: " <> T.pack (show other))

handleAdminSessionCoaRoute ::
  AirdashServer ->
  ByteString ->
  [Text] ->
  [(Text, Text)] ->
  ByteString ->
  IO (Maybe (Int, Value))
handleAdminSessionCoaRoute srv method segs query body =
  case (method, segs) of
    ("GET", ["v1", "acct-wal"]) -> do
      rcfg <- readConfigStore (srvConfigStore srv)
      let walCfg = cfgDetailWal (rcfgRaw rcfg)
      case srvDetailWal srv of
        Nothing ->
          pure $
            Just
              ( 200
              , object
                  [ "enabled" .= False
                  , "queue_depth" .= (0 :: Int)
                  , "spooled_bytes" .= (0 :: Int)
                  ]
              )
        Just dw -> do
          ws <- getDetailWalStats dw
          pure $
            Just
              ( 200
              , object
                  [ "enabled" .= True
                  , "directory" .= dwcDir walCfg
                  , "max_disk_bytes" .= dwcMaxDiskBytes walCfg
                  , "queue_depth" .= wsQueueDepth ws
                  , "spooled_bytes" .= wsSpooledBytes ws
                  , "write_segment" .= wsWriteSegId ws
                  , "read_segment" .= wsReadSegId ws
                  , "read_offset" .= wsReadOffset ws
                  ]
              )
    ("POST", ["v1", "acct-wal", "flush"]) ->
      case srvDetailWal srv of
        Nothing ->
          pure $
            Just
              ( 400
              , object ["error" .= ("Durable accounting WAL (detail_wal) is not enabled" :: Text)]
              )
        Just dw -> do
          let deliverWal tid pkt = do
                rcfgNow <- readConfigStore (srvConfigStore srv)
                case Map.lookup tid (rcfgUpstreams rcfgNow) of
                  Nothing -> pure (Left ("Unknown accounting WAL target: " <> unTargetId tid))
                  Just ud -> do
                    drained <- isTargetDrained (srvHealth srv) tid
                    h <- getTargetHealth (srvHealth srv) tid `catchSync` (\_ -> pure TargetHealthy)
                    if drained || h == TargetDead
                      then pure (Left ("Accounting WAL target unavailable: " <> unTargetId tid))
                      else do
                        let upDict = rcfgDictionary rcfgNow
                            upSec = upstreamSecret ud
                            retx = singleShotPolicy (max 250 (udTimeoutMs ud))
                            buildOut ver pid mTok _ =
                              pure $
                                case ver of
                                  Radius11 ->
                                    let tok = maybe (pktAuthenticator pkt) id mTok
                                     in pkt {pktId = 0, pktAuthenticator = tok, pktAvps = filter (\a -> avpType a /= 80) (pktAvps pkt)}
                                  Radius10 ->
                                    finaliseRequest upDict upSec False (pkt {pktId = pid})
                        eOut <- sendToUpstreamWithRetransmitVersioned (srvPoolMgr srv) tid retx (\_ _ -> pure ()) buildOut
                        pure (fmap (\(_, p, _) -> p) eOut)
              flushLoop :: Int -> Int -> IO Int
              flushLoop 0 acc = pure acc
              flushLoop remN acc = do
                dictNow <- rcfgDictionary <$> readConfigStore (srvConfigStore srv)
                eDid <- replayNextWalRecord dw dictNow deliverWal
                case eDid of
                  Right True -> flushLoop (remN - 1) (acc + 1)
                  _ -> pure acc
          flushed <- flushLoop 100 0
          ws <- getDetailWalStats dw
          pure $
            Just
              ( 200
              , object
                  [ "enabled" .= True
                  , "flushed" .= flushed
                  , "queue_depth" .= wsQueueDepth ws
                  , "spooled_bytes" .= wsSpooledBytes ws
                  ]
              )
    ("GET", ["v1", "sessions"]) -> do
      rcfg <- readConfigStore (srvConfigStore srv)
      let enabled = scEnabled (cfgSessions (rcfgRaw rcfg))
          mUser = lookup "user" query
          rawLimit =
            case lookup "limit" query >>= (readMaybe @Int . T.unpack) of
              Just n | n > 0 -> min 10000 n
              _ -> 100
      recs <-
        case mUser of
          Just u | not (T.null u) -> take rawLimit <$> lookupSessionsByUser (srvSessions srv) u
          _ -> listSessions (srvSessions srv) rawLimit
      pure $
        Just
          ( 200
          , object
              [ "enabled" .= enabled
              , "count" .= length recs
              , "sessions" .= recs
              ]
          )
    ("GET", ["v1", "sessions", sid]) -> do
      mRec <- lookupSession (srvSessions srv) sid
      case mRec of
        Nothing ->
          pure (Just (404, object ["error" .= ("session not found" :: Text), "acct_session_id" .= sid]))
        Just rec ->
          pure (Just (200, toJSON rec))
    ("GET", ["v1", "clients"]) -> do
      clients <- csListClients (srvClientStore srv)
      pure $
        Just
          ( 200
          , object
              [ "count" .= length clients
              , "clients" .= map redactManagedClient clients
              ]
          )
    ("GET", ["v1", "clients", cidTxt]) -> do
      mClient <- csGetClient (srvClientStore srv) (ClientId cidTxt)
      pure $ case mClient of
        Nothing -> Just (404, object ["error" .= ("client not found" :: Text), "id" .= cidTxt])
        Just mc -> Just (200, redactManagedClient mc)
    ("PUT", ["v1", "clients", cidTxt]) -> do
      rcfg <- readConfigStore (srvConfigStore srv)
      let allowed = maybe False acAllowClientMutations (cfgAdmin (rcfgRaw rcfg))
      if not allowed
        then pure (Just (403, object ["error" .= ("runtime client mutations are disabled (set admin.allow_client_mutations: true)" :: Text)]))
        else case eitherDecodeStrict' @ClientUpsertBody body of
          Left err ->
            pure (Just (400, object ["error" .= ("Invalid JSON client body: " <> T.pack err)]))
          Right ub ->
            if T.null (T.strip (cubAddress ub)) || T.null (cubSecret ub)
              then pure (Just (400, object ["error" .= ("client address and secret must be non-empty" :: Text)]))
              else case cubAttrFilter ub of
                Just pname | not (Map.member pname (cfgAttrFilters (rcfgRaw rcfg))) ->
                  pure (Just (400, object ["error" .= ("unknown attr_filter: " <> pname)]))
                _ -> do
                  let cid = ClientId cidTxt
                      cdef =
                        ClientDef
                          { cdId = cid
                          , cdName = fromMaybe cidTxt (cubName ub)
                          , cdAddress = cubAddress ub
                          , cdSecret = SharedSecret (TE.encodeUtf8 (cubSecret ub))
                          , cdCertMatch = cubCertMatch ub
                          , cdReverseCoa = fromMaybe False (cubReverseCoa ub)
                          , cdCoaPort = cubCoaPort ub
                          , cdCoaSecret = fmap (SharedSecret . TE.encodeUtf8) (cubCoaSecret ub)
                          , cdAttrFilter = cubAttrFilter ub
                          }
                      mSec = fmap (\s -> SecondarySecret (SharedSecret (TE.encodeUtf8 s)) (cubSecondaryExpiresAt ub)) (cubSecondarySecret ub)
                  existed <- csUpsertClient (srvClientStore srv) cdef mSec
                  activeDefs <- csListClientDefs (srvClientStore srv)
                  setMuxClients (srvMux srv) activeDefs
                  recordCounter (srvTelemetry srv) "airdash.client_store.mutations" 1 [("op", if existed then "update" else "create")]
                  emitLog (srvTelemetry srv) Nothing LogInfo ("Admin API client " <> (if existed then "updated" else "created") <> ": " <> cidTxt) [("client", cidTxt)]
                  mStored <- csGetClient (srvClientStore srv) cid
                  pure $
                    Just
                      ( if existed then 200 else 201
                      , object
                          [ "status" .= (if existed then "updated" else "created" :: Text)
                          , "client" .= fmap redactManagedClient mStored
                          ]
                      )
    ("POST", ["v1", "clients", cidTxt, "rotate-secret"]) -> do
      rcfg <- readConfigStore (srvConfigStore srv)
      let allowed = maybe False acAllowClientMutations (cfgAdmin (rcfgRaw rcfg))
      if not allowed
        then pure (Just (403, object ["error" .= ("runtime client mutations are disabled (set admin.allow_client_mutations: true)" :: Text)]))
        else case eitherDecodeStrict' @ClientRotateBody body of
          Left err ->
            pure (Just (400, object ["error" .= ("Invalid JSON rotate-secret body: " <> T.pack err)]))
          Right rb ->
            if T.null (crbSecret rb)
              then pure (Just (400, object ["error" .= ("new secret must be non-empty" :: Text)]))
              else do
                now <- getCurrentTime
                let mExp =
                      case (crbExpiresAt rb, crbGraceSeconds rb) of
                        (Just t, _) -> Just t
                        (Nothing, Just secs) | secs > 0 -> Just (addUTCTime (fromIntegral secs :: NominalDiffTime) now)
                        _ -> Nothing
                eRot <- csRotateClientSecret (srvClientStore srv) (ClientId cidTxt) (SharedSecret (TE.encodeUtf8 (crbSecret rb))) mExp
                case eRot of
                  Left notFound ->
                    pure (Just (404, object ["error" .= notFound, "id" .= cidTxt]))
                  Right mc -> do
                    activeDefs <- csListClientDefs (srvClientStore srv)
                    setMuxClients (srvMux srv) activeDefs
                    recordCounter (srvTelemetry srv) "airdash.client_store.mutations" 1 [("op", "rotate_secret")]
                    emitLog (srvTelemetry srv) Nothing LogInfo ("Admin API rotated shared secret for client: " <> cidTxt) [("client", cidTxt)]
                    pure $
                      Just
                        ( 200
                        , object
                            [ "status" .= ("rotated" :: Text)
                            , "client" .= redactManagedClient mc
                            ]
                        )
    ("DELETE", ["v1", "clients", cidTxt]) -> do
      rcfg <- readConfigStore (srvConfigStore srv)
      let allowed = maybe False acAllowClientMutations (cfgAdmin (rcfgRaw rcfg))
      if not allowed
        then pure (Just (403, object ["error" .= ("runtime client mutations are disabled (set admin.allow_client_mutations: true)" :: Text)]))
        else do
          removed <- csDeleteClient (srvClientStore srv) (ClientId cidTxt)
          if not removed
            then pure (Just (404, object ["error" .= ("client not found" :: Text), "id" .= cidTxt]))
            else do
              activeDefs <- csListClientDefs (srvClientStore srv)
              setMuxClients (srvMux srv) activeDefs
              recordCounter (srvTelemetry srv) "airdash.client_store.mutations" 1 [("op", "delete")]
              emitLog (srvTelemetry srv) Nothing LogInfo ("Admin API deleted client: " <> cidTxt) [("client", cidTxt)]
              pure (Just (200, object ["status" .= ("deleted" :: Text), "id" .= cidTxt]))
    ("POST", ["v1", "coa", "disconnect"]) ->
      Just <$> handleCoaPost CoaKindDisconnect
    ("POST", ["v1", "coa", "change"]) ->
      Just <$> handleCoaPost CoaKindChange
    ("POST", ["v1", "coa", "authorize-only"]) ->
      Just <$> handleCoaPost CoaKindAuthorizeOnly
    _ -> pure Nothing
  where
    handleCoaPost kind =
      case eitherDecodeStrict' @CoaRequestBody body of
        Left err ->
          pure (400, object ["error" .= ("Invalid JSON request body: " <> T.pack err)])
        Right req ->
          case parseCoaAttrsValue (crbAttrs req) of
            Left attrErr ->
              pure (400, object ["error" .= attrErr])
            Right extraAttrs ->
              let mSid = crbSessionId req >>= (\t -> if T.null (T.strip t) then Nothing else Just (T.strip t))
                  mUser = crbUserName req >>= (\t -> if T.null (T.strip t) then Nothing else Just (T.strip t))
               in case (mSid, mUser) of
                    (Just _, Just _) ->
                      pure (400, object ["error" .= ("Specify either session_id or user_name, not both" :: Text)])
                    (Nothing, Nothing) ->
                      pure (400, object ["error" .= ("Missing required session_id or user_name" :: Text)])
                    (Just sid, Nothing) -> do
                      mRec <- lookupSession (srvSessions srv) sid
                      case mRec of
                        Nothing ->
                          pure
                            ( 404
                            , object
                                [ "error" .= ("No active session found for session_id" :: Text)
                                , "kind" .= coaKindLabel kind
                                , "dry_run" .= crbDryRun req
                                , "total" .= (0 :: Int)
                                , "acked" .= (0 :: Int)
                                , "naked" .= (0 :: Int)
                                , "errors" .= (0 :: Int)
                                , "results" .= ([] :: [CoaOriginateResult])
                                ]
                            )
                        Just rec -> do
                          res <- originateCoaForSession srv kind rec extraAttrs (crbTimeoutMs req) (crbDryRun req)
                          pure (summariseResults kind (crbDryRun req) [res])
                    (Nothing, Just uname) -> do
                      results <- originateCoaForUser srv kind uname extraAttrs (crbTimeoutMs req) (crbDryRun req)
                      if null results
                        then
                          pure
                            ( 404
                            , object
                                [ "error" .= ("No active sessions found for user_name" :: Text)
                                , "kind" .= coaKindLabel kind
                                , "dry_run" .= crbDryRun req
                                , "total" .= (0 :: Int)
                                , "acked" .= (0 :: Int)
                                , "naked" .= (0 :: Int)
                                , "errors" .= (0 :: Int)
                                , "results" .= ([] :: [CoaOriginateResult])
                                ]
                            )
                        else pure (summariseResults kind (crbDryRun req) results)

    summariseResults kind dryRun results =
      let acked = length (filter corAck results)
          errCnt = length (filter (isJust . corError) results)
          naked = length (filter (\r -> not (corAck r) && not (isJust (corError r)) && not (corDryRun r)) results)
       in ( 200
          , object
              [ "kind" .= coaKindLabel kind
              , "dry_run" .= dryRun
              , "total" .= length results
              , "acked" .= acked
              , "naked" .= naked
              , "errors" .= errCnt
              , "results" .= results
              ]
          )

data ClientUpsertBody = ClientUpsertBody
  { cubName :: !(Maybe Text)
  , cubAddress :: !Text
  , cubSecret :: !Text
  , cubSecondarySecret :: !(Maybe Text)
  , cubSecondaryExpiresAt :: !(Maybe UTCTime)
  , cubCertMatch :: !(Maybe CertMatchConfig)
  , cubReverseCoa :: !(Maybe Bool)
  , cubCoaPort :: !(Maybe Int)
  , cubCoaSecret :: !(Maybe Text)
  , cubAttrFilter :: !(Maybe Text)
  }

instance FromJSON ClientUpsertBody where
  parseJSON = withObject "ClientUpsertBody" $ \o ->
    ClientUpsertBody
      <$> o .:? "name"
      <*> o .: "address"
      <*> o .: "secret"
      <*> o .:? "secondary_secret"
      <*> o .:? "secondary_secret_expires_at"
      <*> o .:? "cert_match"
      <*> o .:? "reverse_coa"
      <*> o .:? "coa_port"
      <*> o .:? "coa_secret"
      <*> o .:? "attr_filter"

data ClientRotateBody = ClientRotateBody
  { crbSecret :: !Text
  , crbGraceSeconds :: !(Maybe Int)
  , crbExpiresAt :: !(Maybe UTCTime)
  }

instance FromJSON ClientRotateBody where
  parseJSON = withObject "ClientRotateBody" $ \o ->
    ClientRotateBody
      <$> o .: "secret"
      <*> o .:? "grace_seconds"
      <*> o .:? "expires_at"
