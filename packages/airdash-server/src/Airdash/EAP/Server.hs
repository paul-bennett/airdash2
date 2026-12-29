{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.EAP.Server
-- Description : Local EAP termination state machine (EAP-TLS 1.2/1.3, EAP-TTLS, PEAPv0, EAP-PWD)
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Implements a bounded, TTL-swept RFC 3748 \/ RFC 3579 local EAP authenticator
-- supporting:
--
-- * __EAP-TLS__ (RFC 5216 TLS 1.2 & RFC 9190 TLS 1.3) using in-memory
--   @Network.TLS@ handshakes, X.509 CA\/'t:CertMatchConfig' validation, and
--   @getTLSExporter@ \/ PRF MSK derivation.
-- * __EAP-TTLSv0__ (RFC 5281) with Diameter AVP inner PAP, CHAP, and MS-CHAPv2
--   authentication against 't:BackendRegistry'.
-- * __PEAPv0__ with inner EAP-MSCHAPv2 authentication (reusing 'verifyMsChapV2Raw').
-- * __EAP-PWD__ (RFC 5931, Group 19 NIST P-256) via "Airdash.EAP.PWD".
--
-- All four methods emit encrypted @MS-MPPE-Send-Key@ \/ @MS-MPPE-Recv-Key@
-- (@encrypt=2@) attributes on @Access-Accept@ via 'buildMppeKeyAvps'.
module Airdash.EAP.Server
  ( -- * Bounded EAP Session Store
    EapSessionStore
  , newEapSessionStore
  , sweepEapSessions
  , closeEapSessionStore
  , eapActiveSessionCount

    -- * Top-Level EAP Packet Handler
  , EapStepOutcome (..)
  , handleEapPacket

    -- * Pure Inner Tunnel Codecs (for testing & reuse)
  , DiameterAvp (..)
  , decodeDiameterAvps
  , encodeDiameterAvp
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async, cancel)
import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, catch, fromException, throwIO, try)
import Control.Monad (when)
import Crypto.Random (getRandomBytes)
import Data.Bits (shiftL, shiftR, testBit, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BL
import Data.List (find)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word32, Word64, Word8)
import Data.X509 (CertificateChain (..), SignedCertificate)
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Attribute (getAttrByName)
import Network.Radius'.Auth (computeChapResponse, constTimePasswordEq, verifyPasswordHash)
import Network.Radius'.Crypto (constTimeEq)
import Network.Radius'.MSCHAP
  ( buildMppeKeyAvps
  , ntPasswordHash
  , parseNtHash
  , verifyMsChapV2Raw
  )
import Network.Radius'.Types
import Network.Radius'.Wire (getWord32BE, putWord16BE, putWord32BE)
import Network.TLS qualified as TLS
import System.Timeout (timeout)
import Airdash.Auth.Backend (AuthBackendDriver (..), BackendRegistry, withBackend)
import Airdash.EAP.PWD
import Airdash.EAP.Types
import Airdash.Policy (compileReplyAttrMap)
import Airdash.Transport.CertMatch (certMatchesConfig)
import Airdash.Transport.RadSec (buildServerTlsParams)
import Airdash.Types

-- | Result of stepping the local EAP authenticator for a single RADIUS @Access-Request@.
data EapStepOutcome
  = EapStepChallenge ![RawAvp]
  -- ^ Return @Access-Challenge@ with @EAP-Message@ and @State@ AVPs.
  | EapStepAccept ![RawAvp]
  -- ^ Return @Access-Accept@ with @EAP-Success@, encrypted MPPE keys, and user reply AVPs.
  | EapStepReject ![RawAvp]
  -- ^ Return @Access-Reject@ with @EAP-Failure@ AVP.
  deriving stock (Eq, Show)

data TlsTunnelStatus
  = TlsHandshaking
  | TlsReady !(Maybe SignedCertificate) !ByteString
  -- ^ Handshake completed with optional verified client leaf cert and 64-byte MSK.
  | TlsFailed !Text

data EapTlsTunnel = EapTlsTunnel
  { ettCtx :: !TLS.Context
  , ettInBuf :: !(TVar (ByteString, Bool))
  , ettOutBuf :: !(TVar ByteString)
  , ettStatus :: !(TVar TlsTunnelStatus)
  , ettWorker :: !(Async ())
  }

data PeapInnerState
  = PeapWaitTls
  | PeapWaitMsChapResp !Word8 !ByteString
  -- ^ Sent inner EAP-MSCHAPv2 Challenge (inner EAP id, 16-byte authChallenge).
  | PeapWaitSuccessAck !Word8 !(Map Text Text)
  -- ^ Sent inner EAP-MSCHAPv2 Success (inner EAP id, user reply attrs).

data ActiveEapSession = ActiveEapSession
  { aesMethod :: !EapMethod
  , aesOuterIdentity :: !Text
  , aesNextEapId :: !Word8
  , aesExpiresNs :: !Word64
  , aesTunnel :: !(Maybe EapTlsTunnel)
  , aesRxFrag :: !ByteString
  , aesTxFrag :: !ByteString
  , aesTtlsInnerReady :: !Bool
  , aesPeapInner :: !PeapInnerState
  , aesPwdToken :: !ByteString
  , aesPwdStage :: !Int
  -- ^ 1 = WaitId, 2 = WaitCommit, 3 = WaitConfirm
  , aesPwdPeerId :: !Text
  , aesPwdPassword :: !ByteString
  , aesPwdServerRand :: !Integer
  , aesPwdServerCommit :: !(Maybe PwdCommitMsg)
  , aesPwdSharedK :: !ByteString
  , aesPwdConfirmS :: !ByteString
  , aesPwdExpectedConfirmP :: !ByteString
  , aesPwdReplyAttrs :: !(Map Text Text)
  }

-- | Bounded, TTL-swept store for active in-progress EAP sessions keyed by
-- RADIUS @State@ (Attr 24) tokens.
newtype EapSessionStore = EapSessionStore (TVar (Map ByteString ActiveEapSession))

-- | Create an empty 't:EapSessionStore'.
newEapSessionStore :: IO EapSessionStore
newEapSessionStore = EapSessionStore <$> newTVarIO Map.empty

-- | Return the current number of active in-progress EAP sessions.
eapActiveSessionCount :: EapSessionStore -> IO Int
eapActiveSessionCount (EapSessionStore var) = Map.size <$> readTVarIO var

closeTunnel :: EapTlsTunnel -> IO ()
closeTunnel tun = do
  atomically $ modifyTVar' (ettInBuf tun) (\(bs, _) -> (bs, True))
  cancel (ettWorker tun) `catchSync` (\_ -> pure ())

-- | Evict expired EAP sessions and cancel any associated in-memory TLS workers.
sweepEapSessions :: EapSessionStore -> Word64 -> IO Int
sweepEapSessions (EapSessionStore var) nowNs = do
  expired <- atomically $ do
    m <- readTVar var
    let (dead, alive) = Map.partition (\s -> aesExpiresNs s <= nowNs) m
    writeTVar var alive
    pure (Map.elems dead)
  mapM_ (maybe (pure ()) closeTunnel . aesTunnel) expired
  pure (length expired)

-- | Close all active EAP sessions and cancel all TLS tunnel workers on shutdown.
closeEapSessionStore :: EapSessionStore -> IO ()
closeEapSessionStore (EapSessionStore var) = do
  allSess <- atomically $ do
    m <- readTVar var
    writeTVar var Map.empty
    pure (Map.elems m)
  mapM_ (maybe (pure ()) closeTunnel . aesTunnel) allSess

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

-- | Start an in-memory 'Network.TLS' server tunnel driven over EAP fragments.
startInMemoryTlsTunnel ::
  EapMethod ->
  EapConfig ->
  IO (Either Text EapTlsTunnel)
startInMemoryTlsTunnel method ecfg =
  case ecTls ecfg of
    Nothing -> pure (Left "EAP TLS/TTLS/PEAP requires tls configuration")
    Just tlsCfg -> do
      let eapTlsCfg = tlsCfg {tlsAlpnProtocols = [], tlsRequireAlpn = False}
      eParams <- buildServerTlsParams eapTlsCfg
      case eParams of
        Left err -> pure (Left err)
        Right baseParams -> do
          peerCertVar <- newTVarIO (Nothing :: Maybe SignedCertificate)
          let needClientCert = method == EapMethodTls && ecRequireClientCert ecfg
              origOnClientCert = TLS.onClientCertificate (TLS.serverHooks baseParams)
              patchedHooks =
                (TLS.serverHooks baseParams)
                  { TLS.onClientCertificate = \chain@(CertificateChain certs) -> do
                      case certs of
                        (leaf : _) -> atomically (writeTVar peerCertVar (Just leaf))
                        [] -> pure ()
                      if needClientCert
                        then origOnClientCert chain
                        else pure TLS.CertificateUsageAccept
                  }
              params =
                baseParams
                  { TLS.serverWantClientCert = needClientCert
                  , TLS.serverHooks = patchedHooks
                  }
          inBufVar <- newTVarIO (BS.empty, False)
          outBufVar <- newTVarIO BS.empty
          statusVar <- newTVarIO TlsHandshaking
          let backend =
                TLS.Backend
                  { TLS.backendFlush = pure ()
                  , TLS.backendClose = atomically (modifyTVar' inBufVar (\(b, _) -> (b, True)))
                  , TLS.backendSend = \bs ->
                      atomically (modifyTVar' outBufVar (<> bs))
                  , TLS.backendRecv = \n ->
                      atomically $ do
                        (buf, closed) <- readTVar inBufVar
                        if BS.length buf >= n
                          then do
                            let (hd, tl) = BS.splitAt n buf
                            writeTVar inBufVar (tl, closed)
                            pure hd
                          else
                            if closed
                              then do
                                writeTVar inBufVar (BS.empty, True)
                                pure buf
                              else retry
                  }
          ctx <- TLS.contextNew backend params
          worker <- async $ do
            eHs <- try (TLS.handshake ctx)
            case eHs of
              Left (ex :: SomeException) ->
                case fromException @SomeAsyncException ex of
                  Just _ -> throwIO ex
                  Nothing ->
                    atomically (writeTVar statusVar (TlsFailed ("TLS handshake failed: " <> T.pack (show ex))))
              Right () -> do
                mCert <- readTVarIO peerCertVar
                eMsk <- deriveTunnelMsk method ctx
                case eMsk of
                  Left err -> atomically (writeTVar statusVar (TlsFailed err))
                  Right msk -> atomically (writeTVar statusVar (TlsReady mCert msk))
          pure (Right (EapTlsTunnel ctx inBufVar outBufVar statusVar worker))

deriveTunnelMsk :: EapMethod -> TLS.Context -> IO (Either Text ByteString)
deriveTunnelMsk method ctx = do
  mExp <- TLS.getTLSExporter ctx
  case mExp of
    Just expSecret ->
      pure (Right (deriveEapTls13Msk (eapTypeToWord8 (eapMethodToType method)) expSecret))
    Nothing -> do
      mInfo <- TLS.contextGetInformation ctx
      let label =
            case method of
              EapMethodTtls -> "ttls keying material"
              _ -> "client EAP encryption"
      case mInfo of
        Just info ->
          case (TLS.infoMainSecret info, TLS.infoClientRandom info, TLS.infoServerRandom info) of
            (Just ms, Just cr, Just sr) ->
              pure (Right (deriveEapTls12Msk label ms (TLS.unClientRandom cr) (TLS.unServerRandom sr)))
            _ -> pure (Left "TLS 1.2 session missing master secret or randoms for MSK derivation")
        Nothing -> pure (Left "TLS context has no negotiated session information")

-- | Feed client TLS record bytes into the in-memory tunnel and drain any
-- server TLS records emitted in response.
stepTlsTunnel :: EapTlsTunnel -> ByteString -> IO (ByteString, TlsTunnelStatus)
stepTlsTunnel tun clientBytes = do
  unlessNull clientBytes $
    atomically (modifyTVar' (ettInBuf tun) (\(b, c) -> (b <> clientBytes, c)))
  -- Wait until either server output is produced or handshake completes/fails
  _ <- timeout 500_000 $
    atomically $ do
      out <- readTVar (ettOutBuf tun)
      st <- readTVar (ettStatus tun)
      case st of
        TlsHandshaking | BS.null out -> retry
        _ -> pure ()
  -- Brief settle window so multi-record TLS flights (ServerHello + Cert + Finished) coalesce
  threadDelay 2000
  atomically $ do
    out <- readTVar (ettOutBuf tun)
    writeTVar (ettOutBuf tun) BS.empty
    st <- readTVar (ettStatus tun)
    pure (out, st)
  where
    unlessNull bs act = if BS.null bs then pure () else act

-- | Step the local EAP authenticator state machine for an inbound RADIUS
-- @Access-Request@ carrying @EAP-Message@ (Attr 79).
handleEapPacket ::
  Dictionary ->
  EapSessionStore ->
  BackendRegistry ->
  EapConfig ->
  RequestContext ->
  Packet ->
  IO EapStepOutcome
handleEapPacket dict store reg ecfg ctx pkt =
  case extractEapMessage pkt of
    Nothing ->
      pure (EapStepReject (mkEapFailureAvps 0))
    Just rawEap ->
      case decodeEapPacket rawEap of
        Left _ ->
          pure (EapStepReject (mkEapFailureAvps 0))
        Right eapPkt -> do
          nowNs <- getMonotonicTimeNSec
          let mState =
                case getAttrByName dict "State" pkt of
                  Right (Just (ValOctets st)) | not (BS.null st) -> Just st
                  _ -> Nothing
          case (eapCode eapPkt, eapType eapPkt, mState) of
            -- New EAP conversation starting with EAP-Response/Identity
            (EapResponse, Just EapIdentity, _) -> do
              let outerId =
                    case TE.decodeUtf8' (eapData eapPkt) of
                      Right t | not (T.null t) -> t
                      _ ->
                        case getAttrByName dict "User-Name" pkt of
                          Right (Just (ValText u)) -> u
                          _ -> "anonymous"
              startNewEapSession store ecfg nowNs outerId (eapId eapPkt + 1) (ecDefaultMethod ecfg)

            -- Continuing existing EAP conversation keyed by State (Attr 24)
            (EapResponse, Just respTy, Just stateKey) -> do
              mSess <- takeSession store stateKey
              case mSess of
                Nothing ->
                  pure (EapStepReject (mkEapFailureAvps (eapId eapPkt)))
                Just sess ->
                  if respTy == EapNak
                    then handleEapNak store ecfg nowNs sess (eapId eapPkt + 1) (eapData eapPkt)
                    else continueEapSession dict store reg ecfg ctx pkt nowNs stateKey sess eapPkt

            _ ->
              pure (EapStepReject (mkEapFailureAvps (eapId eapPkt)))

takeSession :: EapSessionStore -> ByteString -> IO (Maybe ActiveEapSession)
takeSession (EapSessionStore var) key =
  atomically $ do
    m <- readTVar var
    case Map.lookup key m of
      Nothing -> pure Nothing
      Just s -> do
        writeTVar var (Map.delete key m)
        pure (Just s)

putSession :: EapSessionStore -> EapConfig -> ByteString -> ActiveEapSession -> IO ()
putSession (EapSessionStore var) ecfg key sess = do
  mEvicted <- atomically $ do
    m <- readTVar var
    if Map.size m >= max 1 (ecMaxSessions ecfg)
      then case Map.minView m of
        Nothing -> writeTVar var (Map.singleton key sess) >> pure Nothing
        Just (old, rest) -> writeTVar var (Map.insert key sess rest) >> pure (Just old)
      else do
        writeTVar var (Map.insert key sess m)
        pure Nothing
  maybe (pure ()) (maybe (pure ()) closeTunnel . aesTunnel) mEvicted

startNewEapSession ::
  EapSessionStore ->
  EapConfig ->
  Word64 ->
  Text ->
  Word8 ->
  EapMethod ->
  IO EapStepOutcome
startNewEapSession store ecfg nowNs outerId nextEid method = do
  stateKey <- getRandomBytes 16
  let ttlNs = fromIntegral (max 5 (ecSessionTtlSec ecfg)) * 1_000_000_000
      expNs = nowNs + ttlNs
  case method of
    EapMethodPwd -> do
      token4 <- getRandomBytes 4
      let serverId :: ByteString
          serverId = "airdash"
          idBody = pwdGroup19Descriptor <> token4 <> BS.singleton 0x00 <> serverId
          pwdWire = encodePwdPayload (PwdPayload PwdId idBody)
          reqPkt = EapPacket EapRequest nextEid (Just EapPwd) pwdWire
          sess =
            ActiveEapSession
              { aesMethod = EapMethodPwd
              , aesOuterIdentity = outerId
              , aesNextEapId = nextEid + 1
              , aesExpiresNs = expNs
              , aesTunnel = Nothing
              , aesRxFrag = BS.empty
              , aesTxFrag = BS.empty
              , aesTtlsInnerReady = False
              , aesPeapInner = PeapWaitTls
              , aesPwdToken = token4
              , aesPwdStage = 1
              , aesPwdPeerId = outerId
              , aesPwdPassword = BS.empty
              , aesPwdServerRand = 0
              , aesPwdServerCommit = Nothing
              , aesPwdSharedK = BS.empty
              , aesPwdConfirmS = BS.empty
              , aesPwdExpectedConfirmP = BS.empty
              , aesPwdReplyAttrs = Map.empty
              }
      putSession store ecfg stateKey sess
      pure (EapStepChallenge (mkEapChallengeAvps reqPkt stateKey))

    _ -> do
      eTun <- startInMemoryTlsTunnel method ecfg
      case eTun of
        Left _ -> pure (EapStepReject (mkEapFailureAvps nextEid))
        Right tun -> do
          let startFlags = EapTlsFlags False False True 0
              startPayload = encodeEapTlsPayload startFlags Nothing BS.empty
              reqPkt = EapPacket EapRequest nextEid (Just (eapMethodToType method)) startPayload
              sess =
                ActiveEapSession
                  { aesMethod = method
                  , aesOuterIdentity = outerId
                  , aesNextEapId = nextEid + 1
                  , aesExpiresNs = expNs
                  , aesTunnel = Just tun
                  , aesRxFrag = BS.empty
                  , aesTxFrag = BS.empty
                  , aesTtlsInnerReady = False
                  , aesPeapInner = PeapWaitTls
                  , aesPwdToken = BS.empty
                  , aesPwdStage = 0
                  , aesPwdPeerId = outerId
                  , aesPwdPassword = BS.empty
                  , aesPwdServerRand = 0
                  , aesPwdServerCommit = Nothing
                  , aesPwdSharedK = BS.empty
                  , aesPwdConfirmS = BS.empty
                  , aesPwdExpectedConfirmP = BS.empty
                  , aesPwdReplyAttrs = Map.empty
                  }
          putSession store ecfg stateKey sess
          pure (EapStepChallenge (mkEapChallengeAvps reqPkt stateKey))

handleEapNak ::
  EapSessionStore ->
  EapConfig ->
  Word64 ->
  ActiveEapSession ->
  Word8 ->
  ByteString ->
  IO EapStepOutcome
handleEapNak store ecfg nowNs oldSess nextEid nakBytes = do
  maybe (pure ()) closeTunnel (aesTunnel oldSess)
  let desired =
        [ m
        | b <- BS.unpack nakBytes
        , Just m <- [eapTypeToMethod (word8ToEapType b)]
        , m `elem` ecAllowedMethods ecfg
        ]
  case desired of
    (chosen : _) ->
      startNewEapSession store ecfg nowNs (aesOuterIdentity oldSess) nextEid chosen
    [] ->
      pure (EapStepReject (mkEapFailureAvps nextEid))

continueEapSession ::
  Dictionary ->
  EapSessionStore ->
  BackendRegistry ->
  EapConfig ->
  RequestContext ->
  Packet ->
  Word64 ->
  ByteString ->
  ActiveEapSession ->
  EapPacket ->
  IO EapStepOutcome
continueEapSession dict store reg ecfg ctx pkt nowNs stateKey sess eapPkt =
  let nextEid = eapId eapPkt + 1
      ttlNs = fromIntegral (max 5 (ecSessionTtlSec ecfg)) * 1_000_000_000
      sess0 = sess {aesNextEapId = nextEid + 1, aesExpiresNs = nowNs + ttlNs}
   in case aesMethod sess0 of
        EapMethodPwd ->
          stepEapPwd dict store reg ecfg ctx pkt stateKey sess0 nextEid (eapData eapPkt)
        method ->
          case aesTunnel sess0 of
            Nothing -> pure (EapStepReject (mkEapFailureAvps nextEid))
            Just tun ->
              stepTlsBasedEap dict store reg ecfg ctx pkt stateKey sess0 tun method nextEid (eapData eapPkt)

-- | Shared fragmentation, reassembly, TLS handshake, and inner-method driver
-- for EAP-TLS, EAP-TTLSv0, and PEAPv0.
stepTlsBasedEap ::
  Dictionary ->
  EapSessionStore ->
  BackendRegistry ->
  EapConfig ->
  RequestContext ->
  Packet ->
  ByteString ->
  ActiveEapSession ->
  EapTlsTunnel ->
  EapMethod ->
  Word8 ->
  ByteString ->
  IO EapStepOutcome
stepTlsBasedEap dict store reg ecfg ctx pkt stateKey sess tun method nextEid rawMethodData = do
  let eapTy = eapMethodToType method
      maxFrag = max 256 (ecMaxFragmentSize ecfg)
  case decodeEapTlsPayload rawMethodData of
    Left _ -> do
      closeTunnel tun
      pure (EapStepReject (mkEapFailureAvps nextEid))
    Right (flags, _mTot, fragBytes) -> do
      -- 1. If we still have buffered outgoing fragments from a previous server flight,
      -- an empty client ACK drains the next fragment.
      if BS.null fragBytes && not (BS.null (aesTxFrag sess))
        then do
          let (chunk, rest) = BS.splitAt maxFrag (aesTxFrag sess)
              more = not (BS.null rest)
              outPayload = encodeEapTlsPayload (EapTlsFlags False more False 0) Nothing chunk
              reqPkt = EapPacket EapRequest nextEid (Just eapTy) outPayload
          putSession store ecfg stateKey (sess {aesTxFrag = rest})
          pure (EapStepChallenge (mkEapChallengeAvps reqPkt stateKey))
        else do
          -- 2. Reassemble client fragments when M=1.
          let rxAccum = aesRxFrag sess <> fragBytes
          if etfMoreFragments flags
            then do
              let ackPayload = encodeEapTlsPayload (EapTlsFlags False False False 0) Nothing BS.empty
                  reqPkt = EapPacket EapRequest nextEid (Just eapTy) ackPayload
              putSession store ecfg stateKey (sess {aesRxFrag = rxAccum})
              pure (EapStepChallenge (mkEapChallengeAvps reqPkt stateKey))
            else do
              let sessCleared = sess {aesRxFrag = BS.empty}
              curStatus <- readTVarIO (ettStatus tun)
              case curStatus of
                TlsHandshaking -> do
                  (serverOut, newStatus) <- stepTlsTunnel tun rxAccum
                  case newStatus of
                    TlsFailed err -> do
                      closeTunnel tun
                      pure (EapStepReject (mkEapFailureAvps nextEid <> [RawAvp 18 (TE.encodeUtf8 err)]))
                    TlsHandshaking ->
                      sendTlsFlight store ecfg stateKey sessCleared eapTy maxFrag nextEid serverOut
                    TlsReady mPeerCert msk ->
                      case method of
                        EapMethodTls ->
                          if not (BS.null serverOut)
                            then sendTlsFlight store ecfg stateKey sessCleared eapTy maxFrag nextEid serverOut
                            else finishEapTls dict ecfg ctx pkt tun nextEid mPeerCert msk
                        EapMethodTtls ->
                          if not (BS.null serverOut)
                            then sendTlsFlight store ecfg stateKey (sessCleared {aesTtlsInnerReady = True}) eapTy maxFrag nextEid serverOut
                            else do
                              -- Send empty TTLS ACK to invite inner Diameter AVPs
                              let ackPayload = encodeEapTlsPayload (EapTlsFlags False False False 0) Nothing BS.empty
                                  reqPkt = EapPacket EapRequest nextEid (Just EapTtls) ackPayload
                              putSession store ecfg stateKey (sessCleared {aesTtlsInnerReady = True})
                              pure (EapStepChallenge (mkEapChallengeAvps reqPkt stateKey))
                        EapMethodPeap ->
                          startPeapInnerMsChapV2 store ecfg stateKey sessCleared tun maxFrag nextEid serverOut
                        EapMethodPwd -> do
                          closeTunnel tun
                          pure (EapStepReject (mkEapFailureAvps nextEid))

                TlsFailed _ -> do
                  closeTunnel tun
                  pure (EapStepReject (mkEapFailureAvps nextEid))

                TlsReady mPeerCert msk ->
                  case method of
                    EapMethodTls ->
                      finishEapTls dict ecfg ctx pkt tun nextEid mPeerCert msk
                    EapMethodTtls ->
                      stepTtlsInner dict store reg ecfg ctx pkt stateKey sessCleared tun msk nextEid rxAccum
                    EapMethodPeap ->
                      stepPeapInner dict store reg ecfg ctx pkt stateKey sessCleared tun msk maxFrag nextEid rxAccum
                    EapMethodPwd -> do
                      closeTunnel tun
                      pure (EapStepReject (mkEapFailureAvps nextEid))

sendTlsFlight ::
  EapSessionStore ->
  EapConfig ->
  ByteString ->
  ActiveEapSession ->
  EapType ->
  Int ->
  Word8 ->
  ByteString ->
  IO EapStepOutcome
sendTlsFlight store ecfg stateKey sess eapTy maxFrag nextEid flight = do
  let totalLen = BS.length flight
      (chunk, rest) = BS.splitAt maxFrag flight
      more = not (BS.null rest)
      mLen = if more then Just (fromIntegral totalLen) else Nothing
      outPayload = encodeEapTlsPayload (EapTlsFlags more more False 0) mLen chunk
      reqPkt = EapPacket EapRequest nextEid (Just eapTy) outPayload
  putSession store ecfg stateKey (sess {aesTxFrag = rest})
  pure (EapStepChallenge (mkEapChallengeAvps reqPkt stateKey))

finishEapTls ::
  Dictionary ->
  EapConfig ->
  RequestContext ->
  Packet ->
  EapTlsTunnel ->
  Word8 ->
  Maybe SignedCertificate ->
  ByteString ->
  IO EapStepOutcome
finishEapTls dict ecfg ctx pkt tun nextEid mPeerCert msk = do
  closeTunnel tun
  let certOk =
        case (ecRequireClientCert ecfg, mPeerCert, ecCertMatch ecfg) of
          (True, Nothing, _) -> False
          (_, Just cert, Just cm) -> certMatchesConfig cm cert
          _ -> True
  if not certOk
    then pure (EapStepReject (mkEapFailureAvps nextEid))
    else do
      let (sendKey, recvKey) = splitMskToMppeKeys msk
          mppeAvps = buildMppeKeyAvps dict (cdSecret (rcClient ctx)) (pktAuthenticator pkt) sendKey recvKey
      pure (EapStepAccept (mkEapSuccessAvps nextEid <> mppeAvps))

-- | Decrypt and process inner RFC 5281 EAP-TTLSv0 Diameter AVPs (PAP, CHAP, MS-CHAPv2).
stepTtlsInner ::
  Dictionary ->
  EapSessionStore ->
  BackendRegistry ->
  EapConfig ->
  RequestContext ->
  Packet ->
  ByteString ->
  ActiveEapSession ->
  EapTlsTunnel ->
  ByteString ->
  Word8 ->
  ByteString ->
  IO EapStepOutcome
stepTtlsInner dict store reg ecfg ctx pkt stateKey sess tun msk nextEid rxTlsBytes = do
  if BS.null rxTlsBytes
    then do
      -- Client ACKed final TLS Finished; send empty TTLS Request to invite inner Diameter AVPs
      let ackPayload = encodeEapTlsPayload (EapTlsFlags False False False 0) Nothing BS.empty
          reqPkt = EapPacket EapRequest nextEid (Just EapTtls) ackPayload
      putSession store ecfg stateKey sess
      pure (EapStepChallenge (mkEapChallengeAvps reqPkt stateKey))
    else do
      atomically (modifyTVar' (ettInBuf tun) (\(b, c) -> (b <> rxTlsBytes, c)))
      mPlain <- timeout 500_000 (try @SomeException (TLS.recvData (ettCtx tun)))
      closeTunnel tun
      case mPlain of
        Just (Right plainAvpBytes) ->
          case decodeDiameterAvps plainAvpBytes of
            Left _ -> pure (EapStepReject (mkEapFailureAvps nextEid))
            Right avps -> do
              eAuth <- verifyTtlsDiameterAvps reg ecfg avps
              case eAuth of
                Left _ -> pure (EapStepReject (mkEapFailureAvps nextEid))
                Right replyMap -> do
                  let secret = cdSecret (rcClient ctx)
                      (sendKey, recvKey) = splitMskToMppeKeys msk
                      mppeAvps = buildMppeKeyAvps dict secret (pktAuthenticator pkt) sendKey recvKey
                      userAvps = compileReplyAttrMap dict (rcProtocolVersion ctx) secret (pktAuthenticator pkt) replyMap
                  pure (EapStepAccept (mkEapSuccessAvps nextEid <> mppeAvps <> userAvps))
        _ -> pure (EapStepReject (mkEapFailureAvps nextEid))

-- | Start inner PEAPv0 EAP-MSCHAPv2 by sending an encrypted Challenge inside the TLS tunnel.
startPeapInnerMsChapV2 ::
  EapSessionStore ->
  EapConfig ->
  ByteString ->
  ActiveEapSession ->
  EapTlsTunnel ->
  Int ->
  Word8 ->
  ByteString ->
  IO EapStepOutcome
startPeapInnerMsChapV2 store ecfg stateKey sess tun maxFrag nextEid prefixTlsBytes = do
  chal16 <- getRandomBytes 16
  let innerId :: Word8
      innerId = 1
      srvName :: ByteString
      srvName = "airdash"
      -- EAP-MSCHAPv2 Challenge payload (RFC draft-kamath-pppext-eap-mschapv2):
      -- OpCode (1B = 1) | MS-CHAPv2-ID (1B) | MS-Length (2B) | Value-Size (1B = 16) | Challenge (16B) | Name
      msLen = 4 + 1 + 16 + BS.length srvName
      msBody = BS.pack [1, innerId] <> putWord16BE (fromIntegral msLen) <> BS.singleton 16 <> chal16 <> srvName
      innerEap = encodeEapPacket (EapPacket EapRequest innerId (Just EapMsChapV2) msBody)
  TLS.sendData (ettCtx tun) (BL.fromStrict innerEap) `catchSync` (\_ -> pure ())
  outBytes <- atomically $ do
    o <- readTVar (ettOutBuf tun)
    writeTVar (ettOutBuf tun) BS.empty
    pure o
  let sess' = sess {aesPeapInner = PeapWaitMsChapResp innerId chal16}
  sendTlsFlight store ecfg stateKey sess' EapPeap maxFrag nextEid (prefixTlsBytes <> outBytes)

-- | Step inner PEAPv0 EAP-MSCHAPv2 inside the established TLS tunnel.
stepPeapInner ::
  Dictionary ->
  EapSessionStore ->
  BackendRegistry ->
  EapConfig ->
  RequestContext ->
  Packet ->
  ByteString ->
  ActiveEapSession ->
  EapTlsTunnel ->
  ByteString ->
  Int ->
  Word8 ->
  ByteString ->
  IO EapStepOutcome
stepPeapInner dict store reg ecfg ctx pkt stateKey sess tun msk maxFrag nextEid rxTlsBytes =
  case aesPeapInner sess of
    PeapWaitTls ->
      startPeapInnerMsChapV2 store ecfg stateKey sess tun maxFrag nextEid BS.empty
    PeapWaitMsChapResp innerId authChal16 -> do
      atomically (modifyTVar' (ettInBuf tun) (\(b, c) -> (b <> rxTlsBytes, c)))
      mPlain <- timeout 500_000 (try @SomeException (TLS.recvData (ettCtx tun)))
      case mPlain of
        Just (Right innerBytes) ->
          case decodeEapPacket innerBytes of
            Right (EapPacket EapResponse _ (Just EapMsChapV2) msData)
              | BS.length msData >= 54 && BS.index msData 0 == 2 -> do
                  -- OpCode=2 Response: Op(1) | Id(1) | Len(2) | ValSize(1=49) | PeerChal(16) | Reserved(8) | NTResp(24) | Flags(1) | Name
                  let peerChal16 = BS.take 16 (BS.drop 5 msData)
                      ntResp24 = BS.take 24 (BS.drop 29 msData)
                      nameBytes = BS.drop 54 msData
                      uname =
                        case TE.decodeUtf8' nameBytes of
                          Right t | not (T.null t) -> t
                          _ -> aesOuterIdentity sess
                  eUser <- lookupUserFromConfig reg ecfg uname
                  case eUser of
                    Right (Just urec) | urEnabled urec ->
                      case (urPasswordHash urec >>= parseNtHash, urPassword urec) of
                        (Just ntH, _) -> verifyInner ntH urec uname peerChal16 ntResp24
                        (Nothing, Just pw) -> verifyInner (ntPasswordHash pw) urec uname peerChal16 ntResp24
                        _ -> failPeap
                    _ -> failPeap
            _ -> failPeap
        _ -> failPeap
      where
        failPeap = do
          closeTunnel tun
          pure (EapStepReject (mkEapFailureAvps nextEid))
        verifyInner ntH urec uname peerChal16 ntResp24 =
          case verifyMsChapV2Raw authChal16 peerChal16 (TE.encodeUtf8 uname) ntResp24 ntH of
            Left _ -> failPeap
            Right (authRespTxt, _, _) -> do
              let succMsg = TE.encodeUtf8 authRespTxt
                  msLen = 4 + BS.length succMsg
                  msBody = BS.pack [3, innerId] <> putWord16BE (fromIntegral msLen) <> succMsg
                  innerEap = encodeEapPacket (EapPacket EapRequest (innerId + 1) (Just EapMsChapV2) msBody)
              TLS.sendData (ettCtx tun) (BL.fromStrict innerEap) `catchSync` (\_ -> pure ())
              outBytes <- atomically $ do
                o <- readTVar (ettOutBuf tun)
                writeTVar (ettOutBuf tun) BS.empty
                pure o
              let sess' = sess {aesPeapInner = PeapWaitSuccessAck (innerId + 1) (urReplyAttrs urec)}
              sendTlsFlight store ecfg stateKey sess' EapPeap maxFrag nextEid outBytes

    PeapWaitSuccessAck _ replyMap -> do
      -- Client sends inner EAP-MSCHAPv2 Success Ack (OpCode 3) -> finalise with outer EAP-Success + PEAP MSK
      when (not (BS.null rxTlsBytes)) $ do
        atomically (modifyTVar' (ettInBuf tun) (\(b, c) -> (b <> rxTlsBytes, c)))
        _ <- timeout 250_000 (try (TLS.recvData (ettCtx tun)) :: IO (Either SomeException ByteString))
        pure ()
      closeTunnel tun
      let secret = cdSecret (rcClient ctx)
          (sendKey, recvKey) = splitMskToMppeKeys msk
          mppeAvps = buildMppeKeyAvps dict secret (pktAuthenticator pkt) sendKey recvKey
          userAvps = compileReplyAttrMap dict (rcProtocolVersion ctx) secret (pktAuthenticator pkt) replyMap
      pure (EapStepAccept (mkEapSuccessAvps nextEid <> mppeAvps <> userAvps))

-- | Step the RFC 5931 EAP-PWD (Group 19 P-256) 3-exchange state machine.
stepEapPwd ::
  Dictionary ->
  EapSessionStore ->
  BackendRegistry ->
  EapConfig ->
  RequestContext ->
  Packet ->
  ByteString ->
  ActiveEapSession ->
  Word8 ->
  ByteString ->
  IO EapStepOutcome
stepEapPwd dict store reg ecfg ctx pkt stateKey sess nextEid rawPwd =
  case decodePwdPayload rawPwd of
    Left _ -> pure (EapStepReject (mkEapFailureAvps nextEid))
    Right (PwdPayload exch body) ->
      case (aesPwdStage sess, exch) of
        -- Exchange 1: Peer sends EAP-pwd-ID response
        (1, PwdId)
          | BS.length body >= 9 && BS.take 4 body == pwdGroup19Descriptor -> do
              let peerToken = BS.take 4 (BS.drop 4 body)
                  peerIdBytes = BS.drop 9 body
                  peerIdTxt =
                    case TE.decodeUtf8' peerIdBytes of
                      Right t | not (T.null t) -> t
                      _ -> aesOuterIdentity sess
              if peerToken /= aesPwdToken sess
                then pure (EapStepReject (mkEapFailureAvps nextEid))
                else do
                  eUser <- lookupUserFromConfig reg ecfg peerIdTxt
                  case eUser of
                    Right (Just urec)
                      | urEnabled urec
                      , Just pwTxt <- urPassword urec -> do
                          let pwBytes = TE.encodeUtf8 pwTxt
                          case derivePwdElement (aesPwdToken sess) (TE.encodeUtf8 peerIdTxt) "airdash" pwBytes of
                            Left _ -> pure (EapStepReject (mkEapFailureAvps nextEid))
                            Right pwe -> do
                              (sRand, _sMask, sCommit) <- pwdGenerateCommitIO pwe
                              let commitWire = encodePwdPayload (PwdPayload PwdCommit (encodePwdCommit sCommit))
                                  reqPkt = EapPacket EapRequest nextEid (Just EapPwd) commitWire
                                  sess' =
                                    sess
                                      { aesPwdStage = 2
                                      , aesPwdPeerId = peerIdTxt
                                      , aesPwdPassword = pwBytes
                                      , aesPwdServerRand = sRand
                                      , aesPwdServerCommit = Just sCommit
                                      , aesPwdReplyAttrs = urReplyAttrs urec
                                      }
                              putSession store ecfg stateKey sess'
                              pure (EapStepChallenge (mkEapChallengeAvps reqPkt stateKey))
                    _ -> pure (EapStepReject (mkEapFailureAvps nextEid))

        -- Exchange 2: Peer sends EAP-pwd-Commit response
        (2, PwdCommit) ->
          case (aesPwdServerCommit sess, decodePwdCommit body) of
            (Just sCommit, Right pCommit) ->
              case derivePwdElement (aesPwdToken sess) (TE.encodeUtf8 (aesPwdPeerId sess)) "airdash" (aesPwdPassword sess) of
                Left _ -> pure (EapStepReject (mkEapFailureAvps nextEid))
                Right pwe ->
                  case pwdComputeSharedKey pwe (aesPwdServerRand sess) pCommit of
                    Left _ -> pure (EapStepReject (mkEapFailureAvps nextEid))
                    Right sharedK -> do
                      let confirmS = pwdComputeConfirm sharedK sCommit pCommit
                          expectedConfirmP = pwdComputeConfirm sharedK pCommit sCommit
                          confirmWire = encodePwdPayload (PwdPayload PwdConfirm confirmS)
                          reqPkt = EapPacket EapRequest nextEid (Just EapPwd) confirmWire
                          sess' =
                            sess
                              { aesPwdStage = 3
                              , aesPwdSharedK = sharedK
                              , aesPwdConfirmS = confirmS
                              , aesPwdExpectedConfirmP = expectedConfirmP
                              }
                      putSession store ecfg stateKey sess'
                      pure (EapStepChallenge (mkEapChallengeAvps reqPkt stateKey))
            _ -> pure (EapStepReject (mkEapFailureAvps nextEid))

        -- Exchange 3: Peer sends EAP-pwd-Confirm response
        (3, PwdConfirm) ->
          if BS.length body == 32 && constTimeEq body (aesPwdExpectedConfirmP sess)
            then do
              let msk = derivePwdMsk (aesPwdSharedK sess) body (aesPwdConfirmS sess) (aesPwdToken sess)
                  secret = cdSecret (rcClient ctx)
                  (sendKey, recvKey) = splitMskToMppeKeys msk
                  mppeAvps = buildMppeKeyAvps dict secret (pktAuthenticator pkt) sendKey recvKey
                  userAvps = compileReplyAttrMap dict (rcProtocolVersion ctx) secret (pktAuthenticator pkt) (aesPwdReplyAttrs sess)
              pure (EapStepAccept (mkEapSuccessAvps nextEid <> mppeAvps <> userAvps))
            else pure (EapStepReject (mkEapFailureAvps nextEid))

        _ -> pure (EapStepReject (mkEapFailureAvps nextEid))

lookupUserFromConfig :: BackendRegistry -> EapConfig -> Text -> IO (Either Text (Maybe UserRecord))
lookupUserFromConfig reg ecfg uname =
  case ecBackend ecfg of
    Nothing -> pure (Left "No auth backend configured for EAP")
    Just bid -> do
      eRes <- withBackend reg bid (\drv -> abdLookupUser drv uname)
      pure (maybe (Left "Unknown EAP auth backend") id eRes)

-- | RFC 5281 §10 Diameter AVP carried inside an EAP-TTLSv0 tunnel.
data DiameterAvp = DiameterAvp
  { daCode :: !Word32
  -- ^ AVP Code (matches RADIUS attribute number for codes @1..255@).
  , daVendorId :: !(Maybe Word32)
  -- ^ Optional 4-byte Vendor-ID when the @V@ flag (@0x80@) is set.
  , daValue :: !ByteString
  -- ^ Unpadded AVP value bytes.
  }
  deriving stock (Eq, Show)

-- | Encode a single RFC 5281 §10 Diameter AVP with 4-byte alignment padding.
encodeDiameterAvp :: DiameterAvp -> ByteString
encodeDiameterAvp avp =
  let hasVendor = maybe False (const True) (daVendorId avp)
      flags :: Word8
      flags = (if hasVendor then 0x80 else 0x00) .|. 0x40 -- M-bit set
      hdrLen = if hasVendor then 12 else 8
      unpaddedLen = hdrLen + BS.length (daValue avp)
      len24 = BS.pack [fromIntegral ((unpaddedLen `shiftR` 16) .&. 0xFF), fromIntegral ((unpaddedLen `shiftR` 8) .&. 0xFF), fromIntegral (unpaddedLen .&. 0xFF)]
      padLen = (4 - (unpaddedLen `mod` 4)) `mod` 4
   in putWord32BE (daCode avp)
        <> BS.cons flags len24
        <> maybe BS.empty putWord32BE (daVendorId avp)
        <> daValue avp
        <> BS.replicate padLen 0x00

-- | Decode a sequence of RFC 5281 §10 Diameter AVPs from decrypted EAP-TTLS tunnel bytes.
decodeDiameterAvps :: ByteString -> Either Text [DiameterAvp]
decodeDiameterAvps bs = go bs []
  where
    go remBs acc
      | BS.null remBs = Right (reverse acc)
      | BS.length remBs < 8 = Left "Truncated Diameter AVP header"
      | otherwise =
          let code = getWord32BE remBs 0
              flags = BS.index remBs 4
              hasVendor = testBit flags 7
              avpLen =
                (fromIntegral (BS.index remBs 5) `shiftL` 16)
                  .|. (fromIntegral (BS.index remBs 6) `shiftL` 8)
                  .|. fromIntegral (BS.index remBs 7) :: Int
              hdrLen = if hasVendor then 12 else 8
              paddedLen = avpLen + ((4 - (avpLen `mod` 4)) `mod` 4)
           in if avpLen < hdrLen || avpLen > BS.length remBs
                then Left "Invalid Diameter AVP length"
                else
                  let mVid = if hasVendor then Just (getWord32BE remBs 8) else Nothing
                      val = BS.take (avpLen - hdrLen) (BS.drop hdrLen remBs)
                      nextRem = BS.drop (min paddedLen (BS.length remBs)) remBs
                   in go nextRem (DiameterAvp code mVid val : acc)

verifyTtlsDiameterAvps :: BackendRegistry -> EapConfig -> [DiameterAvp] -> IO (Either Text (Map Text Text))
verifyTtlsDiameterAvps reg ecfg avps =
  let findStd c = daValue <$> find (\a -> daCode a == c && daVendorId a == Nothing) avps
      findVsa v c = daValue <$> find (\a -> daCode a == c && daVendorId a == Just v) avps
   in case findStd 1 >>= either (const Nothing) Just . TE.decodeUtf8' of
        Nothing -> pure (Left "TTLS inner AVPs missing User-Name")
        Just uname -> do
          eUser <- lookupUserFromConfig reg ecfg uname
          case eUser of
            Right (Just urec) | urEnabled urec ->
              case findStd 2 of
                -- Inner TTLS-PAP (User-Password, strip trailing NUL padding per RFC 5281 §11.2.1)
                Just rawPw ->
                  let pw = BS.takeWhile (/= 0) rawPw
                      ok =
                        case (urPasswordHash urec, urPassword urec) of
                          (Just h, _) ->
                            case parseNtHash h of
                              Just ntH -> either (const False) (\t -> constTimeEq (ntPasswordHash t) ntH) (TE.decodeUtf8' pw)
                              Nothing -> verifyPasswordHash h pw
                          (Nothing, Just plainPw) -> constTimePasswordEq pw (TE.encodeUtf8 plainPw)
                          _ -> False
                   in pure (if ok then Right (urReplyAttrs urec) else Left "TTLS-PAP rejected")
                Nothing ->
                  case (findVsa 311 11, findVsa 311 25) of
                    -- Inner TTLS-MSCHAPv2
                    (Just chal16, Just resp2)
                      | BS.length chal16 == 16 && BS.length resp2 == 50 ->
                          let peerChal = BS.take 16 (BS.drop 2 resp2)
                              ntResp = BS.take 24 (BS.drop 26 resp2)
                              mNtH =
                                case urPasswordHash urec >>= parseNtHash of
                                  Just h -> Just h
                                  Nothing -> fmap ntPasswordHash (urPassword urec)
                           in case mNtH of
                                Just ntH ->
                                  case verifyMsChapV2Raw chal16 peerChal (TE.encodeUtf8 uname) ntResp ntH of
                                    Right _ -> pure (Right (urReplyAttrs urec))
                                    Left err -> pure (Left err)
                                Nothing -> pure (Left "No NT-hash or password for TTLS-MSCHAPv2")
                    _ ->
                      -- Inner TTLS-CHAP
                      case (findStd 3, findStd 60, urPassword urec) of
                        (Just chapPw, Just chapChal, Just plainPw)
                          | BS.length chapPw == 17 ->
                              let cid = BS.index chapPw 0
                                  h = BS.drop 1 chapPw
                                  expected = computeChapResponse cid (TE.encodeUtf8 plainPw) chapChal
                               in pure (if constTimeEq h expected then Right (urReplyAttrs urec) else Left "TTLS-CHAP rejected")
                        _ -> pure (Left "Unsupported TTLS inner authentication AVPs")
            _ -> pure (Left "TTLS user not found or disabled")

mkEapChallengeAvps :: EapPacket -> ByteString -> [RawAvp]
mkEapChallengeAvps eapPkt stateKey =
  chunkEapMessage (encodeEapPacket eapPkt) <> [RawAvp 24 stateKey]

mkEapSuccessAvps :: Word8 -> [RawAvp]
mkEapSuccessAvps eid =
  chunkEapMessage (encodeEapPacket (EapPacket EapSuccess eid Nothing BS.empty))

mkEapFailureAvps :: Word8 -> [RawAvp]
mkEapFailureAvps eid =
  chunkEapMessage (encodeEapPacket (EapPacket EapFailure eid Nothing BS.empty))
