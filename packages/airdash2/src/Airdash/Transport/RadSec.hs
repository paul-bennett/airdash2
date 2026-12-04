{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Transport.RadSec
-- Description : RFC 6614 RadSec (RADIUS over TLS) listeners, mTLS verification, and client pools
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Implements RFC 6614 RadSec TLS 1.2/1.3 parameter construction with mTLS
-- client-certificate chain validation, handshake timeouts, hot-reloadable
-- dynamic TLS listeners, and pooled RadSec upstream clients.
module Airdash.Transport.RadSec
  ( RadSecServerContext (..)
  , RadSecClientContext (..)
  , RadSecSessionInfo (..)
  , radSecProtocolVersion
  , rfc9325Ciphers
  , supportedTlsVersionsFor
  , buildServerTlsParams
  , buildServerRadSecContext
  , buildClientTlsParams
  , buildClientRadSecContext
  , parseLiteralIpBytes
  , certMatchesIpSan
  , loadSystemCaStore
  , buildTlsManagerSettings
  , newTlsHttpManager
  , acceptRadSec
  , acceptRadSecWithTimeout
  , acceptRadSecWithPeerCert
  , acceptRadSecWithSessionInfo
  , connectRadSec
  , connectRadSecWithTimeout
  , connectRadSecWithContext
  , connectRadSecWithSessionInfo
  , startRadSecListener
  , startRadSecListenerWithLimits
  , startRadSecListenerDynamic
  , startRadSecListenerDynamicWithPeerCert
  , startRadSecListenerBidirectional
  , newRadSecClientPool
  , newRadSecClientPoolDynamic
  , newRadSecClientPoolDynamicWithDropHook
  , newRadSecClientPoolDynamicWithMaxLen
  , newRadSecClientPoolDynamicWithContext
  , newRadSecClientPoolDynamicWithReverseCoa
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async)
import Control.Concurrent.STM (TVar, atomically, modifyTVar', newTVarIO, readTVar, readTVarIO, writeTVar)
import Control.Exception (IOException, SomeAsyncException, SomeException, bracketOnError, catch, finally, fromException, mask, onException, throwIO, try)
import Control.Monad (unless, when)
import Data.Bits (shiftR)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BL
import Data.Default (def)
import Data.IORef (atomicModifyIORef', newIORef)
import Data.List (find)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.X509 qualified as X509
import Data.X509.CertificateStore (CertificateStore, readCertificateStore)
import Data.X509.Validation qualified as X509V
import Network.HTTP.Client (Manager, ManagerSettings (..), defaultManagerSettings, newManager)
import Network.HTTP.Client.Internal (makeConnection)
import Network.Radius'.Types
  ( IPv4 (..)
  , IPv6 (..)
  , Packet (..)
  , PacketCode (..)
  , RadiusProtocolVersion (..)
  , RawAvp (..)
  , parseIPv4
  , parseIPv6
  , zeroAuthenticator
  )
import Network.Radius'.Wire (encodeRadius11PacketWithMaxLen, maxStreamPacketLength, putWord32BE)
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Network.TLS qualified as TLS
import Network.TLS.Extra.Cipher qualified as TLSCipher
import System.Environment (lookupEnv)
import System.IO.Error (ioeGetErrorType, isEOFError, isIllegalOperation)
import System.Timeout (timeout)
import Time.System (dateCurrent)
import Airdash.Transport.Dial (dialTcpHappyEyeballs)
import Airdash.Transport.Revocation
  ( OcspCache
  , checkChainAgainstCrls
  , checkOcspRevocation
  , loadAndValidateCrls
  , newOcspCache
  )
import Airdash.Transport.Stream
import Airdash.Transport.UDP (sockAddrToPeer)
import Airdash.Types (PeerAddr (..), TlsConfig (..), TlsMinVersion (..), defaultTlsConfig)

trySync :: IO a -> IO (Either SomeException a)
trySync act = do
  eRes <- try act
  case eRes of
    Left ex ->
      case fromException @SomeAsyncException ex of
        Just _ -> throwIO ex
        Nothing -> pure (Left ex)
    Right x -> pure (Right x)

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

isFatalAcceptErr :: IOException -> Bool
isFatalAcceptErr ex =
  isIllegalOperation ex
    || isEOFError ex
    || show (ioeGetErrorType ex) `elem` ["invalid argument", "hardware fault", "does not exist"]

-- | Load the host operating system's CA trust store by checking @SSL_CERT_FILE@
-- followed by standard Linux/BSD/macOS PEM bundle paths, falling back to an
-- empty 'CertificateStore' if no bundle is readable.
loadSystemCaStore :: IO CertificateStore
loadSystemCaStore = do
  mEnv <- lookupEnv "SSL_CERT_FILE"
  let candidates =
        maybe [] (: []) mEnv
          <> [ "/etc/ssl/certs/ca-certificates.crt"
             , "/etc/pki/tls/certs/ca-bundle.crt"
             , "/etc/ssl/ca-bundle.pem"
             , "/etc/ssl/cert.pem"
             , "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"
             ]
  go candidates
  where
    go [] = pure mempty
    go (p : ps) = do
      eStore <- try @SomeException (readCertificateStore p)
      case eStore of
        Right (Just store) -> pure store
        _ -> go ps

loadOptionalCaStore :: Maybe FilePath -> IO (Either Text (Maybe CertificateStore))
loadOptionalCaStore Nothing = pure (Right Nothing)
loadOptionalCaStore (Just caPath) = do
  eStore <- try (readCertificateStore caPath)
  case eStore of
    Left (ex :: SomeException) -> pure (Left ("Failed to read CA file " <> T.pack caPath <> ": " <> T.pack (show ex)))
    Right Nothing -> pure (Left ("Failed to parse CA certificate store: " <> T.pack caPath))
    Right (Just store) -> pure (Right (Just store))

-- | Server-side RadSec TLS parameters bundled with ALPN enforcement settings.
data RadSecServerContext = RadSecServerContext
  { rscServerParams :: !TLS.ServerParams
  , rscRequireAlpn :: !Bool
  , rscAlpnProtocols :: ![ByteString]
  }

-- | Client-side RadSec TLS parameters bundled with ALPN enforcement settings.
data RadSecClientContext = RadSecClientContext
  { rccClientParams :: !TLS.ClientParams
  , rccRequireAlpn :: !Bool
  , rccAlpnProtocols :: ![ByteString]
  }

-- | Negotiated TLS session metadata returned immediately after a RadSec
-- handshake (verified peer leaf certificate, negotiated ALPN protocol, and
-- negotiated TLS protocol version).
data RadSecSessionInfo = RadSecSessionInfo
  { rsiPeerLeafCert :: !(Maybe X509.SignedCertificate)
  , rsiNegotiatedAlpn :: !(Maybe ByteString)
  , rsiTlsVersion :: !(Maybe TLS.Version)
  }
  deriving stock (Eq, Show)

-- | RFC 9325 (BCP 195) & @draft-ietf-radext-radiusdtls-bis@ audited AEAD + PFS
-- cipher suites for TLS 1.3 and TLS 1.2 (zero CBC, zero static-RSA, zero RC4,
-- zero 3DES, zero NULL, zero SHA-1).
rfc9325Ciphers :: [TLS.Cipher]
rfc9325Ciphers = TLSCipher.ciphersuite_strong

-- | Supported 'TLS.Version' list derived from 't:TlsMinVersion' per RFC 9325.
supportedTlsVersionsFor :: TlsMinVersion -> [TLS.Version]
supportedTlsVersionsFor TlsMin12 = [TLS.TLS13, TLS.TLS12]
supportedTlsVersionsFor TlsMin13 = [TLS.TLS13]

normalizeAlpnProtocols :: [Text] -> [ByteString]
normalizeAlpnProtocols = filter (not . BS.null) . map (TE.encodeUtf8 . T.strip)

loadOptionalCrls :: CertificateStore -> Maybe FilePath -> IO (Either Text [X509.SignedCRL])
loadOptionalCrls _ Nothing = pure (Right [])
loadOptionalCrls caStore (Just crlPath) = do
  now <- dateCurrent
  loadAndValidateCrls now caStore crlPath

-- | Validate an mTLS client certificate chain against the configured CA trust
-- store (checking signatures, CA constraints, validity window, RFC 5280
-- @id-kp-clientAuth@ Extended Key Usage when present, local CRLs, and optional
-- active HTTP OCSP revocation checks; skipping server FQHN checks since client
-- certificates identify peers, not hostnames).
validateClientCertificate ::
  TlsConfig ->
  CertificateStore ->
  [X509.SignedCRL] ->
  Maybe (OcspCache, Manager) ->
  X509.CertificateChain ->
  IO TLS.CertificateUsage
validateClientCertificate _ _ _ _ (X509.CertificateChain []) =
  pure (TLS.CertificateUsageReject TLS.CertificateRejectAbsent)
validateClientCertificate cfg caStore crls mOcsp chain@(X509.CertificateChain (signedLeaf : _)) = do
  let checks =
        X509V.defaultChecks
          { X509V.checkFQHN = False
          }
  reasons <-
    X509V.validate
      X509.HashSHA256
      X509V.defaultHooks
      checks
      caStore
      X509V.defaultValidationCache
      ("", "")
      chain
  case reasons of
    [] ->
      case checkClientAuthEku (X509.getCertificate signedLeaf) of
        rej@(TLS.CertificateUsageReject _) -> pure rej
        TLS.CertificateUsageAccept -> do
          now <- dateCurrent
          case checkChainAgainstCrls now caStore crls chain of
            Left _ -> pure (TLS.CertificateUsageReject TLS.CertificateRejectRevoked)
            Right () ->
              case mOcsp of
                Nothing -> pure TLS.CertificateUsageAccept
                Just (ocspCache, ocspMgr) -> do
                  eOcsp <- checkOcspRevocation ocspCache ocspMgr cfg caStore chain
                  pure $ case eOcsp of
                    Right () -> TLS.CertificateUsageAccept
                    Left _ -> TLS.CertificateUsageReject TLS.CertificateRejectRevoked
    _
      | X509V.Expired `elem` reasons || X509V.InFuture `elem` reasons ->
          pure (TLS.CertificateUsageReject TLS.CertificateRejectExpired)
      | X509V.UnknownCA `elem` reasons || X509V.SelfSigned `elem` reasons ->
          pure (TLS.CertificateUsageReject TLS.CertificateRejectUnknownCA)
      | X509V.EmptyChain `elem` reasons ->
          pure (TLS.CertificateUsageReject TLS.CertificateRejectAbsent)
      | otherwise ->
          pure (TLS.CertificateUsageReject (TLS.CertificateRejectOther (show reasons)))
  where
    -- RFC 5280 §4.2.1.12 anyExtendedKeyUsage OID (2.5.29.37.0)
    anyEkuOid = [2, 5, 29, 37, 0]

    checkClientAuthEku leafCert =
      case X509.extensionGetE (X509.certExtensions leafCert) :: Maybe (Either String X509.ExtExtendedKeyUsage) of
        Nothing -> TLS.CertificateUsageAccept
        Just (Left err) ->
          TLS.CertificateUsageReject (TLS.CertificateRejectOther ("Malformed ExtendedKeyUsage extension: " <> err))
        Just (Right (X509.ExtExtendedKeyUsage purposes))
          | X509.KeyUsagePurpose_ClientAuth `elem` purposes
              || X509.KeyUsagePurpose_Unknown anyEkuOid `elem` purposes ->
              TLS.CertificateUsageAccept
          | otherwise ->
              TLS.CertificateUsageReject
                (TLS.CertificateRejectOther "Client certificate ExtendedKeyUsage does not permit id-kp-clientAuth")

-- | Load PEM certificate, private key, optional mTLS CA store, optional CRL
-- bundle, OCSP state, and ALPN configuration into a 't:RadSecServerContext'.
buildServerRadSecContext :: TlsConfig -> IO (Either Text RadSecServerContext)
buildServerRadSecContext cfg =
  case (tlsCertFile cfg, tlsKeyFile cfg) of
    (Just certPath, Just keyPath) ->
      if tlsRequireClientCert cfg && maybe True (T.null . T.strip . T.pack) (tlsCaFile cfg)
        then pure (Left "RadSec listener with require_client_cert: true requires tls.ca_file")
        else
          if tlsCrlFile cfg /= Nothing && maybe True (T.null . T.strip . T.pack) (tlsCaFile cfg)
            then pure (Left "RadSec listener with tls.crl_file requires tls.ca_file")
            else do
              eCred <-
                try (TLS.credentialLoadX509 certPath keyPath) >>= \case
                  Left (ex :: SomeException) -> pure (Left (show ex))
                  Right r -> pure r
              case eCred of
                Left err -> pure (Left ("Failed to load RadSec server cert/key: " <> T.pack err))
                Right cred -> do
                  eCaStore <- loadOptionalCaStore (tlsCaFile cfg)
                  case eCaStore of
                    Left err -> pure (Left err)
                    Right mCaStore -> do
                      let caStore = maybe mempty id mCaStore
                      eCrls <- loadOptionalCrls caStore (tlsCrlFile cfg)
                      case eCrls of
                        Left err -> pure (Left err)
                        Right crls -> do
                          mOcsp <-
                            if tlsOcspEnabled cfg
                              then do
                                c <- newOcspCache
                                m <- newTlsHttpManager Nothing
                                pure (Just (c, m))
                              else pure Nothing
                          let alpnBytes = normalizeAlpnProtocols (tlsAlpnProtocols cfg)
                              effMinVer =
                                if alpnBytes == ["radius/1.1"]
                                  then TlsMin13
                                  else tlsMinVersion cfg
                              alpnHook =
                                if null alpnBytes
                                  then Nothing
                                  else Just $ \offered ->
                                    case find (`elem` offered) alpnBytes of
                                      Just chosen -> pure chosen
                                      Nothing ->
                                        -- RFC 7301 §3.2: alert 120 (no_application_protocol)
                                        throwIO
                                          ( TLS.HandshakeFailed
                                              ( TLS.Error_Protocol
                                                  "No mutually supported ALPN protocol"
                                                  (TLS.AlertDescription 120)
                                              )
                                          )
                              shared =
                                def
                                  { TLS.sharedCredentials = TLS.Credentials [cred]
                                  , TLS.sharedCAStore = caStore
                                  }
                              supported =
                                def
                                  { TLS.supportedCiphers = rfc9325Ciphers
                                  , TLS.supportedVersions = supportedTlsVersionsFor effMinVer
                                  }
                              hooks =
                                def
                                  { TLS.onClientCertificate =
                                      if tlsRequireClientCert cfg
                                        then validateClientCertificate cfg caStore crls mOcsp
                                        else \_ -> pure TLS.CertificateUsageAccept
                                  , TLS.onALPNClientSuggest = alpnHook
                                  }
                              params =
                                def
                                  { TLS.serverWantClientCert = tlsRequireClientCert cfg
                                  , TLS.serverShared = shared
                                  , TLS.serverSupported = supported
                                  , TLS.serverHooks = hooks
                                  }
                          pure $
                            Right
                              RadSecServerContext
                                { rscServerParams = params
                                , rscRequireAlpn = tlsRequireAlpn cfg
                                , rscAlpnProtocols = alpnBytes
                                }
    _ -> pure (Left "RadSec listener requires tls.cert_file and tls.key_file")

-- | Load PEM certificate, private key, and optional mTLS CA store from 't:TlsConfig'
-- into TLS 1.2/1.3 'TLS.ServerParams'. Requires @ca_file@ whenever @require_client_cert@
-- is enabled.
buildServerTlsParams :: TlsConfig -> IO (Either Text TLS.ServerParams)
buildServerTlsParams cfg = fmap rscServerParams <$> buildServerRadSecContext cfg

-- | Parse a literal IPv4 or IPv6 host string (including optional bracketed IPv6
-- literals such as @"[::1]"@) into its raw 4-byte or 16-byte network-order
-- octets matching X.509 'X509.AltNameIP'. Returns @Nothing@ for DNS hostnames.
parseLiteralIpBytes :: String -> Maybe ByteString
parseLiteralIpBytes rawHost =
  let txt = T.strip (T.pack rawHost)
   in case parseIPv4 txt of
        Just (IPv4 w) ->
          Just $
            BS.pack
              [ fromIntegral (shiftR w 24)
              , fromIntegral (shiftR w 16)
              , fromIntegral (shiftR w 8)
              , fromIntegral w
              ]
        Nothing ->
          case parseIPv6 txt of
            Just (IPv6 bs) -> Just bs
            Nothing -> Nothing

-- | Check whether an X.509 certificate's @SubjectAlternativeName@ extension
-- contains an @iPAddress@ ('X509.AltNameIP') entry matching the raw 4-byte
-- IPv4 or 16-byte IPv6 network-order address octets.
certMatchesIpSan :: ByteString -> X509.Certificate -> Bool
certMatchesIpSan expectedIp cert =
  case X509.extensionGetE (X509.certExtensions cert) :: Maybe (Either String X509.ExtSubjectAltName) of
    Just (Right (X509.ExtSubjectAltName names)) ->
      any
        ( \case
            X509.AltNameIP bs -> bs == expectedIp
            _ -> False
        )
        names
    _ -> False

validateServerCertificateForIp ::
  String ->
  ByteString ->
  CertificateStore ->
  X509V.ValidationCache ->
  X509V.ServiceID ->
  X509.CertificateChain ->
  IO [X509V.FailedReason]
validateServerCertificateForIp host ipBytes store cache _sid chain@(X509.CertificateChain certs) = do
  let checks =
        X509V.defaultChecks
          { X509V.checkFQHN = False
          }
  reasons <-
    X509V.validate
      X509.HashSHA256
      X509V.defaultHooks
      checks
      store
      cache
      ("", "")
      chain
  let ipReasons =
        case certs of
          [] -> [X509V.EmptyChain]
          (signedLeaf : _) ->
            if certMatchesIpSan ipBytes (X509.getCertificate signedLeaf)
              then []
              else [X509V.NameMismatch host]
  pure (reasons <> ipReasons)

-- | Build a TLS 1.2/1.3 't:RadSecClientContext' (including ALPN offer & requirement,
-- minimum TLS version, local CRL verification, and optional active HTTP OCSP verification).
buildClientRadSecContext :: String -> Int -> Maybe TlsConfig -> IO (Either Text RadSecClientContext)
buildClientRadSecContext host _port mCfg = do
  let cfg = maybe (defaultTlsConfig {tlsRequireClientCert = False}) id mCfg
      mExplicitSni = tlsServerName cfg
      targetName = maybe host id mExplicitSni
      mLiteralIp = parseLiteralIpBytes targetName
      (sni, useSni) =
        case mLiteralIp of
          Just _ -> ("", False)
          Nothing -> (targetName, not (null targetName))
      alpnBytes = normalizeAlpnProtocols (tlsAlpnProtocols cfg)
      effMinVer =
        if alpnBytes == ["radius/1.1"]
          then TlsMin13
          else tlsMinVersion cfg
  eCred <-
    case (tlsCertFile cfg, tlsKeyFile cfg) of
      (Just certPath, Just keyPath) ->
        try (TLS.credentialLoadX509 certPath keyPath) >>= \case
          Left (ex :: SomeException) -> pure (Left ("Failed to load TLS client cert/key: " <> T.pack (show ex)))
          Right (Left err) -> pure (Left ("Failed to load TLS client cert/key: " <> T.pack err))
          Right (Right cred) -> pure (Right (Just cred))
      _ -> pure (Right Nothing)
  case eCred of
    Left err -> pure (Left err)
    Right clientCred -> do
      eCaStore <- loadOptionalCaStore (tlsCaFile cfg)
      case eCaStore of
        Left err -> pure (Left err)
        Right mCaStore -> do
          caStore <-
            case mCaStore of
              Just store -> pure store
              Nothing ->
                if tlsInsecureSkipVerify cfg
                  then pure mempty
                  else loadSystemCaStore
          eCrls <-
            if tlsInsecureSkipVerify cfg
              then pure (Right [])
              else loadOptionalCrls caStore (tlsCrlFile cfg)
          case eCrls of
            Left err -> pure (Left err)
            Right crls -> do
              mOcsp <-
                if tlsOcspEnabled cfg && not (tlsInsecureSkipVerify cfg)
                  then do
                    c <- newOcspCache
                    m <- newTlsHttpManager Nothing
                    pure (Just (c, m))
                  else pure Nothing
              let baseParams =
                    (TLS.defaultParamsClient sni "")
                      { TLS.clientUseServerNameIndication = useSni
                      }
                  shared =
                    (TLS.clientShared baseParams)
                      { TLS.sharedCAStore = caStore
                      , TLS.sharedCredentials = maybe mempty (\c -> TLS.Credentials [c]) clientCred
                      }
                  supported =
                    (TLS.clientSupported baseParams)
                      { TLS.supportedCiphers = rfc9325Ciphers
                      , TLS.supportedVersions = supportedTlsVersionsFor effMinVer
                      }
                  baseServerCertHook =
                    case mLiteralIp of
                      Just ipBytes -> validateServerCertificateForIp targetName ipBytes
                      Nothing -> TLS.onServerCertificate (TLS.clientHooks baseParams)
                  serverCertHook
                    | tlsInsecureSkipVerify cfg = \_ _ _ _ -> pure []
                    | otherwise = \store cache sid chain -> do
                        reasons <- baseServerCertHook store cache sid chain
                        if not (null reasons)
                          then pure reasons
                          else do
                            now <- dateCurrent
                            case checkChainAgainstCrls now store crls chain of
                              Left err -> pure [X509V.OtherReason (T.unpack err)]
                              Right () ->
                                case mOcsp of
                                  Nothing -> pure []
                                  Just (ocspCache, ocspMgr) -> do
                                    eOcsp <- checkOcspRevocation ocspCache ocspMgr cfg store chain
                                    pure $ case eOcsp of
                                      Right () -> []
                                      Left err -> [X509V.OtherReason (T.unpack err)]
                  alpnClientHook =
                    if null alpnBytes
                      then pure Nothing
                      else pure (Just alpnBytes)
                  hooks =
                    (TLS.clientHooks baseParams)
                      { TLS.onServerCertificate = serverCertHook
                      , TLS.onCertificateRequest = \_ -> pure clientCred
                      , TLS.onSuggestALPN = alpnClientHook
                      }
                  params =
                    baseParams
                      { TLS.clientShared = shared
                      , TLS.clientSupported = supported
                      , TLS.clientHooks = hooks
                      }
              pure $
                Right
                  RadSecClientContext
                    { rccClientParams = params
                    , rccRequireAlpn = tlsRequireAlpn cfg
                    , rccAlpnProtocols = alpnBytes
                    }

-- | Build TLS 1.2/1.3 'TLS.ClientParams' using optional client credentials (mTLS),
-- custom CA store (falling back to 'loadSystemCaStore' when @ca_file@ is omitted),
-- SNI override, CRL/OCSP revocation checks, ALPN, and verification settings.
--
-- Per RFC 6066 §3, literal IPv4/IPv6 addresses are never sent in the TLS SNI
-- extension; when connecting by literal IP without an explicit DNS @server_name@,
-- peer certificates are verified against their X.509 @iPAddress@ SAN instead.
buildClientTlsParams :: String -> Int -> Maybe TlsConfig -> IO (Either Text TLS.ClientParams)
buildClientTlsParams host port mCfg = fmap rccClientParams <$> buildClientRadSecContext host port mCfg

-- | Build 'ManagerSettings' for 'Network.HTTP.Client' supporting @https://@
-- connections via 'Network.TLS' with optional custom CA trust store, mTLS client
-- certificates, SNI override, and system CA fallback.
--
-- Always clears RadSec ALPN settings so outbound HTTPS REST and OTLP HTTP
-- requests never advertise @"radius/1.0"@.
buildTlsManagerSettings :: Maybe TlsConfig -> ManagerSettings
buildTlsManagerSettings mTls =
  defaultManagerSettings
    { managerTlsConnection = pure openTlsHttpConn
    }
  where
    httpTlsCfg =
      Just $
        case mTls of
          Nothing ->
            defaultTlsConfig
              { tlsRequireClientCert = False
              , tlsAlpnProtocols = []
              , tlsRequireAlpn = False
              }
          Just c ->
            c
              { tlsAlpnProtocols = []
              , tlsRequireAlpn = False
              }
    openTlsHttpConn _mHostAddr host port = mask $ \restore -> do
      eParams <- restore (buildClientTlsParams host port httpTlsCfg)
      tlsParams <- either (ioError . userError . T.unpack) pure eParams
      eDial <- restore (dialTcpHappyEyeballs 10000 host port)
      (sock, _) <- either (ioError . userError . T.unpack) pure eDial
      let closeSock = Sock.close sock `catchSync` (\_ -> pure ())
      ( do
          ctx <- TLS.contextNew sock tlsParams
          let closeCtxAndSock =
                (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
                  `finally` closeSock
          ( do
              mHs <- restore (timeout (10000 * 1000) (TLS.handshake ctx))
              case mHs of
                Just () -> pure ()
                Nothing -> ioError (userError "HTTPS TLS handshake timed out")
              let closeConn =
                    ( do
                        _ <- timeout 150_000 (TLS.bye ctx `catchSync` (\_ -> pure ()))
                        pure ()
                    )
                      `finally` closeCtxAndSock
              makeConnection
                (TLS.recvData ctx)
                (\bs -> TLS.sendData ctx (BL.fromStrict bs))
                closeConn
            )
            `onException` closeCtxAndSock
        )
        `onException` closeSock

-- | Create an 'Network.HTTP.Client.Manager' supporting both @http://@ and verified
-- @https://@ (with optional custom CA and mTLS client certificates from 't:TlsConfig').
newTlsHttpManager :: Maybe TlsConfig -> IO Manager
newTlsHttpManager mTls = newManager (buildTlsManagerSettings mTls)

-- | Perform a server-side RadSec TLS handshake on an accepted 'Socket' with a 10-second timeout.
acceptRadSec :: TLS.ServerParams -> Socket -> Text -> IO ByteStream
acceptRadSec = acceptRadSecWithTimeout 10000

-- | Perform a server-side RadSec TLS handshake with an explicit timeout in milliseconds (@0@ = disabled).
acceptRadSecWithTimeout :: Int -> TLS.ServerParams -> Socket -> Text -> IO ByteStream
acceptRadSecWithTimeout hsTimeoutMs params sock peer =
  fst <$> acceptRadSecWithPeerCert hsTimeoutMs (RadSecServerContext params False []) sock peer

-- | Perform a server-side RadSec TLS handshake using a 't:RadSecServerContext',
-- enforcing @require_alpn@ when configured and returning both the resulting
-- 't:ByteStream' and the verified peer leaf 'X509.SignedCertificate' (if any).
acceptRadSecWithPeerCert ::
  Int ->
  RadSecServerContext ->
  Socket ->
  Text ->
  IO (ByteStream, Maybe X509.SignedCertificate)
acceptRadSecWithPeerCert hsTimeoutMs rsc sock peer = do
  (bs, info) <- acceptRadSecWithSessionInfo hsTimeoutMs rsc sock peer
  pure (bs, rsiPeerLeafCert info)

-- | Derive the negotiated 'RadiusProtocolVersion' from 't:RadSecSessionInfo'.
-- Returns 'Radius11' when ALPN negotiated @\"radius/1.1\"@, otherwise 'Radius10'.
radSecProtocolVersion :: RadSecSessionInfo -> RadiusProtocolVersion
radSecProtocolVersion info =
  case rsiNegotiatedAlpn info of
    Just "radius/1.1" -> Radius11
    _ -> Radius10

-- | Perform a server-side RadSec TLS handshake using a 't:RadSecServerContext',
-- enforcing @require_alpn@ and RFC 9765 §3.4 TLS 1.3+ for @radius/1.1@, and
-- returning both the 't:ByteStream' and full 't:RadSecSessionInfo'.
acceptRadSecWithSessionInfo ::
  Int ->
  RadSecServerContext ->
  Socket ->
  Text ->
  IO (ByteStream, RadSecSessionInfo)
acceptRadSecWithSessionInfo hsTimeoutMs rsc sock peer = mask $ \restore -> do
  ctx <- TLS.contextNew sock (rscServerParams rsc)
  let closeOnErr =
        (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
          `finally` (Sock.close sock `catchSync` (\_ -> pure ()))
  sessionInfo <-
    ( do
        if hsTimeoutMs <= 0
          then restore (TLS.handshake ctx)
          else do
            mDone <- restore (timeout (hsTimeoutMs * 1000) (TLS.handshake ctx))
            case mDone of
              Just () -> pure ()
              Nothing -> ioError (userError "RadSec TLS handshake timed out")
        whenRequireAlpnServer ctx (rscRequireAlpn rsc) (rscAlpnProtocols rsc)
        info <- readRadSecSessionInfo ctx
        enforceRadius11Tls13 ctx info
        pure info
      )
      `onException` closeOnErr
  bs <- tlsToByteStream ctx sock peer
  pure (bs, sessionInfo)

readRadSecSessionInfo :: TLS.Context -> IO RadSecSessionInfo
readRadSecSessionInfo ctx = do
  mChain <- TLS.getClientCertificateChain ctx
  let mLeaf =
        case mChain of
          Just (X509.CertificateChain (leaf : _)) -> Just leaf
          _ -> Nothing
  mAlpn <- TLS.getNegotiatedProtocol ctx
  mInfo <- TLS.contextGetInformation ctx
  pure
    RadSecSessionInfo
      { rsiPeerLeafCert = mLeaf
      , rsiNegotiatedAlpn = mAlpn
      , rsiTlsVersion = fmap TLS.infoVersion mInfo
      }

-- | RFC 9765 §3.4: RADIUS/1.1 (@radius/1.1@) MUST run over TLS 1.3 or later.
enforceRadius11Tls13 :: TLS.Context -> RadSecSessionInfo -> IO ()
enforceRadius11Tls13 ctx info =
  when (rsiNegotiatedAlpn info == Just "radius/1.1" && rsiTlsVersion info /= Just TLS.TLS13) $ do
    _ <- timeout 100_000 (TLS.bye ctx `catchSync` (\_ -> pure ()))
    ioError (userError "RFC 9765 §3.4: ALPN radius/1.1 requires TLS 1.3 or later")

whenRequireAlpnServer :: TLS.Context -> Bool -> [ByteString] -> IO ()
whenRequireAlpnServer _ False _ = pure ()
whenRequireAlpnServer ctx True allowedProtos = do
  mProto <- TLS.getNegotiatedProtocol ctx
  case mProto of
    Just p | p `elem` allowedProtos -> pure ()
    _ -> do
      -- RFC 9765 §3.3.1: when the peer omitted ALPN and radius/1.1 is supported,
      -- best-effort emit a zero-Token Protocol-Error + Reply-Message before closing.
      when (mProto == Nothing && "radius/1.1" `elem` allowedProtos) $ do
        let pePkt =
              Packet
                { pktCode = ProtocolError
                , pktId = 0
                , pktAuthenticator = zeroAuthenticator
                , pktAvps =
                    [ RawAvp 101 (putWord32BE 404)
                    , RawAvp 18 "ALPN protocol negotiation required (radius/1.1)"
                    ]
                }
        case encodeRadius11PacketWithMaxLen maxStreamPacketLength pePkt of
          Right wire -> do
            _ <- timeout 100_000 (TLS.sendData ctx (BL.fromStrict wire) `catchSync` (\_ -> pure ()))
            pure ()
          Left _ -> pure ()
      _ <- timeout 100_000 (TLS.bye ctx `catchSync` (\_ -> pure ()))
      ioError (userError "RadSec peer did not negotiate a required ALPN protocol")

whenRequireAlpn :: TLS.Context -> Bool -> [ByteString] -> IO ()
whenRequireAlpn _ False _ = pure ()
whenRequireAlpn ctx True allowedProtos = do
  mProto <- TLS.getNegotiatedProtocol ctx
  case mProto of
    Just p | p `elem` allowedProtos -> pure ()
    _ -> do
      _ <- timeout 100_000 (TLS.bye ctx `catchSync` (\_ -> pure ()))
      ioError (userError "RadSec peer did not negotiate a required ALPN protocol")

-- | Perform a client-side RadSec TLS handshake on a connected 'Socket' with a 10-second timeout
-- and wrap it as a 't:ByteStream'.
connectRadSec :: TLS.ClientParams -> Socket -> Text -> IO ByteStream
connectRadSec = connectRadSecWithTimeout 10000

-- | Perform a client-side RadSec TLS handshake on a connected 'Socket' with an explicit timeout
-- in milliseconds (@0@ = disabled) and wrap it as a 't:ByteStream'.
connectRadSecWithTimeout :: Int -> TLS.ClientParams -> Socket -> Text -> IO ByteStream
connectRadSecWithTimeout hsTimeoutMs params sock peer =
  connectRadSecWithContext hsTimeoutMs (RadSecClientContext params False []) sock peer

-- | Perform a client-side RadSec TLS handshake using a 't:RadSecClientContext',
-- enforcing @require_alpn@ when configured, and wrap it as a 't:ByteStream'.
connectRadSecWithContext :: Int -> RadSecClientContext -> Socket -> Text -> IO ByteStream
connectRadSecWithContext hsTimeoutMs rcc sock peer =
  fst <$> connectRadSecWithSessionInfo hsTimeoutMs rcc sock peer

-- | Perform a client-side RadSec TLS handshake using a 't:RadSecClientContext',
-- enforcing @require_alpn@ and RFC 9765 §3.4 TLS 1.3+ for @radius/1.1@, and
-- returning both the 't:ByteStream' and negotiated 't:RadSecSessionInfo'.
connectRadSecWithSessionInfo :: Int -> RadSecClientContext -> Socket -> Text -> IO (ByteStream, RadSecSessionInfo)
connectRadSecWithSessionInfo hsTimeoutMs rcc sock peer = mask $ \restore -> do
  ctx <- TLS.contextNew sock (rccClientParams rcc)
  sessionInfo <-
    ( do
        if hsTimeoutMs <= 0
          then restore (TLS.handshake ctx)
          else do
            mDone <- restore (timeout (hsTimeoutMs * 1000) (TLS.handshake ctx))
            case mDone of
              Just () -> pure ()
              Nothing -> ioError (userError "RadSec client TLS handshake timed out")
        whenRequireAlpn ctx (rccRequireAlpn rcc) (rccAlpnProtocols rcc)
        info <- readRadSecSessionInfo ctx
        enforceRadius11Tls13 ctx info
        pure info
      )
      `onException` (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
  bs <- tlsToByteStream ctx sock peer
  pure (bs, sessionInfo)

tlsToByteStream :: TLS.Context -> Socket -> Text -> IO ByteStream
tlsToByteStream ctx sock peer = do
  closedRef <- newIORef False
  let closeStream = do
        alreadyClosed <- atomicModifyIORef' closedRef (\c -> (True, c))
        unless alreadyClosed $
          ( do
              _ <- timeout 150_000 (TLS.bye ctx `catchSync` (\_ -> pure ()))
              pure ()
          )
            `finally` ( (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
                          `finally` (Sock.close sock `catchSync` (\_ -> pure ()))
                      )
  mkBufferedByteStream
    (TLS.recvData ctx)
    (\bs -> TLS.sendData ctx (BL.fromStrict bs))
    closeStream
    peer

-- | Start an RFC 6614 RadSec (TLS over TCP) listener using 'defaultStreamListenerLimits'.
startRadSecListener ::
  String ->
  Int ->
  TlsConfig ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text (Int, Socket, Async ()))
startRadSecListener host port tlsCfg =
  startRadSecListenerWithLimits host port tlsCfg (pure defaultStreamListenerLimits)

-- | Start an RFC 6614 RadSec (TLS over TCP) listener enforcing dynamic 't:StreamListenerLimits'.
startRadSecListenerWithLimits ::
  String ->
  Int ->
  TlsConfig ->
  IO StreamListenerLimits ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text (Int, Socket, Async ()))
startRadSecListenerWithLimits host port tlsCfg getLimits onPacket = do
  eCtx <- buildServerRadSecContext tlsCfg
  case eCtx of
    Left err -> pure (Left err)
    Right initCtx -> do
      ctxVar <- newTVarIO initCtx
      startRadSecListenerDynamicWithPeerCert
        host
        port
        ctxVar
        getLimits
        (\_ _ -> pure True)
        (\peer _ raw -> onPacket peer raw)

-- | Start an RFC 6614 RadSec (TLS over TCP) listener reading its 'TLS.ServerParams'
-- dynamically from a 'TVar' on every accepted connection for zero-downtime certificate rotation.
startRadSecListenerDynamic ::
  String ->
  Int ->
  TVar TLS.ServerParams ->
  IO StreamListenerLimits ->
  (PeerAddr -> ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text (Int, Socket, Async ()))
startRadSecListenerDynamic host port tlsParamsVar getLimits onPacket =
  startRadSecListenerDynamicCore
    host
    port
    (fmap (\p -> RadSecServerContext p False []) (readTVarIO tlsParamsVar))
    getLimits
    (\_ _ -> pure True)
    (\_ _ _ -> pure (pure ()))
    (\peer _ raw -> onPacket peer raw)

-- | Start an RFC 6614 RadSec (TLS over TCP) listener reading its 't:RadSecServerContext'
-- dynamically from a 'TVar' on every accepted connection, performing post-handshake
-- certificate-identity authorization via @allowPeerCert@, and threading the verified
-- peer leaf certificate into @onPacket@.
startRadSecListenerDynamicWithPeerCert ::
  String ->
  Int ->
  TVar RadSecServerContext ->
  IO StreamListenerLimits ->
  (PeerAddr -> Maybe X509.SignedCertificate -> IO Bool) ->
  (PeerAddr -> Maybe X509.SignedCertificate -> ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text (Int, Socket, Async ()))
startRadSecListenerDynamicWithPeerCert host port ctxVar getLimits allowPeerCert onPacket =
  startRadSecListenerDynamicCore
    host
    port
    (readTVarIO ctxVar)
    getLimits
    (\peer info -> allowPeerCert peer (rsiPeerLeafCert info))
    (\_ _ _ -> pure (pure ()))
    (\peer info raw -> onPacket peer (rsiPeerLeafCert info) raw)

-- | Start a bidirectional RFC 6614 RadSec listener supporting
-- @draft-ietf-radext-reverse-coa-08@ server-originated CoA/Disconnect packets.
-- Passes full 't:RadSecSessionInfo' to @allowPeerSession@, @onSession@, and
-- @onPacket@; @onSession@ receives a 't:BidirectionalStreamHandle' and returns
-- a cleanup action executed when the RadSec connection closes.
startRadSecListenerBidirectional ::
  String ->
  Int ->
  TVar RadSecServerContext ->
  IO StreamListenerLimits ->
  (PeerAddr -> RadSecSessionInfo -> IO Bool) ->
  (PeerAddr -> RadSecSessionInfo -> BidirectionalStreamHandle -> IO (IO ())) ->
  (PeerAddr -> RadSecSessionInfo -> ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text (Int, Socket, Async ()))
startRadSecListenerBidirectional host port ctxVar =
  startRadSecListenerDynamicCore host port (readTVarIO ctxVar)

startRadSecListenerDynamicCore ::
  String ->
  Int ->
  IO RadSecServerContext ->
  IO StreamListenerLimits ->
  (PeerAddr -> RadSecSessionInfo -> IO Bool) ->
  (PeerAddr -> RadSecSessionInfo -> BidirectionalStreamHandle -> IO (IO ())) ->
  (PeerAddr -> RadSecSessionInfo -> ByteString -> IO (Maybe ByteString)) ->
  IO (Either Text (Int, Socket, Async ()))
startRadSecListenerDynamicCore host port getServerCtx getLimits allowPeerSession onSession onPacket = do
  let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
  eAddrs <- try @IOException (Sock.getAddrInfo (Just hints) (Just host) (Just (show port)))
  case eAddrs of
    Left ex -> pure (Left ("Failed to resolve RadSec listener address " <> T.pack host <> ": " <> T.pack (show ex)))
    Right [] -> pure (Left ("Cannot resolve RadSec listener address: " <> T.pack host))
    Right (ai : _) -> do
      eStarted <- try @IOException $
        bracketOnError (Sock.openSocket ai) closeQuietly $ \sock -> do
          initLimits <- getLimits
          Sock.setSocketOption sock Sock.ReuseAddr 1
          applyIpv6OnlyOption sock ai (sllIpv6Only initLimits)
          Sock.bind sock (addrAddress ai)
          Sock.listen sock 128
          boundPort <- fromIntegral <$> Sock.socketPort sock
          activeConns <- newTVarIO (0 :: Int)
          activePerIp <- newTVarIO (Map.empty :: Map Text Int)
          connReg <- newConnRegistry
          let drainThenClose =
                case sllShutdown initLimits of
                  Nothing -> pure ()
                  Just (_, forceCloseVar) -> waitAllTrackedConnsOrForce connReg forceCloseVar
          worker <- async ((acceptLoop sock activeConns activePerIp connReg >> drainThenClose) `finally` closeAllTrackedConns connReg)
          pure (boundPort, sock, worker)
      pure $ case eStarted of
        Left ex -> Left ("Failed to start RadSec listener: " <> T.pack (show ex))
        Right started -> Right started
  where
    closeQuietly s = Sock.close s `catchSync` (\_ -> pure ())

    decPeerIp activePerIp peerIp =
      modifyTVar' activePerIp $ \m ->
        case Map.lookup peerIp m of
          Nothing -> m
          Just n
            | n <= 1 -> Map.delete peerIp m
            | otherwise -> Map.insert peerIp (n - 1) m

    acceptLoop :: Socket -> TVar Int -> TVar (Map Text Int) -> ConnRegistry -> IO ()
    acceptLoop sock activeConns activePerIp connReg = do
      continue <- mask $ \restore -> do
        eConn <- try (restore (Sock.accept sock))
        case eConn of
          Left (ex :: IOException) -> do
            limits <- getLimits `catchSync` (\_ -> pure defaultStreamListenerLimits)
            draining <- maybe (pure False) (\(dv, _) -> readTVarIO dv) (sllShutdown limits)
            if draining || isFatalAcceptErr ex
              then pure False
              else do
                restore (threadDelay 50_000)
                pure True
          Right (connSock, peerSa) ->
            ( do
                limits <- restore getLimits
                draining <- maybe (pure False) (\(dv, _) -> readTVarIO dv) (sllShutdown limits)
                if draining
                  then closeQuietly connSock
                  else do
                    let peer = sockAddrToPeer peerSa
                        peerIp = paHost peer
                    allowed <- restore (sllAllowPeer limits peer) `catchSync` (\_ -> pure False)
                    if not allowed
                      then do
                        sllOnConnRejected limits "unauthorized" `catchSync` (\_ -> pure ())
                        closeQuietly connSock
                      else do
                        let maxConns = sllMaxConnections limits
                            maxPerIp = sllMaxConnectionsPerIp limits
                        admitRes <- atomically $ do
                          cur <- readTVar activeConns
                          ipMap <- readTVar activePerIp
                          let curIp = Map.findWithDefault 0 peerIp ipMap
                          if maxConns > 0 && cur >= maxConns
                            then pure (Left "max_connections")
                            else
                              if maxPerIp > 0 && curIp >= maxPerIp
                                then pure (Left "max_connections_per_ip")
                                else do
                                  writeTVar activeConns (cur + 1)
                                  writeTVar activePerIp (Map.insert peerIp (curIp + 1) ipMap)
                                  pure (Right ())
                        case admitRes of
                          Left reason -> do
                            sllOnConnRejected limits reason `catchSync` (\_ -> pure ())
                            closeQuietly connSock
                          Right () ->
                            ( do
                                sllOnConnOpen limits `catchSync` (\_ -> pure ())
                                spawnTrackedConnWithUnmask connReg connSock $ \restoreChild ->
                                  ( restoreChild $ do
                                      Sock.setSocketOption connSock Sock.NoDelay 1
                                      serverCtx <- getServerCtx
                                      (bs, sessionInfo) <-
                                        acceptRadSecWithSessionInfo
                                          (sllTlsHandshakeTimeoutMs limits)
                                          serverCtx
                                          connSock
                                          (paHost peer <> ":" <> T.pack (show (paPort peer)))
                                      certAllowed <- allowPeerSession peer sessionInfo `catchSync` (\_ -> pure False)
                                      if not certAllowed
                                        then do
                                          sllOnConnRejected limits "unauthorized_cert" `catchSync` (\_ -> pure ())
                                          bsClose bs `catchSync` (\_ -> pure ())
                                        else
                                          runBidirectionalStreamLoopWithVersion
                                            (radSecProtocolVersion sessionInfo)
                                            (sllMaxPacketLength limits)
                                            (sllReadTimeoutMs limits)
                                            (sllWriteTimeoutMs limits)
                                            (sllShutdown limits)
                                            peer
                                            bs
                                            (onSession peer sessionInfo)
                                            (onPacket peer sessionInfo)
                                  )
                                    `catchSync` (\_ -> closeQuietly connSock)
                                    `finally` do
                                      sllOnConnClose limits `catchSync` (\_ -> pure ())
                                      atomically $ do
                                        modifyTVar' activeConns (\c -> max 0 (c - 1))
                                        decPeerIp activePerIp peerIp
                            )
                              `onException` do
                                atomically $ do
                                  modifyTVar' activeConns (\c -> max 0 (c - 1))
                                  decPeerIp activePerIp peerIp
                                closeQuietly connSock
                pure True
            )
              `onException` closeQuietly connSock
      if continue
        then acceptLoop sock activeConns activePerIp connReg
        else pure ()

-- | Create an auto-scaling RFC 6614 RadSec TLS/TCP upstream client pool.
newRadSecClientPool :: String -> Int -> Int -> Maybe TlsConfig -> IO StreamClientPool
newRadSecClientPool host port maxSlots mTls = do
  eInit <- buildClientRadSecContext host port mTls
  ctxVar <- newTVarIO eInit
  newRadSecClientPoolDynamicWithContext host port maxSlots 65535 ctxVar (\_ -> pure ())

-- | Create an auto-scaling RFC 6614 RadSec TLS/TCP upstream client pool whose
-- 'TLS.ClientParams' are read dynamically from a 'TVar' on every new connection.
newRadSecClientPoolDynamic ::
  String ->
  Int ->
  Int ->
  TVar (Either Text TLS.ClientParams) ->
  IO StreamClientPool
newRadSecClientPoolDynamic host port maxSlots tlsParamsVar =
  newRadSecClientPoolDynamicWithDropHook host port maxSlots tlsParamsVar (\_ -> pure ())

-- | Like 'newRadSecClientPoolDynamic', additionally invoking @onDrop reason@ whenever
-- an upstream reply arrives for an unknown @PacketId@ or fails wire decoding.
newRadSecClientPoolDynamicWithDropHook ::
  String ->
  Int ->
  Int ->
  TVar (Either Text TLS.ClientParams) ->
  (Text -> IO ()) ->
  IO StreamClientPool
newRadSecClientPoolDynamicWithDropHook host port maxSlots tlsParamsVar onDrop =
  newRadSecClientPoolDynamicWithMaxLen host port maxSlots 65535 tlsParamsVar onDrop

-- | Like 'newRadSecClientPoolDynamicWithDropHook', enforcing an explicit RFC 7930
-- maximum packet length (clamped to @[4096..65535]@).
newRadSecClientPoolDynamicWithMaxLen ::
  String ->
  Int ->
  Int ->
  Int ->
  TVar (Either Text TLS.ClientParams) ->
  (Text -> IO ()) ->
  IO StreamClientPool
newRadSecClientPoolDynamicWithMaxLen host port maxSlots maxPktLen tlsParamsVar onDrop =
  newRadSecClientPoolCore host port maxSlots maxPktLen (fmap (fmap (\p -> RadSecClientContext p False [])) (readTVarIO tlsParamsVar)) onDrop Nothing

-- | Create an auto-scaling RFC 6614 RadSec TLS/TCP upstream client pool reading
-- a 't:RadSecClientContext' (including ALPN enforcement and CRL/OCSP settings)
-- dynamically from a 'TVar' on every new connection.
newRadSecClientPoolDynamicWithContext ::
  String ->
  Int ->
  Int ->
  Int ->
  TVar (Either Text RadSecClientContext) ->
  (Text -> IO ()) ->
  IO StreamClientPool
newRadSecClientPoolDynamicWithContext host port maxSlots maxPktLen ctxVar onDrop =
  newRadSecClientPoolDynamicWithReverseCoa host port maxSlots maxPktLen ctxVar onDrop Nothing

-- | Like 'newRadSecClientPoolDynamicWithContext', additionally supporting an
-- optional @draft-ietf-radext-reverse-coa-08@ inbound @CoA-Request@ /
-- @Disconnect-Request@ handler for reverse CoA over the client-initiated TLS tunnel.
newRadSecClientPoolDynamicWithReverseCoa ::
  String ->
  Int ->
  Int ->
  Int ->
  TVar (Either Text RadSecClientContext) ->
  (Text -> IO ()) ->
  Maybe (ByteString -> IO (Maybe ByteString)) ->
  IO StreamClientPool
newRadSecClientPoolDynamicWithReverseCoa host port maxSlots maxPktLen ctxVar onDrop mOnRevReq =
  newRadSecClientPoolCore host port maxSlots maxPktLen (readTVarIO ctxVar) onDrop mOnRevReq

newRadSecClientPoolCore ::
  String ->
  Int ->
  Int ->
  Int ->
  IO (Either Text RadSecClientContext) ->
  (Text -> IO ()) ->
  Maybe (ByteString -> IO (Maybe ByteString)) ->
  IO StreamClientPool
newRadSecClientPoolCore host port maxSlots maxPktLen getClientCtx onDrop mOnRevReq =
  newStreamClientPoolWithVersion maxSlots maxPktLen onDrop mOnRevReq $ mask $ \restore -> do
    eCtx <- getClientCtx
    case eCtx of
      Left err -> pure (Left err)
      Right clientCtx -> do
        eDial <- restore (dialTcpHappyEyeballs 10000 host port)
        case eDial of
          Left err -> pure (Left ("RadSec " <> err))
          Right (sock, _) -> do
            let closeQuietly s = Sock.close s `catchSync` (\_ -> pure ())
            eBs <- trySync $
              restore (connectRadSecWithSessionInfo 10000 clientCtx sock (T.pack host <> ":" <> T.pack (show port)))
                `onException` closeQuietly sock
            case eBs of
              Left ex -> pure (Left ("RadSec connect failed: " <> T.pack (show ex)))
              Right (bs, info) -> pure (Right (bs, radSecProtocolVersion info))
