{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Transport.Revocation
-- Description : X.509 CRL and RFC 6960 HTTP OCSP certificate revocation checks
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure-Haskell certificate revocation verification for RadSec (RFC 6614):
--
--   * Local PEM/DER X.509 CRL bundle loading, CA signature verification,
--     fail-closed freshness validation (@thisUpdate@ / @nextUpdate@), and
--     certificate-chain serial revocation checking.
--   * Opt-in active HTTP RFC 6960 OCSP responder queries with DER request/response
--     encoding and decoding, CA or delegated @id-kp-OCSPSigning@ signature
--     verification over raw @tbsResponseData@ DER octets, bounded TTL caching,
--     and configurable @soft@ / @hard@ failure behaviour (while explicit @revoked@
--     responses always reject).
module Airdash.Transport.Revocation
  ( -- * X.509 CRL Verification
    loadCrlsFromFile
  , decodeCrlsFromBytes
  , verifyCrlAgainstStore
  , loadAndValidateCrls
  , checkChainAgainstCrls

    -- * RFC 6960 HTTP OCSP Verification
  , OcspStatus (..)
  , OcspCache
  , newOcspCache
  , extractOcspUrls
  , computeIssuerHashes
  , buildOcspRequestDer
  , parseAndVerifyOcspResponse
  , checkOcspRevocation
  ) where

import Control.Concurrent.STM (TVar, atomically, newTVarIO, readTVar, writeTVar)
import Control.Exception (SomeAsyncException, SomeException, fromException, throwIO, try)
import Crypto.Hash (Digest, SHA1 (..), SHA256 (..), hashWith)
import Data.ASN1.BinaryEncoding (DER (..))
import Data.ASN1.BitArray (bitArrayGetData)
import Data.ASN1.Encoding (decodeASN1', encodeASN1')
import Data.ASN1.Types
import Data.Bits (shiftL, (.&.))
import Data.ByteArray (convert)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BL
import Data.Hourglass (DateTime, Seconds (..), timeAdd)
import Data.List (find)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.PEM (PEM (..), pemParseBS)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word8)
import Data.X509 qualified as X509
import Data.X509.CertificateStore (CertificateStore, findCertificates, listCertificates)
import Data.X509.Validation qualified as X509V
import Network.HTTP.Client
  ( Manager
  , Request (..)
  , RequestBody (..)
  , brReadSome
  , parseRequest
  , responseBody
  , responseStatus
  , responseTimeoutMicro
  , withResponse
  )
import Network.HTTP.Types.Status (statusCode)
import Time.System (dateCurrent)
import Airdash.Types (OcspFailMode (..), TlsConfig (..))

-- | Synchronous exception helper that always rethrows asynchronous exceptions.
trySync :: IO a -> IO (Either SomeException a)
trySync act = do
  eRes <- try act
  case eRes of
    Left ex ->
      case fromException @SomeAsyncException ex of
        Just _ -> throwIO ex
        Nothing -> pure (Left ex)
    Right x -> pure (Right x)

-- ---------------------------------------------------------------------------
-- X.509 CRL loading, verification, and chain checking
-- ---------------------------------------------------------------------------

-- | Decode one or more X.509 CRLs from PEM (@BEGIN X509 CRL@) or single DER bytes.
decodeCrlsFromBytes :: ByteString -> Either Text [X509.SignedCRL]
decodeCrlsFromBytes bs
  | BS.null bs = Left "CRL input is empty"
  | otherwise =
      case pemParseBS bs of
        Right pems ->
          let crlPems = filter (\p -> pemName p == "X509 CRL") pems
           in if not (null crlPems)
                then mapM decodeOne (map pemContent crlPems)
                else decodeDerFallback
        Left _ -> decodeDerFallback
  where
    decodeOne der =
      case X509.decodeSignedCRL der of
        Left err -> Left ("Failed to decode X.509 CRL: " <> T.pack err)
        Right scrl -> Right scrl

    decodeDerFallback =
      case X509.decodeSignedCRL bs of
        Left err -> Left ("Failed to parse CRL as PEM or DER: " <> T.pack err)
        Right scrl -> Right [scrl]

-- | Read and decode one or more PEM/DER X.509 CRLs from disk.
loadCrlsFromFile :: FilePath -> IO (Either Text [X509.SignedCRL])
loadCrlsFromFile path = do
  eBs <- trySync (BS.readFile path)
  case eBs of
    Left ex -> pure (Left ("Failed to read CRL file " <> T.pack path <> ": " <> T.pack (show ex)))
    Right bs -> pure (decodeCrlsFromBytes bs)

-- | Verify a 'X509.SignedCRL' against the trusted 'CertificateStore' at the given
-- UTC 'DateTime', failing closed if no trusted issuer verifies the signature,
-- if @thisUpdate@ is in the future, or if @nextUpdate@ has expired.
verifyCrlAgainstStore :: DateTime -> CertificateStore -> X509.SignedCRL -> Either Text X509.CRL
verifyCrlAgainstStore now caStore signedCrl =
  let crl = X509.getCRL signedCrl
      issuerDn = X509.crlIssuer crl
      issuers = findCertificates issuerDn caStore
      sigValid =
        any
          ( \caCert ->
              X509V.verifySignedSignature signedCrl (X509.certPubKey (X509.getCertificate caCert))
                == X509V.SignaturePass
          )
          issuers
   in if null issuers
        then Left "CRL issuer certificate not found in trusted CA store"
        else
          if not sigValid
            then Left "CRL signature verification failed against trusted CA store"
            else
              if now < X509.crlThisUpdate crl
                then Left "CRL is not yet valid (thisUpdate is in the future)"
                else case X509.crlNextUpdate crl of
                  Just nextUpd
                    | now > nextUpd -> Left "CRL has expired (nextUpdate is in the past)"
                  _ -> Right crl

-- | Load CRLs from a file and eagerly verify every CRL against @caStore@ at @now@
-- so startup and TLS hot-reloads fail atomically on corrupt, untrusted, or expired CRLs.
loadAndValidateCrls :: DateTime -> CertificateStore -> FilePath -> IO (Either Text [X509.SignedCRL])
loadAndValidateCrls now caStore path = do
  eCrls <- loadCrlsFromFile path
  case eCrls of
    Left err -> pure (Left err)
    Right crls ->
      case mapM (verifyCrlAgainstStore now caStore) crls of
        Left err -> pure (Left ("Invalid CRL file " <> T.pack path <> ": " <> err))
        Right _ -> pure (Right crls)

-- | Check every certificate in a peer 'X509.CertificateChain' against a set of
-- loaded 'X509.SignedCRL's at @now@. Re-validates each CRL's signature and
-- freshness (failing closed if a CRL has expired since startup/reload).
checkChainAgainstCrls ::
  DateTime ->
  CertificateStore ->
  [X509.SignedCRL] ->
  X509.CertificateChain ->
  Either Text ()
checkChainAgainstCrls _ _ [] _ = Right ()
checkChainAgainstCrls now caStore signedCrls (X509.CertificateChain chainCerts) = do
  verifiedCrls <- mapM (verifyCrlAgainstStore now caStore) signedCrls
  mapM_ (checkCert verifiedCrls) chainCerts
  where
    checkCert verifiedCrls signedCert =
      let cert = X509.getCertificate signedCert
          issuerDn = X509.certIssuerDN cert
          serial = X509.certSerial cert
          matchingCrls = filter (\c -> X509.crlIssuer c == issuerDn) verifiedCrls
          revoked =
            any
              (\crl -> any (\rc -> X509.revokedSerialNumber rc == serial) (X509.crlRevokedCertificates crl))
              matchingCrls
       in if revoked
            then Left ("Certificate serial " <> T.pack (show serial) <> " is revoked by CRL")
            else Right ()

-- ---------------------------------------------------------------------------
-- RFC 6960 HTTP OCSP Verification
-- ---------------------------------------------------------------------------

-- | Verified RFC 6960 certificate status from an OCSP @SingleResponse@.
data OcspStatus
  = OcspGood !(Maybe DateTime)
  | OcspRevoked
  | OcspUnknown
  deriving stock (Eq, Show)

-- | Bounded in-memory TTL cache of verified OCSP responses keyed by
-- @(issuerKeyHashSha1, certSerial)@.
newtype OcspCache = OcspCache (TVar (Map (ByteString, Integer) (OcspStatus, DateTime)))

maxOcspCacheEntries :: Int
maxOcspCacheEntries = 4096

-- | Create an empty bounded 't:OcspCache'.
newOcspCache :: IO OcspCache
newOcspCache = OcspCache <$> newTVarIO Map.empty

-- | OIDs used in X.509 AIA and RFC 6960 OCSP ASN.1 structures.
oidAuthorityInfoAccess, oidAdOcsp, oidOcspBasic, oidSha1, oidSha256 :: OID
oidAuthorityInfoAccess = [1, 3, 6, 1, 5, 5, 7, 1, 1]
oidAdOcsp = [1, 3, 6, 1, 5, 5, 7, 48, 1]
oidOcspBasic = [1, 3, 6, 1, 5, 5, 7, 48, 1, 1]
oidSha1 = [1, 3, 14, 3, 2, 26]
oidSha256 = [2, 16, 840, 1, 101, 3, 4, 2, 1]

sha1Bytes :: ByteString -> ByteString
sha1Bytes bs = convert (hashWith SHA1 bs :: Digest SHA1)

sha256Bytes :: ByteString -> ByteString
sha256Bytes bs = convert (hashWith SHA256 bs :: Digest SHA256)

-- | Extract HTTP/HTTPS OCSP responder URLs from a certificate's
-- @AuthorityInfoAccess@ extension (@1.3.6.1.5.5.7.1.1@ -> @id-ad-ocsp@
-- @1.3.6.1.5.5.7.48.1@).
extractOcspUrls :: X509.Certificate -> [Text]
extractOcspUrls cert =
  case X509.certExtensions cert of
    X509.Extensions Nothing -> []
    X509.Extensions (Just exts) ->
      concatMap parseAia [X509.extRawContent e | e <- exts, X509.extRawOID e == oidAuthorityInfoAccess]
  where
    parseAia raw =
      case decodeASN1' DER raw of
        Left _ -> []
        Right (Start Sequence : rest) -> goEntries rest
        Right _ -> []

    goEntries [] = []
    goEntries (End Sequence : _) = []
    goEntries (Start Sequence : OID method : Other Context 6 uriBs : End Sequence : rest)
      | method == oidAdOcsp =
          case TE.decodeUtf8' uriBs of
            Right u
              | "http://" `T.isPrefixOf` T.toLower u || "https://" `T.isPrefixOf` T.toLower u ->
                  u : goEntries rest
            _ -> goEntries rest
      | otherwise = goEntries rest
    goEntries (Start Sequence : rest) =
      case skipConstructed 1 rest of
        Right remAsn1 -> goEntries remAsn1
        Left _ -> []
    goEntries (_ : rest) = goEntries rest

-- | Compute RFC 6960 §4.1.1 @(issuerNameHashSha1, issuerKeyHashSha1)@ directly
-- from the issuer certificate's DER-encoded @subject@ and @subjectPublicKey@
-- BIT STRING octets (falling back to 'toASN1' if needed).
computeIssuerHashes :: X509.SignedCertificate -> Either Text (ByteString, ByteString)
computeIssuerHashes issuerSigned = do
  (subjDer, pubKeyBits) <- extractIssuerSubjectAndKeyBits issuerSigned
  pure (sha1Bytes subjDer, sha1Bytes pubKeyBits)

extractIssuerSubjectAndKeyBits :: X509.SignedCertificate -> Either Text (ByteString, ByteString)
extractIssuerSubjectAndKeyBits issuerSigned =
  let certDer = X509.encodeSignedObject issuerSigned
      cert = X509.getCertificate issuerSigned
      fallbackSubj = encodeASN1' DER (toASN1 (X509.certSubjectDN cert) [])
      fallbackKeyBits = extractPubKeyBitsFromAsn1 (toASN1 (X509.certPubKey cert) [])
   in case extractTbsFields certDer of
        Right (rawSubj, rawKeyBits) -> Right (rawSubj, rawKeyBits)
        Left _ ->
          case fallbackKeyBits of
            Right kb -> Right (fallbackSubj, kb)
            Left err -> Left err
  where
    extractPubKeyBitsFromAsn1 (Start Sequence : rest) =
      case skipOneElement rest of
        Right (BitString ba : _) -> Right (bitArrayGetData ba)
        _ -> Left "Failed to extract subjectPublicKey BIT STRING from PubKey ASN.1"
    extractPubKeyBitsFromAsn1 _ = Left "Unexpected PubKey ASN.1 structure"

    -- Parse Certificate -> TBSCertificate raw DER elements to grab exact Subject
    -- TLV bytes and SubjectPublicKeyInfo's subjectPublicKey BIT STRING content bytes.
    extractTbsFields certDer = do
      (_, certBody, _) <- parseDerTlv certDer
      (tbsTlv, _, _) <- parseDerTlv certBody
      (_, tbsBody, _) <- parseDerTlv tbsTlv
      -- TBSCertificate fields:
      --   optional [0] EXPLICIT version (tag 0xA0)
      --   serialNumber
      --   signature
      --   issuer
      --   validity
      --   subject
      --   subjectPublicKeyInfo
      afterVer <-
        if not (BS.null tbsBody) && BS.index tbsBody 0 == 0xA0
          then (\(_, _, r) -> r) <$> parseDerTlv tbsBody
          else Right tbsBody
      (_, _, afterSerial) <- parseDerTlv afterVer
      (_, _, afterSigAlg) <- parseDerTlv afterSerial
      (_, _, afterIssuer) <- parseDerTlv afterSigAlg
      (_, _, afterValidity) <- parseDerTlv afterIssuer
      (subjectTlv, _, afterSubject) <- parseDerTlv afterValidity
      (spkiTlv, _, _) <- parseDerTlv afterSubject
      (_, spkiBody, _) <- parseDerTlv spkiTlv
      (_, _, afterSpkiAlg) <- parseDerTlv spkiBody
      (_, bitStrBody, _) <- parseDerTlv afterSpkiAlg
      if BS.null bitStrBody
        then Left "Empty subjectPublicKey BIT STRING"
        else Right (subjectTlv, BS.drop 1 bitStrBody) -- drop leading unused-bits count octet

-- | Build an RFC 6960 §4.1.1 DER-encoded @OCSPRequest@ for @leafSigned@ issued by
-- @issuerSigned@ using SHA-1 @CertID@ hashes (universally supported by OCSP responders).
buildOcspRequestDer :: X509.SignedCertificate -> X509.SignedCertificate -> Either Text ByteString
buildOcspRequestDer leafSigned issuerSigned = do
  (issuerNameHash, issuerKeyHash) <- computeIssuerHashes issuerSigned
  let serial = X509.certSerial (X509.getCertificate leafSigned)
      asn1 =
        [ Start Sequence -- OCSPRequest
        , Start Sequence -- TBSRequest
        , Start Sequence -- requestList
        , Start Sequence -- Request
        , Start Sequence -- reqCert (CertID)
        , Start Sequence -- hashAlgorithm (SHA-1)
        , OID oidSha1
        , Null
        , End Sequence
        , OctetString issuerNameHash
        , OctetString issuerKeyHash
        , IntVal serial
        , End Sequence -- CertID
        , End Sequence -- Request
        , End Sequence -- requestList
        , End Sequence -- TBSRequest
        , End Sequence -- OCSPRequest
        ]
  pure (encodeASN1' DER asn1)

data ResponderId
  = ResponderByName !X509.DistinguishedName
  | ResponderByKey !ByteString
  deriving stock (Eq, Show)

data ParsedSingleResponse = ParsedSingleResponse
  { psrHashOid :: !OID
  , psrIssuerNameHash :: !ByteString
  , psrIssuerKeyHash :: !ByteString
  , psrSerial :: !Integer
  , psrStatus :: !OcspStatus
  , psrThisUpdate :: !DateTime
  , psrNextUpdate :: !(Maybe DateTime)
  }
  deriving stock (Eq, Show)

-- | Parse and cryptographically verify an RFC 6960 DER-encoded @OCSPResponse@
-- for @leafSigned@ issued by @issuerSigned@ at UTC time @now@.
--
-- Verifies:
--   1. @responseStatus == successful (0)@ and @responseType == id-pkix-ocsp-basic@.
--   2. Signer authorization (either @issuerSigned@ directly, or a responder
--      certificate issued by @issuerSigned@, currently valid at @now@, and bearing
--      the @id-kp-OCSPSigning@ Extended Key Usage).
--   3. Cryptographic signature over the exact raw @tbsResponseData@ DER bytes.
--   4. Matching @CertID@ (SHA-1 or SHA-256) and freshness window (5-minute clock skew).
parseAndVerifyOcspResponse ::
  DateTime ->
  CertificateStore ->
  X509.SignedCertificate ->
  X509.SignedCertificate ->
  ByteString ->
  Either Text OcspStatus
parseAndVerifyOcspResponse now caStore leafSigned issuerSigned respDer = do
  basicDer <- extractBasicOcspResponseDer respDer
  (rawTbsBytes, restAfterTbs) <- extractBasicTbsAndRemainder basicDer
  (respId, singles) <- parseTbsResponseData rawTbsBytes
  (sigAlg, sigBytes, embeddedCerts) <- parseBasicSigAndCerts restAfterTbs
  signerPubKey <- resolveOcspSignerKey now caStore issuerSigned respId embeddedCerts
  case X509V.verifySignature sigAlg signerPubKey rawTbsBytes sigBytes of
    X509V.SignaturePass -> pure ()
    X509V.SignatureFailed reason ->
      Left ("OCSP BasicOCSPResponse signature verification failed: " <> T.pack (show reason))
  (subjDer, pubKeyBits) <- extractIssuerSubjectAndKeyBits issuerSigned
  let leafSerial = X509.certSerial (X509.getCertificate leafSigned)
      matchesSingle s
        | psrSerial s /= leafSerial = False
        | psrHashOid s == oidSha1 =
            psrIssuerNameHash s == sha1Bytes subjDer && psrIssuerKeyHash s == sha1Bytes pubKeyBits
        | psrHashOid s == oidSha256 =
            psrIssuerNameHash s == sha256Bytes subjDer && psrIssuerKeyHash s == sha256Bytes pubKeyBits
        | otherwise = False
  case find matchesSingle singles of
    Nothing -> Left "OCSP response does not contain a SingleResponse matching certificate CertID"
    Just sr -> do
      let skewSec = Seconds 300
          maxAllowedThisUpdate = timeAdd now skewSec
          minAllowedNextUpdate = timeAdd now (Seconds (-300))
      if psrThisUpdate sr > maxAllowedThisUpdate
        then Left "OCSP SingleResponse thisUpdate is in the future"
        else case psrNextUpdate sr of
          Just nextUpd
            | nextUpd < minAllowedNextUpdate ->
                Left "OCSP SingleResponse has expired (nextUpdate is in the past)"
          _ -> Right (psrStatus sr)

extractBasicOcspResponseDer :: ByteString -> Either Text ByteString
extractBasicOcspResponseDer der =
  case decodeASN1' DER der of
    Left err -> Left ("Failed to decode OCSPResponse ASN.1: " <> T.pack (show err))
    Right (Start Sequence : Enumerated status : rest)
      | status /= 0 -> Left ("OCSP responder returned non-successful status code: " <> T.pack (show status))
      | otherwise ->
          case rest of
            Start (Container Context 0)
              : Start Sequence
              : OID respType
              : OctetString basicDer
              : End Sequence
              : End (Container Context 0)
              : End Sequence
              : _
                | respType == oidOcspBasic -> Right basicDer
                | otherwise -> Left ("Unsupported OCSP responseType OID: " <> T.pack (show respType))
            _ -> Left "Malformed OCSPResponse responseBytes structure"
    Right _ -> Left "Malformed OCSPResponse top-level ASN.1 sequence"

extractBasicTbsAndRemainder :: ByteString -> Either Text (ByteString, ByteString)
extractBasicTbsAndRemainder basicDer = do
  (_, seqBody, _) <- parseDerTlv basicDer
  (tbsTlv, _, remainder) <- parseDerTlv seqBody
  Right (tbsTlv, remainder)

parseTbsResponseData :: ByteString -> Either Text (ResponderId, [ParsedSingleResponse])
parseTbsResponseData rawTbs =
  case decodeASN1' DER rawTbs of
    Left err -> Left ("Failed to decode OCSP tbsResponseData: " <> T.pack (show err))
    Right (Start Sequence : rest0) -> do
      -- Optional [0] EXPLICIT version (DEFAULT v1 = 0)
      let rest1 =
            case rest0 of
              Start (Container Context 0) : IntVal _ : End (Container Context 0) : r -> r
              _ -> rest0
      (respId, rest2) <- parseResponderId rest1
      -- producedAt GeneralizedTime
      rest3 <-
        case rest2 of
          ASN1Time _ _ _ : r -> Right r
          _ -> Left "Missing producedAt in OCSP tbsResponseData"
      -- responses SEQUENCE OF SingleResponse
      case rest3 of
        Start Sequence : respItems -> do
          singles <- parseSingleResponses respItems
          Right (respId, singles)
        _ -> Left "Missing responses SEQUENCE in OCSP tbsResponseData"
    Right _ -> Left "Malformed OCSP tbsResponseData outer SEQUENCE"

parseResponderId :: [ASN1] -> Either Text (ResponderId, [ASN1])
parseResponderId (Start (Container Context 1) : rest) =
  case fromASN1 rest of
    Left err -> Left ("Failed to decode OCSP responderID byName: " <> T.pack err)
    Right (dn, End (Container Context 1) : after) -> Right (ResponderByName dn, after)
    Right _ -> Left "Malformed closing tag for OCSP responderID byName"
parseResponderId (Start (Container Context 2) : OctetString keyHash : End (Container Context 2) : rest) =
  Right (ResponderByKey keyHash, rest)
parseResponderId (Other Context 2 keyHash : rest) =
  Right (ResponderByKey keyHash, rest)
parseResponderId _ = Left "Malformed OCSP responderID"

parseSingleResponses :: [ASN1] -> Either Text [ParsedSingleResponse]
parseSingleResponses = go []
  where
    go acc [] = Right (reverse acc)
    go acc (End Sequence : _) = Right (reverse acc)
    go acc (Start Sequence : rest) = do
      (sr, after) <- parseOneSingle rest
      go (sr : acc) after
    go _ _ = Left "Unexpected ASN.1 token inside OCSP responses list"

parseOneSingle :: [ASN1] -> Either Text (ParsedSingleResponse, [ASN1])
parseOneSingle (Start Sequence : Start Sequence : OID hashOid : afterOid) = do
  -- Skip optional algorithm parameters inside AlgorithmIdentifier (typically Null)
  afterAlg <- skipToEndSequence afterOid
  case afterAlg of
    OctetString issuerNameHash : OctetString issuerKeyHash : IntVal serial : End Sequence : afterCertId -> do
      (rawStatus, afterStatus) <- parseCertStatus afterCertId
      case afterStatus of
        ASN1Time _ thisUpd _ : afterThis -> do
          (mNextUpd, afterNext) <-
            case afterThis of
              Start (Container Context 0) : ASN1Time _ nextUpd _ : End (Container Context 0) : r ->
                Right (Just nextUpd, r)
              _ -> Right (Nothing, afterThis)
          -- Skip optional [1] singleExtensions until End Sequence of SingleResponse
          afterSingle <- skipToEndSequence afterNext
          let finalStatus =
                case rawStatus of
                  OcspGood _ -> OcspGood mNextUpd
                  other -> other
          Right
            ( ParsedSingleResponse
                { psrHashOid = hashOid
                , psrIssuerNameHash = issuerNameHash
                , psrIssuerKeyHash = issuerKeyHash
                , psrSerial = serial
                , psrStatus = finalStatus
                , psrThisUpdate = thisUpd
                , psrNextUpdate = mNextUpd
                }
            , afterSingle
            )
        _ -> Left "Missing thisUpdate in OCSP SingleResponse"
    _ -> Left "Malformed CertID in OCSP SingleResponse"
parseOneSingle _ = Left "Malformed OCSP SingleResponse"

parseCertStatus :: [ASN1] -> Either Text (OcspStatus, [ASN1])
parseCertStatus (Other Context 0 _ : rest) = Right (OcspGood Nothing, rest)
parseCertStatus (Start (Container Context 0) : rest) = do
  after <- skipConstructed 1 rest
  Right (OcspGood Nothing, after)
parseCertStatus (Start (Container Context 1) : rest) = do
  after <- skipConstructed 1 rest
  Right (OcspRevoked, after)
parseCertStatus (Other Context 1 _ : rest) = Right (OcspRevoked, rest)
parseCertStatus (Other Context 2 _ : rest) = Right (OcspUnknown, rest)
parseCertStatus (Start (Container Context 2) : rest) = do
  after <- skipConstructed 1 rest
  Right (OcspUnknown, after)
parseCertStatus _ = Left "Malformed certStatus in OCSP SingleResponse"

parseBasicSigAndCerts :: ByteString -> Either Text (X509.SignatureALG, ByteString, [X509.SignedCertificate])
parseBasicSigAndCerts remainder = do
  (sigAlgTlv, _, afterSigAlg) <- parseDerTlv remainder
  (sigBitStrTlv, _, afterSig) <- parseDerTlv afterSigAlg
  sigAlg <-
    case decodeASN1' DER sigAlgTlv of
      Left err -> Left ("Failed to decode OCSP signatureAlgorithm: " <> T.pack (show err))
      Right asn1 ->
        case fromASN1 asn1 of
          Left err -> Left ("Invalid OCSP signatureAlgorithm: " <> T.pack err)
          Right (alg, _) -> Right alg
  sigBytes <-
    case decodeASN1' DER sigBitStrTlv of
      Right [BitString ba] -> Right (bitArrayGetData ba)
      _ -> Left "Malformed OCSP signature BIT STRING"
  embeddedCerts <-
    if BS.null afterSig
      then Right []
      else parseOptionalEmbeddedCerts afterSig
  Right (sigAlg, sigBytes, embeddedCerts)

parseOptionalEmbeddedCerts :: ByteString -> Either Text [X509.SignedCertificate]
parseOptionalEmbeddedCerts bs
  | BS.null bs = Right []
  | BS.index bs 0 == 0xA0 = do
      (_, ctxBody, _) <- parseDerTlv bs
      (_, seqBody, _) <- parseDerTlv ctxBody
      go [] seqBody
  | otherwise = Right []
  where
    go acc remBs
      | BS.null remBs = Right (reverse acc)
      | otherwise = do
          (certTlv, _, nextBs) <- parseDerTlv remBs
          case X509.decodeSignedCertificate certTlv of
            Left err -> Left ("Failed to decode embedded OCSP responder cert: " <> T.pack err)
            Right sc -> go (sc : acc) nextBs

resolveOcspSignerKey ::
  DateTime ->
  CertificateStore ->
  X509.SignedCertificate ->
  ResponderId ->
  [X509.SignedCertificate] ->
  Either Text X509.PubKey
resolveOcspSignerKey now caStore issuerSigned respId embeddedCerts
  | certMatchesResponderId issuerSigned respId =
      Right (X509.certPubKey (X509.getCertificate issuerSigned))
  | otherwise =
      let candidates = embeddedCerts <> listCertificates caStore
          authorisedDelegate sc =
            certMatchesResponderId sc respId
              && isValidAuthorisedOcspDelegate now issuerSigned sc
       in case find authorisedDelegate candidates of
            Just sc -> Right (X509.certPubKey (X509.getCertificate sc))
            Nothing -> Left "No authorised CA or delegated OCSPSigning certificate matched OCSP ResponderID"

certMatchesResponderId :: X509.SignedCertificate -> ResponderId -> Bool
certMatchesResponderId sc = \case
  ResponderByName dn -> X509.certSubjectDN (X509.getCertificate sc) == dn
  ResponderByKey kh ->
    case computeIssuerHashes sc of
      Right (_, certKeyHash) -> certKeyHash == kh
      Left _ -> False

isValidAuthorisedOcspDelegate :: DateTime -> X509.SignedCertificate -> X509.SignedCertificate -> Bool
isValidAuthorisedOcspDelegate now issuerSigned delegateSigned =
  let delegateCert = X509.getCertificate delegateSigned
      issuerCert = X509.getCertificate issuerSigned
      (notBefore, notAfter) = X509.certValidity delegateCert
      timeOk = now >= notBefore && now <= notAfter
      sigOk = X509V.verifySignedSignature delegateSigned (X509.certPubKey issuerCert) == X509V.SignaturePass
      ekuOk =
        case X509.extensionGetE (X509.certExtensions delegateCert) :: Maybe (Either String X509.ExtExtendedKeyUsage) of
          Just (Right (X509.ExtExtendedKeyUsage purposes)) ->
            X509.KeyUsagePurpose_OCSPSigning `elem` purposes
              || X509.KeyUsagePurpose_Unknown [1, 3, 6, 1, 5, 5, 7, 3, 9] `elem` purposes
          _ -> False
   in timeOk && sigOk && ekuOk

-- | Perform an opt-in active HTTP RFC 6960 OCSP check for the leaf certificate
-- of @chain@ using @cache@ and @mgr@.
--
-- Semantics:
--   * No-op (@Right ()@) when @tlsOcspEnabled cfg == False@.
--   * Explicit @OcspRevoked@ responses ALWAYS reject (@Left _@), regardless of
--     @tlsOcspFailMode@.
--   * Network errors, timeouts, missing responder URLs, malformed/unverifiable
--     responses, or @OcspUnknown@ respect @tlsOcspFailMode@ (@OcspSoftFail@ ->
--     @Right ()@, @OcspHardFail@ -> @Left _@).
checkOcspRevocation ::
  OcspCache ->
  Manager ->
  TlsConfig ->
  CertificateStore ->
  X509.CertificateChain ->
  IO (Either Text ())
checkOcspRevocation _ _ cfg _ _
  | not (tlsOcspEnabled cfg) = pure (Right ())
checkOcspRevocation _ _ cfg _ (X509.CertificateChain []) =
  pure (applyFailMode (tlsOcspFailMode cfg) "Empty certificate chain during OCSP check")
checkOcspRevocation (OcspCache cacheVar) mgr cfg caStore (X509.CertificateChain (leafSigned : restChain)) = do
  now <- dateCurrent
  let leafCert = X509.getCertificate leafSigned
  case findIssuerCert leafSigned restChain caStore of
    Nothing ->
      pure (applyFailMode failMode "Issuer certificate not found for OCSP query")
    Just issuerSigned ->
      case computeIssuerHashes issuerSigned of
        Left err ->
          pure (applyFailMode failMode ("Failed to compute OCSP CertID: " <> err))
        Right (_, issuerKeyHash) -> do
          let cacheKey = (issuerKeyHash, X509.certSerial leafCert)
          mCached <- atomically $ do
            m <- readTVar cacheVar
            pure (Map.lookup cacheKey m)
          case mCached of
            Just (OcspGood _, expiry) | now < expiry -> pure (Right ())
            Just (OcspRevoked, expiry) | now < expiry -> pure (Left "Certificate revoked (cached OCSP response)")
            _ -> do
              let urls =
                    case tlsOcspResponderUrl cfg of
                      Just explicitUrl | not (T.null (T.strip explicitUrl)) -> [T.strip explicitUrl]
                      _ -> extractOcspUrls leafCert
              case urls of
                [] ->
                  pure (applyFailMode failMode "Certificate has no AIA OCSP responder URL and no tls.ocsp_responder_url configured")
                _ ->
                  case buildOcspRequestDer leafSigned issuerSigned of
                    Left err -> pure (applyFailMode failMode err)
                    Right reqDer -> queryUrls now cacheKey issuerSigned reqDer urls
  where
    failMode = tlsOcspFailMode cfg
    timeoutMicros = max 100 (tlsOcspTimeoutMs cfg) * 1000

    cachePut now cacheKey status mNextUpd = do
      let defaultExp = timeAdd now (Seconds 300)
          maxExp = timeAdd now (Seconds 3600)
          expiry = maybe defaultExp (\nu -> min maxExp nu) mNextUpd
      atomically $ do
        m <- readTVar cacheVar
        let cleaned =
              if Map.size m >= maxOcspCacheEntries
                then Map.filter (\(_, e) -> now < e) m
                else m
            bounded =
              if Map.size cleaned >= maxOcspCacheEntries
                then Map.empty
                else cleaned
        writeTVar cacheVar (Map.insert cacheKey (status, expiry) bounded)

    queryUrls _ _ _ _ [] =
      pure (applyFailMode failMode "All OCSP responder URLs failed")
    queryUrls now cacheKey issuerSigned reqDer (url : moreUrls) = do
      eResp <- fetchOcspHttp mgr timeoutMicros url reqDer
      case eResp of
        Left err ->
          if null moreUrls
            then pure (applyFailMode failMode err)
            else queryUrls now cacheKey issuerSigned reqDer moreUrls
        Right respDer ->
          case parseAndVerifyOcspResponse now caStore leafSigned issuerSigned respDer of
            Left err ->
              if null moreUrls
                then pure (applyFailMode failMode err)
                else queryUrls now cacheKey issuerSigned reqDer moreUrls
            Right (OcspGood mNextUpd) -> do
              cachePut now cacheKey (OcspGood mNextUpd) mNextUpd
              pure (Right ())
            Right OcspRevoked -> do
              cachePut now cacheKey OcspRevoked Nothing
              pure (Left "Certificate revoked by OCSP responder")
            Right OcspUnknown ->
              pure (applyFailMode failMode "OCSP responder returned status 'unknown'")

applyFailMode :: OcspFailMode -> Text -> Either Text ()
applyFailMode OcspSoftFail _ = Right ()
applyFailMode OcspHardFail msg = Left msg

findIssuerCert ::
  X509.SignedCertificate ->
  [X509.SignedCertificate] ->
  CertificateStore ->
  Maybe X509.SignedCertificate
findIssuerCert leafSigned restChain caStore =
  let leafCert = X509.getCertificate leafSigned
      issuerDn = X509.certIssuerDN leafCert
      chainCandidates = filter (\sc -> X509.certSubjectDN (X509.getCertificate sc) == issuerDn) restChain
      storeCandidates = findCertificates issuerDn caStore
      candidates = chainCandidates <> storeCandidates
      verifies ca =
        X509V.verifySignedSignature leafSigned (X509.certPubKey (X509.getCertificate ca)) == X509V.SignaturePass
   in find verifies candidates

fetchOcspHttp :: Manager -> Int -> Text -> ByteString -> IO (Either Text ByteString)
fetchOcspHttp mgr timeoutMicros url reqDer = do
  eReq <- trySync (parseRequest (T.unpack url))
  case eReq of
    Left ex -> pure (Left ("Invalid OCSP URL " <> url <> ": " <> T.pack (show ex)))
    Right initReq -> do
      let req =
            initReq
              { method = "POST"
              , requestBody = RequestBodyBS reqDer
              , requestHeaders =
                  [ ("Content-Type", "application/ocsp-request")
                  , ("Accept", "application/ocsp-response")
                  ]
              , redirectCount = 0
              , responseTimeout = responseTimeoutMicro timeoutMicros
              }
      eRes <- trySync $
        withResponse req mgr $ \resp -> do
          let code = statusCode (responseStatus resp)
          if code /= 200
            then pure (Left ("OCSP HTTP responder returned status " <> T.pack (show code)))
            else do
              -- Cap OCSP DER response size to 64 KiB to prevent memory exhaustion
              bodyLbs <- brReadSome (responseBody resp) 65536
              let bodyBs = BL.toStrict bodyLbs
              if BS.length bodyBs >= 65536
                then pure (Left "OCSP HTTP response exceeded 64 KiB safety limit")
                else pure (Right bodyBs)
      case eRes of
        Left ex -> pure (Left ("OCSP HTTP request failed: " <> T.pack (show ex)))
        Right r -> pure r

-- ---------------------------------------------------------------------------
-- Minimal DER TLV & ASN.1 stream helpers
-- ---------------------------------------------------------------------------

-- | Parse one DER TLV element from @bs@, returning @(fullTlvBytes, valueBytes, remainderBytes)@.
parseDerTlv :: ByteString -> Either Text (ByteString, ByteString, ByteString)
parseDerTlv bs
  | BS.length bs < 2 = Left "Truncated DER TLV header"
  | otherwise = do
      let b0 = BS.index bs 0
      -- Skip multi-byte tag if low 5 bits are all 1s
      tagLen <-
        if (b0 .&. 0x1F) == 0x1F
          then findHighTagEnd 1
          else Right 1
      if BS.length bs <= tagLen
        then Left "Truncated DER length octet"
        else do
          let lenByte = BS.index bs tagLen
          (valLen, lenFieldBytes) <-
            if lenByte < 0x80
              then Right (fromIntegral lenByte, 1)
              else
                if lenByte == 0x80
                  then Left "Indefinite-length BER encoding is not allowed in DER"
                  else do
                    let nBytes = fromIntegral (lenByte .&. 0x7F)
                    if nBytes > 4 || BS.length bs < tagLen + 1 + nBytes
                      then Left "Invalid or truncated DER multi-byte length"
                      else Right (readBigEndian (BS.take nBytes (BS.drop (tagLen + 1) bs)), 1 + nBytes)
          let hdrLen = tagLen + lenFieldBytes
              totalLen = hdrLen + valLen
          if BS.length bs < totalLen
            then Left "Truncated DER TLV value"
            else
              Right
                ( BS.take totalLen bs
                , BS.take valLen (BS.drop hdrLen bs)
                , BS.drop totalLen bs
                )
  where
    findHighTagEnd idx
      | idx >= BS.length bs = Left "Truncated DER high-tag-number"
      | (BS.index bs idx .&. 0x80) == 0 = Right (idx + 1)
      | otherwise = findHighTagEnd (idx + 1)

    readBigEndian :: ByteString -> Int
    readBigEndian = BS.foldl' (\acc (w :: Word8) -> shiftL acc 8 + fromIntegral w) 0

skipConstructed :: Int -> [ASN1] -> Either Text [ASN1]
skipConstructed 0 xs = Right xs
skipConstructed _ [] = Left "Unexpected end of ASN.1 constructed element"
skipConstructed depth (Start _ : xs) = skipConstructed (depth + 1) xs
skipConstructed depth (End _ : xs) = skipConstructed (depth - 1) xs
skipConstructed depth (_ : xs) = skipConstructed depth xs

skipToEndSequence :: [ASN1] -> Either Text [ASN1]
skipToEndSequence = skipConstructed 1

skipOneElement :: [ASN1] -> Either Text [ASN1]
skipOneElement [] = Left "Unexpected end of ASN.1 stream"
skipOneElement (Start _ : xs) = skipConstructed 1 xs
skipOneElement (_ : xs) = Right xs
