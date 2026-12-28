{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.EAP.Types
-- Description : Pure RFC 3748 EAP wire codecs, TLS-EAP framing, and RFC 5216/9190 MSK key derivation
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure Haskell codecs for RFC 3748 EAP packets, RFC 3579 @EAP-Message@ (Attr 79)
-- chunking and reassembly, RFC 5216 \/ RFC 5281 \/ PEAP TLS-EAP flag framing,
-- and RFC 5216 (TLS 1.2 PRF) \/ RFC 9190 (TLS 1.3 HKDF-Expand-Label) MSK key
-- derivation for 802.1X @MS-MPPE-Send-Key@ \/ @MS-MPPE-Recv-Key@ delivery.
module Airdash.EAP.Types
  ( -- * RFC 3748 EAP Wire Codec
    EapCode (..)
  , EapType (..)
  , EapPacket (..)
  , eapCodeToWord8
  , word8ToEapCode
  , eapTypeToWord8
  , word8ToEapType
  , decodeEapPacket
  , encodeEapPacket

    -- * RFC 3579 EAP-Message (Attr 79) Chunking & Reassembly
  , extractEapMessage
  , chunkEapMessage

    -- * EAP Method & Server Configuration
  , EapMethod (..)
  , eapMethodToType
  , eapTypeToMethod
  , EapConfig (..)
  , defaultEapConfig

    -- * TLS-EAP Framing (RFC 5216 \/ RFC 5281 \/ PEAP)
  , EapTlsFlags (..)
  , encodeEapTlsFlags
  , decodeEapTlsFlags
  , decodeEapTlsPayload
  , encodeEapTlsPayload

    -- * RFC 5216 (TLS 1.2) & RFC 9190 (TLS 1.3) MSK Key Derivation
  , tls12PrfSha256
  , deriveEapTls12Msk
  , hkdfExpandLabelSha256
  , deriveEapTls13Msk
  , splitMskToMppeKeys
  ) where

import Crypto.Hash (Digest, SHA256 (..), hashWith)
import Crypto.KDF.HKDF qualified as HKDF
import Crypto.MAC.HMAC (HMAC (..), hmac)
import Data.Aeson (FromJSON (..), withObject, withText, (.!=), (.:?))
import Data.Bits (shiftR, testBit, (.&.), (.|.))
import Data.ByteArray (convert)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word8)
import Network.Radius'.Types (Packet (..), RawAvp (..))
import Network.Radius'.Wire (getWord16BE, getWord32BE, putWord16BE, putWord32BE)
import Airdash.Types (BackendId, CertMatchConfig, TlsConfig)

-- | RFC 3748 §4 EAP packet code.
data EapCode
  = EapRequest
  | EapResponse
  | EapSuccess
  | EapFailure
  deriving stock (Eq, Ord, Show)

-- | Encode an 'EapCode' to its RFC 3748 wire byte (@1..4@).
eapCodeToWord8 :: EapCode -> Word8
eapCodeToWord8 EapRequest = 1
eapCodeToWord8 EapResponse = 2
eapCodeToWord8 EapSuccess = 3
eapCodeToWord8 EapFailure = 4

-- | Decode an RFC 3748 wire byte into an 'EapCode'.
word8ToEapCode :: Word8 -> Maybe EapCode
word8ToEapCode 1 = Just EapRequest
word8ToEapCode 2 = Just EapResponse
word8ToEapCode 3 = Just EapSuccess
word8ToEapCode 4 = Just EapFailure
word8ToEapCode _ = Nothing

-- | RFC 3748 §5 EAP Type identifiers supported by Airdash.
data EapType
  = EapIdentity
  -- ^ Type @1@ (RFC 3748 §5.1).
  | EapNotification
  -- ^ Type @2@ (RFC 3748 §5.2).
  | EapNak
  -- ^ Type @3@ (RFC 3748 §5.3).
  | EapTls
  -- ^ Type @13@ (RFC 5216 \/ RFC 9190).
  | EapTtls
  -- ^ Type @21@ (RFC 5281).
  | EapPeap
  -- ^ Type @25@ (PEAPv0).
  | EapMsChapV2
  -- ^ Type @26@ (EAP-MSCHAPv2).
  | EapPwd
  -- ^ Type @52@ (RFC 5931).
  | EapUnknown !Word8
  -- ^ Any other IANA EAP Type code.
  deriving stock (Eq, Ord, Show)

-- | Encode an 'EapType' to its wire byte.
eapTypeToWord8 :: EapType -> Word8
eapTypeToWord8 EapIdentity = 1
eapTypeToWord8 EapNotification = 2
eapTypeToWord8 EapNak = 3
eapTypeToWord8 EapTls = 13
eapTypeToWord8 EapTtls = 21
eapTypeToWord8 EapPeap = 25
eapTypeToWord8 EapMsChapV2 = 26
eapTypeToWord8 EapPwd = 52
eapTypeToWord8 (EapUnknown w) = w

-- | Decode a wire byte into an 'EapType'.
word8ToEapType :: Word8 -> EapType
word8ToEapType 1 = EapIdentity
word8ToEapType 2 = EapNotification
word8ToEapType 3 = EapNak
word8ToEapType 13 = EapTls
word8ToEapType 21 = EapTtls
word8ToEapType 25 = EapPeap
word8ToEapType 26 = EapMsChapV2
word8ToEapType 52 = EapPwd
word8ToEapType w = EapUnknown w

-- | Decoded RFC 3748 EAP packet.
data EapPacket = EapPacket
  { eapCode :: !EapCode
  -- ^ EAP packet code ('EapRequest', 'EapResponse', 'EapSuccess', or 'EapFailure').
  , eapId :: !Word8
  -- ^ EAP identifier matching requests to responses.
  , eapType :: !(Maybe EapType)
  -- ^ Method type (present for 'EapRequest' and 'EapResponse'; @Nothing@ for Success\/Failure).
  , eapData :: !ByteString
  -- ^ Method-specific payload bytes following the Type octet.
  }
  deriving stock (Eq, Show)

-- | Decode an RFC 3748 EAP packet from raw bytes.
decodeEapPacket :: ByteString -> Either Text EapPacket
decodeEapPacket bs
  | BS.length bs < 4 = Left "EAP packet shorter than 4-byte header"
  | otherwise =
      let codeByte = BS.index bs 0
          eid = BS.index bs 1
          declLen = fromIntegral (getWord16BE bs 2) :: Int
       in if declLen < 4 || declLen > BS.length bs
            then Left ("Invalid EAP declared length: " <> T.pack (show declLen))
            else case word8ToEapCode codeByte of
              Nothing -> Left ("Unsupported EAP code: " <> T.pack (show codeByte))
              Just code ->
                case code of
                  EapSuccess -> Right (EapPacket EapSuccess eid Nothing BS.empty)
                  EapFailure -> Right (EapPacket EapFailure eid Nothing BS.empty)
                  _
                    | declLen < 5 -> Left "EAP Request/Response missing Type octet"
                    | otherwise ->
                        let ty = word8ToEapType (BS.index bs 4)
                            payload = BS.take (declLen - 5) (BS.drop 5 bs)
                         in Right (EapPacket code eid (Just ty) payload)

-- | Encode an 't:EapPacket' to its RFC 3748 wire representation.
encodeEapPacket :: EapPacket -> ByteString
encodeEapPacket pkt =
  case (eapCode pkt, eapType pkt) of
    (EapSuccess, _) ->
      BS.pack [eapCodeToWord8 EapSuccess, eapId pkt, 0, 4]
    (EapFailure, _) ->
      BS.pack [eapCodeToWord8 EapFailure, eapId pkt, 0, 4]
    (code, mTy) ->
      let tyByte = maybe 1 eapTypeToWord8 mTy
          totalLen = 5 + BS.length (eapData pkt)
       in BS.pack [eapCodeToWord8 code, eapId pkt]
            <> putWord16BE (fromIntegral totalLen)
            <> BS.cons tyByte (eapData pkt)

-- | Extract and concatenate all @EAP-Message@ (Attr 79) AVPs from a RADIUS
-- packet per RFC 3579 §3.1. Returns @Nothing@ if no @EAP-Message@ is present.
extractEapMessage :: Packet -> Maybe ByteString
extractEapMessage pkt =
  let chunks = [avpValue a | a <- pktAvps pkt, avpType a == 79]
   in if null chunks then Nothing else Just (BS.concat chunks)

-- | Split an encoded EAP message into RFC 3579 §3.1 @EAP-Message@ (Attr 79)
-- AVPs of at most 253 octets each.
chunkEapMessage :: ByteString -> [RawAvp]
chunkEapMessage bs
  | BS.null bs = []
  | otherwise = go bs
  where
    go remBs
      | BS.null remBs = []
      | otherwise =
          let (hd, tl) = BS.splitAt 253 remBs
           in RawAvp 79 hd : go tl

-- | Supported local EAP authentication methods.
data EapMethod
  = EapMethodTls
  -- ^ EAP-TLS (RFC 5216 TLS 1.2 & RFC 9190 TLS 1.3).
  | EapMethodTtls
  -- ^ EAP-TTLSv0 (RFC 5281) with inner PAP\/CHAP\/MS-CHAPv2.
  | EapMethodPeap
  -- ^ PEAPv0 with inner EAP-MSCHAPv2.
  | EapMethodPwd
  -- ^ EAP-PWD (RFC 5931, Group 19 NIST P-256).
  deriving stock (Eq, Ord, Show)

instance FromJSON EapMethod where
  parseJSON = withText "EapMethod" $ \t ->
    case T.toLower (T.strip t) of
      "tls" -> pure EapMethodTls
      "eap-tls" -> pure EapMethodTls
      "ttls" -> pure EapMethodTtls
      "eap-ttls" -> pure EapMethodTtls
      "peap" -> pure EapMethodPeap
      "peapv0" -> pure EapMethodPeap
      "pwd" -> pure EapMethodPwd
      "eap-pwd" -> pure EapMethodPwd
      other -> fail ("Unsupported EAP method: " <> T.unpack other)

-- | Convert an 'EapMethod' to its RFC 3748 'EapType'.
eapMethodToType :: EapMethod -> EapType
eapMethodToType EapMethodTls = EapTls
eapMethodToType EapMethodTtls = EapTtls
eapMethodToType EapMethodPeap = EapPeap
eapMethodToType EapMethodPwd = EapPwd

-- | Convert an 'EapType' to an 'EapMethod' if supported locally.
eapTypeToMethod :: EapType -> Maybe EapMethod
eapTypeToMethod EapTls = Just EapMethodTls
eapTypeToMethod EapTtls = Just EapMethodTtls
eapTypeToMethod EapPeap = Just EapMethodPeap
eapTypeToMethod EapPwd = Just EapMethodPwd
eapTypeToMethod _ = Nothing

-- | Configuration for local EAP termination (@type: eap@ route action).
data EapConfig = EapConfig
  { ecDefaultMethod :: !EapMethod
  -- ^ Default EAP method offered after @EAP-Response/Identity@ (default: 'EapMethodTls').
  , ecAllowedMethods :: ![EapMethod]
  -- ^ Permitted EAP methods when negotiating via @EAP-NAK@ (default: all four).
  , ecTls :: !(Maybe TlsConfig)
  -- ^ Server TLS certificate, private key, and optional client CA bundle for EAP-TLS\/TTLS\/PEAP.
  , ecBackend :: !(Maybe BackendId)
  -- ^ Optional 't:BackendId' for inner TTLS\/PEAP\/PWD credential verification and reply attributes.
  , ecMaxFragmentSize :: !Int
  -- ^ Maximum EAP-TLS\/TTLS\/PEAP fragment payload size in bytes (default: @1024@).
  , ecSessionTtlSec :: !Int
  -- ^ Maximum idle TTL for in-progress EAP sessions in seconds (default: @60@).
  , ecMaxSessions :: !Int
  -- ^ Maximum concurrent in-progress EAP sessions (default: @8192@).
  , ecRequireClientCert :: !Bool
  -- ^ Require client X.509 certificate for EAP-TLS (default: @True@).
  , ecCertMatch :: !(Maybe CertMatchConfig)
  -- ^ Optional X.509 certificate subject\/SAN\/fingerprint matcher for EAP-TLS.
  }
  deriving stock (Eq, Show)

-- | Default 't:EapConfig' offering EAP-TLS with all four methods allowed.
defaultEapConfig :: EapConfig
defaultEapConfig =
  EapConfig
    { ecDefaultMethod = EapMethodTls
    , ecAllowedMethods = [EapMethodTls, EapMethodTtls, EapMethodPeap, EapMethodPwd]
    , ecTls = Nothing
    , ecBackend = Nothing
    , ecMaxFragmentSize = 1024
    , ecSessionTtlSec = 60
    , ecMaxSessions = 8192
    , ecRequireClientCert = True
    , ecCertMatch = Nothing
    }

instance FromJSON EapConfig where
  parseJSON = withObject "EapConfig" $ \o ->
    EapConfig
      <$> o .:? "default_method" .!= ecDefaultMethod defaultEapConfig
      <*> o .:? "allowed_methods" .!= ecAllowedMethods defaultEapConfig
      <*> o .:? "tls"
      <*> o .:? "backend"
      <*> o .:? "max_fragment_size" .!= ecMaxFragmentSize defaultEapConfig
      <*> o .:? "session_ttl_seconds" .!= ecSessionTtlSec defaultEapConfig
      <*> o .:? "max_sessions" .!= ecMaxSessions defaultEapConfig
      <*> o .:? "require_client_cert" .!= ecRequireClientCert defaultEapConfig
      <*> o .:? "cert_match"

-- | RFC 5216 §3.1 \/ RFC 5281 \/ PEAP TLS-EAP flags octet.
data EapTlsFlags = EapTlsFlags
  { etfLengthIncluded :: !Bool
  -- ^ @L@ bit (@0x80@): 4-byte total TLS message length follows flags.
  , etfMoreFragments :: !Bool
  -- ^ @M@ bit (@0x40@): more fragments follow.
  , etfStart :: !Bool
  -- ^ @S@ bit (@0x20@): EAP-TLS\/TTLS\/PEAP Start message.
  , etfVersion :: !Word8
  -- ^ Lower 3 version bits (@0@ for EAP-TLS\/TTLSv0\/PEAPv0).
  }
  deriving stock (Eq, Show)

-- | Encode 't:EapTlsFlags' into its single wire byte.
encodeEapTlsFlags :: EapTlsFlags -> Word8
encodeEapTlsFlags f =
  (if etfLengthIncluded f then 0x80 else 0)
    .|. (if etfMoreFragments f then 0x40 else 0)
    .|. (if etfStart f then 0x20 else 0)
    .|. (etfVersion f .&. 0x07)

-- | Decode a TLS-EAP flags byte into 't:EapTlsFlags'.
decodeEapTlsFlags :: Word8 -> EapTlsFlags
decodeEapTlsFlags b =
  EapTlsFlags
    { etfLengthIncluded = testBit b 7
    , etfMoreFragments = testBit b 6
    , etfStart = testBit b 5
    , etfVersion = b .&. 0x07
    }

-- | Decode a TLS-EAP method payload into @(flags, maybeTotalLength, fragmentBytes)@.
decodeEapTlsPayload :: ByteString -> Either Text (EapTlsFlags, Maybe Word32, ByteString)
decodeEapTlsPayload bs
  | BS.null bs = Left "Empty EAP-TLS payload (missing flags byte)"
  | otherwise =
      let flags = decodeEapTlsFlags (BS.index bs 0)
          rest = BS.drop 1 bs
       in if etfLengthIncluded flags
            then
              if BS.length rest < 4
                then Left "EAP-TLS L-bit set but fewer than 4 length bytes follow"
                else Right (flags, Just (getWord32BE rest 0), BS.drop 4 rest)
            else Right (flags, Nothing, rest)

-- | Encode a TLS-EAP method payload from flags, optional total length, and fragment bytes.
encodeEapTlsPayload :: EapTlsFlags -> Maybe Word32 -> ByteString -> ByteString
encodeEapTlsPayload flags mTotalLen frag =
  let hasLen = maybe False (const True) mTotalLen
      effFlags = flags {etfLengthIncluded = hasLen}
   in BS.cons (encodeEapTlsFlags effFlags) $
        case mTotalLen of
          Just tot -> putWord32BE tot <> frag
          Nothing -> frag

-- | TLS 1.2 P_SHA256 Pseudo-Random Function (RFC 5246 §5).
tls12PrfSha256 ::
  -- | Master secret.
  ByteString ->
  -- | ASCII label (e.g. @\"client EAP encryption\"@ or @\"ttls keying material\"@).
  ByteString ->
  -- | Seed (typically @clientRandom || serverRandom@).
  ByteString ->
  -- | Desired output length in bytes.
  Int ->
  ByteString
tls12PrfSha256 secret label seed outLen =
  let labelSeed = label <> seed
      hmacSha256 k d = convert (hmacGetDigest (hmac k d :: HMAC SHA256)) :: ByteString
      go a acc
        | BS.length acc >= outLen = BS.take outLen acc
        | otherwise =
            let chunk = hmacSha256 secret (a <> labelSeed)
                aNext = hmacSha256 secret a
             in go aNext (acc <> chunk)
      a1 = hmacSha256 secret labelSeed
   in go a1 BS.empty

-- | Derive 64-byte MSK for TLS 1.2 EAP-TLS (RFC 5216 §2.3), EAP-TTLS (RFC 5281 §8),
-- or PEAP using 'tls12PrfSha256'.
deriveEapTls12Msk ::
  -- | Label (@\"client EAP encryption\"@ for EAP-TLS\/PEAP, @\"ttls keying material\"@ for TTLS).
  ByteString ->
  -- | TLS 1.2 master secret.
  ByteString ->
  -- | 32-byte client random.
  ByteString ->
  -- | 32-byte server random.
  ByteString ->
  ByteString
deriveEapTls12Msk label masterSecret clientRand serverRand =
  tls12PrfSha256 masterSecret label (clientRand <> serverRand) 64

-- | TLS 1.3 @HKDF-Expand-Label@ using SHA-256 per RFC 8446 §7.1.
hkdfExpandLabelSha256 ::
  -- | Secret (PRK).
  ByteString ->
  -- | Label (without the @\"tls13 \"@ prefix, which is prepended automatically).
  ByteString ->
  -- | Context bytes (e.g. @SHA256(context)@ or empty).
  ByteString ->
  -- | Output length in bytes.
  Int ->
  ByteString
hkdfExpandLabelSha256 secret label context outLen =
  let fullLabel = "tls13 " <> label
      hkdfLabel =
        BS.pack [fromIntegral (outLen `shiftR` 8), fromIntegral (outLen .&. 0xFF)]
          <> BS.cons (fromIntegral (BS.length fullLabel)) fullLabel
          <> BS.cons (fromIntegral (BS.length context)) context
      prk :: HKDF.PRK SHA256
      prk = HKDF.extractSkip secret
   in HKDF.expand prk hkdfLabel outLen

-- | Derive 64-byte MSK for TLS 1.3 EAP-TLS\/TTLS\/PEAP per RFC 9190 §2.3
-- using the TLS 1.3 @exporter_master_secret@ from @Network.TLS.getTLSExporter@.
deriveEapTls13Msk ::
  -- | EAP type code octet (e.g. @0x0D@ for EAP-TLS, @0x15@ for TTLS, @0x19@ for PEAP).
  Word8 ->
  -- | TLS 1.3 @exporter_master_secret@.
  ByteString ->
  ByteString
deriveEapTls13Msk eapTypeByte exporterSecret =
  let emptyHash :: ByteString
      emptyHash = convert (hashWith SHA256 BS.empty :: Digest SHA256)
      derivedSecret = hkdfExpandLabelSha256 exporterSecret "EXPORTER_EAP_TLS_Key_Material" emptyHash 32
      ctxHash :: ByteString
      ctxHash = convert (hashWith SHA256 (BS.singleton eapTypeByte) :: Digest SHA256)
   in hkdfExpandLabelSha256 derivedSecret "exporter" ctxHash 64

-- | Split a 64-byte EAP MSK into @(msMppeSendKey32, msMppeRecvKey32)@ per
-- RFC 5216 §2.3 and RFC 2548:
--
-- * @MS-MPPE-Recv-Key@ = @MSK[0..31]@ (first 32 octets)
-- * @MS-MPPE-Send-Key@ = @MSK[32..63]@ (second 32 octets)
splitMskToMppeKeys :: ByteString -> (ByteString, ByteString)
splitMskToMppeKeys msk =
  let recvKey = BS.take 32 msk
      sendKey = BS.take 32 (BS.drop 32 msk)
   in (sendKey, recvKey)
