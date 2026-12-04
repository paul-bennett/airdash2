{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.Types
-- Description : Core RADIUS packet, RFC 8044 value, and error types
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Core lossless RADIUS wire packet representation, packet code classification
-- helpers (RFC 2865, 2866, 5176, 5997), RFC 8044 typed attribute values and
-- IP/MAC primitives, and codec/cryptography error types.
module Network.Radius'.Types
  ( -- * Packet Codes (RFC 2865, 2866, 5176, 5997)
    PacketCode (..)
  , codeToWord8
  , word8ToCode
  , isRequestCode
  , isResponseCode
  , usesZeroAuthRequestHash
  , expectedResponseCodes

    -- * Core Wire Types
  , RadiusProtocolVersion (..)
  , PacketId
  , Authenticator (..)
  , RadiusToken
  , zeroAuthenticator
  , mkAuthenticator
  , SharedSecret (..)
  , RawAvp (..)
  , Packet (..)

    -- * RFC 8044 Network & Typed Value Types
  , IPv4 (..)
  , IPv6 (..)
  , IPv4Prefix (..)
  , IPv6Prefix (..)
  , MacAddr (..)
  , TlvEntry (..)
  , AttrValue (..)
  , DecodedAvp (..)
  , ipv4FromOctets
  , ipv4ToOctets
  , formatIPv4
  , parseIPv4
  , parseIPv6
  , ipv6ToWord64Pair

    -- * Errors
  , CodecError (..)
  , CryptoError (..)
  ) where

import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Int (Int32)
import Data.String (IsString (..))
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word16, Word32, Word64, Word8)
import GHC.Generics (Generic)
import Network.ProtoDict.Types (AttrDef, AttrOid, EncryptMethod)
import Numeric (readHex)

-- | RADIUS packet type code (RFC 2865, RFC 2866, RFC 5176, RFC 5997, RFC 7930).
data PacketCode
  = AccessRequest -- ^ 1
  | AccessAccept -- ^ 2
  | AccessReject -- ^ 3
  | AccountingRequest -- ^ 4
  | AccountingResponse -- ^ 5
  | AccessChallenge -- ^ 11
  | StatusServer -- ^ 12
  | StatusClient -- ^ 13
  | DisconnectRequest -- ^ 40 (RFC 5176)
  | DisconnectAck -- ^ 41 (RFC 5176)
  | DisconnectNak -- ^ 42 (RFC 5176)
  | CoARequest -- ^ 43 (RFC 5176)
  | CoAAck -- ^ 44 (RFC 5176)
  | CoANak -- ^ 45 (RFC 5176)
  | ProtocolError -- ^ 52 (RFC 7930)
  | UnknownCode !Word8 -- ^ Unrecognized or experimental wire code
  deriving stock (Eq, Ord, Show, Generic)

-- | Convert a 'PacketCode' to its 1-octet wire value.
codeToWord8 :: PacketCode -> Word8
codeToWord8 AccessRequest = 1
codeToWord8 AccessAccept = 2
codeToWord8 AccessReject = 3
codeToWord8 AccountingRequest = 4
codeToWord8 AccountingResponse = 5
codeToWord8 AccessChallenge = 11
codeToWord8 StatusServer = 12
codeToWord8 StatusClient = 13
codeToWord8 DisconnectRequest = 40
codeToWord8 DisconnectAck = 41
codeToWord8 DisconnectNak = 42
codeToWord8 CoARequest = 43
codeToWord8 CoAAck = 44
codeToWord8 CoANak = 45
codeToWord8 ProtocolError = 52
codeToWord8 (UnknownCode c) = c

-- | Decode a 1-octet wire packet code into a 'PacketCode'.
word8ToCode :: Word8 -> PacketCode
word8ToCode 1 = AccessRequest
word8ToCode 2 = AccessAccept
word8ToCode 3 = AccessReject
word8ToCode 4 = AccountingRequest
word8ToCode 5 = AccountingResponse
word8ToCode 11 = AccessChallenge
word8ToCode 12 = StatusServer
word8ToCode 13 = StatusClient
word8ToCode 40 = DisconnectRequest
word8ToCode 41 = DisconnectAck
word8ToCode 42 = DisconnectNak
word8ToCode 43 = CoARequest
word8ToCode 44 = CoAAck
word8ToCode 45 = CoANak
word8ToCode 52 = ProtocolError
word8ToCode c = UnknownCode c

-- | Return 'True' if the 'PacketCode' represents a client-originated request.
isRequestCode :: PacketCode -> Bool
isRequestCode AccessRequest = True
isRequestCode AccountingRequest = True
isRequestCode StatusServer = True
isRequestCode DisconnectRequest = True
isRequestCode CoARequest = True
isRequestCode _ = False

-- | Return 'True' if the 'PacketCode' represents a server-originated response.
isResponseCode :: PacketCode -> Bool
isResponseCode AccessAccept = True
isResponseCode AccessReject = True
isResponseCode AccountingResponse = True
isResponseCode AccessChallenge = True
isResponseCode DisconnectAck = True
isResponseCode DisconnectNak = True
isResponseCode CoAAck = True
isResponseCode CoANak = True
isResponseCode ProtocolError = True
isResponseCode _ = False

-- | Return 'True' for request codes whose Request Authenticator is computed as
-- @MD5(Code + ID + Len + 16*0x00 + Attrs + Secret)@ (RFC 2866 / RFC 5176).
usesZeroAuthRequestHash :: PacketCode -> Bool
usesZeroAuthRequestHash AccountingRequest = True
usesZeroAuthRequestHash DisconnectRequest = True
usesZeroAuthRequestHash CoARequest = True
usesZeroAuthRequestHash _ = False

-- | Valid response 'PacketCode's permitted for a given request code.
expectedResponseCodes :: PacketCode -> [PacketCode]
expectedResponseCodes AccessRequest = [AccessAccept, AccessReject, AccessChallenge, ProtocolError]
expectedResponseCodes AccountingRequest = [AccountingResponse, ProtocolError]
expectedResponseCodes StatusServer = [AccessAccept, AccountingResponse, ProtocolError]
expectedResponseCodes DisconnectRequest = [DisconnectAck, DisconnectNak, ProtocolError]
expectedResponseCodes CoARequest = [CoAAck, CoANak, ProtocolError]
expectedResponseCodes _ = []

-- | Negotiated RADIUS wire protocol version.
data RadiusProtocolVersion
  = Radius10
  -- ^ Classic RADIUS/1.0 (RFC 2865 / RFC 6613 / RFC 6614; 8-bit ID, MD5 authenticators, @radius/1.0@ ALPN).
  | Radius11
  -- ^ Modern RADIUS/1.1 over TLS 1.3 (RFC 9765; 16-byte opaque Token, zero MD5, @radius/1.1@ ALPN).
  deriving stock (Eq, Ord, Show, Generic)

-- | 1-octet RADIUS packet identifier (@0..255@) used to correlate requests and responses.
type PacketId = Word8

-- | 16-octet RADIUS Request or Response Authenticator (or RFC 9765 16-byte Token).
newtype Authenticator = Authenticator {unAuthenticator :: ByteString}
  deriving stock (Eq, Ord, Show, Generic)

-- | RFC 9765 §4.1 16-octet opaque packet correlation Token (occupies the 16-byte
-- header slot previously used by the RADIUS/1.0 Authenticator).
type RadiusToken = Authenticator

-- | All-zero 16-octet 't:Authenticator' used during RFC 2866 / RFC 5176 request hashing.
zeroAuthenticator :: Authenticator
zeroAuthenticator = Authenticator (BS.replicate 16 0)

-- | Smart constructor validating that an 't:Authenticator' is exactly 16 octets long.
mkAuthenticator :: ByteString -> Either CodecError Authenticator
mkAuthenticator bs
  | BS.length bs == 16 = Right (Authenticator bs)
  | otherwise = Left (CodecInvalidAuthenticatorLength (BS.length bs))

-- | RADIUS shared secret with redacted 'Show' instance to prevent accidental log leaks.
newtype SharedSecret = SharedSecret {unSharedSecret :: ByteString}
  deriving stock (Eq, Ord, Generic)

instance Show SharedSecret where
  show _ = "SharedSecret <redacted>"

instance IsString SharedSecret where
  fromString = SharedSecret . TE.encodeUtf8 . T.pack

-- | Lossless raw Attribute-Value Pair on the wire.
data RawAvp = RawAvp
  { avpType :: !Word8
  , avpValue :: !ByteString
  }
  deriving stock (Eq, Ord, Show, Generic)

-- | Lossless RADIUS packet preserving raw AVP ordering and unknown attributes.
data Packet = Packet
  { pktCode :: !PacketCode
  , pktId :: !PacketId
  , pktAuthenticator :: !Authenticator
  , pktAvps :: ![RawAvp]
  }
  deriving stock (Eq, Show, Generic)

-- RFC 8044 typed network & structured values

-- | IPv4 address stored as a host-order 'Word32' (RFC 8044 §3.8).
newtype IPv4 = IPv4 {unIPv4 :: Word32}
  deriving stock (Eq, Ord, Generic)

instance Show IPv4 where
  show (IPv4 w) = T.unpack (formatIPv4 w)

-- | IPv6 address stored as a 16-octet big-endian 'ByteString' (RFC 8044 §3.9).
newtype IPv6 = IPv6 {unIPv6 :: ByteString}
  deriving stock (Eq, Ord, Show, Generic)

-- | IPv4 CIDR prefix pairing a prefix bit length with an 't:IPv4' address (RFC 8044 §3.11).
data IPv4Prefix = IPv4Prefix
  { ip4PrefixLen :: !Word8
  , ip4PrefixAddr :: !IPv4
  }
  deriving stock (Eq, Ord, Show, Generic)

-- | IPv6 CIDR prefix pairing a prefix bit length with up to 16 prefix octets (RFC 8044 §3.12).
data IPv6Prefix = IPv6Prefix
  { ip6PrefixLen :: !Word8
  , ip6PrefixBytes :: !ByteString
  }
  deriving stock (Eq, Ord, Show, Generic)

-- | 6-octet IEEE 802 MAC address (RFC 8044 @ether@).
newtype MacAddr = MacAddr {unMacAddr :: ByteString}
  deriving stock (Eq, Ord, Show, Generic)

-- | RFC 6929 TLV child entry (supports recursive nesting).
data TlvEntry = TlvEntry
  { tlvType :: !Word8
  , tlvValue :: !ByteString
  }
  deriving stock (Eq, Ord, Show, Generic)

-- | Typed RADIUS attribute value aligned with RFC 8044 & RFC 2868 tags.
data AttrValue
  = ValText !Text
  | ValOctets !ByteString
  | ValWord32 !Word32
  | ValWord64 !Word64
  | ValInt32 !Int32
  | ValWord16 !Word16
  | ValWord8 !Word8
  | ValIPv4 !IPv4
  | ValIPv4Prefix !IPv4Prefix
  | ValIPv6 !IPv6
  | ValIPv6Prefix !IPv6Prefix
  | ValIFID !Word64
  | ValEther !MacAddr
  | ValTime !Word32
  | ValTlv ![TlvEntry]
  | ValTagged !Word8 !AttrValue
  deriving stock (Eq, Ord, Show, Generic)

-- | A decoded attribute paired with its dictionary definition (or preserved raw).
data DecodedAvp
  = DecodedKnown !AttrDef !AttrValue
  | DecodedUnknown !RawAvp
  deriving stock (Eq, Show, Generic)

-- | Construct an 't:IPv4' address from four dotted-quad octets @(a, b, c, d)@.
ipv4FromOctets :: Word8 -> Word8 -> Word8 -> Word8 -> IPv4
ipv4FromOctets a b c d =
  IPv4 $
    (fromIntegral a `shiftL` 24)
      .|. (fromIntegral b `shiftL` 16)
      .|. (fromIntegral c `shiftL` 8)
      .|. fromIntegral d

-- | Decompose a big-endian 'Word32' IPv4 value into its four octets.
ipv4ToOctets :: Word32 -> (Word8, Word8, Word8, Word8)
ipv4ToOctets w =
  ( fromIntegral (w `shiftR` 24 .&. 0xff)
  , fromIntegral (w `shiftR` 16 .&. 0xff)
  , fromIntegral (w `shiftR` 8 .&. 0xff)
  , fromIntegral (w .&. 0xff)
  )

-- | Format a 'Word32' IPv4 address as dotted-decimal text (e.g. @"192.0.2.1"@).
formatIPv4 :: Word32 -> Text
formatIPv4 w =
  let (a, b, c, d) = ipv4ToOctets w
   in T.intercalate "." (map (T.pack . show) [a, b, c, d])

-- | Parse a strict dotted-decimal IPv4 address string into an 't:IPv4'.
-- Rejects leading/trailing whitespace inside octets, signs, hex/octal prefixes, and parentheses.
parseIPv4 :: Text -> Maybe IPv4
parseIPv4 t =
  case T.splitOn "." (T.strip t) of
    [a, b, c, d] ->
      ipv4FromOctets <$> pOct a <*> pOct b <*> pOct c <*> pOct d
    _ -> Nothing
  where
    pOct s
      | T.null s || T.length s > 3 = Nothing
      | T.length s > 1 && T.head s == '0' = Nothing
      | not (T.all isAsciiDigit s) = Nothing
      | otherwise =
          let n = T.foldl' (\acc c -> acc * 10 + (fromEnum c - fromEnum '0')) (0 :: Int) s
           in if n <= 255 then Just (fromIntegral n) else Nothing

    isAsciiDigit c = c >= '0' && c <= '9'

-- | Parse an RFC 4291 IPv6 address (supporting @::@ compression, leading zeros,
-- optional @[...]@ brackets and @%zone@ suffix such as @[::1%eth0]@, and trailing
-- IPv4-mapped tails such as @::ffff:192.0.2.1@) into a canonical 16-byte 't:IPv6'.
parseIPv6 :: Text -> Maybe IPv6
parseIPv6 raw = do
  let trimmed = T.strip raw
  unbracketed <-
    if "[" `T.isPrefixOf` trimmed || "]" `T.isSuffixOf` trimmed
      then
        if "[" `T.isPrefixOf` trimmed && "]" `T.isSuffixOf` trimmed
          then Just (T.drop 1 (T.dropEnd 1 trimmed))
          else Nothing
      else Just trimmed
  addrPart <-
    case T.breakOn "%" unbracketed of
      (a, rest)
        | T.null rest -> Just a
        | T.length rest >= 2 -> Just a -- non-empty zone identifier after '%'
        | otherwise -> Nothing
  case T.splitOn "::" addrPart of
    [full] -> do
      groups <- parseGroups True full
      if length groups == 8 then Just (groupsToIPv6 groups) else Nothing
    [lhs, rhs] -> do
      lg <- if T.null lhs then Just [] else parseGroups False lhs
      rg <- if T.null rhs then Just [] else parseGroups True rhs
      let missing = 8 - (length lg + length rg)
      if missing >= 1
        then Just (groupsToIPv6 (lg <> replicate missing 0 <> rg))
        else Nothing
    _ -> Nothing
  where
    parseGroups :: Bool -> Text -> Maybe [Word16]
    parseGroups allowIpv4Tail txt =
      let parts = T.splitOn ":" txt
       in case reverse parts of
            (lastPart : revInit)
              | allowIpv4Tail && "." `T.isInfixOf` lastPart -> do
                  IPv4 w4 <- parseIPv4 lastPart
                  initGroups <- traverse parseHextet (reverse revInit)
                  let hi = fromIntegral (w4 `shiftR` 16) :: Word16
                      lo = fromIntegral (w4 .&. 0xffff) :: Word16
                  Just (initGroups <> [hi, lo])
            _ -> traverse parseHextet parts

    parseHextet :: Text -> Maybe Word16
    parseHextet g
      | T.null g || T.length g > 4 || not (T.all isAsciiHex g) = Nothing
      | otherwise =
          case readHex (T.unpack g) of
            [(n :: Int, "")] | n >= 0 && n <= 0xffff -> Just (fromIntegral n)
            _ -> Nothing

    isAsciiHex c =
      (c >= '0' && c <= '9')
        || (c >= 'a' && c <= 'f')
        || (c >= 'A' && c <= 'F')

    groupsToIPv6 :: [Word16] -> IPv6
    groupsToIPv6 gs =
      IPv6 (BS.pack (concatMap (\w -> [fromIntegral (w `shiftR` 8), fromIntegral (w .&. 0xff)]) gs))

-- | Convert a 16-byte 't:IPv6' into big-endian @(high64, low64)@ for fast prefix masking.
ipv6ToWord64Pair :: IPv6 -> (Word64, Word64)
ipv6ToWord64Pair (IPv6 bs)
  | BS.length bs /= 16 = (0, 0)
  | otherwise = (readBE64 0, readBE64 8)
  where
    readBE64 off =
      (fromIntegral (BS.index bs off) `shiftL` 56)
        .|. (fromIntegral (BS.index bs (off + 1)) `shiftL` 48)
        .|. (fromIntegral (BS.index bs (off + 2)) `shiftL` 40)
        .|. (fromIntegral (BS.index bs (off + 3)) `shiftL` 32)
        .|. (fromIntegral (BS.index bs (off + 4)) `shiftL` 24)
        .|. (fromIntegral (BS.index bs (off + 5)) `shiftL` 16)
        .|. (fromIntegral (BS.index bs (off + 6)) `shiftL` 8)
        .|. fromIntegral (BS.index bs (off + 7))

-- | Wire framing and attribute encoding/decoding errors.
data CodecError
  = CodecPacketTooShort !Int
  | CodecPacketTooLong !Int
  | CodecInvalidDeclaredLength !Int !Int
  | CodecInvalidAuthenticatorLength !Int
  | CodecTruncatedAvp !Int
  | CodecInvalidAvpLength !Word8 !Int
  | CodecAvpValueTooLong !Int
  | CodecInvalidUtf8 !Text
  | CodecInvalidValueLength !Text !Int !Int
  | CodecInvalidVsa !Text
  | CodecInvalidExtended !Text
  | CodecInvalidTlv !Text
  | CodecTypeMismatch !Text !Text
  | CodecAttrNotFoundInDict !Text
  | CodecOidNotFoundInDict !AttrOid
  | CodecCryptoError !CryptoError
  deriving stock (Eq, Show)

-- | Cryptographic verification, encryption, and re-keying errors.
data CryptoError
  = CryptoInvalidAuthenticatorLength !Int
  | CryptoMissingMessageAuthenticator
  | CryptoInvalidMessageAuthenticator
  | CryptoInvalidCiphertext !EncryptMethod !Text
  | CryptoInvalidSalt !Text
  | CryptoCodecError !Text
  deriving stock (Eq, Show)
