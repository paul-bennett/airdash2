{-# LANGUAGE OverloadedStrings #-}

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
  , PacketId
  , Authenticator (..)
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
  | UnknownCode !Word8
  deriving stock (Eq, Ord, Show, Generic)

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
codeToWord8 (UnknownCode c) = c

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
word8ToCode c = UnknownCode c

isRequestCode :: PacketCode -> Bool
isRequestCode AccessRequest = True
isRequestCode AccountingRequest = True
isRequestCode StatusServer = True
isRequestCode DisconnectRequest = True
isRequestCode CoARequest = True
isRequestCode _ = False

isResponseCode :: PacketCode -> Bool
isResponseCode AccessAccept = True
isResponseCode AccessReject = True
isResponseCode AccountingResponse = True
isResponseCode AccessChallenge = True
isResponseCode DisconnectAck = True
isResponseCode DisconnectNak = True
isResponseCode CoAAck = True
isResponseCode CoANak = True
isResponseCode _ = False

usesZeroAuthRequestHash :: PacketCode -> Bool
usesZeroAuthRequestHash AccountingRequest = True
usesZeroAuthRequestHash DisconnectRequest = True
usesZeroAuthRequestHash CoARequest = True
usesZeroAuthRequestHash _ = False

expectedResponseCodes :: PacketCode -> [PacketCode]
expectedResponseCodes AccessRequest = [AccessAccept, AccessReject, AccessChallenge]
expectedResponseCodes AccountingRequest = [AccountingResponse]
expectedResponseCodes StatusServer = [AccessAccept, AccountingResponse]
expectedResponseCodes DisconnectRequest = [DisconnectAck, DisconnectNak]
expectedResponseCodes CoARequest = [CoAAck, CoANak]
expectedResponseCodes _ = []

type PacketId = Word8

-- | 16-octet RADIUS Request or Response Authenticator.
newtype Authenticator = Authenticator {unAuthenticator :: ByteString}
  deriving stock (Eq, Ord, Show, Generic)

zeroAuthenticator :: Authenticator
zeroAuthenticator = Authenticator (BS.replicate 16 0)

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

newtype IPv4 = IPv4 {unIPv4 :: Word32}
  deriving stock (Eq, Ord, Generic)

instance Show IPv4 where
  show (IPv4 w) = T.unpack (formatIPv4 w)

newtype IPv6 = IPv6 {unIPv6 :: ByteString}
  deriving stock (Eq, Ord, Show, Generic)

data IPv4Prefix = IPv4Prefix
  { ip4PrefixLen :: !Word8
  , ip4PrefixAddr :: !IPv4
  }
  deriving stock (Eq, Ord, Show, Generic)

data IPv6Prefix = IPv6Prefix
  { ip6PrefixLen :: !Word8
  , ip6PrefixBytes :: !ByteString
  }
  deriving stock (Eq, Ord, Show, Generic)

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

ipv4FromOctets :: Word8 -> Word8 -> Word8 -> Word8 -> IPv4
ipv4FromOctets a b c d =
  IPv4 $
    (fromIntegral a `shiftL` 24)
      .|. (fromIntegral b `shiftL` 16)
      .|. (fromIntegral c `shiftL` 8)
      .|. fromIntegral d

ipv4ToOctets :: Word32 -> (Word8, Word8, Word8, Word8)
ipv4ToOctets w =
  ( fromIntegral (w `shiftR` 24 .&. 0xff)
  , fromIntegral (w `shiftR` 16 .&. 0xff)
  , fromIntegral (w `shiftR` 8 .&. 0xff)
  , fromIntegral (w .&. 0xff)
  )

formatIPv4 :: Word32 -> Text
formatIPv4 w =
  let (a, b, c, d) = ipv4ToOctets w
   in T.intercalate "." (map (T.pack . show) [a, b, c, d])

parseIPv4 :: Text -> Maybe IPv4
parseIPv4 t =
  case T.splitOn "." (T.strip t) of
    [a, b, c, d] ->
      ipv4FromOctets <$> pOct a <*> pOct b <*> pOct c <*> pOct d
    _ -> Nothing
  where
    pOct s =
      case reads (T.unpack s) of
        [(n :: Int, "")] | n >= 0 && n <= 255 -> Just (fromIntegral n)
        _ -> Nothing

-- | Parse an RFC 4291 IPv6 address (supporting @::@ compression, leading zeros,
-- optional @%zone@ suffix, and IPv4-mapped tails such as @::ffff:192.0.2.1@)
-- into a canonical 16-byte 'IPv6'.
parseIPv6 :: Text -> Maybe IPv6
parseIPv6 raw =
  let stripped = T.takeWhile (/= '%') (T.strip raw)
      -- Strip optional brackets like [::1]
      unbracketed =
        if "[" `T.isPrefixOf` stripped && "]" `T.isSuffixOf` stripped
          then T.drop 1 (T.dropEnd 1 stripped)
          else stripped
   in case T.splitOn "::" unbracketed of
        [full] -> do
          groups <- parseGroups full
          if length groups == 8 then Just (groupsToIPv6 groups) else Nothing
        [lhs, rhs] -> do
          lg <- if T.null lhs then Just [] else parseGroups lhs
          rg <- if T.null rhs then Just [] else parseGroups rhs
          let missing = 8 - (length lg + length rg)
          if missing >= 1
            then Just (groupsToIPv6 (lg <> replicate missing 0 <> rg))
            else Nothing
        _ -> Nothing
  where
    parseGroups :: Text -> Maybe [Word16]
    parseGroups txt =
      let parts = T.splitOn ":" txt
       in case reverse parts of
            (lastPart : revInit) | "." `T.isInfixOf` lastPart -> do
              IPv4 w4 <- parseIPv4 lastPart
              initGroups <- traverse parseHextet (reverse revInit)
              let hi = fromIntegral (w4 `shiftR` 16) :: Word16
                  lo = fromIntegral (w4 .&. 0xffff) :: Word16
              Just (initGroups <> [hi, lo])
            _ -> traverse parseHextet parts

    parseHextet :: Text -> Maybe Word16
    parseHextet g
      | T.null g || T.length g > 4 = Nothing
      | otherwise =
          case readHex (T.unpack g) of
            [(n :: Int, "")] | n >= 0 && n <= 0xffff -> Just (fromIntegral n)
            _ -> Nothing

    groupsToIPv6 :: [Word16] -> IPv6
    groupsToIPv6 gs =
      IPv6 (BS.pack (concatMap (\w -> [fromIntegral (w `shiftR` 8), fromIntegral (w .&. 0xff)]) gs))

-- | Convert a 16-byte 'IPv6' into big-endian @(high64, low64)@ for fast prefix masking.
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

data CryptoError
  = CryptoInvalidAuthenticatorLength !Int
  | CryptoMissingMessageAuthenticator
  | CryptoInvalidMessageAuthenticator
  | CryptoInvalidCiphertext !EncryptMethod !Text
  | CryptoInvalidSalt !Text
  | CryptoCodecError !Text
  deriving stock (Eq, Show)
