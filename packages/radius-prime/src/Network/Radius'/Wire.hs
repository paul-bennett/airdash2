{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.Wire
-- Description : Zero-copy RADIUS wire framing, VSA, concat, and big-endian codecs
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Low-level RFC 2865 / RFC 2869 wire framing for RADIUS packets, Vendor-Specific
-- Attributes (Attr 26), concatenated multi-AVP values, and big-endian integer
-- serialization helpers.
module Network.Radius'.Wire
  ( -- * Wire Constants
    minPacketLength
  , maxPacketLength
  , maxAvpValueLength

    -- * Packet Framing
  , peekPacketLength
  , decodePacket
  , encodePacket
  , encodePacketStrict

    -- * VSA Framing (RFC 2865 §5.26)
  , extractVsaVendorId
  , decodeVsa
  , encodeVsa

    -- * Concat Framing (RFC 2869)
  , splitConcat
  , reassembleConcat

    -- * Big-endian Byte Helpers
  , getWord16BE
  , getWord32BE
  , getWord64BE
  , putWord16BE
  , putWord32BE
  , putWord64BE
  ) where

import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Builder (Builder)
import Data.ByteString.Builder qualified as B
import Data.ByteString.Lazy qualified as BL
import Data.Text qualified as T
import Data.Word (Word16, Word32, Word64, Word8)
import Network.ProtoDict.Types (VendorFormat (..))
import Network.Radius'.Types

-- | Minimum valid RADIUS packet size in octets (RFC 2865 §3 header size: @20@).
minPacketLength :: Int
minPacketLength = 20

-- | Maximum valid RADIUS packet size in octets (RFC 2865 §3: @4096@).
maxPacketLength :: Int
maxPacketLength = 4096

-- | Maximum payload length of a single AVP value in octets (@255 - 2 = 253@).
maxAvpValueLength :: Int
maxAvpValueLength = 253

-- | Inspect the 2-byte big-endian RADIUS length field for TCP/RadSec stream framing.
peekPacketLength :: ByteString -> Maybe Int
peekPacketLength bs
  | BS.length bs < 4 = Nothing
  | otherwise = Just (fromIntegral (getWord16BE bs 2))

-- | Zero-copy strict 'ByteString' RADIUS packet decoder.
-- Respects RFC 2865 §3 by ignoring any trailing padding beyond the declared length.
decodePacket :: ByteString -> Either CodecError Packet
decodePacket bs
  | actualLen < minPacketLength = Left (CodecPacketTooShort actualLen)
  | declLen < minPacketLength || declLen > maxPacketLength || declLen > actualLen =
      Left (CodecInvalidDeclaredLength declLen actualLen)
  | otherwise = do
      let code = word8ToCode (BS.index bs 0)
          pid = BS.index bs 1
          auth = Authenticator (BS.take 16 (BS.drop 4 bs))
          avpRegion = BS.take (declLen - 20) (BS.drop 20 bs)
      avps <- decodeAvps avpRegion 0
      Right
        Packet
          { pktCode = code
          , pktId = pid
          , pktAuthenticator = auth
          , pktAvps = avps
          }
  where
    actualLen = BS.length bs
    declLen = fromIntegral (getWord16BE bs 2)

decodeAvps :: ByteString -> Int -> Either CodecError [RawAvp]
decodeAvps bs off
  | off == total = Right []
  | total - off < 2 = Left (CodecTruncatedAvp off)
  | otherwise =
      let ty = BS.index bs off
          len = fromIntegral (BS.index bs (off + 1)) :: Int
       in if len < 2
            then Left (CodecInvalidAvpLength ty len)
            else
              if off + len > total
                then Left (CodecTruncatedAvp off)
                else do
                  let val = BS.take (len - 2) (BS.drop (off + 2) bs)
                  rest <- decodeAvps bs (off + len)
                  Right (RawAvp ty val : rest)
  where
    total = BS.length bs

-- | Encode a 't:Packet' with full validation.
encodePacketStrict :: Packet -> Either CodecError ByteString
encodePacketStrict pkt
  | BS.length (unAuthenticator (pktAuthenticator pkt)) /= 16 =
      Left (CodecInvalidAuthenticatorLength (BS.length (unAuthenticator (pktAuthenticator pkt))))
  | otherwise = do
      avpTotal <- validateAvps (pktAvps pkt)
      let totalLen = 20 + avpTotal
      if totalLen > maxPacketLength
        then Left (CodecPacketTooLong totalLen)
        else Right (encodePacketUnsafe totalLen pkt)
  where
    validateAvps [] = Right 0
    validateAvps (RawAvp _ val : rest)
      | BS.length val > maxAvpValueLength = Left (CodecAvpValueTooLong (BS.length val))
      | otherwise = (BS.length val + 2 +) <$> validateAvps rest

-- | Fast hot-path packet encoder using 'Data.ByteString.Builder'.
encodePacket :: Packet -> ByteString
encodePacket pkt =
  let avpTotal = sum [BS.length (avpValue a) + 2 | a <- pktAvps pkt]
      totalLen = 20 + avpTotal
   in encodePacketUnsafe totalLen pkt

encodePacketUnsafe :: Int -> Packet -> ByteString
encodePacketUnsafe totalLen pkt =
  BL.toStrict $
    B.toLazyByteString $
      B.word8 (codeToWord8 (pktCode pkt))
        <> B.word8 (pktId pkt)
        <> B.word16BE (fromIntegral totalLen)
        <> B.byteString (padAuth (unAuthenticator (pktAuthenticator pkt)))
        <> foldMap encodeAvpBuilder (pktAvps pkt)
  where
    padAuth a
      | BS.length a == 16 = a
      | BS.length a > 16 = BS.take 16 a
      | otherwise = a <> BS.replicate (16 - BS.length a) 0
    encodeAvpBuilder (RawAvp ty val) =
      B.word8 ty
        <> B.word8 (fromIntegral (BS.length val + 2))
        <> B.byteString val

-- | Extract the leading 4-byte IANA enterprise ID from a Vendor-Specific (Attr 26) body.
extractVsaVendorId :: ByteString -> Maybe Word32
extractVsaVendorId bs
  | BS.length bs < 4 = Nothing
  | otherwise = Just (getWord32BE bs 0)

-- | Decode a Vendor-Specific (Attr 26) value into @(vendorId, [(subType, subValue)])@ using the vendor's 't:VendorFormat'.
decodeVsa :: VendorFormat -> ByteString -> Either CodecError (Word32, [(Word32, ByteString)])
decodeVsa fmt bs
  | BS.length bs < 4 = Left (CodecInvalidVsa "VSA shorter than 4-byte vendor ID")
  | otherwise = do
      let vid = getWord32BE bs 0
          body = BS.drop 4 bs
      subs <- decodeVsaSubs fmt body 0
      Right (vid, subs)

decodeVsaSubs :: VendorFormat -> ByteString -> Int -> Either CodecError [(Word32, ByteString)]
decodeVsaSubs fmt bs off
  | off == total = Right []
  | otherwise = do
      let tLen = fromIntegral (vfTypeLen fmt) :: Int
          lLen = fromIntegral (vfLengthLen fmt) :: Int
          cLen = if vfHasContinuation fmt then 1 else 0
          hdrLen = tLen + lLen + cLen
      if off + hdrLen > total
        then Left (CodecInvalidVsa "Truncated VSA sub-attribute header")
        else do
          vType <- readBEUint tLen bs off
          if lLen == 0
            then Right [(vType, BS.drop (off + hdrLen) bs)]
            else do
              vLen <- fromIntegral <$> readBEUint lLen bs (off + tLen)
              if vLen < hdrLen || off + vLen > total
                then Left (CodecInvalidVsa "Invalid VSA sub-attribute length")
                else do
                  let val = BS.take (vLen - hdrLen) (BS.drop (off + hdrLen) bs)
                  rest <- decodeVsaSubs fmt bs (off + vLen)
                  Right ((vType, val) : rest)
  where
    total = BS.length bs

-- | Encode a single vendor sub-attribute into a Vendor-Specific (Attr 26) 't:RawAvp'.
encodeVsa :: VendorFormat -> Word32 -> Word32 -> ByteString -> Either CodecError RawAvp
encodeVsa fmt vid vType val = do
  let tLen = fromIntegral (vfTypeLen fmt) :: Int
      lLen = fromIntegral (vfLengthLen fmt) :: Int
      cLen = if vfHasContinuation fmt then 1 else 0
      subHdrLen = tLen + lLen + cLen
      subLen = subHdrLen + BS.length val
      totalBodyLen = 4 + subLen
  if totalBodyLen > maxAvpValueLength
    then Left (CodecAvpValueTooLong totalBodyLen)
    else do
      tB <- writeBEUint tLen vType
      lB <- if lLen == 0 then Right mempty else writeBEUint lLen (fromIntegral subLen)
      let cB = if vfHasContinuation fmt then B.word8 0 else mempty
          body = BL.toStrict (B.toLazyByteString (B.word32BE vid <> tB <> lB <> cB <> B.byteString val))
      Right (RawAvp 26 body)

readBEUint :: Int -> ByteString -> Int -> Either CodecError Word32
readBEUint 1 bs off = Right (fromIntegral (BS.index bs off))
readBEUint 2 bs off = Right (fromIntegral (getWord16BE bs off))
readBEUint 4 bs off = Right (getWord32BE bs off)
readBEUint n _ _ = Left (CodecInvalidVsa ("Unsupported VSA integer width: " <> T.pack (show n)))

writeBEUint :: Int -> Word32 -> Either CodecError Builder
writeBEUint 1 w = Right (B.word8 (fromIntegral w))
writeBEUint 2 w = Right (B.word16BE (fromIntegral w))
writeBEUint 4 w = Right (B.word32BE w)
writeBEUint n _ = Left (CodecInvalidVsa ("Unsupported VSA integer width: " <> T.pack (show n)))

-- | Split an arbitrary-length payload into 253-octet RFC 2869 concatenated 't:RawAvp' chunks.
splitConcat :: Word8 -> ByteString -> [RawAvp]
splitConcat ty payload
  | BS.null payload = [RawAvp ty BS.empty]
  | otherwise = go payload
  where
    go bs
      | BS.null bs = []
      | otherwise =
          let (chunk, rest) = BS.splitAt maxAvpValueLength bs
           in RawAvp ty chunk : go rest

-- | Reassemble all occurrences of the given attribute type code in order into a single 'ByteString'.
reassembleConcat :: Word8 -> [RawAvp] -> Maybe ByteString
reassembleConcat ty avps =
  case [v | RawAvp t v <- avps, t == ty] of
    [] -> Nothing
    chunks -> Just (BS.concat chunks)

-- | Read an unsigned 16-bit big-endian integer starting at the given byte offset.
getWord16BE :: ByteString -> Int -> Word16
getWord16BE bs i =
  (fromIntegral (BS.index bs i) `shiftL` 8)
    .|. fromIntegral (BS.index bs (i + 1))

-- | Read an unsigned 32-bit big-endian integer starting at the given byte offset.
getWord32BE :: ByteString -> Int -> Word32
getWord32BE bs i =
  (fromIntegral (BS.index bs i) `shiftL` 24)
    .|. (fromIntegral (BS.index bs (i + 1)) `shiftL` 16)
    .|. (fromIntegral (BS.index bs (i + 2)) `shiftL` 8)
    .|. fromIntegral (BS.index bs (i + 3))

-- | Read an unsigned 64-bit big-endian integer starting at the given byte offset.
getWord64BE :: ByteString -> Int -> Word64
getWord64BE bs i =
  (fromIntegral (getWord32BE bs i) `shiftL` 32)
    .|. fromIntegral (getWord32BE bs (i + 4))

-- | Encode a 'Word16' as a 2-octet big-endian 'ByteString'.
putWord16BE :: Word16 -> ByteString
putWord16BE w =
  BS.pack
    [ fromIntegral (w `shiftR` 8 .&. 0xff)
    , fromIntegral (w .&. 0xff)
    ]

-- | Encode a 'Word32' as a 4-octet big-endian 'ByteString'.
putWord32BE :: Word32 -> ByteString
putWord32BE w =
  BS.pack
    [ fromIntegral (w `shiftR` 24 .&. 0xff)
    , fromIntegral (w `shiftR` 16 .&. 0xff)
    , fromIntegral (w `shiftR` 8 .&. 0xff)
    , fromIntegral (w .&. 0xff)
    ]

-- | Encode a 'Word64' as an 8-octet big-endian 'ByteString'.
putWord64BE :: Word64 -> ByteString
putWord64BE w =
  putWord32BE (fromIntegral (w `shiftR` 32)) <> putWord32BE (fromIntegral (w .&. 0xffffffff))
