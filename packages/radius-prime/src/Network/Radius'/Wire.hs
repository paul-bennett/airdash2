{-# LANGUAGE OverloadedStrings #-}
{-# OPTIONS_GHC -O2 #-}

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
  , maxStreamPacketLength
  , maxAvpValueLength

    -- * Packet Framing
  , peekPacketLength
  , decodePacket
  , decodePacketWithMaxLen
  , decodeRadius11PacketWithMaxLen
  , encodePacket
  , encodePacketStrict
  , encodePacketWithMaxLen
  , encodeRadius11PacketWithMaxLen
  , generateRadius11Token

    -- * VSA Framing (RFC 2865 §5.26)
  , extractVsaVendorId
  , decodeVsa
  , decodeVsaFragments
  , encodeVsa
  , encodeVsaFragments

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

import Data.Bits (shiftL, shiftR, testBit, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Builder (Builder)
import Data.ByteString.Builder qualified as B
import Data.ByteString.Internal qualified as BSI
import Data.ByteString.Lazy qualified as BL
import Data.ByteString.Unsafe qualified as BSU
import Data.Text qualified as T
import Data.Word (Word16, Word32, Word64, Word8)
import Foreign.Marshal.Utils (copyBytes)
import Foreign.Ptr (castPtr, plusPtr)
import Foreign.Storable (poke, pokeByteOff)
import Network.ProtoDict.Types (VendorFormat (..))
import Network.Radius'.Types

-- | Minimum valid RADIUS packet size in octets (RFC 2865 §3 header size: @20@).
minPacketLength :: Int
minPacketLength = 20

-- | Maximum valid RADIUS packet size over UDP in octets (RFC 2865 §3: @4096@).
maxPacketLength :: Int
maxPacketLength = 4096

-- | Maximum valid RADIUS packet size over TCP/RadSec in octets (RFC 7930 §3: @65535@).
maxStreamPacketLength :: Int
maxStreamPacketLength = 65535

-- | Maximum payload length of a single AVP value in octets (@255 - 2 = 253@).
maxAvpValueLength :: Int
maxAvpValueLength = 253

-- | Inspect the 2-byte big-endian RADIUS length field for TCP/RadSec stream framing.
peekPacketLength :: ByteString -> Maybe Int
peekPacketLength bs
  | BS.length bs < 4 = Nothing
  | otherwise = Just (fromIntegral (getWord16BE bs 2))

-- | Zero-copy strict 'ByteString' RADIUS packet decoder with the RFC 2865
-- 4,096-octet maximum packet length.
-- Respects RFC 2865 §3 by ignoring any trailing padding beyond the declared length.
decodePacket :: ByteString -> Either CodecError Packet
decodePacket = decodePacketWithMaxLen maxPacketLength

-- | Zero-copy strict 'ByteString' RADIUS packet decoder parameterized by a
-- caller-supplied maximum packet length (clamped to 'maxStreamPacketLength' = @65535@
-- per RFC 7930 §3).
decodePacketWithMaxLen :: Int -> ByteString -> Either CodecError Packet
decodePacketWithMaxLen maxLen bs
  | actualLen < minPacketLength = Left (CodecPacketTooShort actualLen)
  | declLen < minPacketLength || declLen > effMax || declLen > actualLen =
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
    effMax = min maxStreamPacketLength maxLen
    actualLen = BS.length bs
    declLen = fromIntegral (getWord16BE bs 2)

-- | Decode an RFC 9765 §4.1 RADIUS/1.1 packet (@Code (1B) | Reserved (1B) | Length (2B) | Token (16B)@).
-- Per RFC 9765 §4.1, any value in the @Reserved@ byte is accepted on receipt and
-- the 16-byte @Token@ is stored in 'pktAuthenticator'.
decodeRadius11PacketWithMaxLen :: Int -> ByteString -> Either CodecError Packet
decodeRadius11PacketWithMaxLen = decodePacketWithMaxLen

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

-- | Encode a 't:Packet' with full validation (16-byte authenticator, AVPs <= 253 bytes,
-- and total wire length <= 'maxPacketLength' = 4,096 bytes).
encodePacketStrict :: Packet -> Either CodecError ByteString
encodePacketStrict = encodePacketWithMaxLen maxPacketLength

-- | Encode a 't:Packet' with full validation (16-byte authenticator, AVPs <= 253 bytes,
-- and total wire length <= @min 65535 maxLen@ per RFC 7930 §3).
encodePacketWithMaxLen :: Int -> Packet -> Either CodecError ByteString
encodePacketWithMaxLen maxLen pkt
  | BS.length (unAuthenticator (pktAuthenticator pkt)) /= 16 =
      Left (CodecInvalidAuthenticatorLength (BS.length (unAuthenticator (pktAuthenticator pkt))))
  | otherwise = do
      avpTotal <- validateAvps (pktAvps pkt)
      let totalLen = 20 + avpTotal
          effMax = min maxStreamPacketLength maxLen
      if totalLen > effMax
        then Left (CodecPacketTooLong totalLen)
        else Right (encodePacketValidated totalLen pkt)
  where
    validateAvps [] = Right 0
    validateAvps (RawAvp _ val : rest)
      | BS.length val > maxAvpValueLength = Left (CodecAvpValueTooLong (BS.length val))
      | otherwise = (BS.length val + 2 +) <$> validateAvps rest

-- | Encode an RFC 9765 §4.1 RADIUS/1.1 packet, forcing header byte 1 (@Reserved@)
-- to @0x00@ and validating the 16-byte @Token@ and RFC 7930 length cap.
encodeRadius11PacketWithMaxLen :: Int -> Packet -> Either CodecError ByteString
encodeRadius11PacketWithMaxLen maxLen pkt =
  encodePacketWithMaxLen maxLen (pkt {pktId = 0})

-- | Construct a unique 16-byte RFC 9765 'RadiusToken' from an 8-byte random
-- per-connection prefix and a monotonic 64-bit packet sequence counter (zero MD5,
-- zero per-packet CSPRNG overhead).
generateRadius11Token :: ByteString -> Word64 -> RadiusToken
generateRadius11Token connPrefix seqNo =
  let prefix8 =
        if BS.length connPrefix >= 8
          then BS.take 8 connPrefix
          else connPrefix <> BS.replicate (8 - BS.length connPrefix) 0
   in Authenticator (prefix8 <> putWord64BE seqNo)

-- | Hot-path packet encoder using 'Data.ByteString.Builder'.
-- Validates authenticator length (16 bytes), per-AVP value length (<= 253 bytes),
-- and total wire length (<= 4096 bytes) via 'encodePacketStrict' so invalid packets
-- are never silently truncated modulo 256 or 65536. Prefer 'encodePacketStrict'
-- or 'encodePacketWithMaxLen' whenever encoding untrusted or unbounded packets.
encodePacket :: Packet -> ByteString
encodePacket pkt =
  case encodePacketStrict pkt of
    Right bs -> bs
    Left err -> error ("Network.Radius'.Wire.encodePacket: invalid packet: " <> show err)

encodePacketValidated :: Int -> Packet -> ByteString
encodePacketValidated totalLen pkt =
  BSI.unsafeCreate totalLen $ \ptr -> do
    pokeByteOff ptr 0 (codeToWord8 (pktCode pkt))
    pokeByteOff ptr 1 (pktId pkt)
    pokeByteOff ptr 2 (fromIntegral (totalLen `shiftR` 8) :: Word8)
    pokeByteOff ptr 3 (fromIntegral (totalLen .&. 0xFF) :: Word8)
    BSU.unsafeUseAsCStringLen (unAuthenticator (pktAuthenticator pkt)) $ \(authPtr, _) ->
      copyBytes (ptr `plusPtr` 4) (castPtr authPtr) 16
    writeAvps (ptr `plusPtr` 20) (pktAvps pkt)
  where
    writeAvps _ [] = pure ()
    writeAvps !p (RawAvp ty val : rest) = do
      let !vlen = BS.length val
      poke p ty
      pokeByteOff p 1 (fromIntegral (vlen + 2) :: Word8)
      BSU.unsafeUseAsCStringLen val $ \(vPtr, _) ->
        copyBytes (p `plusPtr` 2) (castPtr vPtr) vlen
      writeAvps (p `plusPtr` (vlen + 2)) rest

-- | Extract the leading 4-byte IANA enterprise ID from a Vendor-Specific (Attr 26) body.
extractVsaVendorId :: ByteString -> Maybe Word32
extractVsaVendorId bs
  | BS.length bs < 4 = Nothing
  | otherwise = Just (getWord32BE bs 0)

-- | Decode a Vendor-Specific (Attr 26) value into @(vendorId, [(subType, hasContinuation, subValue)])@
-- using the vendor's 't:VendorFormat', preserving WiMAX continuation flags (@C@ bit 7 = @0x80@)
-- for cross-AVP reassembly.
decodeVsaFragments :: VendorFormat -> ByteString -> Either CodecError (Word32, [(Word32, Bool, ByteString)])
decodeVsaFragments fmt bs
  | BS.length bs < 4 = Left (CodecInvalidVsa "VSA shorter than 4-byte vendor ID")
  | otherwise = do
      let vid = getWord32BE bs 0
          body = BS.drop 4 bs
      subs <- decodeVsaSubs fmt body 0
      Right (vid, subs)

-- | Decode a Vendor-Specific (Attr 26) value into @(vendorId, [(subType, subValue)])@ using the
-- vendor's 't:VendorFormat', reassembling any intra-AVP WiMAX continuation fragments and
-- rejecting unterminated continuation sequences.
decodeVsa :: VendorFormat -> ByteString -> Either CodecError (Word32, [(Word32, ByteString)])
decodeVsa fmt bs = do
  (vid, frags) <- decodeVsaFragments fmt bs
  reassembled <- reassemble frags
  Right (vid, reassembled)
  where
    reassemble [] = Right []
    reassemble ((vt, False, val) : rest) = ((vt, val) :) <$> reassemble rest
    reassemble ((vt, True, val) : rest) = collect vt [val] rest

    collect _ _ [] = Left (CodecInvalidVsa "Unterminated WiMAX continuation fragment")
    collect vt acc ((vt', cont, val) : rest)
      | vt' /= vt = Left (CodecInvalidVsa "Interrupted WiMAX continuation fragment")
      | cont = collect vt (val : acc) rest
      | otherwise = ((vt, BS.concat (reverse (val : acc))) :) <$> reassemble rest

decodeVsaSubs :: VendorFormat -> ByteString -> Int -> Either CodecError [(Word32, Bool, ByteString)]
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
            then
              if vfHasContinuation fmt
                then Left (CodecInvalidVsa "Continuation flag requires non-zero VSA length width")
                else Right [(vType, False, BS.drop (off + hdrLen) bs)]
            else do
              vLen <- fromIntegral <$> readBEUint lLen bs (off + tLen)
              if vLen < hdrLen || off + vLen > total
                then Left (CodecInvalidVsa "Invalid VSA sub-attribute length")
                else do
                  let cont = vfHasContinuation fmt && testBit (BS.index bs (off + tLen + lLen)) 7
                      val = BS.take (vLen - hdrLen) (BS.drop (off + hdrLen) bs)
                  rest <- decodeVsaSubs fmt bs (off + vLen)
                  Right ((vType, cont, val) : rest)
  where
    total = BS.length bs

-- | Encode a single vendor sub-attribute into a Vendor-Specific (Attr 26) 't:RawAvp'.
encodeVsa :: VendorFormat -> Word32 -> Word32 -> ByteString -> Either CodecError RawAvp
encodeVsa fmt vid vType val = encodeVsaOne fmt vid vType False val

-- | Encode a vendor sub-attribute into one or more Vendor-Specific (Attr 26) 't:RawAvp's,
-- automatically fragmenting with the WiMAX continuation bit (@0x80@) when 'vfHasContinuation'
-- is enabled and the payload exceeds a single AVP.
encodeVsaFragments :: VendorFormat -> Word32 -> Word32 -> ByteString -> Either CodecError [RawAvp]
encodeVsaFragments fmt vid vType val
  | not (vfHasContinuation fmt) = (: []) <$> encodeVsaOne fmt vid vType False val
  | otherwise = do
      let tLen = fromIntegral (vfTypeLen fmt) :: Int
          lLen = fromIntegral (vfLengthLen fmt) :: Int
          hdrLen = tLen + lLen + 1
          maxChunk = maxAvpValueLength - 4 - hdrLen
      if lLen == 0
        then Left (CodecInvalidVsa "Continuation flag requires non-zero VSA length width")
        else
          if maxChunk <= 0
            then Left (CodecInvalidVsa "VSA header exceeds maximum AVP payload")
            else
              if BS.length val <= maxChunk
                then (: []) <$> encodeVsaOne fmt vid vType False val
                else go maxChunk val
  where
    go maxChunk bs
      | BS.length bs <= maxChunk = (: []) <$> encodeVsaOne fmt vid vType False bs
      | otherwise = do
          let (chunk, rest) = BS.splitAt maxChunk bs
          avp <- encodeVsaOne fmt vid vType True chunk
          (avp :) <$> go maxChunk rest

encodeVsaOne :: VendorFormat -> Word32 -> Word32 -> Bool -> ByteString -> Either CodecError RawAvp
encodeVsaOne fmt vid vType cont val = do
  let tLen = fromIntegral (vfTypeLen fmt) :: Int
      lLen = fromIntegral (vfLengthLen fmt) :: Int
      cLen = if vfHasContinuation fmt then 1 else 0
      subHdrLen = tLen + lLen + cLen
      subLen = subHdrLen + BS.length val
      totalBodyLen = 4 + subLen
  if totalBodyLen > maxAvpValueLength
    then Left (CodecAvpValueTooLong totalBodyLen)
    else
      if lLen == 0 && vfHasContinuation fmt
        then Left (CodecInvalidVsa "Continuation flag requires non-zero VSA length width")
        else do
          tB <- writeBEUint tLen vType
          lB <- if lLen == 0 then Right mempty else writeBEUint lLen (fromIntegral subLen)
          let cB = if vfHasContinuation fmt then B.word8 (if cont then 0x80 else 0x00) else mempty
              body = BL.toStrict (B.toLazyByteString (B.word32BE vid <> tB <> lB <> cB <> B.byteString val))
          Right (RawAvp 26 body)

readBEUint :: Int -> ByteString -> Int -> Either CodecError Word32
readBEUint 1 bs off = Right (fromIntegral (BS.index bs off))
readBEUint 2 bs off = Right (fromIntegral (getWord16BE bs off))
readBEUint 4 bs off = Right (getWord32BE bs off)
readBEUint n _ _ = Left (CodecInvalidVsa ("Unsupported VSA integer width: " <> T.pack (show n)))

writeBEUint :: Int -> Word32 -> Either CodecError Builder
writeBEUint 1 w
  | w <= 0xff = Right (B.word8 (fromIntegral w))
  | otherwise = Left (CodecInvalidVsa ("VSA 1-byte field value out of range: " <> T.pack (show w)))
writeBEUint 2 w
  | w <= 0xffff = Right (B.word16BE (fromIntegral w))
  | otherwise = Left (CodecInvalidVsa ("VSA 2-byte field value out of range: " <> T.pack (show w)))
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
