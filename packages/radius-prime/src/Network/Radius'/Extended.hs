{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.Extended
-- Description : RFC 6929 Extended, Long-Extended, EVS, and recursive TLV framing
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure wire encoders and decoders for RFC 6929 Short Extended (types 241–244),
-- Long Extended (types 245–246 with @M@-bit fragmentation), Extended-Vendor-Specific
-- (EVS), and bounded-depth nested TLV attribute payloads.
module Network.Radius'.Extended
  ( -- * RFC 6929 Extended & Long-Extended Framing
    isShortExtended
  , isLongExtended
  , encodeExtendedAvp
  , encodeEvsAvp
  , extractExtendedValues
  , extractEvsValues

    -- * RFC 6929 Recursive TLV Encoding & Decoding
  , encodeTlvEntries
  , decodeTlvEntries
  , encodeNestedTlv
  , decodeNestedTlv
  , maxTlvNestingDepth
  , NestedTlv (..)
  ) where

import Data.Bits (testBit)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Builder qualified as B
import Data.ByteString.Lazy qualified as BL
import Data.Text qualified as T
import Data.Word (Word32, Word8)
import Network.Radius'.Types
import Network.Radius'.Wire (getWord32BE)

-- | RFC 6929 Short Extended Attribute types (241–244).
isShortExtended :: Word8 -> Bool
isShortExtended t = t >= 241 && t <= 244

-- | RFC 6929 Long Extended Attribute types (245–246, supporting M-bit fragmentation).
isLongExtended :: Word8 -> Bool
isLongExtended t = t == 245 || t == 246

-- | Encode a Short Extended (241..244) or Long Extended (245..246, auto-fragmented
-- using the RFC 6929 M-bit @0x80@) attribute into one or more 't:RawAvp's.
encodeExtendedAvp :: Word8 -> Word8 -> ByteString -> Either CodecError [RawAvp]
encodeExtendedAvp extCode extType val
  | isShortExtended extCode =
      if BS.length val > 252
        then Left (CodecAvpValueTooLong (BS.length val + 1))
        else Right [RawAvp extCode (BS.cons extType val)]
  | isLongExtended extCode =
      Right (fragmentLong extCode extType val)
  | otherwise =
      Left (CodecInvalidExtended ("Not an RFC 6929 extended type: " <> T.pack (show extCode)))

fragmentLong :: Word8 -> Word8 -> ByteString -> [RawAvp]
fragmentLong extCode extType payload
  | BS.null payload = [RawAvp extCode (BS.pack [extType, 0x00])]
  | otherwise = go payload
  where
    maxChunk = 251 -- 253 - 1 (extType) - 1 (flags)
    go bs
      | BS.length bs <= maxChunk =
          [RawAvp extCode (BS.pack [extType, 0x00] <> bs)]
      | otherwise =
          let (chunk, rest) = BS.splitAt maxChunk bs
           in RawAvp extCode (BS.pack [extType, 0x80] <> chunk) : go rest

-- | Encode an RFC 6929 Extended-Vendor-Specific (EVS) attribute (@Ext-Type = 26@).
encodeEvsAvp :: Word8 -> Word32 -> Word8 -> ByteString -> Either CodecError [RawAvp]
encodeEvsAvp extCode vid vType val =
  let evsPayload = BL.toStrict (B.toLazyByteString (B.word32BE vid <> B.word8 vType <> B.byteString val))
   in encodeExtendedAvp extCode 26 evsPayload

-- | Extract all values for an RFC 6929 Short or Long Extended attribute, reassembling
-- any @M@-bit fragmented Long Extended sequences and rejecting truncated payloads.
extractExtendedValues :: Word8 -> Word8 -> [RawAvp] -> Either CodecError [ByteString]
extractExtendedValues extCode extType avps
  | isShortExtended extCode = goShort avps
  | isLongExtended extCode = goLong Nothing avps
  | otherwise =
      Left (CodecInvalidExtended ("Not an RFC 6929 extended type: " <> T.pack (show extCode)))
  where
    goShort [] = Right []
    goShort (RawAvp t v : rest)
      | t == extCode =
          if BS.length v < 1
            then Left (CodecInvalidExtended "Truncated RFC 6929 Short-Extended attribute (< 1 byte)")
            else
              if BS.index v 0 == extType
                then (BS.drop 1 v :) <$> goShort rest
                else goShort rest
      | otherwise = goShort rest

    goLong (Just _) [] =
      Left (CodecInvalidExtended "Unterminated RFC 6929 Long-Extended fragment sequence")
    goLong Nothing [] = Right []
    goLong mAcc (RawAvp t v : rest)
      | t == extCode =
          if BS.length v < 2
            then Left (CodecInvalidExtended "Truncated RFC 6929 Long-Extended attribute (< 2 bytes)")
            else
              if BS.index v 0 == extType
                then
                  let flags = BS.index v 1
                      more = testBit flags 7
                      chunk = BS.drop 2 v
                      acc' = maybe chunk (<> chunk) mAcc
                   in if more
                        then goLong (Just acc') rest
                        else (acc' :) <$> goLong Nothing rest
                else case mAcc of
                  Just _ -> Left (CodecInvalidExtended "Interrupted RFC 6929 Long-Extended fragment sequence")
                  Nothing -> goLong Nothing rest
      | otherwise =
          case mAcc of
            Just _ -> Left (CodecInvalidExtended "Interrupted RFC 6929 Long-Extended fragment sequence")
            Nothing -> goLong Nothing rest

-- | Extract all values for an RFC 6929 Extended-Vendor-Specific attribute,
-- rejecting truncated EVS payloads (< 5 bytes).
extractEvsValues :: Word8 -> Word32 -> Word8 -> [RawAvp] -> Either CodecError [ByteString]
extractEvsValues extCode vid vType avps = do
  evsBlobs <- extractExtendedValues extCode 26 avps
  go evsBlobs
  where
    go [] = Right []
    go (blob : rest)
      | BS.length blob < 5 =
          Left (CodecInvalidExtended "Truncated RFC 6929 EVS attribute (< 5 bytes)")
      | getWord32BE blob 0 == vid && BS.index blob 4 == vType =
          (BS.drop 5 blob :) <$> go rest
      | otherwise = go rest

-- | Encode a flat list of RFC 6929 TLV child entries (@[Type(1), Len(1), Value...]@).
encodeTlvEntries :: [TlvEntry] -> Either CodecError ByteString
encodeTlvEntries entries = do
  builders <- traverse encodeOne entries
  Right (BL.toStrict (B.toLazyByteString (mconcat builders)))
  where
    encodeOne (TlvEntry ty val)
      | BS.length val > 253 = Left (CodecInvalidTlv ("TLV child value exceeds 253 bytes for type " <> T.pack (show ty)))
      | otherwise = Right (B.word8 ty <> B.word8 (fromIntegral (BS.length val + 2)) <> B.byteString val)

-- | Decode an RFC 6929 TLV container body into its immediate 't:TlvEntry' children.
decodeTlvEntries :: ByteString -> Either CodecError [TlvEntry]
decodeTlvEntries bs = go 0
  where
    total = BS.length bs
    go off
      | off == total = Right []
      | total - off < 2 = Left (CodecInvalidTlv "Truncated TLV header")
      | otherwise =
          let ty = BS.index bs off
              len = fromIntegral (BS.index bs (off + 1)) :: Int
           in if len < 2 || off + len > total
                then Left (CodecInvalidTlv ("Invalid TLV length " <> T.pack (show len)))
                else do
                  let val = BS.take (len - 2) (BS.drop (off + 2) bs)
                  rest <- go (off + len)
                  Right (TlvEntry ty val : rest)

-- | Recursive TLV tree representation (RFC 6929 §2.3 supports nested TLVs).
data NestedTlv
  = TlvLeaf !Word8 !ByteString
  | TlvNode !Word8 ![NestedTlv]
  deriving stock (Eq, Ord, Show)

-- | Recursively encode a 'NestedTlv' tree into a single wire-ready 't:TlvEntry',
-- rejecting any leaf or container body exceeding the 253-octet RFC 6929 TLV limit.
encodeNestedTlv :: NestedTlv -> Either CodecError TlvEntry
encodeNestedTlv (TlvLeaf ty val)
  | BS.length val > 253 =
      Left (CodecInvalidTlv ("TLV leaf value exceeds 253 bytes for type " <> T.pack (show ty)))
  | otherwise = Right (TlvEntry ty val)
encodeNestedTlv (TlvNode ty children) = do
  childEntries <- traverse encodeNestedTlv children
  body <- encodeTlvEntries childEntries
  if BS.length body > 253
    then Left (CodecInvalidTlv ("TLV container body exceeds 253 bytes for type " <> T.pack (show ty)))
    else Right (TlvEntry ty body)

-- | Maximum recursive TLV nesting depth permitted by 'decodeNestedTlv'.
maxTlvNestingDepth :: Int
maxTlvNestingDepth = 16

-- | Recursively decode a TLV buffer using a predicate identifying container types at each path.
-- Rejects nesting deeper than 'maxTlvNestingDepth' (16) to prevent stack/CPU exhaustion.
decodeNestedTlv :: ([Word8] -> Bool) -> ByteString -> Either CodecError [NestedTlv]
decodeNestedTlv isContainer = go 0 []
  where
    go depth path bs
      | depth > maxTlvNestingDepth =
          Left (CodecInvalidTlv ("TLV nesting depth exceeds maximum (" <> T.pack (show maxTlvNestingDepth) <> ")"))
      | otherwise = do
          entries <- decodeTlvEntries bs
          traverse (step depth path) entries
    step depth path (TlvEntry ty val) =
      let path' = path <> [ty]
       in if isContainer path'
            then TlvNode ty <$> go (depth + 1) path' val
            else Right (TlvLeaf ty val)
