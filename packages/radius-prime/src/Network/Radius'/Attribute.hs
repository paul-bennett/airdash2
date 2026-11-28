{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.Attribute
-- Description : Dictionary-driven RADIUS attribute accessors, mutators, and RFC 8044 codecs
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Dictionary-driven API for reading, writing, deleting, formatting, and parsing
-- typed RADIUS attributes across standard, VSA, RFC 6929 Extended/EVS/TLV,
-- RFC 2868 tagged, and RFC 2869 concatenated encodings.
module Network.Radius'.Attribute
  ( -- * Dictionary-Driven Generic Attribute Accessors
    getAttr
  , getAttrs
  , getAttrByName
  , getAttrsByName
  , getAttrDef
  , getAttrsDef
  , decodeAllAttrs

    -- * Dictionary-Driven Attribute Mutators
  , setAttr
  , addAttr
  , deleteAttr
  , setAttrByName
  , addAttrByName
  , deleteAttrByName
  , setAttrDef
  , addAttrDef
  , deleteAttrDef

    -- * RFC 8044 & RFC 2868 Value Codecs
  , encodeAttrValue
  , decodeAttrValue
  , formatAttrValue
  , parseAttrValueText

    -- * Internal Raw Extraction / Encoding (shared with Crypto)
  , extractRawValues
  , encodeRawDefAvps
  ) where

import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word8)
import Network.ProtoDict.Compile
import Network.ProtoDict.Types
import Network.Radius'.Extended
import Network.Radius'.Types
import Network.Radius'.Wire

-- | Decode the first occurrence of an attribute identified by 'AttrOid'.
getAttr :: Dictionary -> AttrOid -> Packet -> Either CodecError (Maybe AttrValue)
getAttr dict oid pkt =
  case lookupByOid oid dict of
    Nothing -> Left (CodecOidNotFoundInDict oid)
    Just def -> getAttrDef dict def pkt

-- | Decode all occurrences of an attribute identified by 'AttrOid'.
getAttrs :: Dictionary -> AttrOid -> Packet -> Either CodecError [AttrValue]
getAttrs dict oid pkt =
  case lookupByOid oid dict of
    Nothing -> Left (CodecOidNotFoundInDict oid)
    Just def -> getAttrsDef dict def pkt

-- | Decode the first occurrence of an attribute looked up by case-insensitive name.
getAttrByName :: Dictionary -> Text -> Packet -> Either CodecError (Maybe AttrValue)
getAttrByName dict name pkt =
  case lookupByName name dict of
    Nothing -> Left (CodecAttrNotFoundInDict name)
    Just def -> getAttrDef dict def pkt

-- | Decode all occurrences of an attribute looked up by case-insensitive name.
getAttrsByName :: Dictionary -> Text -> Packet -> Either CodecError [AttrValue]
getAttrsByName dict name pkt =
  case lookupByName name dict of
    Nothing -> Left (CodecAttrNotFoundInDict name)
    Just def -> getAttrsDef dict def pkt

-- | Decode the first occurrence of an attribute using a pre-resolved 't:AttrDef'.
getAttrDef :: Dictionary -> AttrDef -> Packet -> Either CodecError (Maybe AttrValue)
getAttrDef dict def pkt = do
  vals <- getAttrsDef dict def pkt
  Right $ case vals of
    (v : _) -> Just v
    [] -> Nothing

-- | Decode all occurrences of an attribute using a pre-resolved 't:AttrDef'.
getAttrsDef :: Dictionary -> AttrDef -> Packet -> Either CodecError [AttrValue]
getAttrsDef dict def pkt = do
  rawVals <- extractRawValues dict def (pktAvps pkt)
  traverse (decodeAttrValue def) rawVals

-- | Decode all AVPs in a packet using the 't:Dictionary', preserving unknown
-- or undecodable AVPs losslessly as 'DecodedUnknown'.
decodeAllAttrs :: Dictionary -> Packet -> [DecodedAvp]
decodeAllAttrs dict pkt = concatMap decodeOne (pktAvps pkt)
  where
    decodeOne avp@(RawAvp 26 body) =
      case extractVsaVendorId body of
        Just vid ->
          let fmt = maybe defaultVendorFormat vdFormat (lookupVendorById vid dict)
           in case decodeVsa fmt body of
                Right (_, subs) ->
                  [ case lookupVsaAttr vid vType dict of
                      Just def ->
                        either (const (DecodedUnknown avp)) (DecodedKnown def) (decodeAttrValue def subVal)
                      Nothing -> DecodedUnknown avp
                  | (vType, subVal) <- subs
                  ]
                Left _ -> [DecodedUnknown avp]
        Nothing -> [DecodedUnknown avp]
    decodeOne avp@(RawAvp ty body)
      | isShortExtended ty && BS.length body >= 1 =
          let subTy = BS.index body 0
           in case lookupExtendedAttr ty subTy dict of
                Just def ->
                  [either (const (DecodedUnknown avp)) (DecodedKnown def) (decodeAttrValue def (BS.drop 1 body))]
                Nothing -> [DecodedUnknown avp]
      | otherwise =
          case lookupStandardAttr ty dict of
            Just def ->
              [either (const (DecodedUnknown avp)) (DecodedKnown def) (decodeAttrValue def body)]
            Nothing -> [DecodedUnknown avp]

-- | Extract raw wire value payloads matching an 't:AttrDef' from a list of 't:RawAvp's.
extractRawValues :: Dictionary -> AttrDef -> [RawAvp] -> Either CodecError [ByteString]
extractRawValues dict def avps =
  case adOid def of
    StandardAttr code
      | flagConcat (adFlags def) || adType def == DtConcat ->
          Right $ maybe [] (: []) (reassembleConcat code avps)
      | otherwise ->
          Right [avpValue a | a <- avps, avpType a == code]
    VsaAttr vid vType ->
      let fmt = maybe defaultVendorFormat vdFormat (lookupVendorById vid dict)
          go [] = Right []
          go (RawAvp 26 body : rest)
            | extractVsaVendorId body == Just vid = do
                (_, subs) <- decodeVsa fmt body
                let matching = [v | (t, v) <- subs, t == vType]
                (matching <>) <$> go rest
            | otherwise = go rest
          go (_ : rest) = go rest
       in go avps
    ExtendedAttr extCode extType ->
      extractExtendedValues extCode extType avps
    EvsAttr extCode vid vType ->
      extractEvsValues extCode vid vType avps
    TlvChild parentOid childType ->
      case lookupByOid parentOid dict of
        Nothing -> Left (CodecOidNotFoundInDict parentOid)
        Just parentDef -> do
          parentBlobs <- extractRawValues dict parentDef avps
          entriesList <- traverse decodeTlvEntries parentBlobs
          Right [tlvValue e | entries <- entriesList, e <- entries, tlvType e == childType]
    CustomOid _ ->
      Right []

-- | Replace all occurrences of an attribute identified by 'AttrOid' with a new value.
setAttr :: Dictionary -> AttrOid -> AttrValue -> Packet -> Either CodecError Packet
setAttr dict oid val pkt =
  case lookupByOid oid dict of
    Nothing -> Left (CodecOidNotFoundInDict oid)
    Just def -> setAttrDef dict def val pkt

-- | Append an encoded occurrence of an attribute identified by 'AttrOid' to a packet.
addAttr :: Dictionary -> AttrOid -> AttrValue -> Packet -> Either CodecError Packet
addAttr dict oid val pkt =
  case lookupByOid oid dict of
    Nothing -> Left (CodecOidNotFoundInDict oid)
    Just def -> addAttrDef dict def val pkt

-- | Remove all occurrences of an attribute identified by 'AttrOid' from a packet.
deleteAttr :: Dictionary -> AttrOid -> Packet -> Packet
deleteAttr dict oid pkt =
  case lookupByOid oid dict of
    Nothing -> pkt
    Just def -> deleteAttrDef dict def pkt

-- | Replace all occurrences of an attribute looked up by case-insensitive name.
setAttrByName :: Dictionary -> Text -> AttrValue -> Packet -> Either CodecError Packet
setAttrByName dict name val pkt =
  case lookupByName name dict of
    Nothing -> Left (CodecAttrNotFoundInDict name)
    Just def -> setAttrDef dict def val pkt

-- | Append an encoded occurrence of an attribute looked up by case-insensitive name.
addAttrByName :: Dictionary -> Text -> AttrValue -> Packet -> Either CodecError Packet
addAttrByName dict name val pkt =
  case lookupByName name dict of
    Nothing -> Left (CodecAttrNotFoundInDict name)
    Just def -> addAttrDef dict def val pkt

-- | Remove all occurrences of an attribute looked up by case-insensitive name.
deleteAttrByName :: Dictionary -> Text -> Packet -> Packet
deleteAttrByName dict name pkt =
  case lookupByName name dict of
    Nothing -> pkt
    Just def -> deleteAttrDef dict def pkt

-- | Replace all occurrences of an attribute using a pre-resolved 't:AttrDef'.
setAttrDef :: Dictionary -> AttrDef -> AttrValue -> Packet -> Either CodecError Packet
setAttrDef dict def val pkt = do
  rawVal <- encodeAttrValue def val
  newAvps <- encodeRawDefAvps dict def rawVal
  let cleaned = deleteAttrDef dict def pkt
  Right cleaned {pktAvps = pktAvps cleaned <> newAvps}

-- | Append an encoded occurrence of an attribute using a pre-resolved 't:AttrDef'.
addAttrDef :: Dictionary -> AttrDef -> AttrValue -> Packet -> Either CodecError Packet
addAttrDef dict def val pkt = do
  rawVal <- encodeAttrValue def val
  newAvps <- encodeRawDefAvps dict def rawVal
  Right pkt {pktAvps = pktAvps pkt <> newAvps}

-- | Frame a pre-encoded raw attribute payload into one or more wire 't:RawAvp's according to its 't:AttrDef'.
encodeRawDefAvps :: Dictionary -> AttrDef -> ByteString -> Either CodecError [RawAvp]
encodeRawDefAvps dict def rawVal =
  case adOid def of
    StandardAttr code
      | flagConcat (adFlags def) || adType def == DtConcat ->
          Right (splitConcat code rawVal)
      | BS.length rawVal > maxAvpValueLength ->
          Left (CodecAvpValueTooLong (BS.length rawVal))
      | otherwise -> Right [RawAvp code rawVal]
    VsaAttr vid vType ->
      let fmt = maybe (maybe defaultVendorFormat vdFormat (lookupVendorById vid dict)) id (adVendorFormat def)
       in (: []) <$> encodeVsa fmt vid vType rawVal
    ExtendedAttr extCode extType ->
      encodeExtendedAvp extCode extType rawVal
    EvsAttr extCode vid vType ->
      encodeEvsAvp extCode vid vType rawVal
    TlvChild parentOid childType ->
      case lookupByOid parentOid dict of
        Nothing -> Left (CodecOidNotFoundInDict parentOid)
        Just parentDef -> do
          tlvBody <- encodeTlvEntries [TlvEntry childType rawVal]
          encodeRawDefAvps dict parentDef tlvBody
    CustomOid _ ->
      Left (CodecInvalidExtended "CustomOid requires protocol-specific wire framing")

-- | Remove all occurrences of an attribute using a pre-resolved 't:AttrDef'.
deleteAttrDef :: Dictionary -> AttrDef -> Packet -> Packet
deleteAttrDef dict def pkt =
  pkt {pktAvps = filterNotMatching (pktAvps pkt)}
  where
    filterNotMatching =
      case adOid def of
        StandardAttr code -> filter (\a -> avpType a /= code)
        VsaAttr vid vType ->
          let fmt = maybe defaultVendorFormat vdFormat (lookupVendorById vid dict)
           in concatMap (pruneVsa fmt vid vType)
        ExtendedAttr extCode extType ->
          filter
            ( \a ->
                not (avpType a == extCode && BS.length (avpValue a) >= 1 && BS.index (avpValue a) 0 == extType)
            )
        EvsAttr extCode vid vType ->
          filter
            ( \a ->
                not
                  ( avpType a == extCode
                      && BS.length (avpValue a) >= 6
                      && BS.index (avpValue a) 0 == 26
                      && getWord32BE (avpValue a) 1 == vid
                      && BS.index (avpValue a) 5 == vType
                  )
            )
        TlvChild _ _ -> id
        CustomOid _ -> id

    pruneVsa fmt vid vType avp@(RawAvp 26 body)
      | extractVsaVendorId body == Just vid =
          case decodeVsa fmt body of
            Right (_, subs) ->
              let kept = [(t, v) | (t, v) <- subs, t /= vType]
               in [a | (t, v) <- kept, Right a <- [encodeVsa fmt vid t v]]
            Left _ -> [avp]
      | otherwise = [avp]
    pruneVsa _ _ _ avp = [avp]

-- RFC 8044 & RFC 2868 Typed Value Codecs

-- | Encode a typed 'AttrValue' into raw wire bytes according to its 't:AttrDef'
-- (enforcing RFC 2868 tags and fixed-length constraints when present).
encodeAttrValue :: AttrDef -> AttrValue -> Either CodecError ByteString
encodeAttrValue def val = do
  bs <-
    if flagHasTag (adFlags def)
      then encodeTaggedAttrValue def val
      else encodeUntaggedAttrValue def val
  case adFixedLength def of
    Just expected | BS.length bs /= expected ->
      Left (CodecInvalidValueLength (adName def) expected (BS.length bs))
    _ -> Right bs

encodeTaggedAttrValue :: AttrDef -> AttrValue -> Either CodecError ByteString
encodeTaggedAttrValue def (ValTagged tag inner) = encodeWithTag def tag inner
encodeTaggedAttrValue def inner = encodeWithTag def 0 inner

encodeWithTag :: AttrDef -> Word8 -> AttrValue -> Either CodecError ByteString
encodeWithTag def tag inner =
  case adType def of
    DtInteger -> encodeTagged24 tag inner
    DtEnum -> encodeTagged24 tag inner
    DtText ->
      case inner of
        ValText txt -> Right (prefixStringTag tag (TE.encodeUtf8 txt))
        ValOctets bs -> Right (prefixStringTag tag bs)
        _ -> Left (CodecTypeMismatch (adName def) "Expected ValText for tagged string")
    _ -> prefixStringTag tag <$> encodeUntaggedAttrValue def inner
  where
    encodeTagged24 t (ValWord32 w) =
      Right $
        BS.pack
          [ t .&. 0x1f
          , fromIntegral ((w `shiftR` 16) .&. 0xff)
          , fromIntegral ((w `shiftR` 8) .&. 0xff)
          , fromIntegral (w .&. 0xff)
          ]
    encodeTagged24 _ _ =
      Left (CodecTypeMismatch (adName def) "Expected ValWord32 for tagged integer")

    prefixStringTag t bs
      | t >= 1 && t <= 0x1f = BS.cons t bs
      | otherwise =
          case BS.uncons bs of
            Just (b0, _) | b0 <= 0x1f -> BS.cons 0x00 bs
            _ -> bs

encodeUntaggedAttrValue :: AttrDef -> AttrValue -> Either CodecError ByteString
encodeUntaggedAttrValue def val =
  case (adType def, val) of
    (DtText, ValText t) -> Right (TE.encodeUtf8 t)
    (DtText, ValOctets bs) -> Right bs
    (DtOctets, ValOctets bs) -> Right bs
    (DtOctets, ValText t) -> Right (TE.encodeUtf8 t)
    (DtConcat, ValOctets bs) -> Right bs
    (DtConcat, ValText t) -> Right (TE.encodeUtf8 t)
    (DtInteger, ValWord32 w) -> Right (putWord32BE w)
    (DtEnum, ValWord32 w) -> Right (putWord32BE w)
    (DtTime, ValTime w) -> Right (putWord32BE w)
    (DtTime, ValWord32 w) -> Right (putWord32BE w)
    (DtByte, ValWord8 w) -> Right (BS.singleton w)
    (DtShort, ValWord16 w) -> Right (putWord16BE w)
    (DtInteger64, ValWord64 w) -> Right (putWord64BE w)
    (DtSigned, ValInt32 i) -> Right (putWord32BE (fromIntegral i))
    (DtIPv4Addr, ValIPv4 (IPv4 w)) -> Right (putWord32BE w)
    (DtIPv4Addr, ValWord32 w) -> Right (putWord32BE w)
    (DtIPv4Prefix, ValIPv4Prefix (IPv4Prefix pLen (IPv4 w))) ->
      Right (BS.pack [0x00, pLen] <> putWord32BE w)
    (DtIPv6Addr, ValIPv6 (IPv6 bs))
      | BS.length bs == 16 -> Right bs
      | otherwise -> Left (CodecInvalidValueLength (adName def) 16 (BS.length bs))
    (DtIPv6Prefix, ValIPv6Prefix (IPv6Prefix pLen bs))
      | BS.length bs <= 16 -> Right (BS.pack [0x00, pLen] <> bs)
      | otherwise -> Left (CodecInvalidValueLength (adName def) 16 (BS.length bs))
    (DtIfId, ValIFID w) -> Right (putWord64BE w)
    (DtIfId, ValWord64 w) -> Right (putWord64BE w)
    (DtEther, ValEther (MacAddr bs))
      | BS.length bs == 6 -> Right bs
      | otherwise -> Left (CodecInvalidValueLength (adName def) 6 (BS.length bs))
    (DtTlv, ValTlv entries) -> encodeTlvEntries entries
    (DtComboIp, ValIPv4 (IPv4 w)) -> Right (putWord32BE w)
    (DtComboIp, ValIPv6 (IPv6 bs)) | BS.length bs == 16 -> Right bs
    (_, ValOctets bs) -> Right bs
    _ -> Left (CodecTypeMismatch (adName def) ("Cannot encode value for type " <> T.pack (show (adType def))))

-- | Decode raw wire bytes into a typed 'AttrValue' according to its 't:AttrDef'
-- (handling RFC 2868 tags and validating fixed-length constraints).
decodeAttrValue :: AttrDef -> ByteString -> Either CodecError AttrValue
decodeAttrValue def bs = do
  case adFixedLength def of
    Just expected | BS.length bs /= expected ->
      Left (CodecInvalidValueLength (adName def) expected (BS.length bs))
    _ -> pure ()
  if flagHasTag (adFlags def)
    then decodeTaggedAttrValue def bs
    else decodeUntaggedAttrValue def bs

decodeTaggedAttrValue :: AttrDef -> ByteString -> Either CodecError AttrValue
decodeTaggedAttrValue def bs =
  case adType def of
    DtInteger -> decodeTagged24 bs
    DtEnum -> decodeTagged24 bs
    DtText ->
      let (tag, body) = splitStringTag bs
       in case TE.decodeUtf8' body of
            Left _ -> Left (CodecInvalidUtf8 (adName def))
            Right t -> Right (ValTagged tag (ValText t))
    _ ->
      let (tag, body) = splitStringTag bs
       in ValTagged tag <$> decodeUntaggedAttrValue def body
  where
    decodeTagged24 raw
      | BS.length raw /= 4 = Left (CodecInvalidValueLength (adName def) 4 (BS.length raw))
      | otherwise =
          let tag = BS.index raw 0
              val24 =
                (fromIntegral (BS.index raw 1) `shiftL` 16)
                  .|. (fromIntegral (BS.index raw 2) `shiftL` 8)
                  .|. fromIntegral (BS.index raw 3)
           in Right (ValTagged tag (ValWord32 val24))

    splitStringTag raw =
      case BS.uncons raw of
        Just (b0, rest)
          | b0 >= 0x01 && b0 <= 0x1f -> (b0, rest)
          | b0 == 0x00 -> (0, rest)
        _ -> (0, raw)

decodeUntaggedAttrValue :: AttrDef -> ByteString -> Either CodecError AttrValue
decodeUntaggedAttrValue def bs =
  case adType def of
    DtText ->
      case TE.decodeUtf8' bs of
        Left _ -> Left (CodecInvalidUtf8 (adName def))
        Right t -> Right (ValText t)
    DtOctets -> Right (ValOctets bs)
    DtConcat -> Right (ValOctets bs)
    DtInteger -> decodeWord32 ValWord32
    DtEnum -> decodeWord32 ValWord32
    DtTime -> decodeWord32 ValTime
    DtByte ->
      if BS.length bs /= 1
        then Left (CodecInvalidValueLength (adName def) 1 (BS.length bs))
        else Right (ValWord8 (BS.index bs 0))
    DtShort ->
      if BS.length bs /= 2
        then Left (CodecInvalidValueLength (adName def) 2 (BS.length bs))
        else Right (ValWord16 (getWord16BE bs 0))
    DtInteger64 ->
      if BS.length bs /= 8
        then Left (CodecInvalidValueLength (adName def) 8 (BS.length bs))
        else Right (ValWord64 (getWord64BE bs 0))
    DtSigned ->
      if BS.length bs /= 4
        then Left (CodecInvalidValueLength (adName def) 4 (BS.length bs))
        else Right (ValInt32 (fromIntegral (getWord32BE bs 0)))
    DtIPv4Addr ->
      if BS.length bs /= 4
        then Left (CodecInvalidValueLength (adName def) 4 (BS.length bs))
        else Right (ValIPv4 (IPv4 (getWord32BE bs 0)))
    DtIPv4Prefix ->
      if BS.length bs /= 6
        then Left (CodecInvalidValueLength (adName def) 6 (BS.length bs))
        else Right (ValIPv4Prefix (IPv4Prefix (BS.index bs 1) (IPv4 (getWord32BE bs 2))))
    DtIPv6Addr ->
      if BS.length bs /= 16
        then Left (CodecInvalidValueLength (adName def) 16 (BS.length bs))
        else Right (ValIPv6 (IPv6 bs))
    DtIPv6Prefix ->
      if BS.length bs < 2 || BS.length bs > 18
        then Left (CodecInvalidValueLength (adName def) 18 (BS.length bs))
        else Right (ValIPv6Prefix (IPv6Prefix (BS.index bs 1) (BS.drop 2 bs)))
    DtIfId ->
      if BS.length bs /= 8
        then Left (CodecInvalidValueLength (adName def) 8 (BS.length bs))
        else Right (ValIFID (getWord64BE bs 0))
    DtEther ->
      if BS.length bs /= 6
        then Left (CodecInvalidValueLength (adName def) 6 (BS.length bs))
        else Right (ValEther (MacAddr bs))
    DtTlv -> ValTlv <$> decodeTlvEntries bs
    DtComboIp
      | BS.length bs == 4 -> Right (ValIPv4 (IPv4 (getWord32BE bs 0)))
      | BS.length bs == 16 -> Right (ValIPv6 (IPv6 bs))
      | otherwise -> Left (CodecInvalidValueLength (adName def) 4 (BS.length bs))
    DtVsa -> Right (ValOctets bs)
    DtEvs -> Right (ValOctets bs)
  where
    decodeWord32 ctor =
      if BS.length bs /= 4
        then Left (CodecInvalidValueLength (adName def) 4 (BS.length bs))
        else Right (ctor (getWord32BE bs 0))

-- | Format an 'AttrValue' as human-readable text, resolving dictionary @VALUE@ enums.
formatAttrValue :: Dictionary -> Text -> AttrValue -> Text
formatAttrValue dict aName av =
  case av of
    ValText t -> t
    ValWord32 w -> maybe (T.pack (show w)) id (lookupValueName aName (fromIntegral w) dict)
    ValIPv4 (IPv4 w) -> formatIPv4 w
    ValTime w -> T.pack (show w)
    ValTagged t inner -> T.pack (show t) <> ":" <> formatAttrValue dict aName inner
    _ -> T.pack (show av)

-- | Parse a human-readable text value (including dictionary @VALUE@ names) into an 'AttrValue'.
parseAttrValueText :: Dictionary -> Text -> Text -> Maybe AttrValue
parseAttrValueText dict aName raw = do
  def <- lookupByName aName dict
  case adType def of
    DtText -> Just (ValText raw)
    DtOctets -> ValOctets <$> parseOctetsText raw
    DtConcat -> ValOctets <$> parseOctetsText raw
    DtInteger -> parseIntOrEnum
    DtEnum -> parseIntOrEnum
    DtIPv4Addr -> ValIPv4 <$> parseIPv4 raw
    DtIPv6Addr -> ValIPv6 <$> parseIPv6 raw
    DtTime ->
      case reads (T.unpack raw) of
        [(n, "")] -> Just (ValTime n)
        _ -> Nothing
    _ -> ValOctets <$> parseOctetsText raw
  where
    parseOctetsText t
      | "0x" `T.isPrefixOf` T.toLower t = decodeHexBytes (T.drop 2 t)
      | otherwise = Just (TE.encodeUtf8 t)

    decodeHexBytes hexTxt =
      let s = T.unpack hexTxt
       in if even (length s) then BS.pack <$> go s else Nothing
      where
        go [] = Just []
        go (a : b : rest) = do
          hi <- hexVal a
          lo <- hexVal b
          ((hi * 16 + lo) :) <$> go rest
        go [_] = Nothing

        hexVal :: Char -> Maybe Word8
        hexVal c
          | c >= '0' && c <= '9' = Just (fromIntegral (fromEnum c - fromEnum '0'))
          | c >= 'a' && c <= 'f' = Just (fromIntegral (10 + fromEnum c - fromEnum 'a'))
          | c >= 'A' && c <= 'F' = Just (fromIntegral (10 + fromEnum c - fromEnum 'A'))
          | otherwise = Nothing

    parseIntOrEnum =
      case lookupValueNumber aName raw dict of
        Just n -> Just (ValWord32 (fromIntegral n))
        Nothing ->
          case reads (T.unpack raw) of
            [(n, "")] -> Just (ValWord32 n)
            _ -> Nothing
