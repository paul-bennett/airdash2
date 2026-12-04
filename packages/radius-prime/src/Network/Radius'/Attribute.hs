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

import Data.Bits (shiftL, shiftR, testBit, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Int (Int32)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word16, Word32, Word64, Word8)
import Network.ProtoDict.Compile
import Network.ProtoDict.Types
import Network.Radius'.Extended
import Network.Radius'.Types
import Network.Radius'.Wire

-- | Resolve the effective 't:VendorFormat' for a VSA 't:AttrDef', preferring the
-- attribute's own 'adVendorFormat' before falling back to the vendor table and RFC default.
resolveAttrVendorFormat :: Dictionary -> VendorId -> AttrDef -> VendorFormat
resolveAttrVendorFormat dict vid def =
  maybe (maybe defaultVendorFormat vdFormat (lookupVendorById vid dict)) id (adVendorFormat def)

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
-- Handles VSA (including WiMAX continuation), Short-Extended (241–244),
-- Long-Extended (245–246 with M-bit reassembly), and EVS attributes.
decodeAllAttrs :: Dictionary -> Packet -> [DecodedAvp]
decodeAllAttrs dict pkt = goAvps (pktAvps pkt)
  where
    decodeKnown avp def raw
      | flagEncrypt (adFlags def) /= EncryptNone = DecodedKnown def (ValOctets raw)
      | otherwise = either (const (DecodedUnknown avp)) (DecodedKnown def) (decodeAttrValue def raw)

    goAvps [] = []
    goAvps (avp@(RawAvp 26 body) : rest) =
      case extractVsaVendorId body of
        Just vid ->
          let fmt = maybe defaultVendorFormat vdFormat (lookupVendorById vid dict)
           in if vfHasContinuation fmt
                then decodeWimaxRun vid fmt avp rest
                else case decodeVsa fmt body of
                  Right (_, subs) ->
                    map (decodeOneVsaSub fmt vid avp) subs <> goAvps rest
                  Left _ -> DecodedUnknown avp : goAvps rest
        Nothing -> DecodedUnknown avp : goAvps rest
    goAvps (avp@(RawAvp ty body) : rest)
      | isShortExtended ty && BS.length body >= 1 =
          let subTy = BS.index body 0
              payload = BS.drop 1 body
              decoded = decodeExtendedPayload ty subTy avp payload
           in decoded : goAvps rest
      | isLongExtended ty && BS.length body >= 2 =
          let subTy = BS.index body 0
              (chunks, consumedAvps, remaining) = collectLongFragments ty subTy avp rest
           in case chunks of
                Just fullPayload ->
                  decodeExtendedPayload ty subTy avp fullPayload : goAvps remaining
                Nothing ->
                  map DecodedUnknown consumedAvps <> goAvps remaining
      | otherwise =
          case lookupStandardAttr ty dict of
            Just def -> decodeKnown avp def body : goAvps rest
            Nothing -> DecodedUnknown avp : goAvps rest

    decodeOneVsaSub fmt vid origAvp (vType, subVal) =
      let fallbackAvp = either (const origAvp) id (encodeVsa fmt vid vType subVal)
       in case lookupVsaAttr vid vType dict of
            Just def ->
              let effFmt = resolveAttrVendorFormat dict vid def
               in if effFmt == fmt
                    then decodeKnown fallbackAvp def subVal
                    else case decodeVsa effFmt (avpValue origAvp) of
                      Right (_, [(_, altVal)]) -> decodeKnown fallbackAvp def altVal
                      _ -> decodeKnown fallbackAvp def subVal
            Nothing -> DecodedUnknown fallbackAvp

    decodeWimaxRun vid fmt firstAvp rest =
      case decodeVsaFragments fmt (avpValue firstAvp) of
        Left _ -> DecodedUnknown firstAvp : goAvps rest
        Right (_, frags0) ->
          let (allFrags, consumed, remaining) = gatherWimax vid fmt frags0 [firstAvp] rest
           in case reassembleVsaFrags allFrags of
                Right subs -> map (decodeOneVsaSub fmt vid firstAvp) subs <> goAvps remaining
                Left _ -> map DecodedUnknown consumed <> goAvps remaining

    gatherWimax vid fmt frags accAvps remAvps =
      case reverse frags of
        ((_, True, _) : _) ->
          case remAvps of
            (nextAvp@(RawAvp 26 nextBody) : more)
              | extractVsaVendorId nextBody == Just vid ->
                  case decodeVsaFragments fmt nextBody of
                    Right (_, nextFrags) ->
                      gatherWimax vid fmt (frags <> nextFrags) (accAvps <> [nextAvp]) more
                    Left _ -> (frags, accAvps, remAvps)
            _ -> (frags, accAvps, remAvps)
        _ -> (frags, accAvps, remAvps)

    collectLongFragments ty subTy firstAvp rest =
      let body0 = avpValue firstAvp
          more0 = testBit (BS.index body0 1) 7
          chunk0 = BS.drop 2 body0
       in if not more0
            then (Just chunk0, [firstAvp], rest)
            else goFrag [chunk0] [firstAvp] rest
      where
        goFrag _ accAvps [] = (Nothing, reverse accAvps, [])
        goFrag accChunks accAvps (a@(RawAvp t v) : rs)
          | t == ty && BS.length v >= 2 && BS.index v 0 == subTy =
              let more = testBit (BS.index v 1) 7
                  chunk = BS.drop 2 v
               in if more
                    then goFrag (chunk : accChunks) (a : accAvps) rs
                    else (Just (BS.concat (reverse (chunk : accChunks))), reverse (a : accAvps), rs)
          | otherwise = (Nothing, reverse accAvps, a : rs)

    decodeExtendedPayload ty subTy avp payload
      | subTy == 26 && BS.length payload >= 5 =
          let vid = getWord32BE payload 0
              vType = BS.index payload 4
              vVal = BS.drop 5 payload
           in case lookupEvsAttr ty vid vType dict of
                Just def -> decodeKnown avp def vVal
                Nothing -> DecodedUnknown avp
      | otherwise =
          case lookupExtendedAttr ty subTy dict of
            Just def -> decodeKnown avp def payload
            Nothing -> DecodedUnknown avp

reassembleVsaFrags :: [(Word32, Bool, ByteString)] -> Either CodecError [(Word32, ByteString)]
reassembleVsaFrags [] = Right []
reassembleVsaFrags ((vt, False, val) : rest) = ((vt, val) :) <$> reassembleVsaFrags rest
reassembleVsaFrags ((vt, True, val) : rest) = collect vt [val] rest
  where
    collect _ _ [] = Left (CodecInvalidVsa "Unterminated WiMAX continuation fragment")
    collect expected acc ((vt', cont, v) : more)
      | vt' /= expected = Left (CodecInvalidVsa "Interrupted WiMAX continuation fragment")
      | cont = collect expected (v : acc) more
      | otherwise = ((expected, BS.concat (reverse (v : acc))) :) <$> reassembleVsaFrags more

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
      let fmt = resolveAttrVendorFormat dict vid def
       in if vfHasContinuation fmt
            then do
              frags <- collectVendorFrags fmt vid avps
              subs <- reassembleVsaFrags frags
              Right [v | (t, v) <- subs, t == vType]
            else
              let go [] = Right []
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
  where
    collectVendorFrags _ _ [] = Right []
    collectVendorFrags fmt vid (RawAvp 26 body : rest)
      | extractVsaVendorId body == Just vid = do
          (_, fs) <- decodeVsaFragments fmt body
          (fs <>) <$> collectVendorFrags fmt vid rest
      | otherwise = collectVendorFrags fmt vid rest
    collectVendorFrags fmt vid (_ : rest) = collectVendorFrags fmt vid rest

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
encodeRawDefAvps dict def rawVal
  | flagVirtual (adFlags def) =
      Left (CodecTypeMismatch (adName def) "Virtual attribute cannot be wire-encoded")
  | otherwise =
      case adOid def of
        StandardAttr code
          | flagConcat (adFlags def) || adType def == DtConcat ->
              Right (splitConcat code rawVal)
          | BS.length rawVal > maxAvpValueLength ->
              Left (CodecAvpValueTooLong (BS.length rawVal))
          | otherwise -> Right [RawAvp code rawVal]
        VsaAttr vid vType ->
          let fmt = resolveAttrVendorFormat dict vid def
           in encodeVsaFragments fmt vid vType rawVal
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
-- Supports Standard, VSA (including WiMAX continuation), Short-Extended, Long-Extended,
-- Short/Long-Extended EVS, and nested 'TlvChild' attributes.
deleteAttrDef :: Dictionary -> AttrDef -> Packet -> Packet
deleteAttrDef dict def pkt =
  pkt {pktAvps = filterNotMatching (pktAvps pkt)}
  where
    filterNotMatching =
      case adOid def of
        StandardAttr code -> filter (\a -> avpType a /= code)
        VsaAttr vid vType ->
          let fmt = resolveAttrVendorFormat dict vid def
           in if vfHasContinuation fmt
                then pruneWimaxVsa fmt vid vType
                else concatMap (pruneVsa fmt vid vType)
        ExtendedAttr extCode extType ->
          filter
            ( \a ->
                not (avpType a == extCode && BS.length (avpValue a) >= 1 && BS.index (avpValue a) 0 == extType)
            )
        EvsAttr extCode vid vType
          | isLongExtended extCode -> pruneLongEvs extCode vid vType
          | otherwise ->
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
        TlvChild parentOid childType ->
          pruneTlvChild dict parentOid (\entries -> filter (\e -> tlvType e /= childType) entries)
        CustomOid _ -> id

    pruneVsa fmt vid vType avp@(RawAvp 26 body)
      | extractVsaVendorId body == Just vid =
          case decodeVsa fmt body of
            Right (_, subs) ->
              let kept = [(t, v) | (t, v) <- subs, t /= vType]
               in concat [either (const []) id (encodeVsaFragments fmt vid t v) | (t, v) <- kept]
            Left _ -> [avp]
      | otherwise = [avp]
    pruneVsa _ _ _ avp = [avp]

    pruneWimaxVsa fmt vid vType avps = goWimax False avps
      where
        goWimax _ [] = []
        goWimax dropping (avp@(RawAvp 26 body) : rest)
          | extractVsaVendorId body == Just vid =
              case decodeVsaFragments fmt body of
                Left _ -> avp : goWimax False rest
                Right (_, frags) ->
                  let (keptFrags, nextDropping) = filterFrags dropping frags
                      reencoded =
                        case reassembleVsaFrags keptFrags of
                          Right subs -> concat [either (const []) id (encodeVsaFragments fmt vid t v) | (t, v) <- subs]
                          Left _ -> [avp | not (null keptFrags)]
                   in reencoded <> goWimax nextDropping rest
          | otherwise = avp : goWimax dropping rest
        goWimax dropping (avp : rest) = avp : goWimax dropping rest

        filterFrags dr [] = ([], dr)
        filterFrags True ((vt, cont, _) : rs)
          | vt == vType = filterFrags cont rs
          | otherwise = filterFrags False ((vt, cont, BS.empty) : rs)
        filterFrags False (f@(vt, cont, _) : rs)
          | vt == vType = filterFrags cont rs
          | otherwise =
              let (more, endDr) = filterFrags False rs
               in (f : more, endDr)

    pruneLongEvs extCode vid vType = goLong
      where
        goLong [] = []
        goLong (a@(RawAvp t v) : rest)
          | t == extCode && BS.length v >= 2 && BS.index v 0 == 26 =
              let (grp, remaining) = takeLongGroup extCode 26 a rest
                  payload = BS.concat [BS.drop 2 (avpValue x) | x <- grp]
                  matches =
                    BS.length payload >= 5
                      && getWord32BE payload 0 == vid
                      && BS.index payload 4 == vType
               in if matches
                    then goLong remaining
                    else grp <> goLong remaining
          | otherwise = a : goLong rest

takeLongGroup :: Word8 -> Word8 -> RawAvp -> [RawAvp] -> ([RawAvp], [RawAvp])
takeLongGroup extCode extType firstAvp rest =
  if not (testBit (BS.index (avpValue firstAvp) 1) 7)
    then ([firstAvp], rest)
    else go [firstAvp] rest
  where
    go acc [] = (reverse acc, [])
    go acc (a@(RawAvp t v) : rs)
      | t == extCode && BS.length v >= 2 && BS.index v 0 == extType =
          if testBit (BS.index v 1) 7
            then go (a : acc) rs
            else (reverse (a : acc), rs)
      | otherwise = (reverse acc, a : rs)

pruneTlvChild :: Dictionary -> AttrOid -> ([TlvEntry] -> [TlvEntry]) -> [RawAvp] -> [RawAvp]
pruneTlvChild dict parentOid transformEntries =
  case lookupByOid parentOid dict of
    Nothing -> id
    Just parentDef ->
      case parentOid of
        StandardAttr code ->
          concatMap $ \avp@(RawAvp t v) ->
            if t /= code
              then [avp]
              else rewriteTlvBody (Right . (: []) . RawAvp code) avp v
        VsaAttr vid vType ->
          let fmt = resolveAttrVendorFormat dict vid parentDef
           in concatMap $ \avp@(RawAvp t body) ->
                if t == 26 && extractVsaVendorId body == Just vid
                  then case decodeVsa fmt body of
                    Right (_, subs) ->
                      concat
                        [ if st /= vType
                            then either (const []) id (encodeVsaFragments fmt vid st sv)
                            else rewriteTlvBody (encodeVsaFragments fmt vid st) avp sv
                        | (st, sv) <- subs
                        ]
                    Left _ -> [avp]
                  else [avp]
        ExtendedAttr extCode extType
          | isShortExtended extCode ->
              concatMap $ \avp@(RawAvp t v) ->
                if t == extCode && BS.length v >= 1 && BS.index v 0 == extType
                  then rewriteTlvBody (encodeExtendedAvp extCode extType) avp (BS.drop 1 v)
                  else [avp]
          | isLongExtended extCode -> goLongExt extCode extType
          | otherwise -> id
        EvsAttr extCode vid vType
          | isShortExtended extCode ->
              concatMap $ \avp@(RawAvp t v) ->
                if t == extCode && BS.length v >= 6 && BS.index v 0 == 26 && getWord32BE v 1 == vid && BS.index v 5 == vType
                  then rewriteTlvBody (encodeEvsAvp extCode vid vType) avp (BS.drop 6 v)
                  else [avp]
          | isLongExtended extCode -> goLongEvs extCode vid vType
          | otherwise -> id
        TlvChild grandParentOid pChildType ->
          pruneTlvChild dict grandParentOid (concatMap (rewriteNestedEntry pChildType))
        CustomOid _ -> id
  where
    rewriteTlvBody encodeParent origAvp body =
      case decodeTlvEntries body of
        Left _ -> [origAvp]
        Right entries ->
          let kept = transformEntries entries
           in if null kept
                then []
                else case encodeTlvEntries kept >>= encodeParent of
                  Right outAvps -> outAvps
                  Left _ -> [origAvp]

    rewriteNestedEntry pChildType entry@(TlvEntry ty val)
      | ty /= pChildType = [entry]
      | otherwise =
          case decodeTlvEntries val of
            Left _ -> [entry]
            Right subEntries ->
              let kept = transformEntries subEntries
               in if null kept
                    then []
                    else case encodeTlvEntries kept of
                      Right body -> [TlvEntry ty body]
                      Left _ -> [entry]

    goLongExt _ _ [] = []
    goLongExt extCode extType (a@(RawAvp t v) : rest)
      | t == extCode && BS.length v >= 2 && BS.index v 0 == extType =
          let (grp, remaining) = takeLongGroup extCode extType a rest
              payload = BS.concat [BS.drop 2 (avpValue x) | x <- grp]
           in case decodeTlvEntries payload of
                Left _ -> grp <> goLongExt extCode extType remaining
                Right entries ->
                  let kept = transformEntries entries
                   in if null kept
                        then goLongExt extCode extType remaining
                        else case encodeTlvEntries kept >>= encodeExtendedAvp extCode extType of
                          Right outAvps -> outAvps <> goLongExt extCode extType remaining
                          Left _ -> grp <> goLongExt extCode extType remaining
      | otherwise = a : goLongExt extCode extType rest

    goLongEvs _ _ _ [] = []
    goLongEvs extCode vid vType (a@(RawAvp t v) : rest)
      | t == extCode && BS.length v >= 2 && BS.index v 0 == 26 =
          let (grp, remaining) = takeLongGroup extCode 26 a rest
              payload = BS.concat [BS.drop 2 (avpValue x) | x <- grp]
           in if BS.length payload >= 5 && getWord32BE payload 0 == vid && BS.index payload 4 == vType
                then case decodeTlvEntries (BS.drop 5 payload) of
                  Left _ -> grp <> goLongEvs extCode vid vType remaining
                  Right entries ->
                    let kept = transformEntries entries
                     in if null kept
                          then goLongEvs extCode vid vType remaining
                          else case encodeTlvEntries kept >>= encodeEvsAvp extCode vid vType of
                            Right outAvps -> outAvps <> goLongEvs extCode vid vType remaining
                            Left _ -> grp <> goLongEvs extCode vid vType remaining
                else grp <> goLongEvs extCode vid vType remaining
      | otherwise = a : goLongEvs extCode vid vType rest

-- RFC 8044 & RFC 2868 Typed Value Codecs

-- | Encode a typed 'AttrValue' into raw wire bytes according to its 't:AttrDef'
-- (enforcing RFC 2868 tags, non-virtual check, and fixed-length constraints when present).
encodeAttrValue :: AttrDef -> AttrValue -> Either CodecError ByteString
encodeAttrValue def val
  | flagVirtual (adFlags def) =
      Left (CodecTypeMismatch (adName def) "Virtual attribute cannot be wire-encoded")
  | otherwise = do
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
encodeWithTag def tag inner
  | tag > 0x1f =
      Left (CodecTypeMismatch (adName def) ("RFC 2868 tag out of range 0..31: " <> T.pack (show tag)))
  | otherwise =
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
    encodeTagged24 t (ValWord32 w)
      | w > 0x00ffffff =
          Left (CodecTypeMismatch (adName def) ("Tagged 24-bit integer exceeds 0xffffff: " <> T.pack (show w)))
      | otherwise =
          Right $
            BS.pack
              [ t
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
    (DtVsa, ValOctets bs) -> Right bs
    (DtEvs, ValOctets bs) -> Right bs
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
    (DtIPv4Prefix, ValIPv4Prefix (IPv4Prefix pLen (IPv4 w)))
      | pLen <= 32 -> Right (BS.pack [0x00, pLen] <> putWord32BE w)
      | otherwise -> Left (CodecTypeMismatch (adName def) ("IPv4 prefix length exceeds 32: " <> T.pack (show pLen)))
    (DtIPv6Addr, ValIPv6 (IPv6 bs))
      | BS.length bs == 16 -> Right bs
      | otherwise -> Left (CodecInvalidValueLength (adName def) 16 (BS.length bs))
    (DtIPv6Prefix, ValIPv6Prefix (IPv6Prefix pLen bs))
      | pLen > 128 -> Left (CodecTypeMismatch (adName def) ("IPv6 prefix length exceeds 128: " <> T.pack (show pLen)))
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
      | BS.index raw 0 > 0x1f = Left (CodecTypeMismatch (adName def) ("RFC 2868 tag out of range 0..31: " <> T.pack (show (BS.index raw 0))))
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
        else
          let pLen = BS.index bs 1
           in if pLen > 32
                then Left (CodecTypeMismatch (adName def) ("IPv4 prefix length exceeds 32: " <> T.pack (show pLen)))
                else Right (ValIPv4Prefix (IPv4Prefix pLen (IPv4 (getWord32BE bs 2))))
    DtIPv6Addr ->
      if BS.length bs /= 16
        then Left (CodecInvalidValueLength (adName def) 16 (BS.length bs))
        else Right (ValIPv6 (IPv6 bs))
    DtIPv6Prefix ->
      if BS.length bs < 2 || BS.length bs > 18
        then Left (CodecInvalidValueLength (adName def) 18 (BS.length bs))
        else
          let pLen = BS.index bs 1
           in if pLen > 128
                then Left (CodecTypeMismatch (adName def) ("IPv6 prefix length exceeds 128: " <> T.pack (show pLen)))
                else Right (ValIPv6Prefix (IPv6Prefix pLen (BS.drop 2 bs)))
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
    ValWord8 w -> T.pack (show w)
    ValWord16 w -> T.pack (show w)
    ValWord32 w -> maybe (T.pack (show w)) id (lookupValueName aName (fromIntegral w) dict)
    ValWord64 w -> T.pack (show w)
    ValInt32 i -> T.pack (show i)
    ValIPv4 (IPv4 w) -> formatIPv4 w
    ValIPv4Prefix (IPv4Prefix pLen (IPv4 w)) -> formatIPv4 w <> "/" <> T.pack (show pLen)
    ValIPv6 (IPv6 bs) -> formatIPv6Bytes bs
    ValIPv6Prefix (IPv6Prefix pLen bs) -> formatIPv6Bytes (bs <> BS.replicate (max 0 (16 - BS.length bs)) 0) <> "/" <> T.pack (show pLen)
    ValEther (MacAddr bs) -> T.intercalate ":" (map formatHexByte (BS.unpack bs))
    ValIFID w -> T.pack (show w)
    ValTime w -> T.pack (show w)
    ValTagged t inner -> T.pack (show t) <> ":" <> formatAttrValue dict aName inner
    _ -> T.pack (show av)
  where
    formatHexByte :: Word8 -> Text
    formatHexByte b =
      let hi = hexDigit (b `shiftR` 4)
          lo = hexDigit (b .&. 0x0f)
       in T.pack [hi, lo]

    hexDigit :: Word8 -> Char
    hexDigit n
      | n < 10 = toEnum (fromEnum '0' + fromIntegral n)
      | otherwise = toEnum (fromEnum 'a' + fromIntegral (n - 10))

    formatIPv6Bytes :: ByteString -> Text
    formatIPv6Bytes bs
      | BS.length bs /= 16 = T.pack (show bs)
      | otherwise =
          let groups = [getWord16BE bs (i * 2) | i <- [0 .. 7]]
           in T.intercalate ":" (map formatHextet groups)

    formatHextet :: Word16 -> Text
    formatHextet 0 = "0"
    formatHextet w =
      let digits =
            [ hexDigit (fromIntegral ((w `shiftR` 12) .&. 0xf))
            , hexDigit (fromIntegral ((w `shiftR` 8) .&. 0xf))
            , hexDigit (fromIntegral ((w `shiftR` 4) .&. 0xf))
            , hexDigit (fromIntegral (w .&. 0xf))
            ]
       in T.pack (dropWhile (== '0') digits)

-- | Parse a human-readable text value (including dictionary @VALUE@ names) into an 'AttrValue'.
-- Uses strict decimal parsing without accepting whitespace, parentheses, hex/octal prefixes, or wrapping.
parseAttrValueText :: Dictionary -> Text -> Text -> Maybe AttrValue
parseAttrValueText dict aName raw = do
  def <- lookupByName aName dict
  case adType def of
    DtText -> Just (ValText raw)
    DtOctets -> ValOctets <$> parseOctetsText raw
    DtConcat -> ValOctets <$> parseOctetsText raw
    DtVsa -> ValOctets <$> parseOctetsText raw
    DtEvs -> ValOctets <$> parseOctetsText raw
    DtInteger -> parseIntOrEnum
    DtEnum -> parseIntOrEnum
    DtByte -> ValWord8 <$> parseStrictUnsigned (maxBound :: Word8) raw
    DtShort -> ValWord16 <$> parseStrictUnsigned (maxBound :: Word16) raw
    DtInteger64 -> ValWord64 <$> parseStrictUnsigned (maxBound :: Word64) raw
    DtIfId -> ValIFID <$> parseStrictUnsigned (maxBound :: Word64) raw
    DtSigned -> ValInt32 <$> parseStrictInt32 raw
    DtIPv4Addr -> ValIPv4 <$> parseIPv4 raw
    DtIPv6Addr -> ValIPv6 <$> parseIPv6 raw
    DtComboIp ->
      case parseIPv4 raw of
        Just v4 -> Just (ValIPv4 v4)
        Nothing -> ValIPv6 <$> parseIPv6 raw
    DtTime -> ValTime <$> parseStrictUnsigned (maxBound :: Word32) raw
    DtIPv4Prefix ->
      case T.splitOn "/" raw of
        [ipTxt, pTxt] -> do
          ip <- parseIPv4 ipTxt
          pLen <- parseStrictUnsigned (32 :: Word8) pTxt
          Just (ValIPv4Prefix (IPv4Prefix pLen ip))
        _ -> Nothing
    DtIPv6Prefix ->
      case T.splitOn "/" raw of
        [ipTxt, pTxt] -> do
          IPv6 bs <- parseIPv6 ipTxt
          pLen <- parseStrictUnsigned (128 :: Word8) pTxt
          Just (ValIPv6Prefix (IPv6Prefix pLen bs))
        _ -> Nothing
    DtEther ->
      let parts = T.splitOn ":" raw
       in if length parts == 6
            then ValEther . MacAddr . BS.pack <$> traverse decodeHexByte2 parts
            else Nothing
    DtTlv -> Nothing
  where
    parseOctetsText t
      | "0x" `T.isPrefixOf` T.toLower t = decodeHexBytes (T.drop 2 t)
      | otherwise = Just (TE.encodeUtf8 t)

    decodeHexByte2 t =
      case T.unpack t of
        [a, b] -> do
          hi <- hexVal a
          lo <- hexVal b
          Just (hi * 16 + lo)
        _ -> Nothing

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

    isAsciiDigit c = c >= '0' && c <= '9'

    parseStrictUnsigned :: Integral a => a -> Text -> Maybe a
    parseStrictUnsigned limit txt
      | T.null txt || not (T.all isAsciiDigit txt) = Nothing
      | otherwise =
          let n = T.foldl' (\acc c -> acc * 10 + fromIntegral (fromEnum c - fromEnum '0')) (0 :: Integer) txt
           in if n <= fromIntegral limit then Just (fromIntegral n) else Nothing

    parseStrictInt32 :: Text -> Maybe Int32
    parseStrictInt32 txt =
      case T.uncons txt of
        Just ('-', rest)
          | not (T.null rest) && T.all isAsciiDigit rest ->
              let mag = T.foldl' (\acc c -> acc * 10 + fromIntegral (fromEnum c - fromEnum '0')) (0 :: Integer) rest
                  signedVal = negate mag
               in if signedVal >= fromIntegral (minBound :: Int32) && signedVal <= fromIntegral (maxBound :: Int32)
                    then Just (fromIntegral signedVal)
                    else Nothing
        _ -> do
          w <- parseStrictUnsigned (fromIntegral (maxBound :: Int32) :: Word32) txt
          Just (fromIntegral w)

    parseIntOrEnum =
      case lookupValueNumber aName raw dict of
        Just n
          | n >= 0 && n <= fromIntegral (maxBound :: Word32) -> Just (ValWord32 (fromIntegral n))
          | otherwise -> Nothing
        Nothing -> ValWord32 <$> parseStrictUnsigned (maxBound :: Word32) raw
