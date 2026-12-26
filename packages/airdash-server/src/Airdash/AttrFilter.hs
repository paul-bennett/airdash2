{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.AttrFilter
-- Description : Declarative inbound/outbound RADIUS attribute filtering profiles
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure, dictionary-driven allowlist and denylist attribute filter profiles for
-- trust boundaries (clients, routes, and upstreams). Supports standard RADIUS
-- attributes, Vendor-Specific Attributes (by vendor or specific VSA), RFC 6929
-- Short\/Long Extended and EVS attributes, and optional value constraints
-- (exact values, text prefixes, and integer ranges).
module Airdash.AttrFilter
  ( -- * Filter Profile Types
    AttrValueConstraint (..)
  , emptyAttrValueConstraint
  , isValueConstraintEmpty
  , AttrSelector (..)
  , AttrMatcher (..)
  , AttrFilterRuleSet (..)
  , emptyAttrFilterRuleSet
  , AttrFilterProfile (..)
  , emptyAttrFilterProfile
  , StrippedAttr (..)

    -- * Pure Packet Filtering & Validation
  , applyAttrFilter
  , validateAttrFilterProfile
  ) where

import Data.Aeson (FromJSON (..), ToJSON (..), Value (..), object, withObject, (.:?), (.!=), (.=))
import Data.Aeson.Types (Parser)
import Data.Bits (shiftL, testBit, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word32, Word8)
import Network.ProtoDict.Compile
  ( lookupByName
  , lookupByOid
  , lookupValueNumber
  , lookupVendorById
  , lookupVendorByName
  )
import Network.ProtoDict.Types
  ( AttrDef (..)
  , AttrFlags (..)
  , AttrOid (..)
  , Dictionary
  , EncryptMethod (..)
  , VendorDef (..)
  , VendorId
  , defaultVendorFormat
  )
import Network.Radius'.Attribute (decodeAttrValue, formatAttrValue)
import Network.Radius'.Extended (isLongExtended, isShortExtended)
import Network.Radius'.Types (AttrValue (..), IPv4 (..), Packet (..), RawAvp (..), formatIPv4, parseIPv6)
import Network.Radius'.Wire (decodeVsa, encodeVsa, extractVsaVendorId)
import Text.Read (readMaybe)

-- | Optional value constraints attached to an 't:AttrMatcher'.
-- All non-empty constraint fields must be satisfied for an AVP value to match.
data AttrValueConstraint = AttrValueConstraint
  { avcValues :: ![Text]
  -- ^ Exact allowed\/denied values matched against formatted attribute text or dictionary @VALUE@ names.
  , avcPrefixes :: ![Text]
  -- ^ Allowed\/denied text prefixes (e.g., @\"eduroam-\"@, @\"guest-\"@ for @Filter-Id@).
  , avcMinInt :: !(Maybe Integer)
  -- ^ Inclusive minimum integer value (e.g., @Session-Timeout@ or numeric VLAN ID).
  , avcMaxInt :: !(Maybe Integer)
  -- ^ Inclusive maximum integer value.
  }
  deriving stock (Eq, Show)

-- | Unconstrained 't:AttrValueConstraint' matching any attribute value.
emptyAttrValueConstraint :: AttrValueConstraint
emptyAttrValueConstraint = AttrValueConstraint [] [] Nothing Nothing

-- | Return @True@ when no value constraints are configured.
isValueConstraintEmpty :: AttrValueConstraint -> Bool
isValueConstraintEmpty c =
  null (avcValues c)
    && null (avcPrefixes c)
    && avcMinInt c == Nothing
    && avcMaxInt c == Nothing

-- | Attribute identity selector matching standard attributes, VSAs, vendors, or RFC 6929 Extended\/EVS attributes.
data AttrSelector
  = SelectByName !Text
  -- ^ Standard, VSA, or RFC 6929 Extended\/EVS attribute resolved by case-insensitive dictionary name.
  | SelectByVendor !Text
  -- ^ All VSAs (and RFC 6929 EVS attributes) belonging to a vendor (case-insensitive vendor name or numeric enterprise ID).
  | SelectByOid !AttrOid
  -- ^ Explicit structured 'AttrOid'.
  deriving stock (Eq, Show)

-- | Single allowlist or denylist entry pairing an 'AttrSelector' with optional value constraints.
data AttrMatcher = AttrMatcher
  { amSelector :: !AttrSelector
  , amConstraint :: !AttrValueConstraint
  }
  deriving stock (Eq, Show)

parseTextOrList :: Value -> Parser [Text]
parseTextOrList (String s) = pure [s]
parseTextOrList v = parseJSON v

instance FromJSON AttrMatcher where
  parseJSON (String s) =
    let trimmed = T.strip s
     in if T.null trimmed
          then fail "AttrMatcher string cannot be empty"
          else case T.stripPrefix "vendor:" (T.toLower trimmed) of
            Just _ ->
              let vName = T.strip (T.drop (T.length "vendor:") trimmed)
               in if T.null vName
                    then fail "AttrMatcher vendor: selector cannot be empty"
                    else pure (AttrMatcher (SelectByVendor vName) emptyAttrValueConstraint)
            Nothing -> pure (AttrMatcher (SelectByName trimmed) emptyAttrValueConstraint)
  parseJSON (Object o) = do
    mAttr <- o .:? "attr"
    mVendor <- o .:? "vendor"
    sel <-
      case (mAttr, mVendor) of
        (Just a, Nothing)
          | not (T.null (T.strip a)) -> pure (SelectByName (T.strip a))
          | otherwise -> fail "AttrMatcher 'attr' cannot be empty"
        (Nothing, Just v)
          | not (T.null (T.strip v)) -> pure (SelectByVendor (T.strip v))
          | otherwise -> fail "AttrMatcher 'vendor' cannot be empty"
        (Just _, Just _) -> fail "AttrMatcher cannot specify both 'attr' and 'vendor'"
        (Nothing, Nothing) -> fail "AttrMatcher object requires 'attr' or 'vendor'"
    vals <- maybe (pure []) parseTextOrList =<< o .:? "values"
    mValSingle <- o .:? "value"
    prefs <- maybe (pure []) parseTextOrList =<< o .:? "prefixes"
    mPrefSingle <- o .:? "prefix"
    minI <- o .:? "min"
    maxI <- o .:? "max"
    let allVals = maybe vals (: vals) mValSingle
        allPrefs = maybe prefs (: prefs) mPrefSingle
    pure
      AttrMatcher
        { amSelector = sel
        , amConstraint =
            AttrValueConstraint
              { avcValues = allVals
              , avcPrefixes = allPrefs
              , avcMinInt = minI
              , avcMaxInt = maxI
              }
        }
  parseJSON _ = fail "AttrMatcher must be a string or object"

instance ToJSON AttrMatcher where
  toJSON (AttrMatcher sel con) =
    let baseFields =
          case sel of
            SelectByName n -> ["attr" .= n]
            SelectByVendor v -> ["vendor" .= v]
            SelectByOid oid -> ["oid" .= T.pack (show oid)]
        conFields =
          concat
            [ ["values" .= avcValues con | not (null (avcValues con))]
            , ["prefixes" .= avcPrefixes con | not (null (avcPrefixes con))]
            , maybe [] (\m -> ["min" .= m]) (avcMinInt con)
            , maybe [] (\m -> ["max" .= m]) (avcMaxInt con)
            ]
     in object (baseFields <> conFields)

-- | Directional attribute filter rule set combining an optional strict allowlist and optional denylist.
-- When 'afrAllow' is non-empty, only AVPs matching at least one 'afrAllow' entry are kept.
-- Any AVP matching any 'afrDeny' entry is always stripped (deny overrides allow).
data AttrFilterRuleSet = AttrFilterRuleSet
  { afrAllow :: ![AttrMatcher]
  , afrDeny :: ![AttrMatcher]
  }
  deriving stock (Eq, Show)

-- | No-op 't:AttrFilterRuleSet' that permits all attributes.
emptyAttrFilterRuleSet :: AttrFilterRuleSet
emptyAttrFilterRuleSet = AttrFilterRuleSet [] []

instance FromJSON AttrFilterRuleSet where
  parseJSON = withObject "AttrFilterRuleSet" $ \o ->
    AttrFilterRuleSet
      <$> o .:? "allow_attrs" .!= []
      <*> o .:? "deny_attrs" .!= []

instance ToJSON AttrFilterRuleSet where
  toJSON rs =
    object
      [ "allow_attrs" .= afrAllow rs
      , "deny_attrs" .= afrDeny rs
      ]

-- | Named reusable RADIUS attribute filter profile with independent request and reply directions.
data AttrFilterProfile = AttrFilterProfile
  { afpRequest :: !(Maybe AttrFilterRuleSet)
  , afpReply :: !(Maybe AttrFilterRuleSet)
  }
  deriving stock (Eq, Show)

-- | Empty 't:AttrFilterProfile' with neither request nor reply rules configured.
emptyAttrFilterProfile :: AttrFilterProfile
emptyAttrFilterProfile = AttrFilterProfile Nothing Nothing

instance FromJSON AttrFilterProfile where
  parseJSON = withObject "AttrFilterProfile" $ \o -> do
    mReq1 <- o .:? "request"
    mReq2 <- o .:? "request_filter"
    req <-
      case (mReq1, mReq2) of
        (Just _, Just _) -> fail "AttrFilterProfile cannot specify both 'request' and 'request_filter'"
        (Just r, Nothing) -> pure (Just r)
        (Nothing, Just r) -> pure (Just r)
        (Nothing, Nothing) -> pure Nothing
    mRep1 <- o .:? "reply"
    mRep2 <- o .:? "reply_filter"
    rep <-
      case (mRep1, mRep2) of
        (Just _, Just _) -> fail "AttrFilterProfile cannot specify both 'reply' and 'reply_filter'"
        (Just r, Nothing) -> pure (Just r)
        (Nothing, Just r) -> pure (Just r)
        (Nothing, Nothing) -> pure Nothing
    pure (AttrFilterProfile req rep)

instance ToJSON AttrFilterProfile where
  toJSON prof =
    object
      [ "request" .= afpRequest prof
      , "reply" .= afpReply prof
      ]

-- | Audit record describing a single attribute stripped by 'applyAttrFilter'.
data StrippedAttr = StrippedAttr
  { saAttrName :: !Text
  , saOid :: !(Maybe AttrOid)
  , saReason :: !Text
  }
  deriving stock (Eq, Show)

-- | Validate an 't:AttrFilterProfile' for configuration errors (e.g., @min > max@ bounds).
validateAttrFilterProfile :: Text -> AttrFilterProfile -> Either Text ()
validateAttrFilterProfile profName prof = do
  mapM_ (validateRuleSet "request") (afpRequest prof)
  mapM_ (validateRuleSet "reply") (afpReply prof)
  where
    validateRuleSet dir rs = do
      mapM_ (validateMatcher dir) (afrAllow rs)
      mapM_ (validateMatcher dir) (afrDeny rs)

    validateMatcher dir (AttrMatcher _ con) =
      case (avcMinInt con, avcMaxInt con) of
        (Just lo, Just hi)
          | lo > hi ->
              Left
                ( "attr_filters."
                    <> profName
                    <> "."
                    <> dir
                    <> ": min ("
                    <> T.pack (show lo)
                    <> ") cannot exceed max ("
                    <> T.pack (show hi)
                    <> ")"
                )
        _ -> Right ()

-- | Apply a directional 't:AttrFilterRuleSet' to a RADIUS 't:Packet', returning the
-- filtered packet and the list of stripped attributes.
--
-- Handles standard attributes, Vendor-Specific Attributes (including packed
-- multi-sub-VSA @RawAvp 26@ frames), RFC 6929 Short-Extended (241–244),
-- Long-Extended (245–246, grouping M-bit fragmented runs atomically), and EVS
-- attributes. When 'afrAllow' is non-empty, unknown or malformed attributes fail
-- closed and are stripped.
applyAttrFilter :: Dictionary -> AttrFilterRuleSet -> Packet -> (Packet, [StrippedAttr])
applyAttrFilter dict rs pkt
  | null (afrAllow rs) && null (afrDeny rs) = (pkt, [])
  | otherwise =
      let (keptAvps, strippedRev) = goAvps (pktAvps pkt) ([], [])
       in (pkt {pktAvps = reverse keptAvps}, reverse strippedRev)
  where
    hasAllow = not (null (afrAllow rs))

    goAvps [] acc = acc
    goAvps (avp@(RawAvp 26 body) : rest) (kept, stripped) =
      case extractVsaVendorId body of
        Just vid ->
          let fmt = maybe defaultVendorFormat vdFormat (lookupVendorById vid dict)
           in case decodeVsa fmt body of
                Right (_, subs) ->
                  let (keptSubs, subStripped) = filterVsaSubs vid subs
                   in if length keptSubs == length subs
                        then goAvps rest (avp : kept, stripped)
                        else
                          let reencoded =
                                [ a
                                | (vt, vv) <- keptSubs
                                , Right a <- [encodeVsa fmt vid vt vv]
                                ]
                           in goAvps rest (reverse reencoded <> kept, reverse subStripped <> stripped)
                Left _ ->
                  -- Malformed VSA body: fail closed on strict allowlist or if vendor is denied
                  let mDeny = any (\(AttrMatcher sel con) -> isValueConstraintEmpty con && selectorMatchesVendor dict sel vid) (afrDeny rs)
                   in if mDeny
                        then goAvps rest (kept, StrippedAttr ("vsa-" <> T.pack (show vid)) Nothing "denied" : stripped)
                        else
                          if hasAllow
                            then goAvps rest (kept, StrippedAttr ("vsa-" <> T.pack (show vid)) Nothing "not_allowed" : stripped)
                            else goAvps rest (avp : kept, stripped)
        Nothing ->
          if hasAllow
            then goAvps rest (kept, StrippedAttr "Vendor-Specific" (Just (StandardAttr 26)) "not_allowed" : stripped)
            else goAvps rest (avp : kept, stripped)
    goAvps (avp@(RawAvp ty body) : rest) (kept, stripped)
      | isShortExtended ty && BS.length body >= 1 =
          let extType = BS.index body 0
              (oid, mVid, rawVal, fallbackName) =
                if extType == 26 && BS.length body >= 6
                  then
                    let vid = readWord32BE (BS.drop 1 body)
                        evType = BS.index body 5
                     in (EvsAttr ty vid evType, Just vid, BS.drop 6 body, "evs-" <> T.pack (show ty) <> "-" <> T.pack (show vid) <> "-" <> T.pack (show evType))
                  else
                    (ExtendedAttr ty extType, Nothing, BS.drop 1 body, "ext-" <> T.pack (show ty) <> "-" <> T.pack (show extType))
           in case evalDecision oid mVid rawVal fallbackName of
                Nothing -> goAvps rest (avp : kept, stripped)
                Just s -> goAvps rest (kept, s : stripped)
      | isLongExtended ty && BS.length body >= 2 =
          let extType = BS.index body 0
              (fragAvps, afterFrags) = collectLongExtFrags ty extType avp rest
              reassembled = BS.concat [BS.drop 2 (avpValue f) | f <- fragAvps]
              (oid, mVid, rawVal, fallbackName) =
                if extType == 26 && BS.length reassembled >= 5
                  then
                    let vid = readWord32BE reassembled
                        evType = BS.index reassembled 4
                     in (EvsAttr ty vid evType, Just vid, BS.drop 5 reassembled, "evs-" <> T.pack (show ty) <> "-" <> T.pack (show vid) <> "-" <> T.pack (show evType))
                  else
                    (ExtendedAttr ty extType, Nothing, reassembled, "ext-" <> T.pack (show ty) <> "-" <> T.pack (show extType))
           in case evalDecision oid mVid rawVal fallbackName of
                Nothing -> goAvps afterFrags (reverse fragAvps <> kept, stripped)
                Just s -> goAvps afterFrags (kept, s : stripped)
      | otherwise =
          let oid = StandardAttr ty
              fallbackName = "attr-" <> T.pack (show ty)
           in case evalDecision oid Nothing body fallbackName of
                Nothing -> goAvps rest (avp : kept, stripped)
                Just s -> goAvps rest (kept, s : stripped)

    filterVsaSubs :: VendorId -> [(Word32, ByteString)] -> ([(Word32, ByteString)], [StrippedAttr])
    filterVsaSubs vid = go [] []
      where
        go ks ss [] = (reverse ks, reverse ss)
        go ks ss (sub@(vt, vv) : xs) =
          let oid = VsaAttr vid vt
              fallbackName = "vsa-" <> T.pack (show vid) <> "-" <> T.pack (show vt)
           in case evalDecision oid (Just vid) vv fallbackName of
                Nothing -> go (sub : ks) ss xs
                Just s -> go ks (s : ss) xs

    evalDecision :: AttrOid -> Maybe VendorId -> ByteString -> Text -> Maybe StrippedAttr
    evalDecision oid mVid rawVal fallbackName =
      let mDef = lookupByOid oid dict
          attrName = maybe fallbackName adName mDef
          denied = any (matcherMatches dict oid mVid mDef rawVal) (afrDeny rs)
          allowed = not hasAllow || any (matcherMatches dict oid mVid mDef rawVal) (afrAllow rs)
       in if denied
            then Just (StrippedAttr attrName (Just oid) "denied")
            else
              if not allowed
                then Just (StrippedAttr attrName (Just oid) "not_allowed")
                else Nothing

collectLongExtFrags :: Word8 -> Word8 -> RawAvp -> [RawAvp] -> ([RawAvp], [RawAvp])
collectLongExtFrags ty extType firstAvp rest =
  if hasMoreBit (avpValue firstAvp)
    then go [firstAvp] rest
    else ([firstAvp], rest)
  where
    hasMoreBit bs = BS.length bs >= 2 && testBit (BS.index bs 1) 7
    go acc [] = (reverse acc, [])
    go acc (a : xs)
      | avpType a == ty && BS.length (avpValue a) >= 2 && BS.index (avpValue a) 0 == extType =
          let acc' = a : acc
           in if hasMoreBit (avpValue a)
                then go acc' xs
                else (reverse acc', xs)
      | otherwise = (reverse acc, a : xs)

readWord32BE :: ByteString -> Word32
readWord32BE bs =
  (fromIntegral (BS.index bs 0) `shiftL` 24)
    .|. (fromIntegral (BS.index bs 1) `shiftL` 16)
    .|. (fromIntegral (BS.index bs 2) `shiftL` 8)
    .|. fromIntegral (BS.index bs 3)

selectorMatchesVendor :: Dictionary -> AttrSelector -> VendorId -> Bool
selectorMatchesVendor dict (SelectByVendor vTxt) vid =
  case lookupVendorByName vTxt dict of
    Just vd -> vdId vd == vid
    Nothing ->
      case readMaybe (T.unpack vTxt) :: Maybe Word32 of
        Just n -> n == vid
        Nothing -> False
selectorMatchesVendor _ _ _ = False

selectorMatches :: Dictionary -> AttrSelector -> AttrOid -> Maybe VendorId -> Bool
selectorMatches dict sel oid mVid =
  case sel of
    SelectByOid targetOid -> targetOid == oid
    SelectByVendor _ -> maybe False (selectorMatchesVendor dict sel) mVid
    SelectByName nameTxt ->
      case lookupByName nameTxt dict of
        Just def -> adOid def == oid
        Nothing ->
          case readMaybe (T.unpack nameTxt) :: Maybe Word8 of
            Just w -> oid == StandardAttr w
            Nothing -> False

matcherMatches :: Dictionary -> AttrOid -> Maybe VendorId -> Maybe AttrDef -> ByteString -> AttrMatcher -> Bool
matcherMatches dict oid mVid mDef rawVal (AttrMatcher sel con) =
  selectorMatches dict sel oid mVid
    && matchesValueConstraint dict mDef rawVal con

matchesValueConstraint :: Dictionary -> Maybe AttrDef -> ByteString -> AttrValueConstraint -> Bool
matchesValueConstraint dict mDef rawVal con
  | isValueConstraintEmpty con = True
  | Just def <- mDef
  , flagEncrypt (adFlags def) /= EncryptNone =
      -- Cannot evaluate plaintext value constraints on encrypted AVPs; fail closed.
      False
  | otherwise =
      let mVal =
            case mDef of
              Just def -> either (const Nothing) Just (decodeAttrValue def rawVal)
              Nothing -> Just (ValOctets rawVal)
          aName = maybe "" adName mDef
          formatted =
            case mVal of
              Just av ->
                case mDef of
                  Just _ -> formatAttrValue dict aName av
                  Nothing ->
                    case TE.decodeUtf8' rawVal of
                      Right t -> t
                      Left _ -> ""
              Nothing ->
                case TE.decodeUtf8' rawVal of
                  Right t -> t
                  Left _ -> ""
          valsOk =
            null (avcValues con)
              || maybe False (\av -> any (valueEquals dict aName av formatted) (avcValues con)) mVal
          prefsOk =
            null (avcPrefixes con)
              || any (`T.isPrefixOf` formatted) (avcPrefixes con)
          mIntVal = extractInteger mVal formatted
          minOk =
            case avcMinInt con of
              Nothing -> True
              Just lo -> maybe False (>= lo) mIntVal
          maxOk =
            case avcMaxInt con of
              Nothing -> True
              Just hi -> maybe False (<= hi) mIntVal
       in valsOk && prefsOk && minOk && maxOk

valueEquals :: Dictionary -> Text -> AttrValue -> Text -> Text -> Bool
valueEquals dict aName av formatted expected =
  case av of
    ValText t -> t == expected
    ValOctets bs -> bs == TE.encodeUtf8 expected || formatted == expected
    ValWord32 w ->
      T.pack (show w) == expected
        || formatted == expected
        || (not (T.null aName) && lookupValueNumber aName expected dict == Just (fromIntegral w))
    ValWord64 w -> T.pack (show w) == expected || formatted == expected
    ValInt32 i -> T.pack (show i) == expected || formatted == expected
    ValIPv4 (IPv4 w) -> formatIPv4 w == expected
    ValIPv6 ip6 -> formatted == expected || parseIPv6 expected == Just ip6
    ValTagged _ inner ->
      formatted == expected || valueEquals dict aName inner formatted expected
    _ -> formatted == expected

extractInteger :: Maybe AttrValue -> Text -> Maybe Integer
extractInteger mAv formatted =
  case mAv of
    Just (ValWord32 w) -> Just (fromIntegral w)
    Just (ValWord64 w) -> Just (fromIntegral w)
    Just (ValInt32 i) -> Just (fromIntegral i)
    Just (ValTagged _ inner) -> extractInteger (Just inner) formatted
    _ -> readMaybe (T.unpack (T.strip formatted))
