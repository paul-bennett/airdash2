{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TemplateHaskellQuotes #-}

-- |
-- Module      : Network.Radius'.TH
-- Description : Template Haskell compile-time RADIUS dictionary binding generator
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Loads FreeRADIUS-style dictionaries at compile time via Template Haskell,
-- tracks transitive source files for incremental recompilation, lifts the
-- compiled 't:Dictionary', and generates typed getter, setter, mutator, and
-- enumerated @VALUE@ bindings.
module Network.Radius'.TH
  ( CodegenOptions (..)
  , defaultCodegenOptions
  , generateDictionaryBindings
  , generateDictionaryBindingsWith

    -- * Runtime helpers referenced by generated code
  , thGetFirst
  , thGetAll
  , thSetAttr
  , thAddAttr
  , thDeleteAttr
  , thGetDecrypted
  , thSetEncrypted
  , thAddEncrypted
  , thLookupValueName
  , unwrapText
  , unwrapOctets
  , unwrapWord32
  , unwrapWord64
  , unwrapInt32
  , unwrapWord16
  , unwrapWord8
  , unwrapIPv4
  , unwrapIPv4Prefix
  , unwrapIPv6
  , unwrapIPv6Prefix
  , unwrapMacAddr
  , unwrapTlv
  , unwrapTagged
  ) where

import Data.ByteString (ByteString)
import Data.Char (isAlpha, isAlphaNum, toLower, toUpper)
import Data.Int (Int32)
import Data.List (sortOn)
import Data.Map.Strict qualified as Map
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word16, Word32, Word64, Word8)
import Language.Haskell.TH
import Language.Haskell.TH.Syntax (Lift (..), addDependentFile)
import Network.ProtoDict
import Network.Radius'.Attribute
import Network.Radius'.Crypto (addEncryptedAttr, getDecryptedAttr, setEncryptedAttr)
import Network.Radius'.Types

-- | Configuration options controlling Template Haskell dictionary binding generation.
data CodegenOptions = CodegenOptions
  { cgDictBindingName :: !String
  -- ^ Haskell identifier name for the lifted 't:Dictionary' binding (default @"radiusDictionary"@).
  , cgIncludeValues :: !Bool
  -- ^ Whether to emit @val<Attr><Val>@ constants and @<attr>Name@ lookup functions for @VALUE@ enums.
  , cgSearchPaths :: ![FilePath]
  -- ^ Additional fallback directories searched when resolving @$INCLUDE@ directives.
  }
  deriving stock (Eq, Show)

-- | Default 't:CodegenOptions' emitting @"radiusDictionary"@ and all @VALUE@ bindings.
defaultCodegenOptions :: CodegenOptions
defaultCodegenOptions =
  CodegenOptions
    { cgDictBindingName = "radiusDictionary"
    , cgIncludeValues = True
    , cgSearchPaths = []
    }

-- | Read a FreeRADIUS-style dictionary file (plus all transitive @$INCLUDE@s)
-- at compile time, register every source file via 'addDependentFile', lift the
-- compiled 't:Dictionary', and generate typed bindings:
--
--   * @attr<Name> :: AttrDef@
--   * @get<Name> :: Packet -> Either CodecError (Maybe <Type>)@
--   * @get<Name>s :: Packet -> Either CodecError [<Type>]@
--   * @set<Name> :: <Type> -> Packet -> Either CodecError Packet@
--   * @add<Name> :: <Type> -> Packet -> Either CodecError Packet@
--   * @delete<Name> :: Packet -> Packet@
--   * @val<Attr><Val> :: Word32@
--   * @<attr>Name :: Word32 -> Maybe Text@
generateDictionaryBindings :: FilePath -> Q [Dec]
generateDictionaryBindings = generateDictionaryBindingsWith defaultCodegenOptions

-- | Like 'generateDictionaryBindings', parameterized by custom 't:CodegenOptions'.
generateDictionaryBindingsWith :: CodegenOptions -> FilePath -> Q [Dec]
generateDictionaryBindingsWith opts entryPath = do
  res <- runIO (loadDictionaryWithPaths (cgSearchPaths opts) entryPath)
  loaded <-
    case res of
      Left err -> fail ("Network.Radius'.TH: failed to load dictionary " <> entryPath <> ": " <> show err)
      Right ld -> pure ld
  mapM_ addDependentFile (ldSourceFiles loaded)

  let dict = ldDictionary loaded
      dictName = mkName (cgDictBindingName opts)
  dictExp <- lift dict
  let dictSig = SigD dictName (ConT ''Dictionary)
      dictPrag = PragmaD (InlineP dictName NoInline FunLike AllPhases)
      dictDef = ValD (VarP dictName) (NormalB dictExp) []

  let attrs = sortOn (\a -> (adOid a, adName a)) (allAttributes dict)
  (usedNames, attrDecs) <- genAttrs dictName (Set.singleton (cgDictBindingName opts)) attrs
  valDecs <-
    if cgIncludeValues opts
      then genValues dictName usedNames dict
      else pure []
  pure ([dictSig, dictPrag, dictDef] <> attrDecs <> valDecs)

genAttrs :: Name -> Set String -> [AttrDef] -> Q (Set String, [Dec])
genAttrs _ used [] = pure (used, [])
genAttrs dictName used (def : rest) = do
  let base = pascalIdent (adName def)
      isEnc = flagEncrypt (adFlags def) /= EncryptNone
      candidates =
        if isEnc
          then ["attr" <> base, "get" <> base, "set" <> base, "add" <> base, "delete" <> base]
          else ["attr" <> base, "get" <> base, "get" <> base <> "s", "set" <> base, "add" <> base, "delete" <> base]
  if null base || any (`Set.member` used) candidates
    then genAttrs dictName used rest
    else do
      let used' = foldl (flip Set.insert) used candidates
      decs <- genSingleAttr dictName base def
      (usedFinal, restDecs) <- genAttrs dictName used' rest
      pure (usedFinal, decs <> restDecs)

genSingleAttr :: Name -> String -> AttrDef -> Q [Dec]
genSingleAttr dictName base def = do
  let attrN = mkName ("attr" <> base)
      getN = mkName ("get" <> base)
      getsN = mkName ("get" <> base <> "s")
      setN = mkName ("set" <> base)
      addN = mkName ("add" <> base)
      delN = mkName ("delete" <> base)
      dictE = VarE dictName
      attrE = VarE attrN

  defExp <- lift def
  let attrSig = SigD attrN (ConT ''AttrDef)
      attrVal = ValD (VarP attrN) (NormalB defExp) []
      eitherTy t = ConT ''Either `AppT` ConT ''CodecError `AppT` t

  pktVar <- newName "pkt"
  let delSig = SigD delN (ArrowT `AppT` ConT ''Packet `AppT` ConT ''Packet)
      delVal =
        FunD
          delN
          [ Clause
              [VarP pktVar]
              (NormalB (VarE 'thDeleteAttr `AppE` dictE `AppE` attrE `AppE` VarE pktVar))
              []
          ]

  if flagEncrypt (adFlags def) /= EncryptNone
    then do
      secVar <- newName "secret"
      authVar <- newName "reqAuth"
      saltVar <- newName "salt2"
      tagVar <- newName "mTag"
      plainVar <- newName "plain"
      let decResTy = ConT ''Maybe `AppT` (TupleT 2 `AppT` (ConT ''Maybe `AppT` ConT ''Word8) `AppT` ConT ''ByteString)
          getSig =
            SigD
              getN
              ( ArrowT
                  `AppT` ConT ''SharedSecret
                  `AppT` (ArrowT `AppT` ConT ''Authenticator `AppT` (ArrowT `AppT` ConT ''Packet `AppT` eitherTy decResTy))
              )
          getVal =
            FunD
              getN
              [ Clause
                  [VarP secVar, VarP authVar, VarP pktVar]
                  ( NormalB
                      ( VarE 'thGetDecrypted
                          `AppE` dictE
                          `AppE` attrE
                          `AppE` VarE secVar
                          `AppE` VarE authVar
                          `AppE` VarE pktVar
                      )
                  )
                  []
              ]
          encFnTy =
            ArrowT
              `AppT` ConT ''SharedSecret
              `AppT` ( ArrowT
                         `AppT` ConT ''Authenticator
                         `AppT` ( ArrowT
                                    `AppT` ConT ''ByteString
                                    `AppT` ( ArrowT
                                               `AppT` (ConT ''Maybe `AppT` ConT ''Word8)
                                               `AppT` ( ArrowT
                                                          `AppT` ConT ''ByteString
                                                          `AppT` (ArrowT `AppT` ConT ''Packet `AppT` eitherTy (ConT ''Packet))
                                                      )
                                           )
                                )
                     )
          setSig = SigD setN encFnTy
          setVal =
            FunD
              setN
              [ Clause
                  [VarP secVar, VarP authVar, VarP saltVar, VarP tagVar, VarP plainVar, VarP pktVar]
                  ( NormalB
                      ( VarE 'thSetEncrypted
                          `AppE` dictE
                          `AppE` attrE
                          `AppE` VarE secVar
                          `AppE` VarE authVar
                          `AppE` VarE saltVar
                          `AppE` VarE tagVar
                          `AppE` VarE plainVar
                          `AppE` VarE pktVar
                      )
                  )
                  []
              ]
          addSig = SigD addN encFnTy
          addVal =
            FunD
              addN
              [ Clause
                  [VarP secVar, VarP authVar, VarP saltVar, VarP tagVar, VarP plainVar, VarP pktVar]
                  ( NormalB
                      ( VarE 'thAddEncrypted
                          `AppE` dictE
                          `AppE` attrE
                          `AppE` VarE secVar
                          `AppE` VarE authVar
                          `AppE` VarE saltVar
                          `AppE` VarE tagVar
                          `AppE` VarE plainVar
                          `AppE` VarE pktVar
                      )
                  )
                  []
              ]
      pure [attrSig, attrVal, getSig, getVal, setSig, setVal, addSig, addVal, delSig, delVal]
    else do
      (hsTy, wrapE, unwrapE) <- attrHaskellCodec def
      valVar <- newName "v"
      let getSig = SigD getN (ArrowT `AppT` ConT ''Packet `AppT` eitherTy (ConT ''Maybe `AppT` hsTy))
          getVal =
            FunD
              getN
              [ Clause
                  [VarP pktVar]
                  (NormalB (VarE 'thGetFirst `AppE` unwrapE `AppE` dictE `AppE` attrE `AppE` VarE pktVar))
                  []
              ]

          getsSig = SigD getsN (ArrowT `AppT` ConT ''Packet `AppT` eitherTy (ListT `AppT` hsTy))
          getsVal =
            FunD
              getsN
              [ Clause
                  [VarP pktVar]
                  (NormalB (VarE 'thGetAll `AppE` unwrapE `AppE` dictE `AppE` attrE `AppE` VarE pktVar))
                  []
              ]

          setSig = SigD setN (ArrowT `AppT` hsTy `AppT` (ArrowT `AppT` ConT ''Packet `AppT` eitherTy (ConT ''Packet)))
          setVal =
            FunD
              setN
              [ Clause
                  [VarP valVar, VarP pktVar]
                  (NormalB (VarE 'thSetAttr `AppE` wrapE `AppE` dictE `AppE` attrE `AppE` VarE valVar `AppE` VarE pktVar))
                  []
              ]

          addSig = SigD addN (ArrowT `AppT` hsTy `AppT` (ArrowT `AppT` ConT ''Packet `AppT` eitherTy (ConT ''Packet)))
          addVal =
            FunD
              addN
              [ Clause
                  [VarP valVar, VarP pktVar]
                  (NormalB (VarE 'thAddAttr `AppE` wrapE `AppE` dictE `AppE` attrE `AppE` VarE valVar `AppE` VarE pktVar))
                  []
              ]

      pure [attrSig, attrVal, getSig, getVal, getsSig, getsVal, setSig, setVal, addSig, addVal, delSig, delVal]

attrHaskellCodec :: AttrDef -> Q (Type, Exp, Exp)
attrHaskellCodec def
  | flagHasTag (adFlags def) = do
      (innerTy, innerWrap, innerUnwrap) <- baseTypeCodec (adType def)
      let pairTy = TupleT 2 `AppT` ConT ''Word8 `AppT` innerTy
      tVar <- newName "t"
      xVar <- newName "x"
      let wrapE = LamE [TupP [VarP tVar, VarP xVar]] (ConE 'ValTagged `AppE` VarE tVar `AppE` (innerWrap `AppE` VarE xVar))
          unwrapE = VarE 'unwrapTagged `AppE` innerUnwrap
      pure (pairTy, wrapE, unwrapE)
  | otherwise = baseTypeCodec (adType def)

baseTypeCodec :: DataType -> Q (Type, Exp, Exp)
baseTypeCodec dt =
  case dt of
    DtText -> pure (ConT ''Text, ConE 'ValText, VarE 'unwrapText)
    DtOctets -> pure (ConT ''ByteString, ConE 'ValOctets, VarE 'unwrapOctets)
    DtConcat -> pure (ConT ''ByteString, ConE 'ValOctets, VarE 'unwrapOctets)
    DtInteger -> pure (ConT ''Word32, ConE 'ValWord32, VarE 'unwrapWord32)
    DtEnum -> pure (ConT ''Word32, ConE 'ValWord32, VarE 'unwrapWord32)
    DtTime -> pure (ConT ''Word32, ConE 'ValTime, VarE 'unwrapWord32)
    DtByte -> pure (ConT ''Word8, ConE 'ValWord8, VarE 'unwrapWord8)
    DtShort -> pure (ConT ''Word16, ConE 'ValWord16, VarE 'unwrapWord16)
    DtInteger64 -> pure (ConT ''Word64, ConE 'ValWord64, VarE 'unwrapWord64)
    DtIfId -> pure (ConT ''Word64, ConE 'ValIFID, VarE 'unwrapWord64)
    DtSigned -> pure (ConT ''Int32, ConE 'ValInt32, VarE 'unwrapInt32)
    DtIPv4Addr -> pure (ConT ''IPv4, ConE 'ValIPv4, VarE 'unwrapIPv4)
    DtIPv4Prefix -> pure (ConT ''IPv4Prefix, ConE 'ValIPv4Prefix, VarE 'unwrapIPv4Prefix)
    DtIPv6Addr -> pure (ConT ''IPv6, ConE 'ValIPv6, VarE 'unwrapIPv6)
    DtIPv6Prefix -> pure (ConT ''IPv6Prefix, ConE 'ValIPv6Prefix, VarE 'unwrapIPv6Prefix)
    DtEther -> pure (ConT ''MacAddr, ConE 'ValEther, VarE 'unwrapMacAddr)
    DtTlv -> pure (ListT `AppT` ConT ''TlvEntry, ConE 'ValTlv, VarE 'unwrapTlv)
    _ -> pure (ConT ''AttrValue, VarE 'id, ConE 'Right)

genValues :: Name -> Set String -> Dictionary -> Q [Dec]
genValues dictName initUsed dict = do
  let groups =
        [ (attrN, Map.toList valMap)
        | (attrKeyLower, valMap) <- Map.toList (dictValuesByAttr dict)
        , let attrN = maybe attrKeyLower adName (Map.lookup attrKeyLower (dictByName dict))
        ]
  goGroups initUsed groups
  where
    goGroups _ [] = pure []
    goGroups used ((attrN, vals) : rest) = do
      (used1, valDecs) <- goVals used attrN vals
      -- Also generate enum reverse-lookup function: e.g. serviceTypeName :: Word32 -> Maybe Text
      let fnIdent = lowerFirst (pascalIdent attrN) <> "Name"
      (used2, fnDecs) <-
        if Set.member fnIdent used1 || null (pascalIdent attrN)
          then pure (used1, [])
          else do
            let fnN = mkName fnIdent
            wVar <- newName "w"
            let sig = SigD fnN (ArrowT `AppT` ConT ''Word32 `AppT` (ConT ''Maybe `AppT` ConT ''Text))
                attrLit = LitE (StringL (T.unpack attrN))
                body = VarE 'thLookupValueName `AppE` VarE dictName `AppE` (VarE 'T.pack `AppE` attrLit) `AppE` VarE wVar
                def = FunD fnN [Clause [VarP wVar] (NormalB body) []]
            pure (Set.insert fnIdent used1, [sig, def])
      restDecs <- goGroups used2 rest
      pure (valDecs <> fnDecs <> restDecs)

    goVals used _ [] = pure (used, [])
    goVals used attrN ((num, valN) : rest) = do
      let ident = "val" <> pascalIdent attrN <> pascalIdent valN
      if Set.member ident used || num < 0 || num > fromIntegral (maxBound :: Word32)
        then goVals used attrN rest
        else do
          let n = mkName ident
              w32 = fromIntegral num :: Word32
              sig = SigD n (ConT ''Word32)
              val = ValD (VarP n) (NormalB (LitE (IntegerL (fromIntegral w32)))) []
          (used', restDecs) <- goVals (Set.insert ident used) attrN rest
          pure (used', sig : val : restDecs)

-- | Convert a FreeRADIUS identifier like @NAS-IP-Address@ -> @NasIpAddress@
-- and @User-Name@ -> @UserName@.
pascalIdent :: Text -> String
pascalIdent =
  concatMap capWord
    . filter (not . null)
    . splitNonAlphaNum
    . T.unpack
  where
    splitNonAlphaNum [] = []
    splitNonAlphaNum s =
      let (w, rest) = span isAlphaNum s
          (_, next) = break isAlphaNum rest
       in w : splitNonAlphaNum next
    capWord [] = []
    capWord (c : cs) = toUpper c : map toLower cs

lowerFirst :: String -> String
lowerFirst [] = []
lowerFirst (c : cs)
  | isAlpha c = toLower c : cs
  | otherwise = 'v' : c : cs

-- Runtime helpers called by generated TH bindings

-- | Runtime helper for generated @get<Attr>@ bindings: decode and unwrap the first matching attribute.
thGetFirst :: (AttrValue -> Either CodecError a) -> Dictionary -> AttrDef -> Packet -> Either CodecError (Maybe a)
thGetFirst unwrap dict def pkt = do
  mAv <- getAttrDef dict def pkt
  traverse unwrap mAv

-- | Runtime helper for generated @get<Attr>s@ bindings: decode and unwrap all matching attributes.
thGetAll :: (AttrValue -> Either CodecError a) -> Dictionary -> AttrDef -> Packet -> Either CodecError [a]
thGetAll unwrap dict def pkt = do
  avs <- getAttrsDef dict def pkt
  traverse unwrap avs

-- | Runtime helper for generated @set<Attr>@ bindings: wrap and replace all occurrences of an attribute.
thSetAttr :: (a -> AttrValue) -> Dictionary -> AttrDef -> a -> Packet -> Either CodecError Packet
thSetAttr wrap dict def val = setAttrDef dict def (wrap val)

-- | Runtime helper for generated @add<Attr>@ bindings: wrap and append an occurrence of an attribute.
thAddAttr :: (a -> AttrValue) -> Dictionary -> AttrDef -> a -> Packet -> Either CodecError Packet
thAddAttr wrap dict def val = addAttrDef dict def (wrap val)

-- | Runtime helper for generated @delete<Attr>@ bindings: remove all occurrences of an attribute.
thDeleteAttr :: Dictionary -> AttrDef -> Packet -> Packet
thDeleteAttr = deleteAttrDef

-- | Runtime helper for generated @get<Attr>@ bindings on encrypted attributes: decrypt using secret and authenticator.
thGetDecrypted ::
  Dictionary ->
  AttrDef ->
  SharedSecret ->
  Authenticator ->
  Packet ->
  Either CodecError (Maybe (Maybe Word8, ByteString))
thGetDecrypted dict def = getDecryptedAttr dict (adOid def)

-- | Runtime helper for generated @set<Attr>@ bindings on encrypted attributes: encrypt and replace using secret and authenticator.
thSetEncrypted ::
  Dictionary ->
  AttrDef ->
  SharedSecret ->
  Authenticator ->
  ByteString ->
  Maybe Word8 ->
  ByteString ->
  Packet ->
  Either CodecError Packet
thSetEncrypted dict def = setEncryptedAttr dict (adOid def)

-- | Runtime helper for generated @add<Attr>@ bindings on encrypted attributes: encrypt and append using secret and authenticator.
thAddEncrypted ::
  Dictionary ->
  AttrDef ->
  SharedSecret ->
  Authenticator ->
  ByteString ->
  Maybe Word8 ->
  ByteString ->
  Packet ->
  Either CodecError Packet
thAddEncrypted dict def = addEncryptedAttr dict (adOid def)

-- | Runtime helper for generated @<attr>Name@ bindings: resolve a numeric enum value to its symbolic name.
thLookupValueName :: Dictionary -> Text -> Word32 -> Maybe Text
thLookupValueName dict attrN w = Network.ProtoDict.lookupValueName attrN (fromIntegral w) dict

-- | Unwrap a 'ValText' attribute value.
unwrapText :: AttrValue -> Either CodecError Text
unwrapText (ValText t) = Right t
unwrapText other = Left (CodecTypeMismatch "Text" (T.pack (show other)))

-- | Unwrap a 'ValOctets' attribute value.
unwrapOctets :: AttrValue -> Either CodecError ByteString
unwrapOctets (ValOctets bs) = Right bs
unwrapOctets other = Left (CodecTypeMismatch "ByteString" (T.pack (show other)))

-- | Unwrap a 'ValWord32' or 'ValTime' attribute value.
unwrapWord32 :: AttrValue -> Either CodecError Word32
unwrapWord32 (ValWord32 w) = Right w
unwrapWord32 (ValTime w) = Right w
unwrapWord32 other = Left (CodecTypeMismatch "Word32" (T.pack (show other)))

-- | Unwrap a 'ValWord64' or 'ValIFID' attribute value.
unwrapWord64 :: AttrValue -> Either CodecError Word64
unwrapWord64 (ValWord64 w) = Right w
unwrapWord64 (ValIFID w) = Right w
unwrapWord64 other = Left (CodecTypeMismatch "Word64" (T.pack (show other)))

-- | Unwrap a 'ValInt32' attribute value.
unwrapInt32 :: AttrValue -> Either CodecError Int32
unwrapInt32 (ValInt32 i) = Right i
unwrapInt32 other = Left (CodecTypeMismatch "Int32" (T.pack (show other)))

-- | Unwrap a 'ValWord16' attribute value.
unwrapWord16 :: AttrValue -> Either CodecError Word16
unwrapWord16 (ValWord16 w) = Right w
unwrapWord16 other = Left (CodecTypeMismatch "Word16" (T.pack (show other)))

-- | Unwrap a 'ValWord8' attribute value.
unwrapWord8 :: AttrValue -> Either CodecError Word8
unwrapWord8 (ValWord8 w) = Right w
unwrapWord8 other = Left (CodecTypeMismatch "Word8" (T.pack (show other)))

-- | Unwrap a 'ValIPv4' attribute value.
unwrapIPv4 :: AttrValue -> Either CodecError IPv4
unwrapIPv4 (ValIPv4 ip) = Right ip
unwrapIPv4 other = Left (CodecTypeMismatch "IPv4" (T.pack (show other)))

-- | Unwrap a 'ValIPv4Prefix' attribute value.
unwrapIPv4Prefix :: AttrValue -> Either CodecError IPv4Prefix
unwrapIPv4Prefix (ValIPv4Prefix p) = Right p
unwrapIPv4Prefix other = Left (CodecTypeMismatch "IPv4Prefix" (T.pack (show other)))

-- | Unwrap a 'ValIPv6' attribute value.
unwrapIPv6 :: AttrValue -> Either CodecError IPv6
unwrapIPv6 (ValIPv6 ip) = Right ip
unwrapIPv6 other = Left (CodecTypeMismatch "IPv6" (T.pack (show other)))

-- | Unwrap a 'ValIPv6Prefix' attribute value.
unwrapIPv6Prefix :: AttrValue -> Either CodecError IPv6Prefix
unwrapIPv6Prefix (ValIPv6Prefix p) = Right p
unwrapIPv6Prefix other = Left (CodecTypeMismatch "IPv6Prefix" (T.pack (show other)))

-- | Unwrap a 'ValEther' MAC address attribute value.
unwrapMacAddr :: AttrValue -> Either CodecError MacAddr
unwrapMacAddr (ValEther m) = Right m
unwrapMacAddr other = Left (CodecTypeMismatch "MacAddr" (T.pack (show other)))

-- | Unwrap a 'ValTlv' attribute value.
unwrapTlv :: AttrValue -> Either CodecError [TlvEntry]
unwrapTlv (ValTlv ts) = Right ts
unwrapTlv other = Left (CodecTypeMismatch "[TlvEntry]" (T.pack (show other)))

-- | Unwrap an RFC 2868 'ValTagged' value (defaulting untagged values to tag @0@) using an inner unwrapper.
unwrapTagged :: (AttrValue -> Either CodecError a) -> AttrValue -> Either CodecError (Word8, a)
unwrapTagged inner (ValTagged t v) = (t,) <$> inner v
unwrapTagged inner v = (0,) <$> inner v
