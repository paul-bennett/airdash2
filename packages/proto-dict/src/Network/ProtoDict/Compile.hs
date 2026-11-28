{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.ProtoDict.Compile
-- Description : Dictionary declaration compiler, merger, and O(log n) lookup API
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Compiles parsed 'DictDecl' streams into immutable 't:Dictionary' indices
-- with resolved vendor/TLV scopes and provides @O(log n)@ lookup helpers for
-- attributes, vendors, enumerated values, and encryption/concatenation metadata.
module Network.ProtoDict.Compile
  ( -- * Compilation & Merging
    compileDeclarations
  , compileTaggedDeclarations
  , mergeDictionaries

    -- * O(log n) Lookup API
  , lookupByOid
  , lookupByName
  , lookupStandardAttr
  , lookupVsaAttr
  , lookupExtendedAttr
  , lookupEvsAttr
  , lookupVendorById
  , lookupVendorByName
  , lookupValueName
  , lookupValueNumber
  , isEncryptedOid
  , lookupEncryptMethod
  , isConcatOid
  , allAttributes
  , allVendors
  , allValuesForAttr
  ) where

import Control.Monad (foldM)
import Data.Map.Strict qualified as Map
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word8)
import Network.ProtoDict.Types

data CompileState = CompileState
  { csDict :: !Dictionary
  , csVendorStack :: ![(VendorDef, Maybe AttrDef)]
  , csTlvStack :: ![AttrDef]
  }

-- | Purely compile a flat list of declarations (without resolving @$INCLUDE@).
compileDeclarations :: FilePath -> [DictDecl] -> Either DictError Dictionary
compileDeclarations src decls =
  compileTaggedDeclarations (map (src,) decls)

-- | Purely compile source-tagged declarations produced by the recursive loader.
compileTaggedDeclarations :: [(FilePath, DictDecl)] -> Either DictError Dictionary
compileTaggedDeclarations taggedDecls = do
  finalState <- foldM step initState taggedDecls
  case (csVendorStack finalState, csTlvStack finalState) of
    ((v, _) : _, _) ->
      Left (DictUnclosedBlock (vdSource v) ("BEGIN-VENDOR " <> vdName v))
    (_, t : _) ->
      Left (DictUnclosedBlock (adSource t) ("BEGIN-TLV " <> adName t))
    ([], []) ->
      Right (csDict finalState)
  where
    initState = CompileState emptyDictionary [] []

    step st (src, decl) =
      case decl of
        DeclInclude _ -> Right st
        DeclOptionalInclude _ -> Right st
        DeclVendor name vid fmt ->
          let vdef = VendorDef name vid fmt src
              d = csDict st
              d' =
                d
                  { dictVendorsById = Map.insert vid vdef (dictVendorsById d)
                  , dictVendorsByName = Map.insert (norm name) vdef (dictVendorsByName d)
                  }
           in Right st {csDict = d'}
        DeclBeginVendor name mParent ->
          case Map.lookup (norm name) (dictVendorsByName (csDict st)) of
            Nothing -> Left (DictUnknownVendor src name)
            Just vdef ->
              let mParentDef = mParent >>= \p -> Map.lookup (norm p) (dictByName (csDict st))
               in Right st {csVendorStack = (vdef, mParentDef) : csVendorStack st}
        DeclEndVendor name ->
          case csVendorStack st of
            (vdef, _) : rest | norm (vdName vdef) == norm name ->
              Right st {csVendorStack = rest}
            _ -> Left (DictUnmatchedEndVendor src name)
        DeclBeginTlv name ->
          case Map.lookup (norm name) (dictByName (csDict st)) of
            Just adef -> Right st {csTlvStack = adef : csTlvStack st}
            Nothing -> Left (DictUnknownTlv src name)
        DeclEndTlv name ->
          case csTlvStack st of
            adef : rest | norm (adName adef) == norm name ->
              Right st {csTlvStack = rest}
            _ -> Left (DictUnmatchedEndTlv src name)
        DeclAttribute name rawOid dt mFixLen flags -> do
          (oid, mVF) <- resolveAttrOid src name rawOid st
          let adef =
                AttrDef
                  { adName = name
                  , adOid = oid
                  , adType = dt
                  , adFixedLength = mFixLen
                  , adFlags = flags
                  , adVendorFormat = mVF
                  , adSource = src
                  }
              d = csDict st
              encOids' =
                if flagEncrypt flags /= EncryptNone
                  then Set.insert oid (dictEncryptedOids d)
                  else dictEncryptedOids d
              encMap' =
                if flagEncrypt flags /= EncryptNone
                  then Map.insert oid (flagEncrypt flags) (dictEncryptedMap d)
                  else dictEncryptedMap d
              concatOids' =
                if flagConcat flags || dt == DtConcat
                  then Set.insert oid (dictConcatOids d)
                  else dictConcatOids d
              d' =
                d
                  { dictByOid = Map.insert oid adef (dictByOid d)
                  , dictByName = Map.insert (norm name) adef (dictByName d)
                  , dictEncryptedOids = encOids'
                  , dictEncryptedMap = encMap'
                  , dictConcatOids = concatOids'
                  }
          Right st {csDict = d'}
        DeclValue attrN valN num ->
          let d = csDict st
              aKey = norm attrN
              vKey = norm valN
              byAttr' = Map.insertWith Map.union aKey (Map.singleton num valN) (dictValuesByAttr d)
              byName' = Map.insertWith Map.union aKey (Map.singleton vKey num) (dictValuesByName d)
           in Right
                st
                  { csDict =
                      d
                        { dictValuesByAttr = byAttr'
                        , dictValuesByName = byName'
                        }
                  }
        DeclDefine k v ->
          let d = csDict st
           in Right st {csDict = d {dictDefines = Map.insert k v (dictDefines d)}}

resolveAttrOid ::
  FilePath ->
  Text ->
  OidPath ->
  CompileState ->
  Either DictError (AttrOid, Maybe VendorFormat)
resolveAttrOid src name rawOid st =
  case csTlvStack st of
    parentAttr : _ ->
      case rawOid of
        [sub] | sub <= 255 ->
          Right (TlvChild (adOid parentAttr) (fromIntegral sub), adVendorFormat parentAttr)
        [] -> Left (DictInvalidOid src name rawOid)
        subs ->
          Right (foldl (\p s -> TlvChild p (fromIntegral s)) (adOid parentAttr) subs, adVendorFormat parentAttr)
    [] ->
      case csVendorStack st of
        (vdef, Just parentExt) : _ ->
          case (adOid parentExt, rawOid) of
            (ExtendedAttr extCode 26, [vSub]) | vSub <= 255 ->
              Right (EvsAttr extCode (vdId vdef) (fromIntegral vSub), Just (vdFormat vdef))
            _ ->
              Right (CustomOid (vdId vdef : rawOid), Just (vdFormat vdef))
        (vdef, Nothing) : _ ->
          case rawOid of
            [vSub] -> Right (VsaAttr (vdId vdef) vSub, Just (vdFormat vdef))
            [] -> Left (DictInvalidOid src name rawOid)
            _ -> Right (CustomOid (26 : vdId vdef : rawOid), Just (vdFormat vdef))
        [] ->
          case rawOid of
            [n] | n <= 255 ->
              Right (StandardAttr (fromIntegral n), Nothing)
            [extCode, extSub]
              | extCode >= 241 && extCode <= 246 && extSub <= 255 ->
                  Right (ExtendedAttr (fromIntegral extCode) (fromIntegral extSub), Nothing)
            [extCode, 26, vid, vSub]
              | extCode >= 241 && extCode <= 246 && vSub <= 255 ->
                  Right (EvsAttr (fromIntegral extCode) vid (fromIntegral vSub), Nothing)
            [26, vid, vSub] ->
              Right (VsaAttr vid vSub, Nothing)
            [extCode, extSub, tlvSub]
              | extCode >= 241 && extCode <= 246 && extSub <= 255 && tlvSub <= 255 ->
                  Right (TlvChild (ExtendedAttr (fromIntegral extCode) (fromIntegral extSub)) (fromIntegral tlvSub), Nothing)
            [] ->
              Left (DictInvalidOid src name rawOid)
            _ ->
              Right (CustomOid rawOid, Nothing)

-- | Merge two compiled dictionaries; right-hand entries take precedence on conflict.
mergeDictionaries :: Dictionary -> Dictionary -> Dictionary
mergeDictionaries a b =
  Dictionary
    { dictByOid = Map.union (dictByOid b) (dictByOid a)
    , dictByName = Map.union (dictByName b) (dictByName a)
    , dictVendorsById = Map.union (dictVendorsById b) (dictVendorsById a)
    , dictVendorsByName = Map.union (dictVendorsByName b) (dictVendorsByName a)
    , dictValuesByAttr = Map.unionWith Map.union (dictValuesByAttr b) (dictValuesByAttr a)
    , dictValuesByName = Map.unionWith Map.union (dictValuesByName b) (dictValuesByName a)
    , dictEncryptedOids = Set.union (dictEncryptedOids a) (dictEncryptedOids b)
    , dictEncryptedMap = Map.union (dictEncryptedMap b) (dictEncryptedMap a)
    , dictConcatOids = Set.union (dictConcatOids a) (dictConcatOids b)
    , dictDefines = Map.union (dictDefines b) (dictDefines a)
    }

-- Fast O(log n) lookup helpers

-- | Look up an attribute definition by its structured 'AttrOid'.
lookupByOid :: AttrOid -> Dictionary -> Maybe AttrDef
lookupByOid oid = Map.lookup oid . dictByOid

-- | Case-insensitive lookup of an attribute definition by name.
lookupByName :: Text -> Dictionary -> Maybe AttrDef
lookupByName name = Map.lookup (norm name) . dictByName

-- | Look up a standard RFC 2865 attribute (@1..255@) by its wire type code.
lookupStandardAttr :: Word8 -> Dictionary -> Maybe AttrDef
lookupStandardAttr code = lookupByOid (StandardAttr code)

-- | Look up a vendor-specific attribute (VSA) by vendor enterprise ID and sub-attribute number.
lookupVsaAttr :: VendorId -> Word32 -> Dictionary -> Maybe AttrDef
lookupVsaAttr vid sub = lookupByOid (VsaAttr vid sub)

-- | Look up an RFC 6929 Extended or Long-Extended attribute by outer code (@241..246@) and extended type.
lookupExtendedAttr :: Word8 -> Word8 -> Dictionary -> Maybe AttrDef
lookupExtendedAttr extCode extType = lookupByOid (ExtendedAttr extCode extType)

-- | Look up an RFC 6929 Extended-Vendor-Specific (EVS) attribute by outer code, vendor ID, and vendor type.
lookupEvsAttr :: Word8 -> VendorId -> Word8 -> Dictionary -> Maybe AttrDef
lookupEvsAttr extCode vid sub = lookupByOid (EvsAttr extCode vid sub)

-- | Look up a vendor definition by its IANA 'VendorId'.
lookupVendorById :: VendorId -> Dictionary -> Maybe VendorDef
lookupVendorById vid = Map.lookup vid . dictVendorsById

-- | Case-insensitive lookup of a vendor definition by vendor name.
lookupVendorByName :: Text -> Dictionary -> Maybe VendorDef
lookupVendorByName name = Map.lookup (norm name) . dictVendorsByName

-- | Resolve a numeric enumerated value to its canonical @VALUE@ name for the given attribute (case-insensitive).
lookupValueName :: Text -> Integer -> Dictionary -> Maybe Text
lookupValueName attrN num dict =
  Map.lookup (norm attrN) (dictValuesByAttr dict) >>= Map.lookup num

-- | Resolve a symbolic @VALUE@ name to its numeric value for the given attribute (both case-insensitive).
lookupValueNumber :: Text -> Text -> Dictionary -> Maybe Integer
lookupValueNumber attrN valN dict =
  Map.lookup (norm attrN) (dictValuesByName dict) >>= Map.lookup (norm valN)

-- | Return 'True' if the given 'AttrOid' requires encryption/decryption (@encrypt=1..3@).
isEncryptedOid :: AttrOid -> Dictionary -> Bool
isEncryptedOid oid = Set.member oid . dictEncryptedOids

-- | Look up the 'EncryptMethod' for an 'AttrOid', defaulting to 'EncryptNone'.
lookupEncryptMethod :: AttrOid -> Dictionary -> EncryptMethod
lookupEncryptMethod oid = Map.findWithDefault EncryptNone oid . dictEncryptedMap

-- | Return 'True' if multiple occurrences of the 'AttrOid' should be concatenated (@concat@ / 'DtConcat').
isConcatOid :: AttrOid -> Dictionary -> Bool
isConcatOid oid = Set.member oid . dictConcatOids

-- | Return all compiled attribute definitions in OID order.
allAttributes :: Dictionary -> [AttrDef]
allAttributes = Map.elems . dictByOid

-- | Return all compiled vendor definitions in vendor-ID order.
allVendors :: Dictionary -> [VendorDef]
allVendors = Map.elems . dictVendorsById

-- | Return all @(numericValue, symbolicName)@ pairs defined for the given attribute (case-insensitive).
allValuesForAttr :: Text -> Dictionary -> [(Integer, Text)]
allValuesForAttr attrN dict =
  maybe [] Map.toList (Map.lookup (norm attrN) (dictValuesByAttr dict))

norm :: Text -> Text
norm = T.toLower
