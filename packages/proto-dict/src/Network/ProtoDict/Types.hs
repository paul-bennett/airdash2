{-# LANGUAGE DeriveLift #-}
{-# LANGUAGE TemplateHaskellQuotes #-}

-- |
-- Module      : Network.ProtoDict.Types
-- Description : Core AST, OID, and compiled dictionary types for proto-dict
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Protocol-agnostic data types representing parsed FreeRADIUS-style dictionary
-- declarations, structured RFC 6929 / RFC 8044 attribute OIDs and data types,
-- compiled immutable lookup tables, and loader/compiler diagnostics.
module Network.ProtoDict.Types
  ( -- * Attribute OIDs & RFC 8044 Data Types
    VendorId
  , OidPath
  , AttrOid (..)
  , DataType (..)
  , EncryptMethod (..)
  , AttrFlags (..)
  , defaultAttrFlags
  , VendorFormat (..)
  , defaultVendorFormat

    -- * Dictionary Definitions
  , VendorDef (..)
  , AttrDef (..)
  , ValueDef (..)

    -- * Parsed AST Declarations
  , DictDecl (..)

    -- * Compiled Dictionary
  , Dictionary (..)
  , LoadedDictionary (..)
  , emptyDictionary

    -- * Errors
  , DictError (..)
  ) where

import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Set (Set)
import Data.Set qualified as Set
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word32, Word8)
import GHC.Generics (Generic)
import Language.Haskell.TH.Syntax (Lift (..), Quote)
import Language.Haskell.TH.Syntax qualified as TH

-- | IANA Private Enterprise Number identifying a RADIUS/protocol vendor.
type VendorId = Word32

-- | Dotted numeric OID path as written in a dictionary declaration (e.g. @[241, 26, 311, 1]@).
type OidPath = [Word32]

-- | Structured protocol-agnostic attribute OID aligned with RFC 6929 dotted addressing.
data AttrOid
  = StandardAttr !Word8
  | VsaAttr !VendorId !Word32
  | ExtendedAttr !Word8 !Word8 -- ^ RFC 6929: 241.1 .. 246.255
  | EvsAttr !Word8 !VendorId !Word8 -- ^ RFC 6929: 241.26.vendor.attr
  | TlvChild !AttrOid !Word8 -- ^ Arbitrary nested TLV path
  | CustomOid ![Word32] -- ^ Extensibility for non-RADIUS protocols
  deriving stock (Eq, Ord, Show, Generic, Lift)

-- | Canonical RFC 8044 + FreeRADIUS attribute data types.
data DataType
  = DtInteger
  | DtInteger64
  | DtEnum
  | DtTime
  | DtText
  | DtOctets
  | DtConcat
  | DtIfId
  | DtIPv4Addr
  | DtIPv6Addr
  | DtIPv4Prefix
  | DtIPv6Prefix
  | DtTlv
  | DtVsa
  | DtEvs
  | DtByte
  | DtShort
  | DtSigned
  | DtEther
  | DtComboIp
  deriving stock (Eq, Ord, Show, Enum, Bounded, Generic, Lift)

-- | Encryption method for an attribute (@encrypt=1..3@).
data EncryptMethod
  = EncryptNone
  | EncryptUserPassword -- ^ encrypt=1 (RFC 2865 §5.2)
  | EncryptTunnelPassword -- ^ encrypt=2 (RFC 2868 §3.5 / RFC 2548)
  | EncryptAscend -- ^ encrypt=3 (Ascend Send-Secret)
  deriving stock (Eq, Ord, Show, Enum, Bounded, Generic, Lift)

-- | Attribute modifier flags parsed from a dictionary @ATTRIBUTE@ declaration.
data AttrFlags = AttrFlags
  { flagEncrypt :: !EncryptMethod
  -- ^ Encryption algorithm applied to the attribute value (@encrypt=1..3@).
  , flagHasTag :: !Bool
  -- ^ Whether the attribute carries an RFC 2868 1-octet tag (@has_tag@).
  , flagConcat :: !Bool
  -- ^ Whether multiple occurrences should be concatenated as a single value (@concat@).
  , flagVirtual :: !Bool
  -- ^ Whether the attribute is internal/virtual and never serialized on the wire (@virtual@).
  , flagArray :: !Bool
  -- ^ Whether the value encodes a packed homogeneous array (@array@).
  }
  deriving stock (Eq, Ord, Show, Generic, Lift)

-- | Default 't:AttrFlags' with no encryption and all boolean flags disabled.
defaultAttrFlags :: AttrFlags
defaultAttrFlags =
  AttrFlags
    { flagEncrypt = EncryptNone
    , flagHasTag = False
    , flagConcat = False
    , flagVirtual = False
    , flagArray = False
    }

-- | Wire framing format for a vendor's VSA sub-attributes (@format=typeLen,lengthLen[,c]@).
data VendorFormat = VendorFormat
  { vfTypeLen :: !Word8
  -- ^ Width of the vendor sub-attribute type field in octets (1, 2, or 4).
  , vfLengthLen :: !Word8
  -- ^ Width of the vendor sub-attribute length field in octets (0, 1, or 2).
  , vfHasContinuation :: !Bool
  -- ^ Whether a WiMAX-style continuation byte follows the length field.
  }
  deriving stock (Eq, Ord, Show, Generic, Lift)

-- | Standard RFC 2865 §5.26 VSA framing (@1@-byte type, @1@-byte length, no continuation byte).
defaultVendorFormat :: VendorFormat
defaultVendorFormat = VendorFormat 1 1 False

-- | Compiled vendor definition from a @VENDOR@ declaration.
data VendorDef = VendorDef
  { vdName :: !Text
  -- ^ Canonical vendor name.
  , vdId :: !VendorId
  -- ^ IANA enterprise number.
  , vdFormat :: !VendorFormat
  -- ^ Sub-attribute wire framing format.
  , vdSource :: !FilePath
  -- ^ Source dictionary file where the vendor was declared.
  }
  deriving stock (Eq, Ord, Show, Generic)

instance Lift VendorDef where
  lift (VendorDef n vid fmt src) =
    [|VendorDef $(liftText n) $(lift vid) $(lift fmt) $(lift src)|]
  liftTyped = TH.unsafeCodeCoerce . lift

-- | Compiled attribute definition from an @ATTRIBUTE@ declaration.
data AttrDef = AttrDef
  { adName :: !Text
  -- ^ Canonical attribute name.
  , adOid :: !AttrOid
  -- ^ Resolved protocol-agnostic OID.
  , adType :: !DataType
  -- ^ RFC 8044 / FreeRADIUS data type.
  , adFixedLength :: !(Maybe Int)
  -- ^ Optional fixed octet length for @octets[N]@ / @string[N]@ declarations.
  , adFlags :: !AttrFlags
  -- ^ Parsed attribute flags (encryption, tagging, concatenation, etc.).
  , adVendorFormat :: !(Maybe VendorFormat)
  -- ^ Effective vendor framing format for VSA/EVS attributes, if applicable.
  , adSource :: !FilePath
  -- ^ Source dictionary file where the attribute was declared.
  }
  deriving stock (Eq, Ord, Show, Generic)

instance Lift AttrDef where
  lift (AttrDef n oid ty fixLen fl vf src) =
    [|AttrDef $(liftText n) $(lift oid) $(lift ty) $(lift fixLen) $(lift fl) $(lift vf) $(lift src)|]
  liftTyped = TH.unsafeCodeCoerce . lift

-- | Enumerated symbolic value definition from a @VALUE@ declaration.
data ValueDef = ValueDef
  { valAttrName :: !Text
  -- ^ Name of the target attribute.
  , valName :: !Text
  -- ^ Symbolic value name.
  , valNumber :: !Integer
  -- ^ Numeric value assigned to the symbol.
  , valSource :: !FilePath
  -- ^ Source dictionary file where the value was declared.
  }
  deriving stock (Eq, Ord, Show, Generic)

instance Lift ValueDef where
  lift (ValueDef a n num src) =
    [|ValueDef $(liftText a) $(liftText n) $(lift num) $(lift src)|]
  liftTyped = TH.unsafeCodeCoerce . lift

-- | Raw AST declaration parsed from a FreeRADIUS-style dictionary file.
data DictDecl
  = DeclInclude !FilePath
  | DeclOptionalInclude !FilePath
  | DeclVendor !Text !VendorId !VendorFormat
  | DeclBeginVendor !Text !(Maybe Text)
  | DeclEndVendor !Text
  | DeclBeginTlv !Text
  | DeclEndTlv !Text
  | DeclAttribute !Text !OidPath !DataType !(Maybe Int) !AttrFlags
  | DeclValue !Text !Text !Integer
  | DeclDefine !Text !Text
  deriving stock (Eq, Ord, Show, Generic)

-- | Immutable compiled lookup dictionary with precomputed encrypted & concat OID sets.
data Dictionary = Dictionary
  { dictByOid :: !(Map AttrOid AttrDef)
  , dictByName :: !(Map Text AttrDef)
  -- ^ Indexed by lower-cased attribute name.
  , dictVendorsById :: !(Map VendorId VendorDef)
  , dictVendorsByName :: !(Map Text VendorDef)
  -- ^ Indexed by lower-cased vendor name.
  , dictValuesByAttr :: !(Map Text (Map Integer Text))
  -- ^ Lower-cased attr name -> numeric value -> canonical VALUE name.
  , dictValuesByName :: !(Map Text (Map Text Integer))
  -- ^ Lower-cased attr name -> lower-cased VALUE name -> numeric value.
  , dictEncryptedOids :: !(Set AttrOid)
  -- ^ Precomputed set of OIDs requiring encryption/decryption (O(1) skip when empty/disjoint).
  , dictEncryptedMap :: !(Map AttrOid EncryptMethod)
  , dictConcatOids :: !(Set AttrOid)
  , dictDefines :: !(Map Text Text)
  }
  deriving stock (Eq, Show, Generic)

-- | Empty compiled 't:Dictionary' containing no attributes, vendors, values, or defines.
emptyDictionary :: Dictionary
emptyDictionary =
  Dictionary
    { dictByOid = Map.empty
    , dictByName = Map.empty
    , dictVendorsById = Map.empty
    , dictVendorsByName = Map.empty
    , dictValuesByAttr = Map.empty
    , dictValuesByName = Map.empty
    , dictEncryptedOids = Set.empty
    , dictEncryptedMap = Map.empty
    , dictConcatOids = Set.empty
    , dictDefines = Map.empty
    }

-- | Compact, NOINLINE constructor used by 'Lift Dictionary' to keep GHC Core tiny under -O2.
mkLiftedDictionary ::
  [AttrDef] ->
  [(Text, AttrDef)] ->
  [VendorDef] ->
  [(Text, [(Integer, Text)])] ->
  [(Text, [(Text, Integer)])] ->
  [(Text, Text)] ->
  Dictionary
{-# NOINLINE mkLiftedDictionary #-}
mkLiftedDictionary attrs extraNames vendors vals extraValNames defines =
  let baseByName = Map.fromList [(T.toLower (adName a), a) | a <- attrs]
      baseValByName = Map.fromList [(k, Map.fromList [(T.toLower vn, num) | (num, vn) <- vs]) | (k, vs) <- vals]
      extraValByName = Map.fromList [(k, Map.fromList vs) | (k, vs) <- extraValNames]
   in Dictionary
        { dictByOid = Map.fromList [(adOid a, a) | a <- attrs]
        , dictByName = Map.union (Map.fromList extraNames) baseByName
        , dictVendorsById = Map.fromList [(vdId v, v) | v <- vendors]
        , dictVendorsByName = Map.fromList [(T.toLower (vdName v), v) | v <- vendors]
        , dictValuesByAttr = Map.fromList [(k, Map.fromList vs) | (k, vs) <- vals]
        , dictValuesByName = Map.unionWith Map.union extraValByName baseValByName
        , dictEncryptedOids = Set.fromList [adOid a | a <- attrs, flagEncrypt (adFlags a) /= EncryptNone]
        , dictEncryptedMap = Map.fromList [(adOid a, flagEncrypt (adFlags a)) | a <- attrs, flagEncrypt (adFlags a) /= EncryptNone]
        , dictConcatOids = Set.fromList [adOid a | a <- attrs, flagConcat (adFlags a) || adType a == DtConcat]
        , dictDefines = Map.fromList defines
        }

instance Lift Dictionary where
  lift d =
    let attrs = Map.elems (dictByOid d)
        baseByName = Map.fromList [(T.toLower (adName a), a) | a <- attrs]
        extraNames =
          [ (k, v)
          | (k, v) <- Map.toList (dictByName d)
          , Map.lookup k baseByName /= Just v
          ]
        vendors = Map.elems (dictVendorsById d)
        vals = [(k, Map.toList m) | (k, m) <- Map.toList (dictValuesByAttr d)]
        baseValByName = Map.fromList [(k, Map.fromList [(T.toLower vn, num) | (num, vn) <- vs]) | (k, vs) <- vals]
        extraValNames =
          [ (k, extras)
          | (k, vm) <- Map.toList (dictValuesByName d)
          , let baseM = Map.findWithDefault Map.empty k baseValByName
                extras = [(vn, num) | (vn, num) <- Map.toList vm, Map.lookup vn baseM /= Just num]
          , not (null extras)
          ]
        defs = Map.toList (dictDefines d)
     in [|
          mkLiftedDictionary
            $(liftListWith lift attrs)
            $(liftListWith (liftPair liftText lift) extraNames)
            $(liftListWith lift vendors)
            $(liftListWith (liftPair liftText (liftListWith (liftPair lift liftText))) vals)
            $(liftListWith (liftPair liftText (liftListWith (liftPair liftText lift))) extraValNames)
            $(liftListWith (liftPair liftText liftText) defs)
          |]
  liftTyped = TH.unsafeCodeCoerce . lift

-- | Result of loading a dictionary file tree, including all transitive source paths
-- for Template Haskell 'Language.Haskell.TH.Syntax.addDependentFile'.
data LoadedDictionary = LoadedDictionary
  { ldDictionary :: !Dictionary
  , ldSourceFiles :: ![FilePath]
  }
  deriving stock (Eq, Show, Generic)

instance Lift LoadedDictionary where
  lift (LoadedDictionary d fs) = [|LoadedDictionary $(lift d) $(lift fs)|]
  liftTyped = TH.unsafeCodeCoerce . lift

-- | Errors returned when parsing, loading, or compiling a dictionary file tree.
data DictError
  = DictParseError !FilePath !String
  -- ^ Syntax error reported by the Megaparsec parser (source path and formatted bundle).
  | DictIncludeCycle ![FilePath]
  -- ^ Circular @$INCLUDE@ chain detected during loading.
  | DictFileNotFound !FilePath ![FilePath]
  -- ^ Requested dictionary file could not be found across the searched directories.
  | DictUnknownVendor !FilePath !Text
  -- ^ @BEGIN-VENDOR@ referenced a vendor name not yet declared via @VENDOR@.
  | DictUnknownParent !FilePath !Text
  -- ^ @BEGIN-VENDOR ... parent=<attr>@ referenced an unknown or non-EVS parent attribute.
  | DictUnmatchedEndVendor !FilePath !Text
  -- ^ @END-VENDOR@ did not match the active @BEGIN-VENDOR@ block.
  | DictUnknownTlv !FilePath !Text
  -- ^ @BEGIN-TLV@ referenced an attribute name not yet declared.
  | DictUnmatchedEndTlv !FilePath !Text
  -- ^ @END-TLV@ did not match the active @BEGIN-TLV@ block.
  | DictUnclosedBlock !FilePath !Text
  -- ^ One or more @BEGIN-VENDOR@ or @BEGIN-TLV@ blocks were not closed before EOF.
  | DictInvalidOid !FilePath !Text !OidPath
  -- ^ Attribute declaration carried an empty or malformed OID path.
  | DictIncludeDisallowed !FilePath !FilePath !String
  -- ^ @$INCLUDE@ directive was rejected (e.g., absolute path or root-directory escape): @(includer, target, reason)@.
  | DictIncludeLimitExceeded !FilePath !String
  -- ^ @$INCLUDE@ nesting depth or total file-load budget was exceeded: @(file, reason)@.
  | DictIoError !FilePath !String
  -- ^ Filesystem I/O failure while reading a dictionary file.
  | DictUtf8Error !FilePath !String
  -- ^ Dictionary file contained invalid UTF-8 bytes.
  deriving stock (Eq, Show)

-- NOINLINE runtime helpers for fast, low-memory TH lifting under -O2.

mkLiftedText :: String -> Text
{-# NOINLINE mkLiftedText #-}
mkLiftedText = T.pack

liftText :: Quote m => Text -> m TH.Exp
liftText t = [|mkLiftedText $(lift (T.unpack t))|]

liftPair :: Quote m => (a -> m TH.Exp) -> (b -> m TH.Exp) -> (a, b) -> m TH.Exp
liftPair fa fb (a, b) = [|($(fa a), $(fb b))|]

liftListWith :: Quote m => (a -> m TH.Exp) -> [a] -> m TH.Exp
liftListWith f xs = TH.ListE <$> traverse f xs
