{-# LANGUAGE DeriveLift #-}
{-# LANGUAGE TemplateHaskellQuotes #-}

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

type VendorId = Word32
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

data AttrFlags = AttrFlags
  { flagEncrypt :: !EncryptMethod
  , flagHasTag :: !Bool
  , flagConcat :: !Bool
  , flagVirtual :: !Bool
  , flagArray :: !Bool
  }
  deriving stock (Eq, Ord, Show, Generic, Lift)

defaultAttrFlags :: AttrFlags
defaultAttrFlags =
  AttrFlags
    { flagEncrypt = EncryptNone
    , flagHasTag = False
    , flagConcat = False
    , flagVirtual = False
    , flagArray = False
    }

data VendorFormat = VendorFormat
  { vfTypeLen :: !Word8
  , vfLengthLen :: !Word8
  , vfHasContinuation :: !Bool
  }
  deriving stock (Eq, Ord, Show, Generic, Lift)

defaultVendorFormat :: VendorFormat
defaultVendorFormat = VendorFormat 1 1 False

data VendorDef = VendorDef
  { vdName :: !Text
  , vdId :: !VendorId
  , vdFormat :: !VendorFormat
  , vdSource :: !FilePath
  }
  deriving stock (Eq, Ord, Show, Generic)

instance Lift VendorDef where
  lift (VendorDef n vid fmt src) =
    [|VendorDef $(liftText n) $(lift vid) $(lift fmt) $(lift src)|]
  liftTyped = TH.unsafeCodeCoerce . lift

data AttrDef = AttrDef
  { adName :: !Text
  , adOid :: !AttrOid
  , adType :: !DataType
  , adFixedLength :: !(Maybe Int)
  , adFlags :: !AttrFlags
  , adVendorFormat :: !(Maybe VendorFormat)
  , adSource :: !FilePath
  }
  deriving stock (Eq, Ord, Show, Generic)

instance Lift AttrDef where
  lift (AttrDef n oid ty fixLen fl vf src) =
    [|AttrDef $(liftText n) $(lift oid) $(lift ty) $(lift fixLen) $(lift fl) $(lift vf) $(lift src)|]
  liftTyped = TH.unsafeCodeCoerce . lift

data ValueDef = ValueDef
  { valAttrName :: !Text
  , valName :: !Text
  , valNumber :: !Integer
  , valSource :: !FilePath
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
  [VendorDef] ->
  [(Text, [(Integer, Text)])] ->
  [(Text, Text)] ->
  Dictionary
{-# NOINLINE mkLiftedDictionary #-}
mkLiftedDictionary attrs vendors vals defines =
  Dictionary
    { dictByOid = Map.fromList [(adOid a, a) | a <- attrs]
    , dictByName = Map.fromList [(T.toLower (adName a), a) | a <- attrs]
    , dictVendorsById = Map.fromList [(vdId v, v) | v <- vendors]
    , dictVendorsByName = Map.fromList [(T.toLower (vdName v), v) | v <- vendors]
    , dictValuesByAttr = Map.fromList [(k, Map.fromList vs) | (k, vs) <- vals]
    , dictValuesByName = Map.fromList [(k, Map.fromList [(T.toLower vn, num) | (num, vn) <- vs]) | (k, vs) <- vals]
    , dictEncryptedOids = Set.fromList [adOid a | a <- attrs, flagEncrypt (adFlags a) /= EncryptNone]
    , dictEncryptedMap = Map.fromList [(adOid a, flagEncrypt (adFlags a)) | a <- attrs, flagEncrypt (adFlags a) /= EncryptNone]
    , dictConcatOids = Set.fromList [adOid a | a <- attrs, flagConcat (adFlags a) || adType a == DtConcat]
    , dictDefines = Map.fromList defines
    }

instance Lift Dictionary where
  lift d =
    let attrs = Map.elems (dictByOid d)
        vendors = Map.elems (dictVendorsById d)
        vals = [(k, Map.toList m) | (k, m) <- Map.toList (dictValuesByAttr d)]
        defs = Map.toList (dictDefines d)
     in [|
          mkLiftedDictionary
            $(liftListWith lift attrs)
            $(liftListWith lift vendors)
            $(liftListWith (liftPair liftText (liftListWith (liftPair lift liftText))) vals)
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

data DictError
  = DictParseError !FilePath !String
  | DictIncludeCycle ![FilePath]
  | DictFileNotFound !FilePath ![FilePath]
  | DictUnknownVendor !FilePath !Text
  | DictUnmatchedEndVendor !FilePath !Text
  | DictUnknownTlv !FilePath !Text
  | DictUnmatchedEndTlv !FilePath !Text
  | DictUnclosedBlock !FilePath !Text
  | DictInvalidOid !FilePath !Text !OidPath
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
