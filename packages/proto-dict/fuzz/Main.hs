{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Control.Exception (evaluate)
import Control.Monad (forM_)
import Data.Char (isSpace)
import Data.Map.Strict qualified as Map
import Data.Maybe (mapMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.IO qualified as TIO
import Hedgehog
import Hedgehog.Gen qualified as Gen
import Hedgehog.Range qualified as Range
import Network.ProtoDict
import System.FilePath ((</>))
import System.IO.Temp (withSystemTempDirectory)
import Test.Tasty
import Test.Tasty.Hedgehog (testProperty)
import Test.Tasty.HUnit

main :: IO ()
main =
  defaultMain $
    testGroup
      "proto-dict fuzz & differential suite"
      [ fuzzProperties
      , loaderFuzzTests
      , differentialTests
      ]

-- | Force full evaluation of a Showable result to detect any hidden bottom/exception.
forceResult :: (Show a) => a -> PropertyT IO ()
forceResult x = do
  n <- evalIO (evaluate (length (show x)))
  Hedgehog.assert (n >= 0)

fuzzProperties :: TestTree
fuzzProperties =
  testGroup
    "Fuzz Properties"
    [ testProperty "parseDictionaryText & compileDeclarations are total on arbitrary Unicode text" prop_parseArbitraryTextTotal
    , testProperty "parseDictionaryText & compileDeclarations are total on grammar-mutated adversarial inputs" prop_parseCompileGrammarMutated
    , testProperty "compiled Dictionary invariants hold for generated multi-scope dictionaries" prop_compiledDictInvariants
    , testProperty "mergeDictionaries preserves OID lookup associativity and encrypted-map consistency" prop_mergeDictionariesInvariants
    ]

prop_parseArbitraryTextTotal :: Property
prop_parseArbitraryTextTotal = property $ do
  raw <-
    forAll $
      Gen.choice
        [ Gen.text (Range.linear 0 400) Gen.unicodeAll
        , Gen.text (Range.linear 0 400) Gen.ascii
        , T.unlines <$> Gen.list (Range.linear 0 40) (Gen.text (Range.linear 0 60) Gen.unicode)
        ]
  let parsed = parseDictionaryText "fuzz-arbitrary" raw
  forceResult parsed
  case parsed of
    Left _ -> pure ()
    Right decls -> forceResult (compileDeclarations "fuzz-arbitrary" decls)

genAdversarialLine :: Gen Text
genAdversarialLine =
  Gen.choice
    [ do
        kw <- Gen.element ["ATTRIBUTE", "VALUE", "VENDOR", "BEGIN-VENDOR", "END-VENDOR", "BEGIN-TLV", "END-TLV", "$INCLUDE", "$INCLUDE-"]
        toks <- Gen.list (Range.linear 0 8) genToken
        pure (T.unwords (kw : toks))
    , do
        n <- Gen.text (Range.linear 1 16) Gen.alphaNum
        oidParts <- Gen.list (Range.linear 1 5) (Gen.integral (Range.linear 0 70000 :: Range Integer))
        ty <- Gen.element ["string", "octets", "octets[16]", "octets[0]", "octets[99999]", "integer", "ipaddr", "ipv6addr", "ipv6prefix", "tlv", "evs", "extended", "long-extended", "bogus"]
        flags <- Gen.list (Range.linear 0 4) (Gen.element ["encrypt=1", "encrypt=2", "encrypt=3", "encrypt=9", "has_tag", "concat", "virtual", "unknown_flag"])
        let oidTxt = T.intercalate "." (map (T.pack . show) oidParts)
        pure (T.unwords (["ATTRIBUTE", n, oidTxt, ty] <> [T.intercalate "," flags | not (null flags)]))
    , do
        vName <- Gen.element ["V1", "V2", "Bad-Vendor", "Microsoft"]
        vid <- Gen.integral (Range.linear 0 100000 :: Range Integer)
        fmt <- Gen.element ["", "format=1,1", "format=2,1", "format=2,2", "format=4,4", "format=1,1,c", "format=1,0", "format=9,9", "format=bad"]
        pure (T.unwords (["VENDOR", vName, T.pack (show vid)] <> [fmt | not (T.null fmt)]))
    , do
        comment <- Gen.text (Range.linear 0 40) Gen.unicode
        pure ("# " <> comment)
    , Gen.element ["", "   ", "\t\t", "BEGIN-VENDOR V1 parent=Missing", "END-VENDOR V1", "BEGIN-TLV T1", "END-TLV T1"]
    ]
  where
    genToken =
      Gen.choice
        [ Gen.text (Range.linear 1 12) Gen.alphaNum
        , T.pack . show <$> Gen.integral (Range.linear (-10) 100000 :: Range Integer)
        , Gen.element ["0x10", "0xZZ", "241.26", "245.1", "parent=X", "format=1,1,c", "../escape.dict", "/etc/passwd"]
        ]

prop_parseCompileGrammarMutated :: Property
prop_parseCompileGrammarMutated = property $ do
  ls <- forAll (Gen.list (Range.linear 0 60) genAdversarialLine)
  let src = T.unlines ls
      parsed = parseDictionaryText "fuzz-mutated" src
  forceResult parsed
  case parsed of
    Left _ -> pure ()
    Right decls -> forceResult (compileDeclarations "fuzz-mutated" decls)

genValidDictText :: Gen Text
genValidDictText = do
  nStd <- Gen.int (Range.linear 1 12)
  stdOids <- Gen.list (Range.singleton nStd) (Gen.word8 (Range.linear 1 240))
  stdTypes <- Gen.list (Range.singleton nStd) (Gen.element ["string", "octets", "integer", "ipaddr", "ipv6addr", "date"])
  stdFlags <- Gen.list (Range.singleton nStd) (Gen.element ["", "encrypt=1", "encrypt=2", "encrypt=3", "has_tag", "concat"])
  let uniqueStd = Map.toList (Map.fromList (zip stdOids (zip stdTypes stdFlags)))
      stdLines =
        [ "ATTRIBUTE Std-" <> T.pack (show o) <> " " <> T.pack (show o) <> " " <> ty <> (if T.null fl then "" else " " <> fl)
        | (o, (ty, fl)) <- uniqueStd
        ]
  vId <- Gen.word32 (Range.linear 1000 50000)
  vAttrNum <- Gen.word8 (Range.linear 1 200)
  vEnc <- Gen.element ["", "encrypt=1", "encrypt=2", "encrypt=3"]
  let vsaLines =
        [ "VENDOR FuzzVendor " <> T.pack (show vId)
        , "BEGIN-VENDOR FuzzVendor"
        , "ATTRIBUTE Fuzz-Vsa-" <> T.pack (show vAttrNum) <> " " <> T.pack (show vAttrNum) <> " octets " <> vEnc
        , "END-VENDOR FuzzVendor"
        ]
  pure (T.unlines (stdLines <> vsaLines))

prop_compiledDictInvariants :: Property
prop_compiledDictInvariants = property $ do
  src <- forAll genValidDictText
  decls <- evalEither (parseDictionaryText "fuzz-valid" src)
  dict <- evalEither (compileDeclarations "fuzz-valid" decls)
  -- Encrypted index consistency
  dictEncryptedOids dict === Map.keysSet (dictEncryptedMap dict)
  -- Every entry in dictByOid round-trips through lookupByOid and preserves its OID
  forM_ (Map.toList (dictByOid dict)) $ \(oid, adef) -> do
    adOid adef === oid
    lookupByOid oid dict === Just adef
  -- Every entry in dictByName round-trips through lookupByName
  forM_ (Map.toList (dictByName dict)) $ \(lname, adef) ->
    lookupByName lname dict === Just adef

prop_mergeDictionariesInvariants :: Property
prop_mergeDictionariesInvariants = property $ do
  s1 <- forAll genValidDictText
  s2 <- forAll genValidDictText
  s3 <- forAll genValidDictText
  d1 <- evalEither (parseDictionaryText "m1" s1 >>= compileDeclarations "m1")
  d2 <- evalEither (parseDictionaryText "m2" s2 >>= compileDeclarations "m2")
  d3 <- evalEither (parseDictionaryText "m3" s3 >>= compileDeclarations "m3")
  let lhs = mergeDictionaries (mergeDictionaries d1 d2) d3
      rhs = mergeDictionaries d1 (mergeDictionaries d2 d3)
  dictByOid lhs === dictByOid rhs
  dictEncryptedOids lhs === Map.keysSet (dictEncryptedMap lhs)

loaderFuzzTests :: TestTree
loaderFuzzTests =
  testGroup
    "Loader Boundary & Cycle Tests"
    [ testCase "detects self-include and multi-hop cycles cleanly" $
        withSystemTempDirectory "protodict-fuzz-cycles" $ \dir -> do
          -- Self-cycle
          let selfF = dir </> "self.dict"
          TIO.writeFile selfF "$INCLUDE self.dict\n"
          resSelf <- loadDictionary selfF
          case resSelf of
            Left (DictIncludeCycle _) -> pure ()
            other -> assertFailure ("Expected DictIncludeCycle on self-include, got: " <> show other)
          -- 5-node cycle
          let names = ["n" <> show i <> ".dict" | i <- [0 :: Int .. 4]]
          forM_ (zip [0 :: Int ..] names) $ \(i, fn) ->
            TIO.writeFile (dir </> fn) ("$INCLUDE " <> T.pack (names !! ((i + 1) `mod` 5)) <> "\n")
          res5 <- loadDictionary (dir </> "n0.dict")
          case res5 of
            Left (DictIncludeCycle chain) ->
              assertBool ("Expected cycle chain >= 6, got " <> show (length chain)) (length chain >= 6)
            other -> assertFailure ("Expected DictIncludeCycle on 5-node cycle, got: " <> show other)
    , testCase "handles deep linear include chain (depth 20) and optional missing includes" $
        withSystemTempDirectory "protodict-fuzz-deep" $ \dir -> do
          forM_ [0 :: Int .. 19] $ \i -> do
            let fn = dir </> ("d" <> show i <> ".dict")
                nextLine =
                  if i < 19
                    then "$INCLUDE d" <> T.pack (show (i + 1)) <> ".dict\n"
                    else "$INCLUDE- optional-missing.dict\n"
                attrLine = "ATTRIBUTE Deep-Attr-" <> T.pack (show i) <> " " <> T.pack (show (i + 1)) <> " integer\n"
            TIO.writeFile fn (nextLine <> attrLine)
          res <- loadDictionary (dir </> "d0.dict")
          loaded <- either (assertFailure . show) pure res
          length (ldSourceFiles loaded) @?= 20
          Map.size (dictByOid (ldDictionary loaded)) @?= 20
    , testCase "reports parse error cleanly for malformed child include" $
        withSystemTempDirectory "protodict-fuzz-badchild" $ \dir -> do
          TIO.writeFile (dir </> "root.dict") "$INCLUDE child.dict\n"
          TIO.writeFile (dir </> "child.dict") "ATTRIBUTE Broken not_an_oid string\n"
          res <- loadDictionary (dir </> "root.dict")
          case res of
            Left (DictParseError _ _) -> pure ()
            other -> assertFailure ("Expected DictParseError, got: " <> show other)
    ]

-- | Minimalist independent line-based reference scanner for protocol dictionary files.
data RefCounts = RefCounts
  { rcVendors :: !Int
  , rcAttributes :: !Int
  , rcValues :: !Int
  , rcBeginVendors :: !Int
  , rcEndVendors :: !Int
  , rcBeginTlvs :: !Int
  , rcEndTlvs :: !Int
  , rcIncludes :: !Int
  , rcAttrNames :: ![Text]
  }
  deriving stock (Eq, Show)

refScanDictionary :: Text -> RefCounts
refScanDictionary src =
  let ls = mapMaybe stripCommentAndTrim (T.lines src)
   in foldl step (RefCounts 0 0 0 0 0 0 0 0 []) ls
  where
    stripCommentAndTrim line =
      let noComment = T.takeWhile (/= '#') line
          trimmed = T.dropWhile isSpace (T.dropWhileEnd isSpace noComment)
       in if T.null trimmed then Nothing else Just trimmed

    step acc line =
      case T.words line of
        ("VENDOR" : _) -> acc {rcVendors = rcVendors acc + 1}
        ("ATTRIBUTE" : name : _) ->
          acc {rcAttributes = rcAttributes acc + 1, rcAttrNames = rcAttrNames acc <> [T.toLower name]}
        ("VALUE" : _) -> acc {rcValues = rcValues acc + 1}
        ("BEGIN-VENDOR" : _) -> acc {rcBeginVendors = rcBeginVendors acc + 1}
        ("END-VENDOR" : _) -> acc {rcEndVendors = rcEndVendors acc + 1}
        ("BEGIN-TLV" : _) -> acc {rcBeginTlvs = rcBeginTlvs acc + 1}
        ("END-TLV" : _) -> acc {rcEndTlvs = rcEndTlvs acc + 1}
        ("$INCLUDE" : _) -> acc {rcIncludes = rcIncludes acc + 1}
        ("$INCLUDE-" : _) -> acc {rcIncludes = rcIncludes acc + 1}
        _ -> acc

countParsedDecls :: [DictDecl] -> RefCounts
countParsedDecls = foldl step (RefCounts 0 0 0 0 0 0 0 0 [])
  where
    step acc d =
      case d of
        DeclVendor {} -> acc {rcVendors = rcVendors acc + 1}
        DeclAttribute n _ _ _ _ ->
          acc {rcAttributes = rcAttributes acc + 1, rcAttrNames = rcAttrNames acc <> [T.toLower n]}
        DeclValue {} -> acc {rcValues = rcValues acc + 1}
        DeclBeginVendor {} -> acc {rcBeginVendors = rcBeginVendors acc + 1}
        DeclEndVendor {} -> acc {rcEndVendors = rcEndVendors acc + 1}
        DeclBeginTlv {} -> acc {rcBeginTlvs = rcBeginTlvs acc + 1}
        DeclEndTlv {} -> acc {rcEndTlvs = rcEndTlvs acc + 1}
        DeclInclude {} -> acc {rcIncludes = rcIncludes acc + 1}
        DeclOptionalInclude {} -> acc {rcIncludes = rcIncludes acc + 1}
        DeclDefine {} -> acc

differentialTests :: TestTree
differentialTests =
  testGroup
    "Differential Tests"
    [ testCase "bundled RADIUS dictionaries match independent reference scanner on all declarations" $ do
        loaded <- either (assertFailure . show) pure =<< loadBundledRadiusDictionary
        forM_ (ldSourceFiles loaded) $ \fp -> do
          raw <- TIO.readFile fp
          decls <- either (assertFailure . show) pure (parseDictionaryText fp raw)
          countParsedDecls decls @?= refScanDictionary raw
    ]
