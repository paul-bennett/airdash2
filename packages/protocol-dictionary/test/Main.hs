{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TemplateHaskell #-}

module Main (main) where

import Data.Map.Strict qualified as Map
import Data.Set qualified as Set
import Data.Text qualified as T
import Data.Text.IO qualified as TIO
import Hedgehog
import Hedgehog.Gen qualified as Gen
import Hedgehog.Range qualified as Range
import Language.Haskell.TH.Syntax (Lift (..), addDependentFile, runIO)
import Network.ProtoDict
import System.FilePath ((</>))
import System.IO.Temp (withSystemTempDirectory)
import Test.Tasty
import Test.Tasty.Hedgehog (testProperty)
import Test.Tasty.HUnit

-- Compile-time Lift check for LoadedDictionary / Dictionary / AttrDef
liftedMiniDict :: Dictionary
liftedMiniDict =
  $( do
       let dictPath = "dictionaries/radius/dictionary.rfc2865"
       addDependentFile dictPath
       res <- runIO (loadDictionary dictPath)
       case res of
         Left err -> fail ("Failed to load dictionary at compile time: " <> show err)
         Right ld -> lift (ldDictionary ld)
   )

main :: IO ()
main =
  defaultMain $
    testGroup
      "protocol-dictionary"
      [ unitTests
      , propertyTests
      ]

unitTests :: TestTree
unitTests =
  testGroup
    "Unit Tests"
    [ testCase "loads bundled RADIUS master dictionary with all RFCs and Microsoft" $ do
        res <- loadBundledRadiusDictionary
        loaded <- either (assertFailure . show) pure res
        let dict = ldDictionary loaded
        assertBool
          ("Expected >= 18 source files, got " <> show (length (ldSourceFiles loaded)))
          (length (ldSourceFiles loaded) >= 18)
        -- RFC 2865
        Just un <- pure (lookupByName "User-Name" dict)
        adOid un @?= StandardAttr 1
        adType un @?= DtText
        lookupByName "user-name" dict @?= Just un
        lookupStandardAttr 1 dict @?= Just un
        -- Fixed-length [16] on Message-Authenticator
        Just ma <- pure (lookupByName "Message-Authenticator" dict)
        adFixedLength ma @?= Just 16
        -- Encrypted precomputed OIDs
        assertBool "User-Password should be encrypted" (isEncryptedOid (StandardAttr 2) dict)
        lookupEncryptMethod (StandardAttr 2) dict @?= EncryptUserPassword
        assertBool "Tunnel-Password should be encrypted" (isEncryptedOid (StandardAttr 69) dict)
        lookupEncryptMethod (StandardAttr 69) dict @?= EncryptTunnelPassword
        assertBool "MS-MPPE-Send-Key should be encrypted" (isEncryptedOid (VsaAttr 311 16) dict)
        lookupEncryptMethod (VsaAttr 311 16) dict @?= EncryptTunnelPassword
        assertBool "MS-CHAP-MPPE-Keys should be encrypted" (isEncryptedOid (VsaAttr 311 12) dict)
        lookupEncryptMethod (VsaAttr 311 12) dict @?= EncryptUserPassword
        assertBool "User-Name should NOT be encrypted" (not (isEncryptedOid (StandardAttr 1) dict))
        -- Concat & has_tag flags
        assertBool "EAP-Message should have concat flag" (isConcatOid (StandardAttr 79) dict)
        Just tp <- pure (lookupStandardAttr 69 dict)
        assertBool "Tunnel-Password should have has_tag" (flagHasTag (adFlags tp))
        -- VALUE lookups
        lookupValueName "Service-Type" 2 dict @?= Just "Framed-User"
        lookupValueNumber "Service-Type" "framed-user" dict @?= Just 2
        lookupValueName "Acct-Status-Type" 1 dict @?= Just "Start"
        lookupValueName "Error-Cause" 503 dict @?= Just "Session-Context-Not-Found"
        -- IPv6 / RFC 3162 / 4818 / 6911
        (adType <$> lookupStandardAttr 95 dict) @?= Just DtIPv6Addr
        (adType <$> lookupStandardAttr 97 dict) @?= Just DtIPv6Prefix
        (adType <$> lookupStandardAttr 123 dict) @?= Just DtIPv6Prefix
        (adType <$> lookupStandardAttr 168 dict) @?= Just DtIPv6Addr
        -- RFC 6929 Extended attributes
        Just fs <- pure (lookupByName "Frag-Status" dict)
        adOid fs @?= ExtendedAttr 241 1
        lookupExtendedAttr 241 1 dict @?= Just fs
        -- Microsoft VSA
        Just ms <- pure (lookupVendorById 311 dict)
        vdName ms @?= "Microsoft"
        lookupVendorByName "microsoft" dict @?= Just ms
        Just msk <- pure (lookupVsaAttr 311 16 dict)
        adName msk @?= "MS-MPPE-Send-Key"
    , testCase "Template Haskell Lift preserves Dictionary accurately" $ do
        Just un <- pure (lookupByName "User-Name" liftedMiniDict)
        adOid un @?= StandardAttr 1
        assertBool "User-Password encrypted in lifted dict" (isEncryptedOid (StandardAttr 2) liftedMiniDict)
        lookupValueNumber "Service-Type" "Framed-User" liftedMiniDict @?= Just 2
    , testCase "detects recursive $INCLUDE cycles" $
        withSystemTempDirectory "protodict-cycle" $ \dir -> do
          let fA = dir </> "a.dict"
              fB = dir </> "b.dict"
          TIO.writeFile fA "$INCLUDE b.dict\n"
          TIO.writeFile fB "$INCLUDE a.dict\n"
          res <- loadDictionary fA
          case res of
            Left (DictIncludeCycle chain) ->
              assertBool "cycle chain should have >= 3 entries" (length chain >= 3)
            other -> assertFailure ("Expected DictIncludeCycle, got: " <> show other)
    , testCase "supports optional $INCLUDE- for missing files" $
        withSystemTempDirectory "protodict-opt" $ \dir -> do
          let fMain = dir </> "main.dict"
          TIO.writeFile fMain "$INCLUDE- nonexistent.dict\nATTRIBUTE Foo 1 string\n"
          res <- loadDictionary fMain
          loaded <- either (assertFailure . show) pure res
          (adName <$> lookupStandardAttr 1 (ldDictionary loaded)) @?= Just "Foo"
    , testCase "parses custom vendor formats, EVS, fixed lengths, and TLV nesting" $ do
        let src =
              T.unlines
                [ "VENDOR Custom 99999 format=2,1"
                , "BEGIN-VENDOR Custom"
                , "ATTRIBUTE Custom-Attr 300 octets[8] encrypt=3"
                , "END-VENDOR Custom"
                , "ATTRIBUTE Extended-Vendor-Specific-1 241.26 evs"
                , "BEGIN-VENDOR Custom parent=Extended-Vendor-Specific-1"
                , "ATTRIBUTE Custom-Evs 7 string"
                , "END-VENDOR Custom"
                , "ATTRIBUTE Container 241.50 tlv"
                , "BEGIN-TLV Container"
                , "ATTRIBUTE Sub-Field 1 integer"
                , "END-TLV Container"
                ]
        decls <- either (assertFailure . show) pure (parseDictionaryText "mem" src)
        dict <- either (assertFailure . show) pure (compileDeclarations "mem" decls)
        Just v <- pure (lookupVendorById 99999 dict)
        vdFormat v @?= VendorFormat 2 1 False
        Just ca <- pure (lookupVsaAttr 99999 300 dict)
        adFixedLength ca @?= Just 8
        lookupEncryptMethod (VsaAttr 99999 300) dict @?= EncryptAscend
        Just evs <- pure (lookupEvsAttr 241 99999 7 dict)
        adName evs @?= "Custom-Evs"
        Just sub <- pure (lookupByName "Sub-Field" dict)
        adOid sub @?= TlvChild (ExtendedAttr 241 50) 1
    , testCase "rejects unmatched END-VENDOR and unclosed BEGIN-VENDOR" $ do
        let bad1 = "END-VENDOR Missing\n"
        decls1 <- either (assertFailure . show) pure (parseDictionaryText "m1" bad1)
        case compileDeclarations "m1" decls1 of
          Left (DictUnmatchedEndVendor _ "Missing") -> pure ()
          other -> assertFailure ("Expected DictUnmatchedEndVendor, got " <> show other)
        let bad2 = "VENDOR V 1\nBEGIN-VENDOR V\nATTRIBUTE A 1 string\n"
        decls2 <- either (assertFailure . show) pure (parseDictionaryText "m2" bad2)
        case compileDeclarations "m2" decls2 of
          Left (DictUnclosedBlock _ _) -> pure ()
          other -> assertFailure ("Expected DictUnclosedBlock, got " <> show other)
    , testCase "mergeDictionaries gives right-hand precedence" $ do
        d1 <- either (assertFailure . show) pure $ do
          ds <- parseDictionaryText "d1" "ATTRIBUTE Test-Attr 10 string\n"
          compileDeclarations "d1" ds
        d2 <- either (assertFailure . show) pure $ do
          ds <- parseDictionaryText "d2" "ATTRIBUTE Test-Attr 10 integer\n"
          compileDeclarations "d2" ds
        let merged = mergeDictionaries d1 d2
        (adType <$> lookupStandardAttr 10 merged) @?= Just DtInteger
    ]

propertyTests :: TestTree
propertyTests =
  testGroup
    "Hedgehog Properties"
    [ testProperty "parse & compile round-trip for generated attributes and values" prop_parseCompileAttrs
    , testProperty "encrypted OIDs set always equals encrypted map keys" prop_encryptedConsistency
    ]

prop_parseCompileAttrs :: Property
prop_parseCompileAttrs = property $ do
  oid <- forAll (Gen.word8 (Range.linear 1 240))
  nameSuffix <- forAll (Gen.text (Range.linear 1 12) Gen.alphaNum)
  let attrN = "Attr-" <> nameSuffix
  tyTok <- forAll (Gen.element ["string", "octets", "integer", "ipaddr", "ipv6addr", "date"])
  encFlag <- forAll (Gen.element ["", "encrypt=1", "encrypt=2", "encrypt=3", "has_tag", "concat"])
  valNum <- forAll (Gen.integral (Range.linear 0 1000 :: Range Integer))
  let src =
        T.unlines
          [ "ATTRIBUTE " <> attrN <> " " <> T.pack (show oid) <> " " <> tyTok <> " " <> encFlag
          , "VALUE " <> attrN <> " Val-One " <> T.pack (show valNum)
          ]
  decls <- evalEither (parseDictionaryText "gen" src)
  dict <- evalEither (compileDeclarations "gen" decls)
  Just adef <- pure (lookupStandardAttr oid dict)
  adName adef === attrN
  lookupValueName attrN valNum dict === Just "Val-One"
  lookupValueNumber attrN "val-one" dict === Just valNum

prop_encryptedConsistency :: Property
prop_encryptedConsistency = property $ do
  n <- forAll (Gen.int (Range.linear 1 20))
  oids <- forAll (Gen.list (Range.singleton n) (Gen.word8 (Range.linear 1 240)))
  encs <- forAll (Gen.list (Range.singleton n) (Gen.element ["", "encrypt=1", "encrypt=2", "encrypt=3"]))
  let linesSrc =
        zipWith3
          ( \i o e ->
              "ATTRIBUTE A" <> T.pack (show i) <> " " <> T.pack (show o) <> " octets " <> e
          )
          ([1 ..] :: [Int])
          oids
          encs
  decls <- evalEither (parseDictionaryText "enc" (T.unlines linesSrc))
  dict <- evalEither (compileDeclarations "enc" decls)
  dictEncryptedOids dict === Set.fromList (Map.keys (dictEncryptedMap dict))
