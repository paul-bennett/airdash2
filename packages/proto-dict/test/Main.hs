{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TemplateHaskell #-}

module Main (main) where

import Data.ByteString qualified as BS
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
import System.IO.Temp (withSystemTempDirectory, withTempDirectory)
import Test.Tasty
import Test.Tasty.Hedgehog (testProperty)
import Test.Tasty.HUnit

-- Compile-time Lift check for LoadedDictionary / Dictionary / AttrDef on full bundled dictionary
liftedFullDict :: Dictionary
liftedFullDict =
  $( do
       let dictPath = "dictionaries/radius/dictionary"
       res <- runIO (loadDictionary dictPath)
       case res of
         Left err -> fail ("Failed to load bundled dictionary at compile time: " <> show err)
         Right ld -> do
           mapM_ addDependentFile (ldSourceFiles ld)
           lift (ldDictionary ld)
   )

main :: IO ()
main =
  defaultMain $
    testGroup
      "proto-dict"
      [ unitTests
      , propertyTests
      ]

unitTests :: TestTree
unitTests =
  testGroup
    "Unit Tests"
    [ testCase "loads bundled RADIUS master dictionary with all RFCs and vendor VSAs" $ do
        res <- loadBundledRadiusDictionary
        loaded <- either (assertFailure . show) pure res
        let dict = ldDictionary loaded
        assertBool
          ("Expected >= 35 source files, got " <> show (length (ldSourceFiles loaded)))
          (length (ldSourceFiles loaded) >= 35)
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
        assertBool "WiMAX-MSK should be encrypted" (isEncryptedOid (VsaAttr 24757 5) dict)
        lookupEncryptMethod (VsaAttr 24757 5) dict @?= EncryptTunnelPassword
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
        -- RFC 4072, 4679, 4849, 5607, 6519, 6572, 7155, 8045, 8559, 9445
        (adOid <$> lookupByName "EAP-Key-Name" dict) @?= Just (StandardAttr 102)
        (adOid <$> lookupByName "Agent-Circuit-Id" dict) @?= Just (VsaAttr 3561 1)
        (adOid <$> lookupByName "NAS-Filter-Rule" dict) @?= Just (StandardAttr 92)
        (adOid <$> lookupByName "Management-Policy-Id" dict) @?= Just (StandardAttr 135)
        lookupValueName "Framed-Management-Protocol" 3 dict @?= Just "NETCONF"
        (adOid <$> lookupByName "DS-Lite-Tunnel-Name" dict) @?= Just (StandardAttr 144)
        (adOid <$> lookupByName "PMIP6-Home-LMA-IPv6-Address" dict) @?= Just (StandardAttr 147)
        (adOid <$> lookupByName "Originating-Line-Info" dict) @?= Just (StandardAttr 94)
        (adOid <$> lookupByName "IP-Port-Limit-Limit" dict) @?= Just (TlvChild (ExtendedAttr 241 5) 1)
        (adOid <$> lookupByName "Operator-NAS-Identifier" dict) @?= Just (ExtendedAttr 241 8)
        (adOid <$> lookupByName "DHCPv6-Options" dict) @?= Just (ExtendedAttr 245 3)
        (adOid <$> lookupByName "DHCPv4-Options" dict) @?= Just (ExtendedAttr 245 4)
        -- RFC 6929 Extended attributes
        Just fs <- pure (lookupByName "Frag-Status" dict)
        adOid fs @?= ExtendedAttr 241 1
        lookupExtendedAttr 241 1 dict @?= Just fs
        -- Vendor VSAs (Microsoft, Cisco, Juniper, Aruba, 3GPP, WiMAX, Mikrotik)
        Just ms <- pure (lookupVendorById 311 dict)
        vdName ms @?= "Microsoft"
        lookupVendorByName "microsoft" dict @?= Just ms
        Just msk <- pure (lookupVsaAttr 311 16 dict)
        adName msk @?= "MS-MPPE-Send-Key"
        (adName <$> lookupVsaAttr 9 1 dict) @?= Just "Cisco-AVPair"
        (adName <$> lookupVsaAttr 2636 1 dict) @?= Just "Juniper-Local-User-Name"
        (adName <$> lookupVsaAttr 14823 1 dict) @?= Just "Aruba-User-Role"
        (adName <$> lookupVsaAttr 10415 1 dict) @?= Just "3GPP-IMSI"
        lookupValueName "3GPP-PDP-Type" 3 dict @?= Just "IPv4v6"
        Just wimax <- pure (lookupVendorById 24757 dict)
        vdFormat wimax @?= VendorFormat 1 1 True
        (adName <$> lookupVsaAttr 24757 1 dict) @?= Just "WiMAX-Capability"
        (adName <$> lookupVsaAttr 14988 8 dict) @?= Just "Mikrotik-Rate-Limit"
    , testCase "bundled RADIUS dictionaries have zero OID or name collisions" $ do
        loaded <- either (assertFailure . show) pure =<< loadBundledRadiusDictionary
        let dict = ldDictionary loaded
        assertBool "source files non-empty" (length (ldSourceFiles loaded) >= 35)
        -- Every attribute in dictByOid must round-trip cleanly to dictByName and vice versa
        Map.size (dictByOid dict) @?= Map.size (dictByName dict)
        -- Verify raw parsed ATTRIBUTE declarations across all files have zero duplicate names
        allDecls <- concat <$> mapM (\fp -> either (assertFailure . show) pure . parseDictionaryText fp =<< TIO.readFile fp) (ldSourceFiles loaded)
        let attrNames = [T.toLower n | DeclAttribute n _ _ _ _ <- allDecls]
        length attrNames @?= Set.size (Set.fromList attrNames)
        length attrNames @?= Map.size (dictByOid dict)
    , testCase "Template Haskell Lift preserves full bundled Dictionary accurately" $ do
        loaded <- either (assertFailure . show) pure =<< loadBundledRadiusDictionary
        liftedFullDict @?= ldDictionary loaded
        Just un <- pure (lookupByName "User-Name" liftedFullDict)
        adOid un @?= StandardAttr 1
        assertBool "User-Password encrypted in lifted dict" (isEncryptedOid (StandardAttr 2) liftedFullDict)
        lookupValueNumber "Service-Type" "Framed-User" liftedFullDict @?= Just 2
        (adName <$> lookupVsaAttr 9 1 liftedFullDict) @?= Just "Cisco-AVPair"
        (adOid <$> lookupByName "DHCPv4-Options" liftedFullDict) @?= Just (ExtendedAttr 245 4)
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
    , testCase "Issue #128: rejects $INCLUDE path traversal, absolute paths, diamond-include bombs, depth overflow, and invalid UTF-8" $
        withSystemTempDirectory "protodict-128" $ \base -> do
          let secretFile = base </> "outside.dict"
          TIO.writeFile secretFile "ATTRIBUTE Leaked 99 string\n"
          -- 1. Relative ../ traversal to an existing file outside root is rejected for both $INCLUDE and $INCLUDE-
          withTempDirectory base "sub" $ \inDir -> do
            let mainTrav = inDir </> "trav.dict"
                mainOptTrav = inDir </> "opttrav.dict"
                mainAbs = inDir </> "abs.dict"
                mainOptAbs = inDir </> "optabs.dict"
            TIO.writeFile mainTrav ("$INCLUDE ../outside.dict\n")
            resTrav <- loadDictionary mainTrav
            case resTrav of
              Left (DictIncludeDisallowed _ _ _) -> pure ()
              other -> assertFailure ("Expected DictIncludeDisallowed for ../ traversal, got: " <> show other)

            TIO.writeFile mainOptTrav ("$INCLUDE- ../outside.dict\nATTRIBUTE Ok 1 string\n")
            resOptTrav <- loadDictionary mainOptTrav
            case resOptTrav of
              Left (DictIncludeDisallowed _ _ _) -> pure ()
              other -> assertFailure ("Expected DictIncludeDisallowed for $INCLUDE- ../ traversal, got: " <> show other)

            -- 2. Absolute $INCLUDE rejected by default, permitted only when loAllowAbsoluteIncludes=True
            TIO.writeFile mainAbs ("$INCLUDE " <> T.pack secretFile <> "\n")
            resAbs <- loadDictionary mainAbs
            case resAbs of
              Left (DictIncludeDisallowed _ _ _) -> pure ()
              other -> assertFailure ("Expected DictIncludeDisallowed for absolute $INCLUDE, got: " <> show other)

            TIO.writeFile mainOptAbs ("$INCLUDE- " <> T.pack secretFile <> "\n")
            resOptAbs <- loadDictionary mainOptAbs
            case resOptAbs of
              Left (DictIncludeDisallowed _ _ _) -> pure ()
              other -> assertFailure ("Expected DictIncludeDisallowed for absolute $INCLUDE-, got: " <> show other)

            resAbsAllowed <- loadDictionaryWithOptions (defaultLoadOptions {loAllowAbsoluteIncludes = True}) [] mainAbs
            loadedAbs <- either (assertFailure . show) pure resAbsAllowed
            (adName <$> lookupStandardAttr 99 (ldDictionary loadedAbs)) @?= Just "Leaked"

            -- 3. Diamond-include DAG (10 layers -> 2^10 = 1024+ loads) caught by loMaxFiles budget
            let mkLayer :: Int -> FilePath
                mkLayer i = inDir </> ("d" <> show i <> ".dict")
            TIO.writeFile (mkLayer 10) "ATTRIBUTE Leaf 10 string\n"
            mapM_
              ( \i ->
                  let nxt = "d" <> T.pack (show (i + 1)) <> ".dict"
                   in TIO.writeFile (mkLayer i) ("$INCLUDE " <> nxt <> "\n$INCLUDE " <> nxt <> "\n")
              )
              [0 .. 9]
            resDiamond <- loadDictionaryWithOptions (defaultLoadOptions {loMaxFiles = 32}) [] (mkLayer 0)
            case resDiamond of
              Left (DictIncludeLimitExceeded _ _) -> pure ()
              other -> assertFailure ("Expected DictIncludeLimitExceeded for diamond bomb, got: " <> show other)

            -- 4. Nesting depth limit caught by loMaxIncludeDepth
            resDepth <- loadDictionaryWithOptions (defaultLoadOptions {loMaxIncludeDepth = 3}) [] (mkLayer 0)
            case resDepth of
              Left (DictIncludeLimitExceeded _ _) -> pure ()
              other -> assertFailure ("Expected DictIncludeLimitExceeded for depth limit, got: " <> show other)

            -- 5. Invalid UTF-8 file returns DictUtf8Error cleanly instead of crashing
            let badUtf8 = inDir </> "badutf8.dict"
            BS.writeFile badUtf8 (BS.pack [0xff, 0xfe, 0x0a])
            resUtf8 <- loadDictionary badUtf8
            case resUtf8 of
              Left (DictUtf8Error _ _) -> pure ()
              other -> assertFailure ("Expected DictUtf8Error for invalid UTF-8 file, got: " <> show other)
    , testCase "Issue #136: cleans stale OID override/merge indices, rejects bad blocks/parents/OIDs/types/flags/formats, and preserves aliases in Lift" $ do
        -- 1. Overriding encrypted/concat OID in single compile clears stale encrypted/concat/name entries
        let overrideSrc =
              T.unlines
                [ "ATTRIBUTE Old-Secret 10 octets encrypt=1,concat"
                , "ATTRIBUTE New-Plain 10 integer"
                ]
        ovDecls <- either (assertFailure . show) pure (parseDictionaryText "ov" overrideSrc)
        ovDict <- either (assertFailure . show) pure (compileDeclarations "ov" ovDecls)
        assertBool "Overridden OID must no longer be encrypted" (not (isEncryptedOid (StandardAttr 10) ovDict))
        lookupEncryptMethod (StandardAttr 10) ovDict @?= EncryptNone
        assertBool "Overridden OID must no longer be concat" (not (isConcatOid (StandardAttr 10) ovDict))
        lookupByName "Old-Secret" ovDict @?= Nothing
        (adName <$> lookupByName "New-Plain" ovDict) @?= Just "New-Plain"

        -- 2. mergeDictionaries clears stale encrypted/concat/name entries from overridden OIDs
        dEnc <- either (assertFailure . show) pure (parseDictionaryText "a" "ATTRIBUTE Secret-A 11 octets encrypt=2,concat\n" >>= compileDeclarations "a")
        dPlain <- either (assertFailure . show) pure (parseDictionaryText "b" "ATTRIBUTE Plain-B 11 integer\n" >>= compileDeclarations "b")
        let merged = mergeDictionaries dEnc dPlain
        assertBool "Merged overridden OID must not remain encrypted" (not (isEncryptedOid (StandardAttr 11) merged))
        lookupEncryptMethod (StandardAttr 11) merged @?= EncryptNone
        assertBool "Merged overridden OID must not remain concat" (not (isConcatOid (StandardAttr 11) merged))
        lookupByName "Secret-A" merged @?= Nothing

        -- 3. Rejects StandardAttr 0, TLV child > 255, unknown BEGIN-VENDOR parent=, and interleaved blocks
        let expectCompileErr caseName src = do
              ds <- either (assertFailure . show) pure (parseDictionaryText caseName src)
              case compileDeclarations caseName ds of
                Left _ -> pure ()
                Right _ -> assertFailure ("Expected compile error for " <> caseName)
        expectCompileErr "std-zero" "ATTRIBUTE Zero 0 integer\n"
        expectCompileErr "tlv-gt255" "ATTRIBUTE Cont 241.50 tlv\nBEGIN-TLV Cont\nATTRIBUTE Big 300 integer\nEND-TLV Cont\n"
        expectCompileErr "unknown-parent" "VENDOR V 42\nBEGIN-VENDOR V parent=NoSuchAttr\nATTRIBUTE A 1 string\nEND-VENDOR V\n"
        expectCompileErr "interleaved" "VENDOR V 42\nATTRIBUTE Cont 241.50 tlv\nBEGIN-VENDOR V\nBEGIN-TLV Cont\nEND-VENDOR V\nEND-TLV Cont\n"

        -- 4. Parser rejects trailing garbage in types, unknown flags, and invalid vendor format widths
        assertBool "trailing garbage in type rejected" (either (const True) (const False) (parseDataTypeSpec "integer!junk"))
        assertBool "misspelled flag rejected" (either (const True) (const False) (parseDictionaryText "f" "ATTRIBUTE A 1 string encryp=1\n"))
        assertBool "format=0,1 rejected" (either (const True) (const False) (parseVendorFormat "format=0,1"))
        assertBool "format=3,1 rejected" (either (const True) (const False) (parseVendorFormat "format=3,1"))
        assertBool "format=1,3 rejected" (either (const True) (const False) (parseVendorFormat "format=1,3"))
        assertBool "format=1,0,c rejected" (either (const True) (const False) (parseVendorFormat "format=1,0,c"))

        -- 5. Attribute aliases & VALUE aliases preserved across compile and TH Lift
        let aliasDict =
              $( do
                   let src =
                         T.unlines
                           [ "ATTRIBUTE Primary-Name 55 integer"
                           , "ATTRIBUTE Alias-Name 55 integer"
                           , "VALUE Primary-Name Val-Canonical 7"
                           , "VALUE Primary-Name Val-Alias 7"
                           ]
                   case parseDictionaryText "alias" src >>= compileDeclarations "alias" of
                     Left err -> fail (show err)
                     Right d -> lift d
               )
        (adOid <$> lookupByName "Primary-Name" aliasDict) @?= Just (StandardAttr 55)
        (adOid <$> lookupByName "Alias-Name" aliasDict) @?= Just (StandardAttr 55)
        lookupValueNumber "Primary-Name" "Val-Canonical" aliasDict @?= Just 7
        lookupValueNumber "Primary-Name" "Val-Alias" aliasDict @?= Just 7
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
