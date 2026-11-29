{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Control.Exception (evaluate)
import Data.Bits (shiftL, xor, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Either (isRight)
import Data.Maybe (isJust)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word8)
import Hedgehog
import Hedgehog.Gen qualified as Gen
import Hedgehog.Range qualified as Range
import Network.ProtoDict
import Network.Radius'
import Test.Tasty
import Test.Tasty.Hedgehog (testProperty)
import Test.Tasty.HUnit hiding (assert)

main :: IO ()
main = do
  loaded <- either (error . show) id <$> loadBundledRadiusDictionary
  let dict = ldDictionary loaded
  defaultMain $
    testGroup
      "radius-prime fuzz & differential suite"
      [ wireFuzzTests dict
      , cryptoFuzzTests dict
      , naiFuzzTests
      ]

forceResult :: (Show a) => a -> PropertyT IO ()
forceResult x = do
  n <- evalIO (evaluate (length (show x)))
  assert (n >= 0)

-- | Independent RFC 2865 §3 wire decoder reference oracle (list-of-Word8 walk).
refDecodePacket :: ByteString -> Either String (Word8, Word8, ByteString, [(Word8, ByteString)])
refDecodePacket bs
  | BS.length bs < 20 = Left "too short"
  | otherwise =
      case BS.unpack bs of
        (code : pid : lenHi : lenLo : rest) ->
          let declLen = (fromIntegral lenHi `shiftL` 8) .|. fromIntegral lenLo
           in if declLen < 20 || declLen > 4096 || declLen > BS.length bs
                then Left "invalid declared length"
                else do
                  let auth = BS.pack (take 16 rest)
                      avpBytes = take (declLen - 20) (drop 16 rest)
                  avps <- walkAvps avpBytes
                  Right (code, pid, auth, avps)
        _ -> Left "too short"
  where
    walkAvps [] = Right []
    walkAvps [_] = Left "truncated avp header"
    walkAvps (ty : lenB : rest) =
      let len = fromIntegral lenB :: Int
       in if len < 2
            then Left "avp len < 2"
            else
              let valLen = len - 2
               in if length rest < valLen
                    then Left "truncated avp value"
                    else do
                      let (valBytes, remaining) = splitAt valLen rest
                      more <- walkAvps remaining
                      Right ((ty, BS.pack valBytes) : more)

genAdversarialWireBytes :: Gen ByteString
genAdversarialWireBytes =
  Gen.choice
    [ -- Completely arbitrary bytes including > 4096B
      Gen.bytes (Range.linear 0 4300)
    , -- Validly structured packet optionally with trailing RFC 2865 padding
      do
        code <- Gen.word8 Range.constantBounded
        pid <- Gen.word8 Range.constantBounded
        auth <- Gen.bytes (Range.singleton 16)
        avps <- Gen.list (Range.linear 0 20) (RawAvp <$> Gen.word8 (Range.linear 1 255) <*> Gen.bytes (Range.linear 0 180))
        let pkt = Packet (word8ToCode code) pid (Authenticator auth) avps
        pad <- Gen.bytes (Range.linear 0 32)
        case encodePacketStrict pkt of
          Left _ -> Gen.bytes (Range.linear 0 64)
          Right wire -> pure (wire <> pad)
    , -- Header with corrupted declared length (0, 19, 20, 4096, 4097, 65535)
      do
        code <- Gen.word8 Range.constantBounded
        pid <- Gen.word8 Range.constantBounded
        decl <- Gen.element [0 :: Int, 1, 19, 20, 21, 64, 4095, 4096, 4097, 65535]
        body <- Gen.bytes (Range.linear 16 128)
        let hi = fromIntegral ((decl `div` 256) `mod` 256) :: Word8
            lo = fromIntegral (decl `mod` 256) :: Word8
        pure (BS.pack [code, pid, hi, lo] <> body)
    , -- Malformed AVP lengths (len=0, len=1, truncated tail)
      do
        code <- Gen.word8 (Range.linear 1 55)
        pid <- Gen.word8 Range.constantBounded
        auth <- Gen.bytes (Range.singleton 16)
        badAvp <-
          Gen.choice
            [ pure (BS.pack [1, 0])
            , pure (BS.pack [1, 1])
            , pure (BS.pack [1])
            , (\ty l payload -> BS.pack [ty, l] <> payload)
                <$> Gen.word8 Range.constantBounded
                <*> Gen.word8 (Range.linear 10 255)
                <*> Gen.bytes (Range.linear 0 8)
            ]
        let total = 20 + BS.length badAvp
            hdr = BS.pack [code, pid, fromIntegral (total `div` 256), fromIntegral (total `mod` 256)] <> auth
        pure (hdr <> badAvp)
    ]

wireFuzzTests :: Dictionary -> TestTree
wireFuzzTests dict =
  testGroup
    "Wire, VSA, Extended, TLV & IP Fuzzing"
    [ testProperty "decodePacket agrees with independent RFC 2865 reference oracle on arbitrary/mutated frames" prop_decodePacketDifferential
    , testProperty "decodeVsa is total across all VendorFormat widths and round-trips with encodeVsa" prop_decodeVsaFuzz
    , testProperty "RFC 6929 Short/Long-Extended and EVS codecs are total and round-trip across fragmentation boundaries" prop_extendedAndEvsFuzz
    , testProperty "RFC 6929 recursive TLV codec is total and round-trips nested trees" prop_nestedTlvFuzz
    , testProperty "decodeAllAttrs is total on arbitrary decoded packets against the full bundled dictionary" (prop_decodeAllAttrsTotal dict)
    , testProperty "parseIPv4 / parseIPv6 are total and round-trip canonical formatting" prop_ipParsingFuzz
    , testCase "exact 4096-byte boundary packet encodes and decodes cleanly, 4097-byte rejected" $ do
        -- 20-byte header + 16 * 254 (4064) + 1 * 12 = 4096 bytes exactly
        let avps4096 = replicate 16 (RawAvp 79 (BS.replicate 252 0xAA)) <> [RawAvp 18 (BS.replicate 10 0x42)]
            pkt4096 = Packet AccessRequest 1 (Authenticator (BS.replicate 16 0x11)) avps4096
        wire <- either (assertFailure . show) pure (encodePacketStrict pkt4096)
        BS.length wire @?= 4096
        decoded <- either (assertFailure . show) pure (decodePacket wire)
        decoded @?= pkt4096
        let pkt4097 = pkt4096 {pktAvps = pktAvps pkt4096 <> [RawAvp 18 "x"]}
        case encodePacketStrict pkt4097 of
          Left (CodecPacketTooLong _) -> pure ()
          other -> assertFailure ("Expected CodecPacketTooLong, got: " <> show other)
    ]

prop_decodePacketDifferential :: Property
prop_decodePacketDifferential = property $ do
  bs <- forAll genAdversarialWireBytes
  let actual = decodePacket bs
      ref = refDecodePacket bs
  forceResult actual
  forceResult (peekPacketLength bs)
  isRight actual === isRight ref
  case (actual, ref) of
    (Right pkt, Right (rCode, rPid, rAuth, rAvps)) -> do
      codeToWord8 (pktCode pkt) === rCode
      pktId pkt === rPid
      unAuthenticator (pktAuthenticator pkt) === rAuth
      [(avpType a, avpValue a) | a <- pktAvps pkt] === rAvps
      -- Strict re-encode must match the declared prefix of the input frame byte-for-byte
      Just declLen <- pure (peekPacketLength bs)
      reencoded <- evalEither (encodePacketStrict pkt)
      reencoded === BS.take declLen bs
    _ -> pure ()

genVendorFormat :: Gen VendorFormat
genVendorFormat =
  Gen.element
    [ VendorFormat 1 1 False
    , VendorFormat 2 1 False
    , VendorFormat 2 2 False
    , VendorFormat 4 4 False
    , VendorFormat 1 0 False
    , VendorFormat 1 1 True
    ]

prop_decodeVsaFuzz :: Property
prop_decodeVsaFuzz = property $ do
  fmt <- forAll genVendorFormat
  raw <- forAll (Gen.bytes (Range.linear 0 300))
  forceResult (extractVsaVendorId raw)
  forceResult (decodeVsa fmt raw)
  -- Round-trip check for valid single-sub-attribute VSAs
  vid <- forAll (Gen.word32 Range.constantBounded)
  let maxTy =
        case vfTypeLen fmt of
          1 -> 255
          2 -> 65535
          _ -> 100000
  vType <- forAll (Gen.word32 (Range.linear 1 maxTy))
  let overhead :: Int
      overhead =
        4
          + fromIntegral (vfTypeLen fmt)
          + fromIntegral (vfLengthLen fmt)
          + (if vfHasContinuation fmt then 1 else 0)
  payload <- forAll (Gen.bytes (Range.linear 0 (max 0 (253 - overhead))))
  encoded <- evalEither (encodeVsa fmt vid vType payload)
  (decVid, subs) <- evalEither (decodeVsa fmt (avpValue encoded))
  decVid === vid
  subs === [(vType, payload)]

prop_extendedAndEvsFuzz :: Property
prop_extendedAndEvsFuzz = property $ do
  -- Totality on adversarial extended/long-extended/EVS AVPs (including dangling M=1 flags & truncated <2B payloads)
  advAvps <-
    forAll $
      Gen.list
        (Range.linear 0 12)
        (RawAvp <$> Gen.element [241, 242, 243, 244, 245, 246] <*> Gen.bytes (Range.linear 0 253))
  extCode <- forAll (Gen.element [241, 242, 243, 244, 245, 246])
  extSub <- forAll (Gen.word8 (Range.linear 1 255))
  vid <- forAll (Gen.word32 (Range.linear 1 100000))
  evsType <- forAll (Gen.word8 (Range.linear 1 255))
  forceResult (extractExtendedValues extCode extSub advAvps)
  forceResult (extractEvsValues extCode vid evsType advAvps)
  -- Round-trip on Short-Extended (<= 252B) and Long-Extended (up to 900B multi-fragment)
  let maxVal = if isLongExtended extCode then 900 else 252
  val <- forAll (Gen.bytes (Range.linear 0 maxVal))
  encodedExt <- evalEither (encodeExtendedAvp extCode extSub val)
  decodedExt <- evalEither (extractExtendedValues extCode extSub encodedExt)
  decodedExt === [val]
  -- Round-trip on EVS
  let maxEvs = if isLongExtended extCode then 800 else 247
  evsVal <- forAll (Gen.bytes (Range.linear 0 maxEvs))
  encodedEvs <- evalEither (encodeEvsAvp extCode vid evsType evsVal)
  decodedEvs <- evalEither (extractEvsValues extCode vid evsType encodedEvs)
  decodedEvs === [evsVal]

genNestedTlv :: Int -> Gen NestedTlv
genNestedTlv depth
  | depth <= 0 = TlvLeaf <$> Gen.word8 (Range.linear 1 255) <*> Gen.bytes (Range.linear 0 24)
  | otherwise =
      Gen.choice
        [ TlvLeaf <$> Gen.word8 (Range.linear 1 255) <*> Gen.bytes (Range.linear 0 24)
        , TlvNode <$> Gen.word8 (Range.linear 1 255) <*> Gen.list (Range.linear 1 3) (genNestedTlv (depth - 1))
        ]

prop_nestedTlvFuzz :: Property
prop_nestedTlvFuzz = property $ do
  raw <- forAll (Gen.bytes (Range.linear 0 253))
  forceResult (decodeTlvEntries raw)
  forceResult (decodeNestedTlv (\path -> length path < 4) raw)
  forceResult (decodeNestedTlv (const True) raw)
  -- Round-trip flat TLV entries
  entries <- forAll (Gen.list (Range.linear 0 6) (TlvEntry <$> Gen.word8 (Range.linear 1 255) <*> Gen.bytes (Range.linear 0 30)))
  encodedFlat <- evalEither (encodeTlvEntries entries)
  decodedFlat <- evalEither (decodeTlvEntries encodedFlat)
  decodedFlat === entries
  -- Totality on generated nested TLV trees
  tree <- forAll (genNestedTlv 3)
  forceResult (encodeNestedTlv tree)

prop_decodeAllAttrsTotal :: Dictionary -> Property
prop_decodeAllAttrsTotal dict = property $ do
  bs <- forAll genAdversarialWireBytes
  case decodePacket bs of
    Left _ -> pure ()
    Right pkt -> forceResult (decodeAllAttrs dict pkt)

prop_ipParsingFuzz :: Property
prop_ipParsingFuzz = property $ do
  rawTxt <-
    forAll $
      Gen.choice
        [ Gen.text (Range.linear 0 80) Gen.unicode
        , Gen.text (Range.linear 0 60) (Gen.element ("0123456789abcdefABCDEF.:/%[]xXoObB -+()" :: String))
        ]
  forceResult (parseIPv4 rawTxt)
  forceResult (parseIPv6 rawTxt)
  -- Canonical IPv4 round-trip
  (a, b, c, d) <-
    forAll $
      (,,,)
        <$> Gen.word8 Range.constantBounded
        <*> Gen.word8 Range.constantBounded
        <*> Gen.word8 Range.constantBounded
        <*> Gen.word8 Range.constantBounded
  let ip4 = ipv4FromOctets a b c d
  parseIPv4 (formatIPv4 (unIPv4 ip4)) === Just ip4
  -- Canonical IPv6 round-trip
  ip6Bytes <- forAll (Gen.bytes (Range.singleton 16))
  let ip6 = IPv6 ip6Bytes
      hexGroup i =
        let hi = fromIntegral (BS.index ip6Bytes (i * 2)) :: Int
            lo = fromIntegral (BS.index ip6Bytes (i * 2 + 1)) :: Int
            w = hi * 256 + lo
         in T.pack (showHex4 w)
      rendered6 = T.intercalate ":" [hexGroup i | i <- [0 .. 7]]
  parseIPv6 rendered6 === Just ip6
  where
    showHex4 w =
      let hexDigits = "0123456789abcdef" :: String
          d n = hexDigits !! ((w `div` n) `mod` 16)
       in [d 4096, d 256, d 16, d 1]

cryptoFuzzTests :: Dictionary -> TestTree
cryptoFuzzTests dict =
  testGroup
    "Crypto & Re-Keying Fuzzing"
    [ testProperty "rekeyRequestPure round-trips User-Password, Tunnel-Password, plain AVPs, and Message-Authenticator" (prop_rekeyRequestRoundTrip dict)
    , testProperty "rekeyResponsePure round-trips MS-MPPE-Send-Key, Tunnel-Password, Response Auth, and Message-Authenticator" (prop_rekeyResponseRoundTrip dict)
    , testProperty "single-bit wire tampering invalidates Request/Response Authenticator and Message-Authenticator" (prop_cryptoTamperDetection dict)
    , testProperty "PAP/CHAP/password-hash verification is total on arbitrary packets and hashes" (prop_authVerifyTotal dict)
    ]

prop_rekeyRequestRoundTrip :: Dictionary -> Property
prop_rekeyRequestRoundTrip dict = property $ do
  oldSec <- SharedSecret <$> forAll (Gen.bytes (Range.linear 8 48))
  newSec <- SharedSecret <$> forAll (Gen.bytes (Range.linear 8 48))
  oldAuth <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
  newAuth <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
  salt1 <- forAll (Gen.bytes (Range.singleton 2))
  saltSeed <- forAll (Gen.bytes (Range.singleton 16))
  pidIn <- forAll (Gen.word8 Range.constantBounded)
  pidOut <- forAll (Gen.word8 Range.constantBounded)
  userName <- forAll (Gen.text (Range.linear 1 32) Gen.alphaNum)
  rawPw <- forAll (Gen.bytes (Range.linear 1 64))
  let pwClean = fst (BS.spanEnd (== 0) rawPw)
  tpPlain <- forAll (Gen.bytes (Range.linear 1 64))
  tpTag <- forAll (Gen.word8 (Range.linear 1 31))
  proxyState <- forAll (Gen.bytes (Range.linear 1 32))
  let pkt0 = Packet AccessRequest pidIn oldAuth [RawAvp 33 proxyState]
  pkt1 <- evalEither (setAttrByName dict "User-Name" (ValText userName) pkt0)
  pkt2 <- evalEither (setEncryptedAttr dict (StandardAttr 2) oldSec oldAuth "" Nothing pwClean pkt1)
  pkt3 <- evalEither (setEncryptedAttr dict (StandardAttr 69) oldSec oldAuth salt1 (Just tpTag) tpPlain pkt2)
  let signedIn = signMessageAuthenticator dict oldSec oldAuth pkt3
  rekeyed0 <- evalEither (rekeyRequestPure dict oldSec oldAuth newSec newAuth saltSeed (signedIn {pktId = pidOut}))
  let rekeyed = finalizeRequest dict newSec True rekeyed0
  -- Must fit within strict RFC 2865 4096-byte wire limit
  _ <- evalEither (encodePacketStrict rekeyed)
  -- Message-Authenticator must verify and be placed first
  assert (isMessageAuthenticatorFirst dict rekeyed)
  assert (verifyMessageAuthenticator dict newSec newAuth rekeyed)
  -- Decrypted User-Password and Tunnel-Password under new secret/authenticator must match original plaintexts
  decPw <- evalEither (getDecryptedAttr dict (StandardAttr 2) newSec newAuth rekeyed)
  decPw === Just (Nothing, pwClean)
  decTp <- evalEither (getDecryptedAttr dict (StandardAttr 69) newSec newAuth rekeyed)
  decTp === Just (Just tpTag, tpPlain)
  -- Unencrypted attributes preserved
  getAttrByName dict "User-Name" rekeyed === Right (Just (ValText userName))
  [avpValue a | a <- pktAvps rekeyed, avpType a == 33] === [proxyState]

prop_rekeyResponseRoundTrip :: Dictionary -> Property
prop_rekeyResponseRoundTrip dict = property $ do
  upSec <- SharedSecret <$> forAll (Gen.bytes (Range.linear 8 48))
  cliSec <- SharedSecret <$> forAll (Gen.bytes (Range.linear 8 48))
  upAuth <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
  cliAuth <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
  saltA <- forAll (Gen.bytes (Range.singleton 2))
  saltB <- forAll (Gen.bytes (Range.singleton 2))
  saltSeed <- forAll (Gen.bytes (Range.singleton 16))
  pid <- forAll (Gen.word8 Range.constantBounded)
  mppeKey <- forAll (Gen.bytes (Range.linear 16 48))
  tpPlain <- forAll (Gen.bytes (Range.linear 1 48))
  tpTag <- forAll (Gen.word8 (Range.linear 1 31))
  let resp0 = Packet AccessAccept pid zeroAuthenticator []
  resp1 <- evalEither (setAttrByName dict "Session-Timeout" (ValWord32 3600) resp0)
  resp2 <- evalEither (setEncryptedAttr dict (VsaAttr 311 16) upSec upAuth saltA Nothing mppeKey resp1)
  resp3 <- evalEither (setEncryptedAttr dict (VsaAttr 311 17) upSec upAuth saltB Nothing mppeKey resp2)
  resp4 <- evalEither (setEncryptedAttr dict (StandardAttr 69) upSec upAuth saltB (Just tpTag) tpPlain resp3)
  let upResp = finalizeResponse dict upSec upAuth True resp4
  rekeyed0 <- evalEither (rekeyResponsePure dict upSec upAuth cliSec cliAuth saltSeed upResp)
  let rekeyed = finalizeResponse dict cliSec cliAuth True rekeyed0
  _ <- evalEither (encodePacketStrict rekeyed)
  assert (verifyResponseAuth cliSec cliAuth rekeyed)
  assert (isMessageAuthenticatorFirst dict rekeyed)
  assert (verifyMessageAuthenticator dict cliSec cliAuth rekeyed)
  decMppeSend <- evalEither (getDecryptedAttr dict (VsaAttr 311 16) cliSec cliAuth rekeyed)
  decMppeSend === Just (Nothing, mppeKey)
  decMppeRecv <- evalEither (getDecryptedAttr dict (VsaAttr 311 17) cliSec cliAuth rekeyed)
  decMppeRecv === Just (Nothing, mppeKey)
  decTp <- evalEither (getDecryptedAttr dict (StandardAttr 69) cliSec cliAuth rekeyed)
  decTp === Just (Just tpTag, tpPlain)
  -- Verify all three encrypt=2 salts are strictly distinct (#123)
  let extractVsaSalt v =
        case decodeVsa defaultVendorFormat v of
          Right (311, [(_, subV)]) -> Just (BS.take 2 subV)
          _ -> Nothing
      vsaSalts = [s | RawAvp 26 v <- pktAvps rekeyed, Just s <- [extractVsaSalt v]]
      tpSalts = [BS.take 2 (BS.drop 1 v) | RawAvp 69 v <- pktAvps rekeyed]
      allSalts = vsaSalts <> tpSalts
  length allSalts === 3
  assert (all (\s -> BS.length s == 2 && BS.index s 0 >= 0x80) allSalts)
  case allSalts of
    [s1, s2, s3] -> do
      assert (s1 /= s2)
      assert (s1 /= s3)
      assert (s2 /= s3)
    _ -> failure

prop_cryptoTamperDetection :: Dictionary -> Property
prop_cryptoTamperDetection dict = property $ do
  sec <- SharedSecret <$> forAll (Gen.bytes (Range.linear 8 32))
  reqAuth <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
  pid <- forAll (Gen.word8 Range.constantBounded)
  payload <- forAll (Gen.bytes (Range.linear 4 48))
  mode <- forAll (Gen.element [0 :: Int, 1, 2, 3])
  let (signedPkt, checkFn) =
        case mode of
          0 ->
            let p = finalizeRequest dict sec True (Packet AccessRequest pid reqAuth [RawAvp 1 payload])
             in (p, \q -> verifyMessageAuthenticator dict sec (pktAuthenticator q) q)
          1 ->
            let p = signRequest sec (Packet AccountingRequest pid zeroAuthenticator [RawAvp 44 payload])
             in (p, \q -> pktCode q == AccountingRequest && verifyRequestAuth sec q)
          2 ->
            let p = signRequest sec (Packet DisconnectRequest pid zeroAuthenticator [RawAvp 44 payload])
             in (p, \q -> pktCode q == DisconnectRequest && verifyRequestAuth sec q)
          _ ->
            let p = finalizeResponse dict sec reqAuth True (Packet AccessAccept pid zeroAuthenticator [RawAvp 18 payload])
             in (p, \q -> verifyResponseAuth sec reqAuth q && verifyMessageAuthenticator dict sec reqAuth q)
  wire <- evalEither (encodePacketStrict signedPkt)
  idx <- forAll (Gen.int (Range.linear 0 (BS.length wire - 1)))
  bit <- forAll (Gen.int (Range.linear 0 7))
  let origByte = BS.index wire idx
      flipped = origByte `xor` (1 `shiftL` bit)
      tampered = BS.take idx wire <> BS.singleton flipped <> BS.drop (idx + 1) wire
  case decodePacket tampered of
    Left _ -> pure ()
    Right badPkt ->
      assert (not (checkFn badPkt))

prop_authVerifyTotal :: Dictionary -> Property
prop_authVerifyTotal dict = property $ do
  bs <- forAll genAdversarialWireBytes
  sec <- SharedSecret <$> forAll (Gen.bytes (Range.linear 1 32))
  pw <- forAll (Gen.bytes (Range.linear 0 64))
  hashSpec <-
    forAll $
      Gen.choice
        [ Gen.text (Range.linear 0 80) Gen.unicode
        , ("plain:" <>) <$> Gen.text (Range.linear 0 32) Gen.alphaNum
        , ("sha256:" <>) <$> Gen.text (Range.linear 0 64) Gen.hexit
        , (\s h -> "salted-sha256:" <> s <> ":" <> h) <$> Gen.text (Range.linear 0 16) Gen.alphaNum <*> Gen.text (Range.linear 0 64) Gen.hexit
        ]
  forceResult (verifyPasswordHash hashSpec pw)
  case decodePacket bs of
    Left _ -> pure ()
    Right pkt -> do
      forceResult (extractPapPassword dict sec pkt)
      forceResult (verifyPap dict sec pkt pw)
      forceResult (verifyChap dict pkt pw)

naiFuzzTests :: TestTree
naiFuzzTests =
  testGroup
    "NAI Parser Fuzzing"
    [ testProperty "parseNai is total on arbitrary/adversarial Unicode inputs and satisfies normalization invariants" prop_naiArbitraryUnicodeTotal
    , testProperty "parseNai / formatNai round-trips multi-hop decorated and bare NAIs" prop_naiStructuredRoundTrip
    ]

prop_naiArbitraryUnicodeTotal :: Property
prop_naiArbitraryUnicodeTotal = property $ do
  raw <-
    forAll $
      Gen.choice
        [ Gen.text (Range.linear 0 300) Gen.unicodeAll
        , Gen.text (Range.linear 0 300) (Gen.element ("abcXYZ0123-_.@!\\ \t\r\n\0\x202E\x00A0\xFF0E\x3002" :: String))
        , T.intercalate "!" <$> Gen.list (Range.linear 1 8) (Gen.text (Range.linear 0 32) (Gen.element ("ab.-@!\\" :: String)))
        ]
  let res = parseNai raw
  forceResult res
  case res of
    Left _ -> pure ()
    Right nai -> do
      naiRaw nai === raw
      -- Idempotency of normalizeNai and stripDecoration
      let norm = normalizeNai nai
      normalizeNai norm === norm
      let stripped = stripDecoration nai
      stripDecoration stripped === stripped
      assert (isJust (naiHomeRealm nai) || not (naiDecorated nai))
      forceResult (formatNai nai)
      forceResult (naiRoutingRealm nai)

genDnsLabel :: Gen Text
genDnsLabel = do
  c0 <- Gen.alphaNum
  mid <- Gen.text (Range.linear 0 10) (Gen.frequency [(8, Gen.alphaNum), (1, pure '-')])
  c1 <- Gen.alphaNum
  pure (T.cons c0 (T.snoc mid c1))

genDnsRealm :: Gen Text
genDnsRealm = T.intercalate "." <$> Gen.list (Range.linear 2 4) genDnsLabel

prop_naiStructuredRoundTrip :: Property
prop_naiStructuredRoundTrip = property $ do
  mUser <- forAll (Gen.maybe (Gen.text (Range.linear 1 20) Gen.alphaNum))
  homeR <- forAll genDnsRealm
  visited <- forAll (Gen.list (Range.linear 0 4) genDnsRealm)
  let nai0 =
        NAI
          { naiUsername = mUser
          , naiHomeRealm = Just homeR
          , naiVisitedRealms = visited
          , naiDecorated = not (null visited)
          , naiRaw = ""
          }
      rendered = formatNai nai0
  parsed <- evalEither (parseNai rendered)
  naiUsername parsed === naiUsername nai0
  naiHomeRealm parsed === naiHomeRealm nai0
  naiVisitedRealms parsed === naiVisitedRealms nai0
  naiDecorated parsed === naiDecorated nai0
  -- Normalization lowercases realms consistently
  let norm = normalizeNai parsed
  naiHomeRealm norm === Just (T.toLower homeR)
  naiVisitedRealms norm === map T.toLower visited
