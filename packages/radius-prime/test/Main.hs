{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import CustomVendorBindings qualified as CVB
import Data.Bits (testBit, xor)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Char (digitToInt)
import Data.List (nub)
import Data.Text qualified as T
import GeneratedBindings qualified as GB
import Hedgehog
import Hedgehog.Gen qualified as Gen
import Hedgehog.Range qualified as Range
import Network.ProtoDict
import Network.Radius'
import Test.Tasty
import Test.Tasty.Hedgehog (testProperty)
import Test.Tasty.HUnit

main :: IO ()
main =
  defaultMain $
    testGroup
      "radius-prime"
      [ rfcVectorTests
      , dictAndCryptoTests
      , extendedAndTlvTests
      , naiTests
      , thCodegenTests
      , rfc9765Tests
      , rfc8045And9445Tests
      , kdfTests
      , propertyTests
      ]

fromHex :: String -> ByteString
fromHex = BS.pack . go . filter (/= ' ')
  where
    go [] = []
    go (a : b : rest) = fromIntegral (digitToInt a * 16 + digitToInt b) : go rest
    go [_] = error "odd hex string"

rfcVectorTests :: TestTree
rfcVectorTests =
  testGroup
    "RFC Test Vectors"
    [ testCase "RFC 2865 §7.1 Access-Request wire decode, User-Password decrypt, and Access-Accept verification" $ do
        let secret = "xyzzy5461" :: SharedSecret
            reqBytes =
              fromHex $
                "01 00 00 38 0f 40 3f 94 73 97 80 57 bd 83 d5 cb"
                  <> "98 f4 22 7a 01 06 6e 65 6d 6f 02 12 0d be 70 8d"
                  <> "93 d4 13 ce 31 96 e4 3f 78 2a 0a ee 04 06 c0 a8"
                  <> "01 10 05 06 00 00 00 03"
            respBytes =
              fromHex $
                "02 00 00 26 86 fe 22 0e 76 24 ba 2a 10 05 f6 bf"
                  <> "9b 55 e0 b2 06 06 00 00 00 01 0f 06 00 00 00 00"
                  <> "0e 06 c0 a8 01 03"
        show secret @?= "SharedSecret <redacted>"
        reqPkt <- either (assertFailure . show) pure (decodePacket reqBytes)
        pktCode reqPkt @?= AccessRequest
        pktId reqPkt @?= 0
        encodePacket reqPkt @?= reqBytes
        GB.getUserName reqPkt @?= Right (Just "nemo")
        GB.getNasIpAddress reqPkt @?= Right (Just (ipv4FromOctets 192 168 1 16))
        GB.getNasPort reqPkt @?= Right (Just 3)
        decRes <-
          either (assertFailure . show) pure $
            getDecryptedAttr GB.radiusDictionary (StandardAttr 2) secret (pktAuthenticator reqPkt) reqPkt
        decRes @?= Just (Nothing, "arctangent")
        respPkt <- either (assertFailure . show) pure (decodePacket respBytes)
        pktCode respPkt @?= AccessAccept
        assertBool
          "RFC 2865 §7.1 Response Authenticator must verify"
          (verifyResponseAuth secret (pktAuthenticator reqPkt) respPkt)
        GB.getServiceType respPkt @?= Right (Just GB.valServiceTypeLoginUser)
        GB.serviceTypeName GB.valServiceTypeLoginUser @?= Just "Login-User"
        GB.getLoginIpHost respPkt @?= Right (Just (ipv4FromOctets 192 168 1 3))
    , testCase "RFC 2866 Accounting-Request & RFC 5176 CoA/Disconnect authenticators" $ do
        let secret = "acct-secret" :: SharedSecret
        pkt0 <-
          either (assertFailure . show) pure $
            GB.setUserName "alice@example.com" (Packet AccountingRequest 42 zeroAuthenticator [])
              >>= GB.setAcctSessionId "sess-001"
              >>= GB.setAcctStatusType GB.valAcctStatusTypeStart
        let signed = signRequest secret pkt0
        assertBool "Accounting Request Authenticator verifies" (verifyRequestAuth secret signed)
        assertBool "Tampered secret fails verification" (not (verifyRequestAuth "wrong" signed))
        let resp = signResponse secret (pktAuthenticator signed) (Packet AccountingResponse 42 zeroAuthenticator [])
        assertBool "Accounting Response Authenticator verifies" (verifyResponseAuth secret (pktAuthenticator signed) resp)
        -- RFC 5176 Disconnect-Request
        let disc = signRequest secret (Packet DisconnectRequest 9 zeroAuthenticator [RawAvp 44 "sess-001"])
        assertBool "Disconnect-Request verifies" (verifyRequestAuth secret disc)
        let dAck = signResponse secret (pktAuthenticator disc) (Packet DisconnectAck 9 zeroAuthenticator [])
        assertBool "Disconnect-ACK verifies" (verifyResponseAuth secret (pktAuthenticator disc) dAck)
    , testCase "RFC 3579 EAP-Message concat & Message-Authenticator enforcement" $ do
        let secret = "eap-secret" :: SharedSecret
            reqAuth = Authenticator (BS.pack [1 .. 16])
            eapPayload = BS.replicate 400 0xAB
        pktNoMa <- either (assertFailure . show) pure (GB.setEapMessage eapPayload (Packet AccessRequest 7 reqAuth []))
        length [a | a <- pktAvps pktNoMa, avpType a == 79] @?= 2
        GB.getEapMessage pktNoMa @?= Right (Just eapPayload)
        validateEapSecurity GB.radiusDictionary secret reqAuth pktNoMa
          @?= Left CryptoMissingMessageAuthenticator
        let pktWithMa = finaliseRequest GB.radiusDictionary secret False pktNoMa
        validateEapSecurity GB.radiusDictionary secret reqAuth pktWithMa @?= Right ()
        validateEapSecurity GB.radiusDictionary secret reqAuth (pktWithMa {pktId = 8})
          @?= Left CryptoInvalidMessageAuthenticator
    , testCase "RFC 5997 Status-Server mandates Message-Authenticator" $ do
        let secret = "status-secret" :: SharedSecret
            reqAuth = Authenticator (BS.pack [10 .. 25])
            bare = Packet StatusServer 9 reqAuth []
        validateEapSecurity GB.radiusDictionary secret reqAuth bare
          @?= Left CryptoMissingMessageAuthenticator
        let signed = finaliseRequest GB.radiusDictionary secret True bare
        validateEapSecurity GB.radiusDictionary secret reqAuth signed @?= Right ()
    ]

dictAndCryptoTests :: TestTree
dictAndCryptoTests =
  testGroup
    "Dictionary-Driven Attributes & Cross-Secret Re-Keying"
    [ testCase "RFC 2868 Tunnel-Password (has_tag, encrypt=2) and MS-MPPE-Send-Key (untagged, encrypt=2)" $ do
        let secret = "tunnel-secret" :: SharedSecret
            reqAuth = Authenticator (BS.pack [20 .. 35])
            salt = BS.pack [0x12, 0x34]
            pkt0 = Packet AccessAccept 5 reqAuth []
        pkt1 <- either (assertFailure . show) pure (setEncryptedAttr GB.radiusDictionary (StandardAttr 69) secret reqAuth salt (Just 3) "s3cr3t-tunnel" pkt0)
        pkt2 <- either (assertFailure . show) pure (setEncryptedAttr GB.radiusDictionary (VsaAttr 311 16) secret reqAuth salt Nothing "mppe-key-16bytes" pkt1)
        decTun <- either (assertFailure . show) pure (getDecryptedAttr GB.radiusDictionary (StandardAttr 69) secret reqAuth pkt2)
        decTun @?= Just (Just 3, "s3cr3t-tunnel")
        decMppe <- either (assertFailure . show) pure (getDecryptedAttr GB.radiusDictionary (VsaAttr 311 16) secret reqAuth pkt2)
        decMppe @?= Just (Nothing, "mppe-key-16bytes")
    , testCase "Cross-secret dictionary-driven rekeyRequestPure & rekeyResponsePure" $ do
        let oldSec = "client-secret" :: SharedSecret
            newSec = "upstream-secret" :: SharedSecret
            oldAuth = Authenticator (BS.pack [1 .. 16])
            newAuth = Authenticator (BS.pack [101 .. 116])
            salt = BS.pack [0xAA, 0x55]
        pkt0 <- either (assertFailure . show) pure (GB.setUserName "bob@corp.example" (Packet AccessRequest 11 oldAuth []))
        pkt1 <- either (assertFailure . show) pure (setEncryptedAttr GB.radiusDictionary (StandardAttr 2) oldSec oldAuth salt Nothing "hunter2-long-password-12345" pkt0)
        pkt2 <- either (assertFailure . show) pure (setEncryptedAttr GB.radiusDictionary (StandardAttr 69) oldSec oldAuth salt (Just 2) "tun-pass" pkt1)
        pkt3 <- either (assertFailure . show) pure (setEncryptedAttr GB.radiusDictionary (VsaAttr 311 16) oldSec oldAuth salt Nothing "send-key-xyz" pkt2)
        let pktIn = finaliseRequest GB.radiusDictionary oldSec True pkt3
        pktOut <- either (assertFailure . show) pure (rekeyRequestPure GB.radiusDictionary oldSec oldAuth newSec newAuth "rekey-seed" pktIn)
        assertBool "Re-keyed Message-Authenticator verifies" (verifyMessageAuthenticator GB.radiusDictionary newSec newAuth pktOut)
        GB.getUserName pktOut @?= Right (Just "bob@corp.example")
        getDecryptedAttr GB.radiusDictionary (StandardAttr 2) newSec newAuth pktOut @?= Right (Just (Nothing, "hunter2-long-password-12345"))
        getDecryptedAttr GB.radiusDictionary (StandardAttr 69) newSec newAuth pktOut @?= Right (Just (Just 2, "tun-pass"))
        getDecryptedAttr GB.radiusDictionary (VsaAttr 311 16) newSec newAuth pktOut @?= Right (Just (Nothing, "send-key-xyz"))
        -- Response re-keying
        let upResp = finaliseResponse GB.radiusDictionary newSec newAuth True (Packet AccessAccept 11 newAuth [RawAvp 18 "Welcome"])
        cliResp <- either (assertFailure . show) pure (rekeyResponsePure GB.radiusDictionary newSec newAuth oldSec oldAuth "resp-seed" upResp)
        assertBool "Re-keyed response auth verifies" (verifyResponseAuth oldSec oldAuth cliResp)
        assertBool "Re-keyed response MA verifies" (verifyMessageAuthenticator GB.radiusDictionary oldSec oldAuth cliResp)
    , testCase "Issue #123: rekeyResponsePure generates strictly unique encrypt=2 salts across packed VSAs and Tunnel-Password" $ do
        let upSec = "upstream-secret-123" :: SharedSecret
            cliSec = "client-secret-123" :: SharedSecret
            upAuth = Authenticator (BS.pack [1 .. 16])
            cliAuth = Authenticator (BS.pack [17 .. 32])
        encSend <- either (assertFailure . show) pure (encryptTunnelPassword upSec upAuth (BS.pack [0x80, 0x01]) Nothing "mppe-send-key-16")
        encRecv <- either (assertFailure . show) pure (encryptTunnelPassword upSec upAuth (BS.pack [0x80, 0x02]) Nothing "mppe-recv-key-16")
        encTun1 <- either (assertFailure . show) pure (encryptTunnelPassword upSec upAuth (BS.pack [0x80, 0x03]) (Just 1) "tunnel-pw-one")
        encTun2 <- either (assertFailure . show) pure (encryptTunnelPassword upSec upAuth (BS.pack [0x80, 0x04]) (Just 2) "tunnel-pw-two")
        -- Pack both MS-MPPE-Send-Key (16) and MS-MPPE-Recv-Key (17) into a SINGLE Attr 26 VSA
        let packedMsVsa =
              RawAvp
                26
                ( putWord32BE 311
                    <> BS.pack [16, fromIntegral (BS.length encSend + 2)]
                    <> encSend
                    <> BS.pack [17, fromIntegral (BS.length encRecv + 2)]
                    <> encRecv
                )
            upResp =
              finaliseResponse
                GB.radiusDictionary
                upSec
                upAuth
                True
                (Packet AccessAccept 7 zeroAuthenticator [packedMsVsa, RawAvp 69 encTun1, RawAvp 69 encTun2])
        cliResp <- either (assertFailure . show) pure (rekeyResponsePure GB.radiusDictionary upSec upAuth cliSec cliAuth "packed-seed" upResp)
        -- Extract all 4 re-keyed encrypt=2 salts
        let vsaSalts =
              [ BS.take 2 subV
              | RawAvp 26 v <- pktAvps cliResp
              , Right (311, subs) <- [decodeVsa defaultVendorFormat v]
              , (_, subV) <- subs
              ]
            tpSalts = [BS.take 2 (BS.drop 1 v) | RawAvp 69 v <- pktAvps cliResp]
            allSalts = vsaSalts <> tpSalts
        length allSalts @?= 4
        length (nub allSalts) @?= 4
        assertBool "All salts must have MSB=1 per RFC 2868 §3.5" (all (\s -> BS.length s == 2 && testBit (BS.index s 0) 7) allSalts)
        getDecryptedAttr GB.radiusDictionary (VsaAttr 311 16) cliSec cliAuth cliResp @?= Right (Just (Nothing, "mppe-send-key-16"))
        getDecryptedAttr GB.radiusDictionary (VsaAttr 311 17) cliSec cliAuth cliResp @?= Right (Just (Nothing, "mppe-recv-key-16"))
        getDecryptedAttr GB.radiusDictionary (StandardAttr 69) cliSec cliAuth cliResp @?= Right (Just (Just 1, "tunnel-pw-one"))
    , testCase "decodeAllAttrs preserves unknown raw AVPs losslessly" $ do
        let unknownAvp = RawAvp 222 "opaque-vendor-bytes"
            pkt0 = Packet AccessRequest 3 (Authenticator (BS.replicate 16 0x42)) [unknownAvp]
        pkt1 <- either (assertFailure . show) pure (GB.setUserName "alice" pkt0)
        encoded <- either (assertFailure . show) pure (encodePacketStrict pkt1)
        decoded <- either (assertFailure . show) pure (decodePacket encoded)
        let allDec = decodeAllAttrs GB.radiusDictionary decoded
        assertBool "DecodedUnknown preserved" (DecodedUnknown unknownAvp `elem` allDec)
    , testCase "RFC 8044 typed value codecs round-trip across IPv6, IPv6Prefix, IFID, Date, Integer64, and formatAttrValue" $ do
        let ip6Bytes = BS.pack [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            ip6Pref = IPv6Prefix 64 (BS.pack [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0])
            p0 = Packet AccessRequest 9 zeroAuthenticator []
        p1 <-
          either (assertFailure . show) pure $
            setAttrByName GB.radiusDictionary "NAS-IPv6-Address" (ValIPv6 (IPv6 ip6Bytes)) p0
              >>= setAttrByName GB.radiusDictionary "Framed-IPv6-Prefix" (ValIPv6Prefix ip6Pref)
              >>= setAttrByName GB.radiusDictionary "Framed-Interface-Id" (ValIFID 0x0102030405060708)
              >>= setAttrByName GB.radiusDictionary "Event-Timestamp" (ValTime 1700000000)
        getAttrByName GB.radiusDictionary "NAS-IPv6-Address" p1 @?= Right (Just (ValIPv6 (IPv6 ip6Bytes)))
        getAttrByName GB.radiusDictionary "Framed-IPv6-Prefix" p1 @?= Right (Just (ValIPv6Prefix ip6Pref))
        getAttrByName GB.radiusDictionary "Framed-Interface-Id" p1 @?= Right (Just (ValIFID 0x0102030405060708))
        getAttrByName GB.radiusDictionary "Event-Timestamp" p1 @?= Right (Just (ValTime 1700000000))
        formatAttrValue GB.radiusDictionary "Service-Type" (ValWord32 2) @?= "Framed-User"
        parseAttrValueText GB.radiusDictionary "Service-Type" "Framed-User" @?= Just (ValWord32 2)
        parseAttrValueText GB.radiusDictionary "NAS-IP-Address" "10.1.2.3" @?= Just (ValIPv4 (ipv4FromOctets 10 1 2 3))
    , testCase "Pure PAP, CHAP (RFC 2865 §5.3), and salted SHA-256 password verification" $ do
        let secret = "auth-sec" :: SharedSecret
            reqAuth = Authenticator (BS.pack [1 .. 16])
        -- PAP
        papPkt <- either (assertFailure . show) pure (setEncryptedAttr GB.radiusDictionary (StandardAttr 2) secret reqAuth (BS.pack [0x80, 0x01]) Nothing "my-pap-pw" (Packet AccessRequest 1 reqAuth []))
        verifyPap GB.radiusDictionary secret papPkt "my-pap-pw" @?= Right True
        verifyPap GB.radiusDictionary secret papPkt "wrong-pw" @?= Right False
        extractPapPassword GB.radiusDictionary secret papPkt @?= Right (Just "my-pap-pw")
        -- CHAP with explicit CHAP-Challenge (Attr 60)
        let chal = BS.pack [101 .. 116]
            chapId = 7
            chapResp = BS.cons chapId (computeChapResponse chapId "my-chap-pw" chal)
            chapPkt = Packet AccessRequest 2 reqAuth [RawAvp 3 chapResp, RawAvp 60 chal]
        assertBool "Valid CHAP verifies" (verifyChap GB.radiusDictionary chapPkt "my-chap-pw")
        assertBool "Wrong CHAP secret fails" (not (verifyChap GB.radiusDictionary chapPkt "bad-pw"))
        -- Password hash specs
        let h1 = "sha256:" <> sha256Hex "hunter2"
            h2 = "salted-sha256:salty:" <> sha256Hex "saltyhunter2"
        assertBool "plain hash verifies" (verifyPasswordHash "plain:hunter2" "hunter2")
        assertBool "sha256 hash verifies" (verifyPasswordHash h1 "hunter2")
        assertBool "salted-sha256 hash verifies" (verifyPasswordHash h2 "hunter2")
        assertBool "salted-sha256 rejects wrong pw" (not (verifyPasswordHash h2 "wrong"))
    , testCase "Blast-RADIUS (CVE-2024-3596) first-AVP Message-Authenticator, validateBlastRadius, and RFC 4291 parseIPv6" $ do
        let secret = "br-secret" :: SharedSecret
            reqAuth = Authenticator (BS.pack [11 .. 26])
            basePkt = Packet AccessRequest 1 reqAuth [RawAvp 1 "alice", RawAvp 33 "downstream-ps"]
            signedPkt = finaliseRequest GB.radiusDictionary secret True basePkt
        -- Outbound Message-Authenticator MUST be the very first attribute
        assertBool "Message-Authenticator placed first" (isMessageAuthenticatorFirst GB.radiusDictionary signedPkt)
        validateBlastRadius GB.radiusDictionary secret reqAuth True True signedPkt @?= Right ()
        -- Without Message-Authenticator: rejected when requireMa=True OR when limitProxyState=True with Proxy-State
        validateBlastRadius GB.radiusDictionary secret reqAuth True False basePkt @?= Left CryptoMissingMessageAuthenticator
        validateBlastRadius GB.radiusDictionary secret reqAuth False True basePkt @?= Left CryptoMissingMessageAuthenticator
        -- Legacy inbound packet with Message-Authenticator at the END verifies in legacy mode,
        -- but is rejected under strict Blast-RADIUS (requireMa=True) per CVE-2024-3596 (#122)
        let legacyEnd = Packet AccessRequest 1 reqAuth [RawAvp 1 "alice", RawAvp 80 (BS.replicate 16 0)]
            mac = computeMessageAuthenticator GB.radiusDictionary secret reqAuth legacyEnd
            legacySigned = Packet AccessRequest 1 reqAuth [RawAvp 1 "alice", RawAvp 80 mac]
        assertBool "Legacy trailing Message-Authenticator verifies" (verifyMessageAuthenticator GB.radiusDictionary secret reqAuth legacySigned)
        validateBlastRadius GB.radiusDictionary secret reqAuth False False legacySigned @?= Right ()
        validateBlastRadius GB.radiusDictionary secret reqAuth True False legacySigned @?= Left CryptoInvalidMessageAuthenticator
        validateStrictMessageAuthenticator GB.radiusDictionary secret reqAuth False True False legacySigned @?= Left CryptoInvalidMessageAuthenticator
        -- RFC 4291 parseIPv6 canonical equivalence & IPv4-mapped support
        parseIPv6 "2001:0db8:0000:0000::1" @?= parseIPv6 "2001:db8::1"
        parseIPv6 "[::1]" @?= parseIPv6 "0:0:0:0:0:0:0:1"
        parseIPv6 "fe80::1%eth0" @?= parseIPv6 "fe80::1"
        parseIPv6 "::ffff:192.0.2.1" @?= parseIPv6 "::ffff:c000:0201"
        parseIPv6 "2001:db8:::1" @?= Nothing
        parseIPv6 "not-an-ip" @?= Nothing
    ]

extendedAndTlvTests :: TestTree
extendedAndTlvTests =
  testGroup
    "RFC 6929 Extended, Long-Extended, EVS & Recursive TLV"
    [ testCase "Short Extended, Long Extended fragmentation, EVS, and nested TLV round-trip" $ do
        p1 <- either (assertFailure . show) pure (GB.setFragStatus GB.valFragStatusFragmentationSupported (Packet AccessRequest 1 zeroAuthenticator []))
        GB.getFragStatus p1 @?= Right (Just 1)
        -- Long-Extended fragmentation (> 251 bytes)
        let bigPayload = BS.pack (take 600 (cycle [0 .. 255]))
        frags <- either (assertFailure . show) pure (encodeExtendedAvp 245 7 bigPayload)
        assertBool "Long-Extended > 251 bytes fragments into >= 3 AVPs" (length frags >= 3)
        extractExtendedValues 245 7 frags @?= Right [bigPayload]
        -- EVS
        evsAvps <- either (assertFailure . show) pure (encodeEvsAvp 241 311 9 "evs-data")
        extractEvsValues 241 311 9 evsAvps @?= Right ["evs-data"]
        -- Recursive TLV
        let tree = TlvNode 1 [TlvLeaf 2 "hello", TlvNode 3 [TlvLeaf 4 "nested"]]
        entry <- either (assertFailure . show) pure (encodeNestedTlv tree)
        wire <- either (assertFailure . show) pure (encodeTlvEntries [entry])
        decodedTree <- either (assertFailure . show) pure (decodeNestedTlv (\p -> p == [1] || p == [1, 3]) wire)
        decodedTree @?= [tree]
    ]

naiTests :: TestTree
naiTests =
  testGroup
    "RFC 7542 NAI Parser & Normalizer"
    [ testCase "parses user@realm, @realm, bare user, and multi-hop decorated NAIs" $ do
        nai <- either (assertFailure . show) pure (parseNai "Alice.Smith@Corp.EXAMPLE.COM")
        naiUsername nai @?= Just "Alice.Smith"
        naiHomeRealm nai @?= Just "Corp.EXAMPLE.COM"
        naiRoutingRealm nai @?= Just "Corp.EXAMPLE.COM"
        formatNai (normaliseNai nai) @?= "Alice.Smith@corp.example.com"

        anon <- either (assertFailure . show) pure (parseNai "@roaming.example.org")
        naiUsername anon @?= Nothing
        naiHomeRealm anon @?= Just "roaming.example.org"

        bare <- either (assertFailure . show) pure (parseNai "localuser")
        naiUsername bare @?= Just "localuser"
        naiHomeRealm bare @?= Nothing
        naiRoutingRealm bare @?= Nothing
        formatNai bare @?= "localuser"

        dec <- either (assertFailure . show) pure (parseNai "r1.org!r2.net!bob@r3.com")
        naiHomeRealm dec @?= Just "r1.org"
        naiRoutingRealm dec @?= Just "r3.com"
        formatNai (stripDecoration dec) @?= "r1.org!bob@r2.net"
        formatNai (stripDecoration (stripDecoration dec)) @?= "bob@r1.org"
    , testCase "rejects malformed NAIs" $ do
        parseNai "" @?= Left NAIEmpty
        parseNai "a@b@c.com" @?= Left NAIMultipleAtSigns
        parseNai "user@-bad.com" @?= Left (NAIInvalidRealm "-bad.com")
        parseNai "!user@visited.com" @?= Left NAIEmptyDecoration
    , testCase "Issue #129: enforces strict RFC 7542 §2.2 (no backslash escaping, no BIDI/Unicode whitespace/dot-equivalents)" $ do
        -- Backslash escaping removed in RFC 7542 §2.2: must reject admin\@untrusted.com and dangling trailing \
        parseNai "admin\\@untrusted.com" @?= Left (NAIInvalidUsername "admin\\")
        parseNai "admin\\" @?= Left (NAIInvalidUsername "admin\\")
        parseNai "a\\b@example.com" @?= Left (NAIInvalidUsername "a\\b")
        -- Unicode BIDI override (U+202E), NBSP (U+00A0), ideographic space (U+3000), and fullwidth/ideographic dots
        parseNai "user@corp\x202E.com" @?= Left NAIControlChar
        parseNai "user\x202E@corp.com" @?= Left NAIControlChar
        parseNai "user@corp\x00A0.com" @?= Left (NAIInvalidRealm "corp\x00A0.com")
        parseNai "user@corp\x3000.com" @?= Left (NAIInvalidRealm "corp\x3000.com")
        parseNai "user@corp\xFF0E\&com" @?= Left (NAIInvalidRealm "corp\xFF0E\&com")
        parseNai "user@corp\x3002\&com" @?= Left (NAIInvalidRealm "corp\x3002\&com")
        parseNai "user\x00A0name@corp.com" @?= Left (NAIInvalidUsername "user\x00A0name")
    ]

thCodegenTests :: TestTree
thCodegenTests =
  testGroup
    "Template Haskell Generated Bindings (Bundled RFCs + Custom Vendor)"
    [ testCase "bundled RFC bindings: attr*, get*, get*s, set*, add*, delete*, val*, *Name" $ do
        adOid GB.attrUserName @?= StandardAttr 1
        adOid GB.attrMsMppeSendKey @?= VsaAttr 311 16
        GB.valServiceTypeFramedUser @?= 2
        GB.serviceTypeName 2 @?= Just "Framed-User"
        let p0 = Packet AccessRequest 1 zeroAuthenticator []
        p1 <- either (assertFailure . show) pure (GB.setUserName "alice" p0 >>= GB.addFilterId "acl-out" >>= GB.addFilterId "acl-in")
        GB.getUserName p1 @?= Right (Just "alice")
        GB.getFilterIds p1 @?= Right ["acl-out", "acl-in"]
        let p2 = GB.deleteFilterId p1
        GB.getFilterIds p2 @?= Right []
        p3 <- either (assertFailure . show) pure (GB.setTunnelType (4, GB.valTunnelTypeVlan) p2 >>= GB.setTunnelPrivateGroupId (4, "vlan100"))
        GB.getTunnelType p3 @?= Right (Just (4, 13))
        GB.getTunnelPrivateGroupId p3 @?= Right (Just (4, "vlan100"))
    , testCase "custom vendor dictionary bindings (format=2,1 VSA)" $ do
        adOid CVB.attrAcmeTenantId @?= VsaAttr 42424 100
        CVB.valAcmeTierEnterprise @?= 10
        CVB.acmeTierName 10 @?= Just "Enterprise"
        let p0 = Packet AccessRequest 1 zeroAuthenticator []
        p1 <- either (assertFailure . show) pure (CVB.setAcmeTenantId "tenant-42" p0 >>= CVB.setAcmeTier CVB.valAcmeTierEnterprise)
        CVB.getAcmeTenantId p1 @?= Right (Just "tenant-42")
        CVB.getAcmeTier p1 @?= Right (Just 10)
    , testCase "Issue #131: TH encrypted attribute bindings require SharedSecret and Authenticator and never emit plaintext" $ do
        let sec = SharedSecret "th-crypto-secret-1234"
            reqAuth = Authenticator (BS.pack [1 .. 16])
            salt2 = BS.pack [0x81, 0x23]
            p0 = Packet AccessRequest 5 reqAuth []
        -- User-Password (encrypt=1) requires secret + reqAuth and encrypts on the wire
        pUp <- either (assertFailure . show) pure (GB.setUserPassword sec reqAuth salt2 Nothing "super-secret-pw" p0)
        case [avpValue a | a <- pktAvps pUp, avpType a == 2] of
          [raw] -> assertBool "User-Password wire AVP must not contain plaintext" (not ("super-secret-pw" `BS.isInfixOf` raw))
          other -> assertFailure ("Expected 1 User-Password AVP, got: " <> show other)
        GB.getUserPassword sec reqAuth pUp @?= Right (Just (Nothing, "super-secret-pw"))
        -- Tunnel-Password (encrypt=2, has_tag) requires secret + reqAuth + salt2 and round-trips tagged plaintext
        pTp <- either (assertFailure . show) pure (GB.setTunnelPassword sec reqAuth salt2 (Just 3) "vlan-secret" p0)
        case [avpValue a | a <- pktAvps pTp, avpType a == 69] of
          [raw] -> assertBool "Tunnel-Password wire AVP must not contain plaintext" (not ("vlan-secret" `BS.isInfixOf` raw))
          other -> assertFailure ("Expected 1 Tunnel-Password AVP, got: " <> show other)
        GB.getTunnelPassword sec reqAuth pTp @?= Right (Just (Just 3, "vlan-secret"))
    ]

propertyTests :: TestTree
propertyTests =
  testGroup
    "Hedgehog Properties"
    [ testCase "Issue #136: WiMAX continuation, VSA overflow, Long-Extended/EVS/TLV delete & rekey, Ascend >16B chaining, encrypt limits, and strict parsing" $ do
        -- 1. VSA width overflow rejected
        case encodeVsa (VendorFormat 1 1 False) 9 300 "abc" of
          Left (CodecInvalidVsa _) -> pure ()
          other -> assertFailure ("Expected CodecInvalidVsa for 1-byte vType=300, got: " <> show other)

        -- 2. WiMAX continuation multi-AVP encode/decode/extract/delete round-trip (>246 bytes)
        let longWimaxPayload = BS.replicate 400 0x5A
            pktW0 = Packet AccessAccept 1 zeroAuthenticator []
        pktW1 <- either (assertFailure . show) pure (setAttrByName GB.radiusDictionary "WiMAX-AAA-Session-Id" (ValOctets longWimaxPayload) pktW0)
        assertBool "WiMAX >246B value must fragment into 2 Attr-26 AVPs" (length (pktAvps pktW1) == 2)
        getAttrByName GB.radiusDictionary "WiMAX-AAA-Session-Id" pktW1 @?= Right (Just (ValOctets longWimaxPayload))
        let decWimax = decodeAllAttrs GB.radiusDictionary pktW1
        assertBool "decodeAllAttrs must reassemble WiMAX continuation fragments" (any (\d -> case d of DecodedKnown ad (ValOctets v) -> adName ad == "WiMAX-AAA-Session-Id" && v == longWimaxPayload; _ -> False) decWimax)
        let pktWDel = deleteAttrByName GB.radiusDictionary "WiMAX-AAA-Session-Id" pktW1
        pktAvps pktWDel @?= []

        -- 3. Truncated Short/Long-Extended & EVS rejected, NestedTlv > 253B rejected
        assertBool "truncated short-extended rejected" (either (const True) (const False) (extractExtendedValues 241 1 [RawAvp 241 BS.empty]))
        assertBool "truncated long-extended rejected" (either (const True) (const False) (extractExtendedValues 245 3 [RawAvp 245 (BS.singleton 3)]))
        assertBool "truncated EVS rejected" (either (const True) (const False) (extractEvsValues 241 9 1 [RawAvp 241 (BS.pack [26, 0, 0])]))
        assertBool "oversized TlvLeaf > 253B rejected" (either (const True) (const False) (encodeNestedTlv (TlvLeaf 1 (BS.replicate 254 0x01))))
        assertBool "oversized TlvNode > 253B rejected" (either (const True) (const False) (encodeNestedTlv (TlvNode 1 [TlvLeaf 2 (BS.replicate 150 0x02), TlvLeaf 3 (BS.replicate 150 0x03)])))

        -- 4. Long-Extended decodeAllAttrs, Long-Extended EVS delete, and TlvChild delete
        let customSrc =
              T.unlines
                [ "VENDOR Acme 55555"
                , "ATTRIBUTE Extended-Vendor-Specific-5 245.26 evs"
                , "BEGIN-VENDOR Acme parent=Extended-Vendor-Specific-5"
                , "ATTRIBUTE Acme-Long-Evs 7 string encrypt=2"
                , "END-VENDOR Acme"
                , "ATTRIBUTE Long-Enc-Ext 245.10 octets encrypt=2"
                , "ATTRIBUTE My-Tlv-Box 241.50 tlv"
                , "BEGIN-TLV My-Tlv-Box"
                , "ATTRIBUTE My-Tlv-Keep 1 integer"
                , "ATTRIBUTE My-Tlv-Drop 2 string"
                , "ATTRIBUTE My-Tlv-Secret 3 string encrypt=2"
                , "END-TLV My-Tlv-Box"
                , "ATTRIBUTE My-Virtual 200 string virtual"
                ]
        cDict <- either (assertFailure . show) pure (parseDictionaryText "c136" customSrc >>= compileDeclarations "c136")
        let fullDict = mergeDictionaries GB.radiusDictionary cDict

        -- Long-Extended decodeAllAttrs does NOT misparse as TLV container
        let bigLongPayload = BS.replicate 300 0x42
        pktLong <- either (assertFailure . show) pure (setAttrByName fullDict "DHCPv4-Options" (ValOctets bigLongPayload) (Packet AccessAccept 2 zeroAuthenticator []))
        let decLong = decodeAllAttrs fullDict pktLong
        assertBool "decodeAllAttrs must reassemble Long-Extended 245.4" (any (\d -> case d of DecodedKnown ad (ValOctets v) -> adName ad == "DHCPv4-Options" && v == bigLongPayload; _ -> False) decLong)

        -- TlvChild delete preserves sibling TLV entries and drops target child
        tlvBody <- either (assertFailure . show) pure (encodeTlvEntries [TlvEntry 1 (putWord32BE 42), TlvEntry 2 "drop-me"])
        tlvAvps <- either (assertFailure . show) pure (encodeExtendedAvp 241 50 tlvBody)
        let pktTlv = Packet AccessAccept 3 zeroAuthenticator tlvAvps
            pktTlvAfterDel = deleteAttrByName fullDict "My-Tlv-Drop" pktTlv
        getAttrByName fullDict "My-Tlv-Keep" pktTlvAfterDel @?= Right (Just (ValWord32 42))
        getAttrByName fullDict "My-Tlv-Drop" pktTlvAfterDel @?= Right Nothing

        -- Long-Extended EVS delete removes fragmented 245.26 EVS cleanly
        let oldSec = SharedSecret "old-sec-136"
            newSec = SharedSecret "new-sec-136"
            oldAuth = Authenticator (BS.pack [1 .. 16])
            newAuth = Authenticator (BS.pack [17 .. 32])
            salt2 = BS.pack [0x80, 0x05]
        pktEvs <- either (assertFailure . show) pure (setEncryptedAttr fullDict (EvsAttr 245 55555 7) oldSec oldAuth salt2 Nothing "long-evs-secret" (Packet AccessRequest 4 oldAuth []))
        pktAvps (deleteAttrByName fullDict "Acme-Long-Evs" pktEvs) @?= []

        -- 5. Re-keying Long-Extended, EVS (245.26), and TlvChild encrypted attributes
        encTlvVal <- either (assertFailure . show) pure (encryptTunnelPassword oldSec oldAuth (BS.pack [0x80, 0x06]) Nothing "nested-tlv-secret")
        tlvBodyEnc <- either (assertFailure . show) pure (encodeTlvEntries [TlvEntry 1 (putWord32BE 99), TlvEntry 3 encTlvVal])
        tlvAvpsEnc <- either (assertFailure . show) pure (encodeExtendedAvp 241 50 tlvBodyEnc)
        pktRekey0 <- either (assertFailure . show) pure (setEncryptedAttr fullDict (ExtendedAttr 245 10) oldSec oldAuth (BS.pack [0x80, 0x07]) Nothing "long-ext-secret" pktEvs)
        let pktRekeyIn = pktRekey0 {pktAvps = pktAvps pktRekey0 <> tlvAvpsEnc}
        pktRekeyOut <- either (assertFailure . show) pure (rekeyRequestPure fullDict oldSec oldAuth newSec newAuth "seed-136" pktRekeyIn)
        getDecryptedAttr fullDict (EvsAttr 245 55555 7) newSec newAuth pktRekeyOut @?= Right (Just (Nothing, "long-evs-secret"))
        getDecryptedAttr fullDict (ExtendedAttr 245 10) newSec newAuth pktRekeyOut @?= Right (Just (Nothing, "long-ext-secret"))
        getDecryptedAttr fullDict (TlvChild (ExtendedAttr 241 50) 3) newSec newAuth pktRekeyOut @?= Right (Just (Nothing, "nested-tlv-secret"))
        getAttrByName fullDict "My-Tlv-Keep" pktRekeyOut @?= Right (Just (ValWord32 99))

        -- Malformed VSA is rejected by rekeyRequestPure (not silently passed through)
        let badVsaPkt = Packet AccessRequest 5 oldAuth [RawAvp 26 (BS.pack [0x01, 0x02])]
        assertBool "Malformed VSA must fail rekeyRequestPure" (either (const True) (const False) (rekeyRequestPure fullDict oldSec oldAuth newSec newAuth "s" badVsaPkt))

        -- Accounting/CoA/Disconnect carrying encrypted attribute must fail rekeyRequestPure
        let acctWithEnc = Packet AccountingRequest 6 zeroAuthenticator (pktAvps pktEvs)
        assertBool "Accounting-Request with encrypted attr must fail rekeyRequestPure" (either (const True) (const False) (rekeyRequestPure fullDict oldSec oldAuth newSec newAuth "s" acctWithEnc))

        -- 6. Ascend encrypt=3 >16B chaining MD5(reqAuth || secret || prevDigest)
        let plain32 = BS.pack [1 .. 32]
            b1 = md5 (unAuthenticator oldAuth <> unSharedSecret oldSec)
            b2 = md5 (unAuthenticator oldAuth <> unSharedSecret oldSec <> b1)
            expectedCipher32 = BS.pack (BS.zipWith xor (BS.take 16 plain32) b1) <> BS.pack (BS.zipWith xor (BS.drop 16 plain32) b2)
        encryptAscendSecret oldSec oldAuth plain32 @?= Right expectedCipher32
        decryptAscendSecret oldSec oldAuth expectedCipher32 @?= Right plain32

        -- 7. encrypt=1 >128B, encrypt=2 >239B & tag>31 rejected
        assertBool "User-Password > 128B rejected" (either (const True) (const False) (encryptUserPassword oldSec oldAuth (BS.replicate 129 0x61)))
        assertBool "Tunnel-Password > 239B rejected" (either (const True) (const False) (encryptTunnelPassword oldSec oldAuth salt2 Nothing (BS.replicate 240 0x61)))
        assertBool "Tunnel-Password tag > 31 rejected" (either (const True) (const False) (encryptTunnelPassword oldSec oldAuth salt2 (Just 32) "pw"))

        -- 8. Virtual attr, invalid tag, catch-all ValOctets, prefix bounds, strict IP/number parsing
        assertBool "virtual attr encode rejected" (either (const True) (const False) (setAttrByName fullDict "My-Virtual" (ValText "x") (Packet AccessRequest 1 oldAuth [])))
        assertBool "tag > 31 rejected on encode" (either (const True) (const False) (setAttrByName GB.radiusDictionary "Tunnel-Type" (ValTagged 32 (ValWord32 1)) (Packet AccessAccept 1 oldAuth [])))
        assertBool "ValOctets cannot bypass DtInteger check" (either (const True) (const False) (setAttrByName GB.radiusDictionary "NAS-Port" (ValOctets "x") (Packet AccessRequest 1 oldAuth [])))
        assertBool "IPv4Prefix > 32 rejected" (either (const True) (const False) (setAttrByName GB.radiusDictionary "Framed-IPv4-Prefix" (ValIPv4Prefix (IPv4Prefix 33 (ipv4FromOctets 10 0 0 0))) (Packet AccessAccept 1 oldAuth [])))
        assertBool "IPv6Prefix > 128 rejected" (either (const True) (const False) (setAttrByName GB.radiusDictionary "Framed-IPv6-Prefix" (ValIPv6Prefix (IPv6Prefix 129 BS.empty)) (Packet AccessAccept 1 oldAuth [])))
        parseIPv6 "[::1%eth0]" @?= Just (IPv6 (BS.replicate 15 0 <> BS.singleton 1))
        parseIPv6 "192.0.2.1::1" @?= Nothing
        parseIPv4 "01.2.3.4" @?= Nothing
        parseIPv4 " 1.2.3.(4)" @?= Nothing
        parseAttrValueText GB.radiusDictionary "NAS-Port" "(42)" @?= Nothing
        parseAttrValueText GB.radiusDictionary "NAS-Port" "0x10" @?= Nothing
        parseAttrValueText GB.radiusDictionary "NAS-Port" "4294967296" @?= Nothing
    , testCase "Issue #138: PAP/CHAP require AccessRequest, reject duplicate AVPs & empty CHAP-Challenge, and salted-sha256 supports colons in salt" $ do
        let sec = SharedSecret "pap-chap-secret-1234"
            reqAuth = Authenticator (BS.pack [1 .. 16])
        encPw <- either (assertFailure . show) pure (encryptUserPassword sec reqAuth "hunter2")
        let validPap = Packet AccessRequest 1 reqAuth [RawAvp 2 encPw]
            acctPap = Packet AccountingRequest 1 reqAuth [RawAvp 2 encPw]
            dupPap = Packet AccessRequest 1 reqAuth [RawAvp 2 encPw, RawAvp 2 encPw]
        -- PAP valid vs non-AccessRequest vs duplicate User-Password
        extractPapPassword GB.radiusDictionary sec validPap @?= Right (Just "hunter2")
        verifyPap GB.radiusDictionary sec validPap "hunter2" @?= Right True
        extractPapPassword GB.radiusDictionary sec acctPap @?= Right Nothing
        verifyPap GB.radiusDictionary sec acctPap "hunter2" @?= Right False
        assertBool "Duplicate User-Password must fail extractPapPassword" (either (const True) (const False) (extractPapPassword GB.radiusDictionary sec dupPap))
        assertBool "Duplicate User-Password must fail verifyPap" (either (const True) (const False) (verifyPap GB.radiusDictionary sec dupPap "hunter2"))

        -- CHAP valid vs non-AccessRequest vs duplicates vs 0-byte CHAP-Challenge
        let chal = BS.pack [20 .. 35]
            chapId = 7
            chapResp = BS.cons chapId (computeChapResponse chapId "s3cr3t" chal)
            chapRespFallback = BS.cons chapId (computeChapResponse chapId "s3cr3t" (unAuthenticator reqAuth))
            validChap = Packet AccessRequest 2 reqAuth [RawAvp 3 chapResp, RawAvp 60 chal]
            fallbackChap = Packet AccessRequest 3 reqAuth [RawAvp 3 chapRespFallback]
            acctChap = Packet AccountingRequest 2 reqAuth [RawAvp 3 chapResp, RawAvp 60 chal]
            dupChapPw = Packet AccessRequest 2 reqAuth [RawAvp 3 chapResp, RawAvp 3 chapResp, RawAvp 60 chal]
            dupChapChal = Packet AccessRequest 2 reqAuth [RawAvp 3 chapResp, RawAvp 60 chal, RawAvp 60 chal]
            emptyChalResp = BS.cons chapId (computeChapResponse chapId "s3cr3t" BS.empty)
            emptyChapChal = Packet AccessRequest 2 reqAuth [RawAvp 3 emptyChalResp, RawAvp 60 BS.empty]
        assertBool "Valid CHAP with explicit challenge passes" (verifyChap GB.radiusDictionary validChap "s3cr3t")
        assertBool "Valid CHAP with Request Authenticator fallback passes" (verifyChap GB.radiusDictionary fallbackChap "s3cr3t")
        assertBool "Non-AccessRequest CHAP fails" (not (verifyChap GB.radiusDictionary acctChap "s3cr3t"))
        assertBool "Duplicate CHAP-Password fails" (not (verifyChap GB.radiusDictionary dupChapPw "s3cr3t"))
        assertBool "Duplicate CHAP-Challenge fails" (not (verifyChap GB.radiusDictionary dupChapChal "s3cr3t"))
        assertBool "0-byte CHAP-Challenge fails" (not (verifyChap GB.radiusDictionary emptyChapChal "s3cr3t"))

        -- salted-sha256 with colons inside salt
        let colonSalt = "tenant:v1:salt"
            digestHex = sha256Hex ("tenant:v1:salt" <> "my-pass")
            hashSpec = "salted-sha256:" <> colonSalt <> ":" <> digestHex
        assertBool "salted-sha256 with colons in salt matches" (verifyPasswordHash hashSpec "my-pass")
        assertBool "salted-sha256 with colons in salt rejects wrong password" (not (verifyPasswordHash hashSpec "wrong-pass"))
    , testCase "Issue #108: RFC 7930 dictionary, ProtocolError (52), >4096B wire codecs, and buildProtocolError" $ do
        dict <- ldDictionary <$> (loadBundledRadiusDictionary >>= either (assertFailure . show) pure)
        -- 1. Bundled dictionary.rfc7930 attributes & enum values
        case lookupByName "Original-Packet-Code" dict of
          Just def -> adOid def @?= ExtendedAttr 241 4
          Nothing -> assertFailure "Original-Packet-Code (241.4) missing from bundled dictionary"
        lookupValueNumber "Error-Cause" "Response-Too-Big" dict @?= Just 601
        lookupValueNumber "Original-Packet-Code" "Protocol-Error" dict @?= Just 52

        -- 2. ProtocolError (Code 52) helpers
        codeToWord8 ProtocolError @?= 52
        word8ToCode 52 @?= ProtocolError
        assertBool "ProtocolError is a response code" (isResponseCode ProtocolError)
        assertBool "ProtocolError is not a request code" (not (isRequestCode ProtocolError))
        mapM_
          (\reqC -> assertBool ("ProtocolError expected for " <> show reqC) (ProtocolError `elem` expectedResponseCodes reqC))
          [AccessRequest, AccountingRequest, StatusServer, DisconnectRequest, CoARequest]

        -- 3. >4096B packet rejected by 4096B codec, accepted & crypto-verified by 65535B RFC 7930 codec
        let secret = SharedSecret "rfc7930-test-secret"
            reqAuth = Authenticator (BS.replicate 16 0x3A)
            bigAvps = replicate 40 (RawAvp 18 (BS.replicate 200 0x41)) -- ~8080 bytes
            bigPkt = finaliseResponse dict secret reqAuth True (Packet AccessAccept 77 reqAuth bigAvps)
        case encodePacketStrict bigPkt of
          Left (CodecPacketTooLong n) -> assertBool ("Expected >4096 bytes, got " <> show n) (n > 4096)
          other -> assertFailure ("Expected CodecPacketTooLong under 4096B cap, got: " <> show other)
        wireBig <- either (assertFailure . show) pure (encodePacketWithMaxLen maxStreamPacketLength bigPkt)
        assertBool "Encoded big packet must exceed 4096B" (BS.length wireBig > 4096)
        case decodePacket wireBig of
          Left (CodecInvalidDeclaredLength _ _) -> pure ()
          other -> assertFailure ("Expected decodePacket (4096B) to reject >4096B packet, got: " <> show other)
        decBig <- either (assertFailure . show) pure (decodePacketWithMaxLen maxStreamPacketLength wireBig)
        decBig @?= bigPkt
        assertBool "verifyResponseAuth succeeds on >4096B packet" (verifyResponseAuth secret reqAuth decBig)
        assertBool "verifyMessageAuthenticator succeeds on >4096B packet" (verifyMessageAuthenticator dict secret reqAuth decBig)
        validateStrictMessageAuthenticator dict secret reqAuth True True True decBig @?= Right ()

        -- 4. Exceeding 65535B fails cleanly even when maxLen > 65535
        let hugeAvps = replicate 270 (RawAvp 18 (BS.replicate 250 0x42)) -- >68000 bytes
            hugePkt = Packet AccessAccept 1 reqAuth hugeAvps
        case encodePacketWithMaxLen 100000 hugePkt of
          Left (CodecPacketTooLong n) -> assertBool ("Expected >65535, got " <> show n) (n > 65535)
          other -> assertFailure ("Expected CodecPacketTooLong >65535, got: " <> show other)

        -- 5. buildProtocolError produces RFC 7930 §4 signed Protocol-Error (Code 52)
        let origReq = Packet AccessRequest 42 reqAuth [RawAvp 1 "alice", RawAvp 33 "ps-hop-1", RawAvp 33 "ps-hop-2"]
            pePkt = buildProtocolError dict secret origReq 601 []
        pktCode pePkt @?= ProtocolError
        pktId pePkt @?= 42
        assertBool "Message-Authenticator placed first on Protocol-Error" (isMessageAuthenticatorFirst dict pePkt)
        assertBool "Response Authenticator valid on Protocol-Error" (verifyResponseAuth secret reqAuth pePkt)
        validateStrictMessageAuthenticator dict secret reqAuth False False False pePkt @?= Right ()
        getAttrByName dict "Original-Packet-Code" pePkt @?= Right (Just (ValWord32 1))
        getAttrByName dict "Error-Cause" pePkt @?= Right (Just (ValWord32 601))
        [avpValue a | a <- pktAvps pePkt, avpType a == 33] @?= ["ps-hop-1", "ps-hop-2"]
        -- Stripping Message-Authenticator from Protocol-Error must fail validation per RFC 7930 §4.1
        let strippedPe = pePkt {pktAvps = filter (\a -> avpType a /= 80) (pktAvps pePkt)}
        validateStrictMessageAuthenticator dict secret reqAuth False False False strippedPe @?= Left CryptoMissingMessageAuthenticator
    , testProperty "lossless Packet wire encode/decode round-trip" prop_wireRoundTrip
    , testProperty "RFC 7930 >4096B stream Packet encode/decode round-trip" prop_largeStreamWireRoundTrip
    , testProperty "encrypt=1 User-Password round-trip" prop_encryptUserPassword
    , testProperty "encrypt=2 Tunnel-Password (tagged & untagged) round-trip" prop_encryptTunnelPassword
    , testProperty "encrypt=3 Ascend round-trip" prop_encryptAscend
    , testProperty "NAI format/parse round-trip" prop_naiRoundTrip
    ]

genPacketCode :: Gen PacketCode
genPacketCode =
  Gen.element
    [ AccessRequest
    , AccessAccept
    , AccessReject
    , AccountingRequest
    , AccountingResponse
    , AccessChallenge
    , StatusServer
    , DisconnectRequest
    , DisconnectAck
    , DisconnectNak
    , CoARequest
    , CoAAck
    , CoANak
    , ProtocolError
    ]

prop_wireRoundTrip :: Property
prop_wireRoundTrip = property $ do
  code <- forAll genPacketCode
  pid <- forAll (Gen.word8 Range.constantBounded)
  auth <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
  avps <- forAll (Gen.list (Range.linear 0 15) (RawAvp <$> Gen.word8 (Range.linear 1 255) <*> Gen.bytes (Range.linear 0 120)))
  let pkt = Packet code pid auth avps
  bs <- evalEither (encodePacketStrict pkt)
  decoded <- evalEither (decodePacket bs)
  decoded === pkt

prop_largeStreamWireRoundTrip :: Property
prop_largeStreamWireRoundTrip = property $ do
  code <- forAll genPacketCode
  pid <- forAll (Gen.word8 Range.constantBounded)
  auth <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
  nAvps <- forAll (Gen.int (Range.linear 25 80))
  valLen <- forAll (Gen.int (Range.linear 180 250))
  payloadByte <- forAll (Gen.word8 Range.constantBounded)
  let avps = replicate nAvps (RawAvp 18 (BS.replicate valLen payloadByte))
      pkt = Packet code pid auth avps
  bs <- evalEither (encodePacketWithMaxLen maxStreamPacketLength pkt)
  (BS.length bs > maxPacketLength) === True
  case decodePacket bs of
    Left _ -> pure ()
    Right _ -> failure
  decoded <- evalEither (decodePacketWithMaxLen maxStreamPacketLength bs)
  decoded === pkt

prop_encryptUserPassword :: Property
prop_encryptUserPassword = property $ do
  secret <- SharedSecret <$> forAll (Gen.bytes (Range.linear 1 64))
  reqAuth <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
  plain <- forAll (Gen.bytes (Range.linear 0 120))
  let plainClean = fst (BS.spanEnd (== 0) plain)
  cipher <- evalEither (encryptUserPassword secret reqAuth plainClean)
  dec <- evalEither (decryptUserPassword secret reqAuth cipher)
  dec === plainClean

prop_encryptTunnelPassword :: Property
prop_encryptTunnelPassword = property $ do
  secret <- SharedSecret <$> forAll (Gen.bytes (Range.linear 1 64))
  reqAuth <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
  salt <- forAll (Gen.bytes (Range.singleton 2))
  hasTag <- forAll Gen.bool
  tag <- forAll (Gen.word8 (Range.linear 0 31))
  plain <- forAll (Gen.bytes (Range.linear 0 120))
  let mTag = if hasTag then Just tag else Nothing
  cipher <- evalEither (encryptTunnelPassword secret reqAuth salt mTag plain)
  (decTag, decPlain) <- evalEither (decryptTunnelPassword hasTag secret reqAuth cipher)
  decTag === mTag
  decPlain === plain

prop_encryptAscend :: Property
prop_encryptAscend = property $ do
  secret <- SharedSecret <$> forAll (Gen.bytes (Range.linear 1 64))
  reqAuth <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
  plain <- forAll (Gen.bytes (Range.linear 0 128))
  cipher <- evalEither (encryptAscendSecret secret reqAuth plain)
  dec <- evalEither (decryptAscendSecret secret reqAuth cipher)
  dec === plain

genLabel :: Gen T.Text
genLabel = do
  firstC <- Gen.alphaNum
  mid <- Gen.text (Range.linear 0 8) Gen.alphaNum
  pure (T.cons firstC mid)

genRealm :: Gen T.Text
genRealm = T.intercalate "." <$> Gen.list (Range.linear 2 3) genLabel

prop_naiRoundTrip :: Property
prop_naiRoundTrip = property $ do
  mUser <- forAll (Gen.maybe (Gen.text (Range.linear 1 16) Gen.alphaNum))
  homeR <- forAll genRealm
  visited <- forAll (Gen.list (Range.linear 0 2) genRealm)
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

rfc9765Tests :: TestTree
rfc9765Tests =
  testGroup
    "RFC 9765 RADIUS/1.1"
    [ testCase "Wire format forces Reserved=0 on encode, accepts arbitrary Reserved on decode, and preserves 16-byte Token" $ do
        let tok = generateRadius11Token "conn1234" 42
            pkt = Packet AccessRequest 0xAB tok [RawAvp 1 "alice@example.com", RawAvp 2 "secret-pw"]
        BS.length (unAuthenticator tok) @?= 16
        wire <- either (assertFailure . show) pure (encodeRadius11PacketWithMaxLen maxStreamPacketLength pkt)
        -- Header byte 1 MUST be forced to 0x00
        BS.index wire 1 @?= 0x00
        BS.take 16 (BS.drop 4 wire) @?= unAuthenticator tok
        dec <- either (assertFailure . show) pure (decodeRadius11PacketWithMaxLen maxStreamPacketLength wire)
        pktCode dec @?= AccessRequest
        pktAuthenticator dec @?= tok
        pktAvps dec @?= pktAvps pkt
        -- Non-zero Reserved byte on receipt MUST be accepted per RFC 9765 §4.1
        let wireNonZeroRes = BS.take 1 wire <> BS.singleton 0x7F <> BS.drop 2 wire
        decNonZero <- either (assertFailure . show) pure (decodeRadius11PacketWithMaxLen maxStreamPacketLength wireNonZeroRes)
        pktAuthenticator decNonZero @?= tok
        pktAvps decNonZero @?= pktAvps pkt
    , testCase "MD5-free PAP, Tunnel-Password, MS-MPPE, and CHAP-Challenge bridging (1.0 <-> 1.1)" $ do
        let dict = GB.radiusDictionary
            sec10 = SharedSecret "legacy-shared-secret"
            reqAuth10 = Authenticator (BS.pack [1 .. 16])
            tok11 = generateRadius11Token "tokprefx" 99
            pwPlain = "s3cr3t-password!"
        -- Build RADIUS/1.0 Access-Request with encrypted User-Password + Message-Authenticator
        encReq0 <-
          either (assertFailure . show) pure $
            setAttrByName dict "User-Name" (ValText "alice@example.com") (Packet AccessRequest 7 reqAuth10 [])
              >>= setEncryptedAttr dict (StandardAttr 2) sec10 reqAuth10 (BS.pack [0x81, 0x01]) Nothing pwPlain
        let req10 = finaliseRequest dict sec10 True encReq0
        assertBool "1.0 request has Message-Authenticator" (hasMessageAuthenticator dict req10)
        -- Bridge 1.0 -> 1.1
        req11 <- either (assertFailure . show) pure (bridgeRequestTo11 dict sec10 reqAuth10 tok11 req10)
        pktId req11 @?= 0
        pktAuthenticator req11 @?= tok11
        assertBool "1.1 request strips Message-Authenticator" (not (hasMessageAuthenticator dict req11))
        extractPapPasswordRadius11 dict req11 @?= Right (Just pwPlain)
        verifyPapRadius11 dict req11 pwPlain @?= Right True
        -- Bridge 1.1 -> 1.0
        let newAuth10 = Authenticator (BS.pack [17 .. 32])
        req10Back <- either (assertFailure . show) pure (bridgeRequestTo10Pure dict sec10 55 newAuth10 "saltseed" True req11)
        pktId req10Back @?= 55
        assertBool "Bridged-back 1.0 request has Message-Authenticator" (hasMessageAuthenticator dict req10Back)
        verifyPap dict sec10 req10Back pwPlain @?= Right True

        -- CHAP-Challenge materialization on 1.0 -> 1.1
        let chapSecret = "chap-pw"
            chapId = 5
            chapHash = computeChapResponse chapId chapSecret (unAuthenticator reqAuth10)
            chapReq10 = Packet AccessRequest 8 reqAuth10 [RawAvp 1 "bob", RawAvp 3 (BS.cons chapId chapHash)]
        assertBool "1.0 CHAP verifies via Request Authenticator fallback" (verifyChap dict chapReq10 chapSecret)
        assertBool "Strict CHAP rejects without explicit CHAP-Challenge" (not (verifyChapStrict dict chapReq10 chapSecret))
        chapReq11 <- either (assertFailure . show) pure (bridgeRequestTo11 dict sec10 reqAuth10 tok11 chapReq10)
        assertBool "1.1 bridged CHAP verifies with materialised explicit CHAP-Challenge" (verifyChapStrict dict chapReq11 chapSecret)

        -- Reply bridging: tagged Tunnel-Password (Attr 69) + untagged MS-MPPE-Send-Key (VSA 311.16)
        let mppeOid = VsaAttr 311 16
            tunPwOid = StandardAttr 69
            tunSecret = "tunnel-pass-xyz"
            mppeKey = BS.replicate 32 0xAB
        resp11Base <-
          either (assertFailure . show) pure $
            setRadius11PlainAttr dict tunPwOid (Just 3) tunSecret (Packet AccessAccept 0 tok11 [])
              >>= setRadius11PlainAttr dict mppeOid Nothing mppeKey
        -- Bridge 1.1 response -> 1.0 response
        resp10 <- either (assertFailure . show) pure (bridgeResponseTo10Pure dict sec10 7 reqAuth10 "rsalt123" True resp11Base)
        assertBool "1.0 response authenticator valid" (verifyResponseAuth sec10 reqAuth10 resp10)
        decTun <- either (assertFailure . show) pure (getDecryptedAttr dict tunPwOid sec10 reqAuth10 resp10)
        decTun @?= Just (Just 3, tunSecret)
        decMppe <- either (assertFailure . show) pure (getDecryptedAttr dict mppeOid sec10 reqAuth10 resp10)
        decMppe @?= Just (Nothing, mppeKey)
        -- Bridge 1.0 response -> 1.1 response
        resp11Back <- either (assertFailure . show) pure (bridgeResponseTo11 dict sec10 reqAuth10 tok11 resp10)
        assertBool "1.1 response has no Message-Authenticator" (not (hasMessageAuthenticator dict resp11Back))
        pktAuthenticator resp11Back @?= tok11
        -- Verify raw 1.1 AVP values match original 1.1 plaintext format
        pktAvps resp11Back @?= pktAvps resp11Base
    , testProperty "RFC 9765 wire round-trip & Tunnel-Password 1.0 <-> 1.1 bridging equivalence" $
        property $ do
          let dict = GB.radiusDictionary
          secret <- SharedSecret <$> forAll (Gen.bytes (Range.linear 1 32))
          reqAuth10 <- Authenticator <$> forAll (Gen.bytes (Range.singleton 16))
          prefix <- forAll (Gen.bytes (Range.singleton 8))
          seqNo <- forAll (Gen.word64 Range.constantBounded)
          tag <- forAll (Gen.word8 (Range.linear 1 31))
          plain <- forAll (Gen.bytes (Range.linear 1 80))
          let tok = generateRadius11Token prefix seqNo
          pkt11 <- evalEither (setRadius11PlainAttr dict (StandardAttr 69) (Just tag) plain (Packet AccessAccept 0 tok []))
          wire <- evalEither (encodeRadius11PacketWithMaxLen maxStreamPacketLength pkt11)
          BS.index wire 1 === 0
          dec11 <- evalEither (decodeRadius11PacketWithMaxLen maxStreamPacketLength wire)
          pktAuthenticator dec11 === tok
          resp10 <- evalEither (bridgeResponseTo10Pure dict secret 1 reqAuth10 "seed1234" False dec11)
          decFrom10 <- evalEither (getDecryptedAttr dict (StandardAttr 69) secret reqAuth10 resp10)
          decFrom10 === Just (Just tag, plain)
          back11 <- evalEither (bridgeResponseTo11 dict secret reqAuth10 tok resp10)
          pktAvps back11 === pktAvps pkt11
    ]

rfc8045And9445Tests :: TestTree
rfc8045And9445Tests =
  testGroup
    "RFC 8045 (CGNAT) & RFC 9445 (DHCP)"
    [ testCase "RFC 8045 IP-Port-Limit-Info, IP-Port-Range, and IP-Port-Forwarding-Map round-trip & validation" $ do
        let basePkt = Packet AccessAccept 7 (Authenticator (BS.replicate 16 0x11)) []
            v6Ext = BS.pack [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
            v6Int = BS.pack [0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
            lim = IpPortLimitInfo 2048 (Just IpPortUdpAndTcp)
            rng = IpPortRange (Just IpPortTcp) 10000 12047 (Just 0x6440000a) (Just 0xc6336401) (Just v6Ext)
            fwd = IpPortForwardingMap (Just IpPortUdp) 8080 51820 (Just 0xc0a8010a) (Just 0xc6336401) (Just v6Ext) (Just v6Int)
        pkt1 <- either (assertFailure . show) pure (addIpPortLimitInfo lim basePkt >>= addIpPortRange rng >>= addIpPortForwardingMap fwd)
        let wire = encodePacket pkt1
        pkt2 <- either (assertFailure . show) pure (decodePacket wire)
        getIpPortLimitInfos pkt2 @?= Right [lim]
        getIpPortRanges pkt2 @?= Right [rng]
        getIpPortForwardingMaps pkt2 @?= Right [fwd]

        -- Validation errors: start > end, invalid IPv6 length
        assertBool "start > end must fail" (either (const True) (const False) (encodeIpPortRange rng {iprStart = 20000, iprEnd = 10000}))
        assertBool "bad IPv6 length must fail" (either (const True) (const False) (encodeIpPortRange rng {iprExtIpv6 = Just "short"}))
        assertBool "bad fwd IPv6 length must fail" (either (const True) (const False) (encodeIpPortForwardingMap fwd {ipfmIntIpv6 = Just "short"}))
    , testCase "RFC 9445 DHCPv4-Options & DHCPv6-Options with Long-Extended M-bit fragmentation and validation" $ do
        let basePkt = Packet AccessAccept 8 (Authenticator (BS.replicate 16 0x22)) []
            -- > 251 bytes forces RFC 6929 M-bit Long-Extended fragmentation across multiple 245.4 / 245.3 AVPs
            v4Opts =
              [ Dhcpv4Option 6 (BS.pack [8, 8, 8, 8, 1, 1, 1, 1])
              , Dhcpv4Option 43 (BS.replicate 200 0x41)
              , Dhcpv4Option 121 (BS.replicate 180 0x42)
              ]
            v6Opts =
              [ Dhcpv6Option 23 (BS.replicate 32 0x20)
              , Dhcpv6Option 24 (BS.replicate 300 0x61)
              ]
        pkt1 <- either (assertFailure . show) pure (addDhcpv4Options v4Opts basePkt >>= addDhcpv6Options v6Opts)
        -- Confirm fragmentation produced >1 AVP per option list
        let avps245 = filter (\(RawAvp t _) -> t == 245) (pktAvps pkt1)
        assertBool ("Expected >= 4 fragmented 245.* AVPs, got " <> show (length avps245)) (length avps245 >= 4)
        let wire = encodePacket pkt1
        pkt2 <- either (assertFailure . show) pure (decodePacket wire)
        getDhcpv4Options pkt2 @?= Right [v4Opts]
        getDhcpv6Options pkt2 @?= Right [v6Opts]

        -- Validation errors: Pad (0), End (255), >255 byte DHCPv4 payload, truncated decode
        assertBool "DHCPv4 Pad code 0 must fail" (either (const True) (const False) (encodeDhcpv4Options [Dhcpv4Option 0 ""]))
        assertBool "DHCPv4 End code 255 must fail" (either (const True) (const False) (encodeDhcpv4Options [Dhcpv4Option 255 ""]))
        assertBool "DHCPv4 >255B payload must fail" (either (const True) (const False) (encodeDhcpv4Options [Dhcpv4Option 43 (BS.replicate 256 0x01)]))
        assertBool "Truncated DHCPv4 decode must fail" (either (const True) (const False) (decodeDhcpv4Options (BS.pack [6, 8, 1, 2])))
        assertBool "Truncated DHCPv6 decode must fail" (either (const True) (const False) (decodeDhcpv6Options (BS.pack [0, 23, 0, 16, 1, 2])))
    , testProperty "RFC 8045 CGNAT TLV wire round-trip" $
        property $ do
          let genPortType =
                Gen.choice
                  [ pure IpPortUdp
                  , pure IpPortTcp
                  , pure IpPortUdpAndTcp
                  , pure IpPortIcmp
                  , IpPortOther <$> Gen.word32 (Range.linear 5 255)
                  ]
              genIpv6 = Gen.bytes (Range.singleton 16)
          lim <- IpPortLimitInfo <$> forAll (Gen.word32 Range.constantBounded) <*> forAll (Gen.maybe genPortType)
          p1 <- forAll (Gen.word16 Range.constantBounded)
          p2 <- forAll (Gen.word16 Range.constantBounded)
          let (pStart, pEnd) = if p1 <= p2 then (p1, p2) else (p2, p1)
          rng <-
            IpPortRange
              <$> forAll (Gen.maybe genPortType)
              <*> pure pStart
              <*> pure pEnd
              <*> forAll (Gen.maybe (Gen.word32 Range.constantBounded))
              <*> forAll (Gen.maybe (Gen.word32 Range.constantBounded))
              <*> forAll (Gen.maybe genIpv6)
          fwd <-
            IpPortForwardingMap
              <$> forAll (Gen.maybe genPortType)
              <*> forAll (Gen.word16 Range.constantBounded)
              <*> forAll (Gen.word16 Range.constantBounded)
              <*> forAll (Gen.maybe (Gen.word32 Range.constantBounded))
              <*> forAll (Gen.maybe (Gen.word32 Range.constantBounded))
              <*> forAll (Gen.maybe genIpv6)
              <*> forAll (Gen.maybe genIpv6)
          let pkt0 = Packet AccessAccept 1 (Authenticator (BS.replicate 16 0x33)) []
          pkt1 <- evalEither (addIpPortLimitInfo lim pkt0 >>= addIpPortRange rng >>= addIpPortForwardingMap fwd)
          let wire = encodePacket pkt1
          pkt2 <- evalEither (decodePacket wire)
          getIpPortLimitInfos pkt2 === Right [lim]
          getIpPortRanges pkt2 === Right [rng]
          getIpPortForwardingMaps pkt2 === Right [fwd]
    , testProperty "RFC 9445 DHCPv4 & DHCPv6 option wire round-trip (including fragmentation)" $
        property $ do
          v4Opts <-
            forAll $
              Gen.list (Range.linear 0 8) $
                Dhcpv4Option
                  <$> Gen.word8 (Range.linear 1 254)
                  <*> Gen.bytes (Range.linear 0 120)
          v6Opts <-
            forAll $
              Gen.list (Range.linear 0 8) $
                Dhcpv6Option
                  <$> Gen.word16 Range.constantBounded
                  <*> Gen.bytes (Range.linear 0 160)
          let pkt0 = Packet AccessAccept 2 (Authenticator (BS.replicate 16 0x44)) []
          pkt1 <- evalEither (addDhcpv4Options v4Opts pkt0 >>= addDhcpv6Options v6Opts)
          let wire = encodePacket pkt1
          pkt2 <- evalEither (decodePacket wire)
          getDhcpv4Options pkt2 === Right [v4Opts]
          getDhcpv6Options pkt2 === Right [v6Opts]
    ]


kdfTests :: TestTree
kdfTests =
  testGroup
    "Password KDF Hardening & Constant-Time PAP (#178)"
    [ testCase "Argon2id PHC format round-trip, rejection of wrong/tampered inputs, and DoS parameter bounds" $ do
        let salt16 = BS.pack [1 .. 16]
        h <- either (assertFailure . T.unpack) pure (formatArgon2idHash 1024 2 1 32 salt16 "s3cr3t:with:colons$and$dollars")
        assertBool ("Expected $argon2id$v=19$ prefix, got: " <> T.unpack h) ("$argon2id$v=19$m=1024,t=2,p=1$" `T.isPrefixOf` h)
        assertBool "Argon2id verifies matching password" (verifyPasswordHash h "s3cr3t:with:colons$and$dollars")
        assertBool "Argon2id rejects wrong password" (not (verifyPasswordHash h "wrong-password"))
        assertBool "Argon2id rejects tampered hash" (not (verifyPasswordHash (h <> "A") "s3cr3t:with:colons$and$dollars"))
        -- DoS bounds: excessive memory (>256 MiB) or iterations (>64) or parallelism (>16) must fail closed
        assertBool "Argon2id rejects excessive memory DoS" (not (verifyPasswordHash "$argon2id$v=19$m=99999999,t=2,p=1$AQIDBAUGBwgJCgsMDQ4PEA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "pw"))
        assertBool "Argon2id rejects excessive iterations DoS" (not (verifyPasswordHash "$argon2id$v=19$m=1024,t=9999,p=1$AQIDBAUGBwgJCgsMDQ4PEA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "pw"))
        assertBool "Argon2id rejects malformed base64" (not (verifyPasswordHash "$argon2id$v=19$m=1024,t=2,p=1$!!!not-b64!!!$AAAA" "pw"))
    , testCase "scrypt PHC format round-trip and DoS parameter bounds" $ do
        let salt16 = BS.pack [17 .. 32]
        h <- either (assertFailure . T.unpack) pure (formatScryptHash 10 8 1 32 salt16 "scrypt-pass:42")
        assertBool ("Expected $scrypt$ln=10,r=8,p=1$ prefix, got: " <> T.unpack h) ("$scrypt$ln=10,r=8,p=1$" `T.isPrefixOf` h)
        assertBool "scrypt verifies matching password" (verifyPasswordHash h "scrypt-pass:42")
        assertBool "scrypt rejects wrong password" (not (verifyPasswordHash h "scrypt-pass:43"))
        assertBool "scrypt rejects excessive ln DoS" (not (verifyPasswordHash "$scrypt$ln=30,r=8,p=1$AQIDBAUGBwgJCgsMDQ4PEA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "pw"))
        assertBool "scrypt rejects r=0" (not (verifyPasswordHash "$scrypt$ln=10,r=0,p=1$AQIDBAUGBwgJCgsMDQ4PEA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "pw"))
    , testCase "PBKDF2-HMAC-SHA256 & PBKDF2-HMAC-SHA512 PHC format round-trip and DoS bounds" $ do
        let salt16 = BS.pack [33 .. 48]
        h256 <- either (assertFailure . T.unpack) pure (formatPbkdf2Sha256Hash 10000 32 salt16 "pbkdf2-secret")
        assertBool ("Expected $pbkdf2-sha256$i=10000$ prefix, got: " <> T.unpack h256) ("$pbkdf2-sha256$i=10000$" `T.isPrefixOf` h256)
        assertBool "PBKDF2-SHA256 verifies" (verifyPasswordHash h256 "pbkdf2-secret")
        assertBool "PBKDF2-SHA256 rejects wrong pw" (not (verifyPasswordHash h256 "wrong"))
        h512 <- either (assertFailure . T.unpack) pure (formatPbkdf2Sha512Hash 10000 32 salt16 "pbkdf2-secret-512")
        assertBool ("Expected $pbkdf2-sha512$i=10000$ prefix, got: " <> T.unpack h512) ("$pbkdf2-sha512$i=10000$" `T.isPrefixOf` h512)
        assertBool "PBKDF2-SHA512 verifies" (verifyPasswordHash h512 "pbkdf2-secret-512")
        assertBool "PBKDF2-SHA512 rejects wrong pw" (not (verifyPasswordHash h512 "wrong"))
        assertBool "PBKDF2 rejects excessive iterations DoS" (not (verifyPasswordHash "$pbkdf2-sha256$i=999999999$AQIDBAUGBwgJCgsMDQ4PEA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "pw"))
        assertBool "PBKDF2 rejects i=0" (not (verifyPasswordHash "$pbkdf2-sha256$i=0$AQIDBAUGBwgJCgsMDQ4PEA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "pw"))
    , testCase "bcrypt modular crypt format ($2b$) round-trip and cost bounds" $ do
        let salt16 = BS.pack [49 .. 64]
        h <- either (assertFailure . T.unpack) pure (formatBcryptHash 6 salt16 "bcrypt-secret")
        assertBool ("Expected $2b$06$ prefix, got: " <> T.unpack h) ("$2b$06$" `T.isPrefixOf` h)
        assertBool "bcrypt verifies matching password" (verifyPasswordHash h "bcrypt-secret")
        assertBool "bcrypt rejects wrong password" (not (verifyPasswordHash h "bcrypt-wrong"))
        assertBool "bcrypt rejects excessive cost DoS ($2b$31$)" (not (verifyPasswordHash "$2b$31$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234" "pw"))
        assertBool "bcrypt rejects cost < 4" (not (verifyPasswordHash "$2b$02$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234" "pw"))
    , testProperty "constTimePasswordEq matches (==) across arbitrary and differing-length ByteStrings" $
        property $ do
          a <- forAll (Gen.bytes (Range.linear 0 128))
          b <- forAll (Gen.bytes (Range.linear 0 128))
          constTimePasswordEq a a === True
          constTimePasswordEq a b === (a == b)
    , testProperty "Argon2id and PBKDF2-SHA256 round-trip arbitrary passwords with colons/dollars/NULs" $
        property $ do
          pw <- forAll (Gen.bytes (Range.linear 1 64))
          wrongPw <- forAll (Gen.filter (/= pw) (Gen.bytes (Range.linear 0 64)))
          salt <- forAll (Gen.bytes (Range.singleton 16))
          hArgon <- evalEither (formatArgon2idHash 64 1 1 32 salt pw)
          verifyPasswordHash hArgon pw === True
          verifyPasswordHash hArgon wrongPw === False
          hPbkdf <- evalEither (formatPbkdf2Sha256Hash 100 32 salt pw)
          verifyPasswordHash hPbkdf pw === True
          verifyPasswordHash hPbkdf wrongPw === False
    , testCase "Issue #10: RFC 2759 §9.2 official MS-CHAPv2 test vector & RFC 3079 MPPE key derivation" $ do
        let unHex :: String -> ByteString
            unHex [] = BS.empty
            unHex (a : b : rest) = BS.cons (read ("0x" <> [a, b])) (unHex rest)
            unHex _ = error "odd hex length"
            authChal = unHex "5B5D7C7D7B3F2F3E3C2C602132262628"
            peerChal = unHex "21402324255E262A28295F2B3A337C7E"
            userName = "User"
            ntHash = ntPasswordHash "clientPass"
        ntHash @?= unHex "44EBBA8D5312B8D611474411F56989AE"
        parseNtHash (formatNtHash ntHash) @?= Just ntHash
        parseNtHash ("{NT}" <> T.drop 8 (formatNtHash ntHash)) @?= Just ntHash
        challengeHash peerChal authChal userName @?= unHex "D02E4386BCE91226"
        -- DOMAIN\User must strip domain prefix per RFC 2759 §8.3
        challengeHash peerChal authChal "CORP\\User" @?= unHex "D02E4386BCE91226"
        let ntResp = generateNtResponse authChal peerChal userName ntHash
        ntResp @?= unHex "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"
        generateAuthenticatorResponse ntHash ntResp peerChal authChal userName
          @?= "S=407A5589115FD0D6209F510FE9C04566932CDA56"
        case verifyMsChapV2Raw authChal peerChal userName ntResp ntHash of
          Right (authResp, sendKey, recvKey) -> do
            authResp @?= "S=407A5589115FD0D6209F510FE9C04566932CDA56"
            BS.length sendKey @?= 16
            BS.length recvKey @?= 16
            assertBool "Server send and recv MPPE keys are asymmetric" (sendKey /= recvKey)
            -- Client-side send must match server-side recv and vice versa (RFC 3079 §3.4)
            let mk = mppeMasterKeyV2 ntHash ntResp
            mppeAsymmetricStartKey mk 16 True False @?= recvKey
            mppeAsymmetricStartKey mk 16 False False @?= sendKey
          Left err -> assertFailure ("Expected RFC 2759 vector acceptance, got: " <> T.unpack err)
    , testCase "Issue #10: verifyMsChapPacket MS-CHAPv2 & MS-CHAPv1 RADIUS packet round-trip with encrypted MPPE keys" $ do
        eLoaded <- loadBundledRadiusDictionary
        dict <- either (\e -> assertFailure ("Dict load failed: " <> show e)) (pure . ldDictionary) eLoaded
        let secret = SharedSecret "mschap-radius-secret"
            reqAuth = Authenticator (BS.pack [1 .. 16])
            ntHash = ntPasswordHash "clientPass"
            authChal16 = BS.pack [0x10 .. 0x1F]
            peerChal16 = BS.pack [0x20 .. 0x2F]
            ntResp2 = generateNtResponse authChal16 peerChal16 "alice" ntHash
            resp2Wire = BS.pack [0x07, 0x00] <> peerChal16 <> BS.replicate 8 0x00 <> ntResp2
            reqV2 =
              either (error . show) id $
                setAttrByName dict "MS-CHAP2-Response" (ValOctets resp2Wire)
                  =<< setAttrByName dict "MS-CHAP-Challenge" (ValOctets authChal16)
                  =<< setAttrByName dict "User-Name" (ValText "alice")
                  (Packet AccessRequest 7 reqAuth [])
        case verifyMsChapPacket dict secret reqV2 "alice" ntHash of
          MsChapAccepted MsChapV2 avps -> do
            let replyPkt = Packet AccessAccept 7 reqAuth avps
            case getAttrByName dict "MS-CHAP2-Success" replyPkt of
              Right (Just (ValOctets sBytes)) -> do
                BS.index sBytes 0 @?= 0x07
                assertBool "MS-CHAP2-Success starts with S=" ("S=" `BS.isPrefixOf` BS.drop 1 sBytes)
              other -> assertFailure ("Expected MS-CHAP2-Success, got: " <> show other)
            -- Decrypt MS-MPPE-Send-Key & MS-MPPE-Recv-Key (encrypt=2) and verify 1-byte length + 16-byte key
            case getDecryptedAttrs dict (VsaAttr 311 16) secret reqAuth replyPkt of
              Right [(_, plainSend)] -> do
                BS.length plainSend @?= 17
                BS.index plainSend 0 @?= 16
              other -> assertFailure ("Expected decrypted MS-MPPE-Send-Key, got: " <> show other)
            case getDecryptedAttrs dict (VsaAttr 311 17) secret reqAuth replyPkt of
              Right [(_, plainRecv)] -> do
                BS.length plainRecv @?= 17
                BS.index plainRecv 0 @?= 16
              other -> assertFailure ("Expected decrypted MS-MPPE-Recv-Key, got: " <> show other)
          other -> assertFailure ("Expected MsChapAccepted MsChapV2, got: " <> show other)
        -- Wrong password must return MsChapRejected with MS-CHAP-Error
        case verifyMsChapPacket dict secret reqV2 "alice" (ntPasswordHash "wrongPass") of
          MsChapRejected MsChapV2 errAvps -> do
            let rejPkt = Packet AccessReject 7 reqAuth errAvps
            case getAttrByName dict "MS-CHAP-Error" rejPkt of
              Right (Just (ValText errTxt)) ->
                assertBool "MS-CHAP-Error contains E=691" ("E=691" `T.isInfixOf` errTxt)
              other -> assertFailure ("Expected MS-CHAP-Error, got: " <> show other)
          other -> assertFailure ("Expected MsChapRejected MsChapV2, got: " <> show other)
        -- Legacy MS-CHAPv1 round-trip
        let chal8 = BS.pack [0xA1 .. 0xA8]
            ntResp1 = challengeResponse chal8 ntHash
            resp1Wire = BS.pack [0x09, 0x01] <> BS.replicate 24 0x00 <> ntResp1
            reqV1 =
              either (error . show) id $
                setAttrByName dict "MS-CHAP-Response" (ValOctets resp1Wire)
                  =<< setAttrByName dict "MS-CHAP-Challenge" (ValOctets chal8)
                  =<< setAttrByName dict "User-Name" (ValText "alice")
                  (Packet AccessRequest 9 reqAuth [])
        case verifyMsChapPacket dict secret reqV1 "alice" ntHash of
          MsChapAccepted MsChapV1 avps -> do
            let replyPkt = Packet AccessAccept 9 reqAuth avps
            case getDecryptedAttrs dict (VsaAttr 311 16) secret reqAuth replyPkt of
              Right [(_, plainSend)] -> BS.length plainSend @?= 17
              other -> assertFailure ("Expected decrypted MS-CHAPv1 MPPE key, got: " <> show other)
          other -> assertFailure ("Expected MsChapAccepted MsChapV1, got: " <> show other)
    ]
