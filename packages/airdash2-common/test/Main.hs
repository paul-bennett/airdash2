{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.Aeson (decode, encode)
import Data.ByteString.Char8 qualified as BS8
import Data.Text qualified as T
import Network.TLS qualified as TLS
import System.IO.Temp (withSystemTempDirectory)
import Test.Tasty
import Test.Tasty.HUnit
import Airdash.Common.Net
import Airdash.Common.Tls
import Airdash.Common.Types

main :: IO ()
main = defaultMain tests

tests :: TestTree
tests =
  testGroup
    "airdash2-common"
    [ testCase "isLoopbackHost handles IPv4, IPv6, bracketed IPv6, localhost, and non-loopback" $ do
        isLoopbackHost "127.0.0.1" @?= True
        isLoopbackHost "127.0.1.5" @?= True
        isLoopbackHost "localhost" @?= True
        isLoopbackHost "LOCALHOST" @?= True
        isLoopbackHost "::1" @?= True
        isLoopbackHost "[::1]" @?= True
        isLoopbackHost "0.0.0.0" @?= False
        isLoopbackHost "10.0.0.1" @?= False
        isLoopbackHost "example.com" @?= False

    , testCase "readTrimmedSecretFile strips CR/LF and rejects empty or missing files" $ do
        withSystemTempDirectory "airdash2-common-sec" $ \tmpDir -> do
          let okFp = tmpDir <> "/secret.txt"
              emptyFp = tmpDir <> "/empty.txt"
          BS8.writeFile okFp "my-secret-value\r\n"
          BS8.writeFile emptyFp "\r\n"
          readTrimmedSecretFile "test-secret" okFp >>= (@?= Right "my-secret-value")
          eEmpty <- readTrimmedSecretFile "test-secret" emptyFp
          assertBool "Expected empty secret file to fail" (either (const True) (const False) eEmpty)
          eMiss <- readTrimmedSecretFile "test-secret" (tmpDir <> "/missing.txt")
          assertBool "Expected missing secret file to fail" (either (const True) (const False) eMiss)

    , testCase "RFC 9325 cipher suite audit & TLS version mapping" $ do
        assertBool "rfc9325Ciphers must be non-empty" (not (null rfc9325Ciphers))
        let bad = ["CBC", "RC4", "3DES", "DES", "NULL", "SHA1", "MD5", "EXPORT", "TLS_RSA_"]
            names = map (T.pack . TLS.cipherName) rfc9325Ciphers
            hasBad n = any (`T.isInfixOf` n) bad || "_SHA" `T.isSuffixOf` n
        assertBool "No forbidden legacy cipher primitives" (all (not . hasBad) names)
        supportedTlsVersionsFor TlsMin12 @?= [TLS.TLS13, TLS.TLS12]
        supportedTlsVersionsFor TlsMin13 @?= [TLS.TLS13]

    , testCase "TransportKind, TlsMinVersion, and OcspFailMode JSON round-trips" $ do
        decode (encode TransportUDP) @?= Just TransportUDP
        decode (encode TransportTCP) @?= Just TransportTCP
        decode (encode TransportRadSec) @?= Just TransportRadSec
        decode (encode TlsMin12) @?= Just TlsMin12
        decode (encode TlsMin13) @?= Just TlsMin13
        decode (encode OcspSoftFail) @?= Just OcspSoftFail
        decode (encode OcspHardFail) @?= Just OcspHardFail
    ]
