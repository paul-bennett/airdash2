{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.ByteString.Char8 qualified as BS8
import Network.ProtoDict (Dictionary, LoadedDictionary (..), loadBundledRadiusDictionary)
import Network.Radius'
import System.IO.Temp (withSystemTempDirectory)
import Test.Tasty
import Test.Tasty.HUnit
import Airdash.Client
import Airdash.Common.Types
import Airdash.Retransmit

main :: IO ()
main = do
  Right ld <- loadBundledRadiusDictionary
  defaultMain (tests (ldDictionary ld))

tests :: Dictionary -> TestTree
tests dict =
  testGroup
    "airdash2-client"
    [ testCase "parsePacketCode, defaultPortFor, and isPositiveResponse" $ do
        parsePacketCode "access-request" @?= Right AccessRequest
        parsePacketCode "acct" @?= Right AccountingRequest
        parsePacketCode "status" @?= Right StatusServer
        parsePacketCode "coa" @?= Right CoARequest
        parsePacketCode "dm" @?= Right DisconnectRequest
        defaultPortFor TransportUDP AccessRequest @?= 1812
        defaultPortFor TransportUDP AccountingRequest @?= 1813
        defaultPortFor TransportUDP CoARequest @?= 3799
        defaultPortFor TransportRadSec AccessRequest @?= 2083
        isPositiveResponse AccessAccept @?= True
        isPositiveResponse AccountingResponse @?= True
        isPositiveResponse CoAAck @?= True
        isPositiveResponse DisconnectAck @?= True
        isPositiveResponse AccessReject @?= False
        isPositiveResponse CoANak @?= False

    , testCase "resolveClientSecret: --secret, --secret-file (CR/LF trimmed), env fallback, RadSec default, mutual exclusion" $ do
        withSystemTempDirectory "airdash2-cli-sec" $ \tmpDir -> do
          let fp = tmpDir <> "/radius.secret"
          BS8.writeFile fp "shared-radius-secret\r\n"
          rBoth <- resolveClientSecret (Just "a") (Just fp) Nothing TransportUDP
          assertBool "Expected --secret + --secret-file to fail" (either (const True) (const False) rBoth)
          rFile <- resolveClientSecret Nothing (Just fp) (Just "env") TransportUDP
          rFile @?= Right (SharedSecret "shared-radius-secret")
          rEnv <- resolveClientSecret Nothing Nothing (Just "env-secret") TransportUDP
          rEnv @?= Right (SharedSecret "env-secret")
          rRadSec <- resolveClientSecret Nothing Nothing Nothing TransportRadSec
          rRadSec @?= Right (SharedSecret "radsec")

    , testCase "parseAttrPairs and buildClientRequest round-trip" $ do
        Right pairs <- pure (parseAttrPairs "User-Name=alice@example.com, NAS-IP-Address=192.0.2.1")
        pairs @?= [("User-Name", "alice@example.com"), ("NAS-IP-Address", "192.0.2.1")]
        reqAuth <- generateRequestAuthenticator
        Right pkt <- pure (buildClientRequest dict (SharedSecret "testing123") AccessRequest 7 reqAuth True pairs)
        pktCode pkt @?= AccessRequest
        pktId pkt @?= 7
        hasMessageAuthenticator dict pkt @?= True

    , testCase "RFC 5080 retransmitSchedulePure obeys MRC and MRD" $ do
        let pol = defaultRfc5080Policy {rpInitialTimeoutMs = 1000, rpMaxCount = 3, rpMaxDurationMs = 10000, rpJitterFraction = 0.0}
            sched = retransmitSchedulePure pol (repeat 0.5)
        length sched @?= 3
        sched @?= [1000, 2000, 4000]
    ]
