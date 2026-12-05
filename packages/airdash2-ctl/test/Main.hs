{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.Aeson (object, (.=))
import Data.ByteString.Char8 qualified as BS8
import Data.Text qualified as T
import Options.Applicative (ParserResult (..))
import System.IO.Temp (withSystemTempDirectory)
import Test.Tasty
import Test.Tasty.HUnit
import Airdash.Ctl
import Airdash.Ctl.Cli
import Airdash.Ctl.Tls

main :: IO ()
main = defaultMain tests

tests :: TestTree
tests =
  testGroup
    "airdash2-ctl"
    [ testCase "Bearer token resolution: --token, --token-file (CR/LF trimmed), env fallback, mutual exclusion, empty file rejection" $ do
        withSystemTempDirectory "airdash2-ctl-tok" $ \tmpDir -> do
          let tokFile = tmpDir <> "/admin.tok"
              emptyFile = tmpDir <> "/empty.tok"
          BS8.writeFile tokFile "super-secret-token-174\r\n"
          BS8.writeFile emptyFile "\n\r"

          -- Mutually exclusive
          rBoth <- resolveBearerToken (Just "a") (Just tokFile) Nothing
          assertBool "Expected error when both --token and --token-file supplied" (isLeft rBoth)

          -- File trimming
          rFile <- resolveBearerToken Nothing (Just tokFile) (Just "env-tok")
          rFile @?= Right (Just "super-secret-token-174")

          -- Empty token file rejected
          rEmpty <- resolveBearerToken Nothing (Just emptyFile) Nothing
          assertBool "Expected empty token file to be rejected" (isLeft rEmpty)

          -- Env fallback
          rEnv <- resolveBearerToken Nothing Nothing (Just "env-tok-174")
          rEnv @?= Right (Just "env-tok-174")

          -- Redacted Show instance on CtlConfig
          let cfg = defaultCtlConfig {ccBearerToken = Just "DO_NOT_LEAK_TOKEN_174"}
          assertBool "CtlConfig Show must redact bearer token" (not ("DO_NOT_LEAK_TOKEN_174" `T.isInfixOf` T.pack (show cfg)))

    , testCase "Transport security guardrail: refuse plaintext HTTP bearer token to non-loopback unless --allow-insecure-http" $ do
        -- Loopback HTTP with token is allowed
        validateTransportSecurity "http://127.0.0.1:9091" (Just "tok") False @?= Right ()
        validateTransportSecurity "http://localhost:9091" (Just "tok") False @?= Right ()
        validateTransportSecurity "http://[::1]:9091" (Just "tok") False @?= Right ()

        -- Non-loopback HTTPS with token is allowed
        validateTransportSecurity "https://10.20.30.40:9091" (Just "tok") False @?= Right ()

        -- Non-loopback HTTP without token is allowed (e.g., health/ready probes)
        validateTransportSecurity "http://10.20.30.40:9091" Nothing False @?= Right ()

        -- Non-loopback HTTP with token is REFUSED by default
        case validateTransportSecurity "http://10.20.30.40:9091" (Just "tok") False of
          Left err -> assertBool ("Expected plaintext guardrail error, got: " <> T.unpack err) ("--allow-insecure-http" `T.isInfixOf` err)
          Right () -> assertFailure "Expected plaintext HTTP bearer token to non-loopback host to be refused"

        -- Non-loopback HTTP with token succeeds when --allow-insecure-http is set
        validateTransportSecurity "http://10.20.30.40:9091" (Just "tok") True @?= Right ()

        -- Invalid scheme rejected
        assertBool "Expected ftp:// to be rejected" (isLeft (validateTransportSecurity "ftp://127.0.0.1:9091" Nothing False))

    , testCase "TLS config validation: mismatched --cert-file / --key-file rejected" $ do
        e1 <- newCtlHttpManager (defaultCtlTlsConfig {ctlCertFile = Just "/nonexistent.crt"})
        assertBool "Expected --cert-file without --key-file to fail" (isLeft e1)
        e2 <- newCtlHttpManager (defaultCtlTlsConfig {ctlKeyFile = Just "/nonexistent.key"})
        assertBool "Expected --key-file without --cert-file to fail" (isLeft e2)

    , testCase "AVP pair parser and default Prometheus metrics URL derivation" $ do
        parseAvpPair "Session-Timeout=3600" @?= Right ("Session-Timeout", "3600")
        parseAvpPair "Reply-Message=hello=world" @?= Right ("Reply-Message", "hello=world")
        assertBool "Missing '=' should fail" (isLeft (parseAvpPair "Session-Timeout"))
        assertBool "Empty key should fail" (isLeft (parseAvpPair "=3600"))

        deriveDefaultMetricsUrl "https://radius-edge.example:9091" @?= "http://radius-edge.example:9090/metrics"
        deriveDefaultMetricsUrl "http://127.0.0.1:19091" @?= "http://127.0.0.1:9090/metrics"

    , testCase "Semantic CoA exit code classification (0 = ACK/clean dry-run, 2 = NAK/partial/error)" $ do
        classifyCoaOutcome (object ["dry_run" .= False, "total" .= (2 :: Int), "acked" .= (2 :: Int), "naked" .= (0 :: Int), "errors" .= (0 :: Int)]) @?= 0
        classifyCoaOutcome (object ["dry_run" .= False, "total" .= (2 :: Int), "acked" .= (1 :: Int), "naked" .= (1 :: Int), "errors" .= (0 :: Int)]) @?= 2
        classifyCoaOutcome (object ["dry_run" .= False, "total" .= (1 :: Int), "acked" .= (0 :: Int), "naked" .= (0 :: Int), "errors" .= (1 :: Int)]) @?= 2
        classifyCoaOutcome (object ["dry_run" .= True, "total" .= (1 :: Int), "acked" .= (0 :: Int), "naked" .= (0 :: Int), "errors" .= (0 :: Int)]) @?= 0
        classifyCoaOutcome (object ["dry_run" .= True, "total" .= (1 :: Int), "acked" .= (0 :: Int), "naked" .= (0 :: Int), "errors" .= (1 :: Int)]) @?= 2

    , testCase "Aligned table renderer and human formatters" $ do
        let tbl = renderAlignedTable ["ID", "STATUS"] [["up-1", "Healthy"], ["upstream-long", "Drained"]]
        assertBool "Expected header and separator" ("ID             STATUS" `T.isInfixOf` tbl && "-------------  -------" `T.isInfixOf` tbl)

        let coaTxt =
              formatCoaHuman $
                object
                  [ "kind" .= ("change" :: T.Text)
                  , "dry_run" .= False
                  , "total" .= (1 :: Int)
                  , "acked" .= (1 :: Int)
                  , "naked" .= (0 :: Int)
                  , "errors" .= (0 :: Int)
                  , "results"
                      .= [ object
                             [ "session_id" .= ("sess-1" :: T.Text)
                             , "transport" .= ("udp" :: T.Text)
                             , "target" .= ("127.0.0.1:3799" :: T.Text)
                             , "request_code" .= ("CoARequest" :: T.Text)
                             , "response_code" .= ("CoAAck" :: T.Text)
                             , "dry_run" .= False
                             ]
                         ]
                  ]
        assertBool "Expected CoA summary and CoAAck row" ("CoA change: total=1 acked=1" `T.isInfixOf` coaTxt && "CoAAck" `T.isInfixOf` coaTxt)

    , testCase "CLI argument parser covers all subcommands and global/TLS flags" $ do
        case parseCtlArgs ["--url", "https://edge:9091", "--ca-file", "ca.pem", "--cert-file", "c.pem", "--key-file", "k.pem", "--server-name", "localhost", "--tls13", "--json", "status", "--watch", "5"] of
          Success opts -> do
            rcoUrl opts @?= Just "https://edge:9091"
            rcoCaFile opts @?= Just "ca.pem"
            rcoCertFile opts @?= Just "c.pem"
            rcoKeyFile opts @?= Just "k.pem"
            rcoServerName opts @?= Just "localhost"
            rcoTls13Only opts @?= True
            rcoJson opts @?= True
            rcoCommand opts @?= CmdStatus (Just 5)
          other -> assertFailure ("Expected Success parsing status --watch, got: " <> show other)

        case parseCtlArgs ["coa", "change", "--user", "alice@ex.com", "-a", "Session-Timeout=3600", "-a", "Filter-Id=gold", "--dry-run", "--timeout-ms", "1500"] of
          Success opts ->
            rcoCommand opts @?= CmdCoa CoaChange (CoaTargetUser "alice@ex.com") ["Session-Timeout=3600", "Filter-Id=gold"] True 1500
          other -> assertFailure ("Expected Success parsing coa change, got: " <> show other)

        case parseCtlArgs ["upstream", "drain", "up-primary"] of
          Success opts -> rcoCommand opts @?= CmdUpstreamDrain "up-primary"
          other -> assertFailure ("Expected Success parsing upstream drain, got: " <> show other)

        case parseCtlArgs ["session", "list", "--user", "bob", "--limit", "25"] of
          Success opts -> rcoCommand opts @?= CmdSessionList (Just "bob") 25
          other -> assertFailure ("Expected Success parsing session list, got: " <> show other)

        case parseCtlArgs ["raw", "POST", "/v1/reload", "--body", "{}"] of
          Success opts -> rcoCommand opts @?= CmdRaw "POST" "/v1/reload" (Just "{}")
          other -> assertFailure ("Expected Success parsing raw command, got: " <> show other)

        case parseCtlArgs ["metrics", "--metrics-url", "http://127.0.0.1:9099/metrics"] of
          Success opts -> rcoCommand opts @?= CmdMetrics (Just "http://127.0.0.1:9099/metrics")
          other -> assertFailure ("Expected Success parsing metrics command, got: " <> show other)
    ]
  where
    isLeft (Left _) = True
    isLeft (Right _) = False
