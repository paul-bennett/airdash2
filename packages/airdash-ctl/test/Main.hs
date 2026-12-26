{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Data.Aeson (object, (.=))
import Data.ByteString.Char8 qualified as BS8
import Data.Text qualified as T
import Options.Applicative (ParserResult (..), renderFailure)
import System.Exit (ExitCode (..))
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
    "airdash-ctl"
    [ testCase "Bearer token resolution: --token, --token-file (CR/LF trimmed), env fallback, mutual exclusion, empty file rejection" $ do
        withSystemTempDirectory "airdash-ctl-tok" $ \tmpDir -> do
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
            rcoAction opts @?= CliExec (CmdStatus (Just 5))
          other -> assertFailure ("Expected Success parsing status --watch, got: " <> show other)

        case parseCtlArgs ["coa", "change", "--user", "alice@ex.com", "-a", "Session-Timeout=3600", "-a", "Filter-Id=gold", "--dry-run", "--timeout-ms", "1500"] of
          Success opts ->
            rcoAction opts @?= CliExec (CmdCoa CoaChange (CoaTargetUser "alice@ex.com") ["Session-Timeout=3600", "Filter-Id=gold"] True 1500)
          other -> assertFailure ("Expected Success parsing coa change, got: " <> show other)

        case parseCtlArgs ["upstream", "drain", "up-primary"] of
          Success opts -> rcoAction opts @?= CliExec (CmdUpstreamDrain "up-primary")
          other -> assertFailure ("Expected Success parsing upstream drain, got: " <> show other)

        case parseCtlArgs ["session", "list", "--user", "bob", "--limit", "25"] of
          Success opts -> rcoAction opts @?= CliExec (CmdSessionList (Just "bob") 25)
          other -> assertFailure ("Expected Success parsing session list, got: " <> show other)

        case parseCtlArgs ["raw", "POST", "/v1/reload", "--body", "{}"] of
          Success opts -> rcoAction opts @?= CliExec (CmdRaw "POST" "/v1/reload" (Just "{}"))
          other -> assertFailure ("Expected Success parsing raw command, got: " <> show other)

        case parseCtlArgs ["metrics", "--metrics-url", "http://127.0.0.1:9099/metrics"] of
          Success opts -> rcoAction opts @?= CliExec (CmdMetrics (Just "http://127.0.0.1:9099/metrics"))
          other -> assertFailure ("Expected Success parsing metrics command, got: " <> show other)

        case parseCtlArgs ["help"] of
          Success opts -> rcoAction opts @?= CliHelp []
          other -> assertFailure ("Expected Success parsing help command, got: " <> show other)

        case parseCtlArgs ["help", "coa", "disconnect"] of
          Success opts -> rcoAction opts @?= CliHelp ["coa", "disconnect"]
          other -> assertFailure ("Expected Success parsing help coa disconnect, got: " <> show other)

    , testCase "help command lists all commands and renders per-command help" $ do
        case renderCtlHelp [] of
          Left err -> assertFailure ("renderCtlHelp [] failed: " <> T.unpack err)
          Right txt -> do
            mapM_
              (\cmd -> assertBool ("Expected command '" <> T.unpack cmd <> "' in help list") (cmd `T.isInfixOf` txt))
              ["help", "health", "ready", "status", "reload", "reload-tls", "upstream", "session", "coa", "metrics", "raw"]

        case renderCtlHelp ["health"] of
          Left err -> assertFailure ("renderCtlHelp [\"health\"] failed: " <> T.unpack err)
          Right txt -> do
            assertBool "Expected /healthz in health help" ("/healthz" `T.isInfixOf` txt)
            assertBool "Expected exit code details in health help" ("Exits 0" `T.isInfixOf` txt)

        case renderCtlHelp ["coa", "disconnect"] of
          Left err -> assertFailure ("renderCtlHelp [\"coa\", \"disconnect\"] failed: " <> T.unpack err)
          Right txt -> do
            assertBool "Expected --session option in coa disconnect help" ("--session" `T.isInfixOf` txt)
            assertBool "Expected --dry-run option in coa disconnect help" ("--dry-run" `T.isInfixOf` txt)

        assertBool "Unknown command in help should return Left" (isLeft (renderCtlHelp ["no-such-command"]))

    , testCase "Every command and subcommand supports --help with detailed descriptions" $ do
        let cases :: [([String], [T.Text])]
            cases =
              [ (["help", "--help"], ["COMMAND", "brief summary"])
              , (["health", "--help"], ["/healthz", "Exits 0"])
              , (["ready", "--help"], ["/readyz", "503"])
              , (["status", "--help"], ["/v1/status", "--watch"])
              , (["reload", "--help"], ["/v1/reload", "generation"])
              , (["reload-tls", "--help"], ["/v1/reload-tls", "certificates"])
              , (["upstream", "--help"], ["drain", "undrain"])
              , (["upstream", "drain", "--help"], ["UPSTREAM_ID", "drained"])
              , (["upstream", "undrain", "--help"], ["UPSTREAM_ID", "resumes"])
              , (["session", "--help"], ["list", "get"])
              , (["session", "list", "--help"], ["--user", "--limit"])
              , (["session", "get", "--help"], ["ACCT_SESSION_ID", "404"])
              , (["coa", "--help"], ["disconnect", "change", "authorize-only"])
              , (["coa", "disconnect", "--help"], ["--session", "--user", "--dry-run", "--timeout-ms"])
              , (["coa", "change", "--help"], ["--attr", "--dry-run", "/v1/coa/change"])
              , (["coa", "authorize-only", "--help"], ["State", "/v1/coa/authorize-only"])
              , (["acct-wal", "--help"], ["status", "flush"])
              , (["acct-wal", "status", "--help"], ["/v1/acct-wal", "queue"])
              , (["acct-wal", "flush", "--help"], ["/v1/acct-wal/flush", "replay"])
              , (["client", "--help"], ["list", "get", "upsert", "rotate-secret", "delete"])
              , (["client", "list", "--help"], ["/v1/clients"])
              , (["client", "upsert", "--help"], ["--address", "--secret", "/v1/clients"])
              , (["client", "rotate-secret", "--help"], ["--secret", "--grace-seconds", "rotate-secret"])
              , (["client", "delete", "--help"], ["CLIENT_ID", "DELETE"])
              , (["metrics", "--help"], ["--metrics-url", "Prometheus"])
              , (["raw", "--help"], ["METHOD", "PATH", "--body"])
              ]
        mapM_
          ( \(args, needles) ->
              case parseCtlArgs args of
                Failure pf -> do
                  let (msg, code) = renderFailure pf "airdash-ctl"
                      normalized = T.unwords (T.words (T.pack msg))
                      helpLines = length (filter ("-h,--help" `T.isInfixOf`) (T.lines (T.pack msg)))
                  code @?= ExitSuccess
                  helpLines @?= 1
                  mapM_
                    ( \needle ->
                        assertBool
                          ("Expected " <> show needle <> " in `" <> unwords args <> "` output:\n" <> msg)
                          (needle `T.isInfixOf` normalized)
                    )
                    needles
                other ->
                  assertFailure ("Expected --help failure with ExitSuccess for " <> unwords args <> ", got: " <> show other)
          )
          cases
    ]
  where
    isLeft (Left _) = True
    isLeft (Right _) = False
