{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Ctl.Cli
-- Description : Command-line option parser and entrypoint for airdash2-ctl
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Parses all global connection, TLS\/mTLS, bearer-token, and formatting flags
-- together with every @airdash2-ctl@ operational subcommand using
-- @optparse-applicative@.
module Airdash.Ctl.Cli
  ( RawCtlOptions (..)
  , ctlParserInfo
  , parseCtlArgs
  , runCtlCli
  ) where

import Data.Text (Text)
import Data.Text qualified as T
import Options.Applicative
import System.Environment (lookupEnv)
import System.Exit (ExitCode (..), exitWith)
import System.IO (hPutStrLn, stderr)
import Airdash.Ctl
import Airdash.Ctl.Tls

-- | Raw CLI options prior to environment variable and token-file resolution.
data RawCtlOptions = RawCtlOptions
  { rcoUrl :: !(Maybe Text)
  -- ^ Explicit @-u\/--url@ override (falls back to @AIRDASH_ADMIN_URL@ then 'defaultCtlAdminUrl').
  , rcoToken :: !(Maybe Text)
  -- ^ Explicit @--token@ bearer token.
  , rcoTokenFile :: !(Maybe FilePath)
  -- ^ Explicit @--token-file@ path.
  , rcoAllowInsecureHttp :: !Bool
  -- ^ Explicit @--allow-insecure-http@ opt-in for non-loopback plaintext bearer auth.
  , rcoCaFile :: !(Maybe FilePath)
  -- ^ Explicit @--ca-file@ CA bundle.
  , rcoCertFile :: !(Maybe FilePath)
  -- ^ Explicit @--cert-file@ mTLS client certificate.
  , rcoKeyFile :: !(Maybe FilePath)
  -- ^ Explicit @--key-file@ mTLS client private key.
  , rcoServerName :: !(Maybe Text)
  -- ^ Explicit @--server-name@ TLS SNI \/ hostname override.
  , rcoInsecure :: !Bool
  -- ^ Explicit @--insecure@ skip-verify opt-in.
  , rcoTls13Only :: !Bool
  -- ^ Explicit @--tls13@ TLS 1.3-only opt-in.
  , rcoTimeoutMs :: !Int
  -- ^ Request timeout in milliseconds (@--timeout@).
  , rcoJson :: !Bool
  -- ^ Raw JSON output flag (@--json@).
  , rcoCommand :: !CtlCommand
  -- ^ Selected operational subcommand.
  }
  deriving stock (Eq, Show)

-- | Top-level @optparse-applicative@ 't:ParserInfo' for @airdash2-ctl@.
ctlParserInfo :: ParserInfo RawCtlOptions
ctlParserInfo =
  info
    (rawOptionsParser <**> helper)
    ( fullDesc
        <> progDesc "Remote HTTP/HTTPS operator control CLI for Airdash2"
        <> header "airdash2-ctl — Airdash2 Admin API Control Tool"
    )

-- | Purely parse a CLI argument list into 't:RawCtlOptions' (useful for unit testing).
parseCtlArgs :: [String] -> ParserResult RawCtlOptions
parseCtlArgs = execParserPure defaultPrefs ctlParserInfo

-- | Main CLI entrypoint: parses arguments, resolves environment variables and
-- token files, executes the selected command, and exits with semantic code
-- @0@, @1@, or @2@.
runCtlCli :: IO ()
runCtlCli = do
  raw <- execParser ctlParserInfo
  mEnvUrl <- fmap T.pack <$> lookupEnv "AIRDASH_ADMIN_URL"
  mEnvTok <- fmap T.pack <$> lookupEnv "AIRDASH_ADMIN_TOKEN"
  let effectiveUrl =
        case rcoUrl raw of
          Just u | not (T.null (T.strip u)) -> u
          _ ->
            case mEnvUrl of
              Just u | not (T.null (T.strip u)) -> u
              _ -> defaultCtlAdminUrl
  eTok <- resolveBearerToken (rcoToken raw) (rcoTokenFile raw) mEnvTok
  case eTok of
    Left err -> do
      hPutStrLn stderr (T.unpack err)
      exitWith (ExitFailure 1)
    Right mTok -> do
      let cfg =
            CtlConfig
              { ccUrl = effectiveUrl
              , ccBearerToken = mTok
              , ccAllowInsecureHttp = rcoAllowInsecureHttp raw
              , ccTls =
                  CtlTlsConfig
                    { ctlCaFile = rcoCaFile raw
                    , ctlCertFile = rcoCertFile raw
                    , ctlKeyFile = rcoKeyFile raw
                    , ctlServerName = rcoServerName raw
                    , ctlInsecure = rcoInsecure raw
                    , ctlTls13Only = rcoTls13Only raw
                    , ctlTimeoutMs = rcoTimeoutMs raw
                    }
              , ccJson = rcoJson raw
              }
      code <- runCtlCommand cfg (rcoCommand raw)
      if code == 0
        then exitWith ExitSuccess
        else exitWith (ExitFailure code)

rawOptionsParser :: Parser RawCtlOptions
rawOptionsParser =
  RawCtlOptions
    <$> optional
      ( strOption
          ( long "url"
              <> short 'u'
              <> metavar "URL"
              <> help "Admin API base URL (env: AIRDASH_ADMIN_URL, default: http://127.0.0.1:9091)"
          )
      )
    <*> optional
      ( strOption
          ( long "token"
              <> metavar "TOKEN"
              <> help "Bearer token for /v1/* endpoints (env: AIRDASH_ADMIN_TOKEN; mutually exclusive with --token-file)"
          )
      )
    <*> optional
      ( strOption
          ( long "token-file"
              <> metavar "FILE"
              <> help "Read bearer token from file (trailing CR/LF trimmed; mutually exclusive with --token)"
          )
      )
    <*> switch
      ( long "allow-insecure-http"
          <> help "Allow sending bearer token over plaintext http:// to non-loopback hosts"
      )
    <*> optional
      ( strOption
          ( long "ca-file"
              <> metavar "FILE"
              <> help "Custom PEM CA certificate bundle for HTTPS verification"
          )
      )
    <*> optional
      ( strOption
          ( long "cert-file"
              <> metavar "FILE"
              <> help "PEM client certificate chain for mutual TLS (mTLS)"
          )
      )
    <*> optional
      ( strOption
          ( long "key-file"
              <> metavar "FILE"
              <> help "PEM client private key for mutual TLS (mTLS)"
          )
      )
    <*> optional
      ( strOption
          ( long "server-name"
              <> metavar "HOST"
              <> help "Override TLS SNI and certificate hostname verification"
          )
      )
    <*> switch
      ( long "insecure"
          <> help "Skip HTTPS server certificate verification (lab/self-signed only)"
      )
    <*> switch
      ( long "tls13"
          <> help "Require TLS 1.3 only for HTTPS connections"
      )
    <*> option
      auto
      ( long "timeout"
          <> metavar "MS"
          <> value 10000
          <> showDefault
          <> help "HTTP/TLS connect and response timeout in milliseconds"
      )
    <*> switch
      ( long "json"
          <> help "Emit raw JSON output instead of human-readable tables"
      )
    <*> commandParser

commandParser :: Parser CtlCommand
commandParser =
  hsubparser
    ( command "health" (info (pure CmdHealth) (progDesc "Check unauthenticated liveness probe (GET /healthz)"))
        <> command "ready" (info (pure CmdReady) (progDesc "Check unauthenticated readiness probe (GET /readyz; exit 2 if 503)"))
        <> command "status" (info statusParser (progDesc "Fetch runtime status snapshot (GET /v1/status)"))
        <> command "reload" (info (pure CmdReload) (progDesc "Trigger zero-downtime configuration reload (POST /v1/reload)"))
        <> command "reload-tls" (info (pure CmdReloadTls) (progDesc "Trigger zero-downtime TLS certificate reload (POST /v1/reload-tls)"))
        <> command "upstream" (info upstreamParser (progDesc "Drain or undrain upstream RADIUS targets"))
        <> command "session" (info sessionParser (progDesc "List or inspect active accounting sessions"))
        <> command "coa" (info coaParser (progDesc "Originate RFC 5176 CoA, Disconnect, or Authorize-Only requests"))
        <> command "metrics" (info metricsParser (progDesc "Fetch Prometheus /metrics exposition output"))
        <> command "raw" (info rawCmdParser (progDesc "Send an authenticated raw HTTP request to the Admin API"))
    )

statusParser :: Parser CtlCommand
statusParser =
  CmdStatus
    <$> optional
      ( option
          auto
          ( long "watch"
              <> short 'w'
              <> metavar "SECONDS"
              <> help "Poll /v1/status repeatedly every N seconds"
          )
      )

upstreamParser :: Parser CtlCommand
upstreamParser =
  hsubparser
    ( command
        "drain"
        ( info
            (CmdUpstreamDrain <$> strArgument (metavar "UPSTREAM_ID" <> help "Upstream target ID to drain"))
            (progDesc "Administratively drain an upstream target (POST /v1/upstreams/<id>/drain)")
        )
        <> command
          "undrain"
          ( info
              (CmdUpstreamUndrain <$> strArgument (metavar "UPSTREAM_ID" <> help "Upstream target ID to undrain"))
              (progDesc "Clear administrative drain on an upstream target (POST /v1/upstreams/<id>/undrain)")
          )
    )

sessionParser :: Parser CtlCommand
sessionParser =
  hsubparser
    ( command
        "list"
        ( info
            ( CmdSessionList
                <$> optional (strOption (long "user" <> metavar "USERNAME" <> help "Filter sessions by User-Name"))
                <*> option auto (long "limit" <> metavar "N" <> value 100 <> showDefault <> help "Maximum sessions to return")
            )
            (progDesc "List active accounting sessions (GET /v1/sessions)")
        )
        <> command
          "get"
          ( info
              (CmdSessionGet <$> strArgument (metavar "ACCT_SESSION_ID" <> help "Acct-Session-Id to inspect"))
              (progDesc "Fetch a single accounting session (GET /v1/sessions/<id>)")
          )
    )

coaParser :: Parser CtlCommand
coaParser =
  hsubparser
    ( command "disconnect" (info (coaActionParser CoaDisconnect) (progDesc "Originate RFC 5176 Disconnect-Request"))
        <> command "change" (info (coaActionParser CoaChange) (progDesc "Originate RFC 5176 CoA-Request attribute update"))
        <> command "authorize-only" (info (coaActionParser CoaAuthorizeOnly) (progDesc "Originate RFC 5176 Authorize-Only CoA-Request"))
    )

coaActionParser :: CoaAction -> Parser CtlCommand
coaActionParser act =
  CmdCoa act
    <$> targetParser
    <*> many
      ( strOption
          ( long "attr"
              <> short 'a'
              <> metavar "NAME=VALUE"
              <> help "Repeatable RADIUS attribute pair (e.g. -a Session-Timeout=3600)"
          )
      )
    <*> switch
      ( long "dry-run"
          <> help "Preview target sessions and attributes without transmitting RADIUS packets"
      )
    <*> option
      auto
      ( long "timeout-ms"
          <> metavar "MS"
          <> value 3000
          <> showDefault
          <> help "Server-side RADIUS CoA/Disconnect timeout in milliseconds"
      )
  where
    targetParser =
      (CoaTargetSession <$> strOption (long "session" <> metavar "ACCT_SESSION_ID" <> help "Target a single Acct-Session-Id"))
        <|> (CoaTargetUser <$> strOption (long "user" <> metavar "USERNAME" <> help "Target all active sessions for User-Name"))

metricsParser :: Parser CtlCommand
metricsParser =
  CmdMetrics
    <$> optional
      ( strOption
          ( long "metrics-url"
              <> metavar "URL"
              <> help "Explicit Prometheus /metrics URL (default: http://<admin-host>:9090/metrics)"
          )
      )

rawCmdParser :: Parser CtlCommand
rawCmdParser =
  CmdRaw
    <$> strArgument (metavar "METHOD" <> help "HTTP method (e.g., GET, POST)")
    <*> strArgument (metavar "PATH" <> help "Request path (e.g., /v1/status)")
    <*> optional
      ( strOption
          ( long "body"
              <> metavar "JSON"
              <> help "Optional JSON request body"
          )
      )
