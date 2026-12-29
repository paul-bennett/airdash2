{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Ctl.Cli
-- Description : Command-line option parser and entrypoint for airdash-ctl
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Parses all global connection, TLS\/mTLS, bearer-token, and formatting flags
-- together with every @airdash-ctl@ operational subcommand and per-command
-- @--help@ \/ @help@ documentation using @optparse-applicative@.
module Airdash.Ctl.Cli
  ( CliAction (..)
  , RawCtlOptions (..)
  , ctlParserInfo
  , parseCtlArgs
  , renderCtlCommandList
  , renderCtlHelp
  , runCtlCli
  ) where

import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.IO qualified as TIO
import Options.Applicative
import System.Environment (lookupEnv)
import System.Exit (ExitCode (..), exitWith)
import System.IO (hPutStrLn, stderr)
import Airdash.Ctl
import Airdash.Ctl.Tls

-- | Parsed CLI action: either local help output or an Admin API command.
data CliAction
  = CliHelp ![String]
  -- ^ Display the command summary (@help@) or detailed help for a specific command path (@help \<cmd\>@).
  | CliExec !CtlCommand
  -- ^ Execute an operational Admin API command.
  deriving stock (Eq, Show)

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
  , rcoAction :: !CliAction
  -- ^ Selected CLI action (local @help@ or operational subcommand).
  }
  deriving stock (Eq, Show)

-- | Top-level @optparse-applicative@ 't:ParserInfo' for @airdash-ctl@.
ctlParserInfo :: ParserInfo RawCtlOptions
ctlParserInfo =
  info
    (rawOptionsParser <**> helper)
    ( fullDesc
        <> progDesc "Remote HTTP/HTTPS operator control CLI for Airdash"
        <> header "airdash-ctl — Airdash Admin API Control Tool"
        <> footer "Run 'airdash-ctl help' to list commands, or 'airdash-ctl <command> --help' for detailed command help."
    )

-- | Purely parse a CLI argument list into 't:RawCtlOptions' (useful for unit testing).
parseCtlArgs :: [String] -> ParserResult RawCtlOptions
parseCtlArgs = execParserPure defaultPrefs ctlParserInfo

-- | Concise summary of all available @airdash-ctl@ commands printed by @airdash-ctl help@.
renderCtlCommandList :: Text
renderCtlCommandList =
  T.unlines
    [ "airdash-ctl — Airdash Admin API Control Tool"
    , ""
    , "Available commands:"
    , "  help          List available commands or show detailed help for a command"
    , "  health        Check unauthenticated liveness probe (GET /healthz)"
    , "  ready         Check unauthenticated readiness probe (GET /readyz)"
    , "  status        Fetch runtime status snapshot (GET /v1/status)"
    , "  reload        Trigger zero-downtime configuration reload (POST /v1/reload)"
    , "  reload-tls    Trigger zero-downtime TLS certificate reload (POST /v1/reload-tls)"
    , "  upstream      Drain or undrain upstream RADIUS targets (drain, undrain)"
    , "  session       List or inspect active accounting sessions (list, get)"
    , "  coa           Originate RFC 5176 CoA, Disconnect, or Authorize-Only requests"
    , "  acct-wal      Inspect or flush the durable accounting WAL queue (status, flush)"
    , "  client        Manage NAS clients and secret rotation at runtime (list, get, upsert, rotate-secret, delete)"
    , "  metrics       Fetch Prometheus /metrics exposition output"
    , "  raw           Send an authenticated raw HTTP request to the Admin API"
    , ""
    , "Run 'airdash-ctl <command> --help' or 'airdash-ctl help <command>' for detailed"
    , "usage, behaviour, and option descriptions."
    , "Run 'airdash-ctl --help' for global connection, auth, and TLS/mTLS options."
    ]

-- | Render the command list (when given @[]@) or the detailed @--help@ output
-- for a specific command path (e.g. @[\"health\"]@ or @[\"coa\", \"disconnect\"]@).
renderCtlHelp :: [String] -> Either Text Text
renderCtlHelp [] = Right renderCtlCommandList
renderCtlHelp cmdArgs =
  case parseCtlArgs (cmdArgs <> ["--help"]) of
    Failure pf ->
      let (msg, exitCode) = renderFailure pf "airdash-ctl"
       in case exitCode of
            ExitSuccess -> Right (T.pack msg)
            ExitFailure _ ->
              Left ("Unknown command '" <> T.pack (unwords cmdArgs) <> "'. Run 'airdash-ctl help' to list available commands.")
    Success _ -> Right renderCtlCommandList
    CompletionInvoked _ -> Right renderCtlCommandList

-- | Main CLI entrypoint: parses arguments, handles local @help@ commands or
-- resolves environment variables and token files, executes the selected
-- Admin API command, and exits with semantic code @0@, @1@, or @2@.
runCtlCli :: IO ()
runCtlCli = do
  raw <- execParser ctlParserInfo
  case rcoAction raw of
    CliHelp cmdArgs ->
      case renderCtlHelp cmdArgs of
        Right helpTxt -> do
          TIO.putStrLn (T.stripEnd helpTxt)
          exitWith ExitSuccess
        Left err -> do
          hPutStrLn stderr (T.unpack err)
          exitWith (ExitFailure 1)
    CliExec cmd -> do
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
          code <- runCtlCommand cfg cmd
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
    <*> actionParser

actionParser :: Parser CliAction
actionParser =
  hsubparser
    ( command
        "help"
        ( info
            helpParser
            ( fullDesc
                <> header "airdash-ctl help — List commands or show detailed command help"
                <> progDesc "List available commands or show detailed help for a command"
                <> footer
                  "Without arguments, prints all available airdash-ctl commands with a brief summary. \
                  \With a command path (for example 'airdash-ctl help health' or 'airdash-ctl help coa disconnect'), \
                  \prints the detailed description and options for that command."
            )
        )
        <> command
          "health"
          ( info
              (pure (CliExec CmdHealth))
              ( fullDesc
                  <> header "airdash-ctl health — Unauthenticated liveness probe (GET /healthz)"
                  <> progDesc "Check unauthenticated liveness probe (GET /healthz)"
                  <> footer
                    "Sends an unauthenticated HTTP(S) GET /healthz request to verify that the Airdash server \
                    \process is alive and accepting control-plane connections. Does not require a bearer token. \
                    \Exits 0 on HTTP 200 OK, or 1 on connection, TLS, timeout, or non-200 HTTP errors."
              )
          )
        <> command
          "ready"
          ( info
              (pure (CliExec CmdReady))
              ( fullDesc
                  <> header "airdash-ctl ready — Unauthenticated readiness probe (GET /readyz)"
                  <> progDesc "Check unauthenticated readiness probe (GET /readyz; exit 2 if 503)"
                  <> footer
                    "Sends an unauthenticated HTTP(S) GET /readyz request to verify that the Airdash server \
                    \is ready to serve RADIUS traffic (not shutting down and with healthy capacity). \
                    \Does not require a bearer token. Exits 0 on HTTP 200 OK, 2 on HTTP 503 Not Ready, \
                    \or 1 on network, TLS, timeout, or other HTTP errors."
              )
          )
        <> command
          "status"
          ( info
              statusParser
              ( fullDesc
                  <> header "airdash-ctl status — Runtime status snapshot (GET /v1/status)"
                  <> progDesc "Fetch runtime status snapshot (GET /v1/status)"
                  <> footer
                    "Sends an authenticated GET /v1/status request to retrieve the live server snapshot \
                    \including configuration generation, bound listeners, upstream health and circuit-breaker \
                    \states, active in-flight counts, RTTs, and session counts. Formats an aligned table by \
                    \default, or emits raw JSON when global --json is set. Exits 0 on success, or 1 on error."
              )
          )
        <> command
          "reload"
          ( info
              (pure (CliExec CmdReload))
              ( fullDesc
                  <> header "airdash-ctl reload — Zero-downtime configuration reload (POST /v1/reload)"
                  <> progDesc "Trigger zero-downtime configuration reload (POST /v1/reload)"
                  <> footer
                    "Sends an authenticated POST /v1/reload request to re-read and validate the server's YAML \
                    \configuration, dictionaries, routes, clients, upstreams, and TLS certificates without \
                    \dropping active traffic. If validation fails, the previous live generation remains active. \
                    \Exits 0 on success (printing the new generation), or 1 on validation/auth/network error."
              )
          )
        <> command
          "reload-tls"
          ( info
              (pure (CliExec CmdReloadTls))
              ( fullDesc
                  <> header "airdash-ctl reload-tls — Zero-downtime TLS certificate reload (POST /v1/reload-tls)"
                  <> progDesc "Trigger zero-downtime TLS certificate reload (POST /v1/reload-tls)"
                  <> footer
                    "Sends an authenticated POST /v1/reload-tls request to reload RadSec and Admin TLS \
                    \certificates, private keys, and CA bundles from disk without reloading the rest of the \
                    \configuration or closing active connections. Exits 0 on success, or 1 on error."
              )
          )
        <> command
          "upstream"
          ( info
              upstreamParser
              ( fullDesc
                  <> header "airdash-ctl upstream — Administrative upstream draining"
                  <> progDesc "Drain or undrain upstream RADIUS targets"
                  <> footer
                    "Administratively quarantine (drain) or restore (undrain) upstream RADIUS targets without \
                    \editing configuration files. Run 'airdash-ctl upstream drain --help' or \
                    \'airdash-ctl upstream undrain --help' for subcommand details."
              )
          )
        <> command
          "session"
          ( info
              sessionParser
              ( fullDesc
                  <> header "airdash-ctl session — Active accounting session inspection"
                  <> progDesc "List or inspect active accounting sessions"
                  <> footer
                    "Queries the server's live accounting session table (requires sessions.enabled: true). \
                    \Run 'airdash-ctl session list --help' or 'airdash-ctl session get --help' for details."
              )
          )
        <> command
          "coa"
          ( info
              coaParser
              ( fullDesc
                  <> header "airdash-ctl coa — RFC 5176 Dynamic Authorization (CoA / Disconnect)"
                  <> progDesc "Originate RFC 5176 CoA, Disconnect, or Authorize-Only requests"
                  <> footer
                    "Originates RFC 5176 Disconnect-Request, CoA-Request, or Authorize-Only CoA-Request \
                    \packets against tracked sessions (preferring Reverse-CoA over RadSec/TCP with UDP fallback). \
                    \Run 'airdash-ctl coa <subcommand> --help' for subcommand details."
              )
          )
        <> command
          "acct-wal"
          ( info
              acctWalParser
              ( fullDesc
                  <> header "airdash-ctl acct-wal — Durable accounting WAL queue management"
                  <> progDesc "Inspect or flush the durable RFC 2866 accounting WAL queue"
                  <> footer
                    "Subcommands: 'status' (GET /v1/acct-wal) reports queue depth, disk usage, and \
                    \segment/checkpoint state; 'flush' (POST /v1/acct-wal/flush) triggers an immediate \
                    \synchronous replay pass."
              )
          )
        <> command
          "client"
          ( info
              clientParser
              ( fullDesc
                  <> header "airdash-ctl client — Manage NAS clients at runtime"
                  <> progDesc "List, inspect, upsert, rotate secrets for, or delete NAS clients via /v1/clients"
                  <> footer "Requires admin.allow_client_mutations: true on the server for upsert, rotate-secret, and delete."
              )
          )
        <> command
          "metrics"
          ( info
              metricsParser
              ( fullDesc
                  <> header "airdash-ctl metrics — Prometheus metrics exposition"
                  <> progDesc "Fetch Prometheus /metrics exposition output"
                  <> footer
                    "Fetches raw Prometheus text exposition metrics from the server's telemetry listener. \
                    \Defaults to http://<admin-host>:9090/metrics unless --metrics-url is specified. \
                    \Exits 0 on HTTP 200 OK, or 1 on connection or HTTP errors."
              )
          )
        <> command
          "raw"
          ( info
              rawCmdParser
              ( fullDesc
                  <> header "airdash-ctl raw — Authenticated raw HTTP request"
                  <> progDesc "Send an authenticated raw HTTP request to the Admin API"
                  <> footer
                    "Sends an arbitrary HTTP request (with configured bearer token and TLS/mTLS settings) \
                    \to the specified path on the Admin API and prints the raw response body. \
                    \Exits 0 on HTTP 2xx, 2 on HTTP 404, or 1 on other errors."
              )
          )
    )

helpParser :: Parser CliAction
helpParser =
  CliHelp
    <$> many
      ( strArgument
          ( metavar "COMMAND..."
              <> help "Optional command (and subcommand) path to display detailed help for"
          )
      )

statusParser :: Parser CliAction
statusParser =
  CliExec . CmdStatus
    <$> optional
      ( option
          auto
          ( long "watch"
              <> short 'w'
              <> metavar "SECONDS"
              <> help "Poll /v1/status repeatedly every N seconds until interrupted"
          )
      )

upstreamParser :: Parser CliAction
upstreamParser =
  hsubparser
    ( command
        "drain"
        ( info
            (CliExec . CmdUpstreamDrain <$> strArgument (metavar "UPSTREAM_ID" <> help "Upstream target ID to drain"))
            ( fullDesc
                <> header "airdash-ctl upstream drain — Administratively drain an upstream target"
                <> progDesc "Administratively drain an upstream target (POST /v1/upstreams/<id>/drain)"
                <> footer
                  "Marks UPSTREAM_ID as administratively drained so Airdash stops routing new RADIUS requests \
                  \to it while allowing in-flight transactions to complete. Exits 0 on success, 2 if \
                  \UPSTREAM_ID is unknown (HTTP 404), or 1 on auth/network/server errors."
            )
        )
        <> command
          "undrain"
          ( info
              (CliExec . CmdUpstreamUndrain <$> strArgument (metavar "UPSTREAM_ID" <> help "Upstream target ID to undrain"))
              ( fullDesc
                  <> header "airdash-ctl upstream undrain — Clear administrative drain on an upstream target"
                  <> progDesc "Clear administrative drain on an upstream target (POST /v1/upstreams/<id>/undrain)"
                  <> footer
                    "Clears the administrative drain flag on UPSTREAM_ID so Airdash resumes routing traffic \
                    \to it once healthy. Exits 0 on success, 2 if UPSTREAM_ID is unknown (HTTP 404), \
                    \or 1 on auth/network/server errors."
              )
          )
    )

sessionParser :: Parser CliAction
sessionParser =
  hsubparser
    ( command
        "list"
        ( info
            ( CliExec
                <$> ( CmdSessionList
                        <$> optional (strOption (long "user" <> metavar "USERNAME" <> help "Filter sessions by exact User-Name"))
                        <*> option auto (long "limit" <> metavar "N" <> value 100 <> showDefault <> help "Maximum number of sessions to return")
                    )
            )
            ( fullDesc
                <> header "airdash-ctl session list — List active accounting sessions (GET /v1/sessions)"
                <> progDesc "List active accounting sessions (GET /v1/sessions)"
                <> footer
                  "Lists active accounting sessions tracked by Airdash, optionally filtered by --user and \
                  \capped by --limit. Outputs an aligned table by default, or raw JSON with global --json. \
                  \Exits 0 on success, or 1 on auth/network/server errors."
            )
        )
        <> command
          "get"
          ( info
              (CliExec . CmdSessionGet <$> strArgument (metavar "ACCT_SESSION_ID" <> help "Acct-Session-Id to inspect"))
              ( fullDesc
                  <> header "airdash-ctl session get — Inspect a single accounting session (GET /v1/sessions/<id>)"
                  <> progDesc "Fetch a single accounting session (GET /v1/sessions/<id>)"
                  <> footer
                    "Fetches detailed state (User-Name, NAS IP/ID, Framed-IP, Reverse-CoA capability, \
                    \last-seen timestamp) for a single Acct-Session-Id. Exits 0 on HTTP 200 OK, \
                    \2 if the session is not found (HTTP 404), or 1 on auth/network/server errors."
              )
          )
    )

coaParser :: Parser CliAction
coaParser =
  hsubparser
    ( command
        "disconnect"
        ( info
            (coaActionParser CoaDisconnect)
            ( fullDesc
                <> header "airdash-ctl coa disconnect — Originate RFC 5176 Disconnect-Request"
                <> progDesc "Originate RFC 5176 Disconnect-Request"
                <> footer
                  "Originates an RFC 5176 Disconnect-Request (POST /v1/coa/disconnect) for a single \
                  \--session or all active sessions matching --user. Uses Reverse-CoA over RadSec/TCP \
                  \when available, falling back to UDP CoA. Use --dry-run to preview targets without \
                  \transmitting packets. Exits 0 if all targets ACK (or clean dry-run), 2 on NAK/timeout/partial \
                  \failure, or 1 on auth/network/CLI errors."
            )
        )
        <> command
          "change"
          ( info
              (coaActionParser CoaChange)
              ( fullDesc
                  <> header "airdash-ctl coa change — Originate RFC 5176 CoA-Request attribute update"
                  <> progDesc "Originate RFC 5176 CoA-Request attribute update"
                  <> footer
                    "Originates an RFC 5176 CoA-Request (POST /v1/coa/change) carrying one or more -a NAME=VALUE \
                    \attributes to dynamically update session authorization (such as Session-Timeout or Filter-Id). \
                    \Use --dry-run to preview without transmitting. Exits 0 if all targets ACK, 2 on NAK/timeout/partial \
                    \failure, or 1 on auth/network/CLI errors."
              )
          )
        <> command
          "authorize-only"
          ( info
              (coaActionParser CoaAuthorizeOnly)
              ( fullDesc
                  <> header "airdash-ctl coa authorize-only — Originate RFC 5176 Authorize-Only CoA-Request"
                  <> progDesc "Originate RFC 5176 Authorize-Only CoA-Request"
                  <> footer
                    "Originates an RFC 5176 Authorize-Only CoA-Request (POST /v1/coa/authorize-only) instructing \
                    \the NAS to re-authorize the session. Airdash automatically mints and tracks the cryptographic \
                    \State attribute for the subsequent Access-Request. Exits 0 if all targets ACK, 2 on \
                    \NAK/timeout/partial failure, or 1 on auth/network/CLI errors."
              )
          )
    )

coaActionParser :: CoaAction -> Parser CliAction
coaActionParser act =
  CliExec
    <$> ( CmdCoa act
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
        )
  where
    targetParser =
      (CoaTargetSession <$> strOption (long "session" <> metavar "ACCT_SESSION_ID" <> help "Target a single Acct-Session-Id"))
        <|> (CoaTargetUser <$> strOption (long "user" <> metavar "USERNAME" <> help "Target all active sessions for User-Name"))

metricsParser :: Parser CliAction
metricsParser =
  CliExec . CmdMetrics
    <$> optional
      ( strOption
          ( long "metrics-url"
              <> metavar "URL"
              <> help "Explicit Prometheus /metrics URL (default: http://<admin-host>:9090/metrics)"
          )
      )

rawCmdParser :: Parser CliAction
rawCmdParser =
  CliExec
    <$> ( CmdRaw
            <$> strArgument (metavar "METHOD" <> help "HTTP method (e.g., GET, POST)")
            <*> strArgument (metavar "PATH" <> help "Request path (e.g., /v1/status)")
            <*> optional
              ( strOption
                  ( long "body"
                      <> metavar "JSON"
                      <> help "Optional JSON request body"
                  )
              )
        )

acctWalParser :: Parser CliAction
acctWalParser =
  hsubparser
    ( command
        "status"
        ( info
            (pure (CliExec CmdAcctWalStatus))
            ( fullDesc
                <> header "airdash-ctl acct-wal status — Inspect durable accounting WAL status (GET /v1/acct-wal)"
                <> progDesc "Inspect durable accounting WAL queue depth, disk usage, and checkpoint state"
                <> footer "Sends GET /v1/acct-wal and prints queue depth, spooled bytes, and active segment/checkpoint offsets."
            )
        )
        <> command
          "flush"
          ( info
              (pure (CliExec CmdAcctWalFlush))
              ( fullDesc
                  <> header "airdash-ctl acct-wal flush — Trigger immediate WAL replay pass (POST /v1/acct-wal/flush)"
                  <> progDesc "Trigger an immediate synchronous replay pass of queued accounting WAL records"
                  <> footer "Sends POST /v1/acct-wal/flush and reports how many queued records were replayed and how many remain."
              )
          )
    )

clientParser :: Parser CliAction
clientParser =
  hsubparser
    ( command
        "list"
        ( info
            (pure (CliExec CmdClientList))
            ( fullDesc
                <> header "airdash-ctl client list — List active NAS clients (GET /v1/clients)"
                <> progDesc "List all active static and runtime NAS clients with secrets redacted"
                <> footer "Sends GET /v1/clients."
            )
        )
        <> command
          "get"
          ( info
              (CliExec . CmdClientGet <$> strArgument (metavar "CLIENT_ID" <> help "NAS client identifier"))
              ( fullDesc
                  <> header "airdash-ctl client get — Inspect a NAS client (GET /v1/clients/<id>)"
                  <> progDesc "Fetch redacted metadata for a single NAS client"
                  <> footer "Sends GET /v1/clients/<id> (returns exit code 2 if not found)."
              )
          )
        <> command
          "upsert"
          ( info
              ( CliExec
                  <$> ( CmdClientUpsert
                          <$> strArgument (metavar "CLIENT_ID" <> help "NAS client identifier")
                          <*> strOption (long "address" <> metavar "IP_OR_CIDR" <> help "Client IP address, CIDR, or '*'")
                          <*> strOption (long "secret" <> metavar "SECRET" <> help "Shared secret for this NAS client")
                          <*> optional (strOption (long "name" <> metavar "NAME" <> help "Optional human-readable client name"))
                          <*> optional (strOption (long "attr-filter" <> metavar "PROFILE" <> help "Optional named attr_filter profile"))
                      )
              )
              ( fullDesc
                  <> header "airdash-ctl client upsert — Create or update a runtime NAS client (PUT /v1/clients/<id>)"
                  <> progDesc "Create or update a NAS client atomically at runtime"
                  <> footer "Sends PUT /v1/clients/<id>. Requires admin.allow_client_mutations: true."
              )
          )
        <> command
          "rotate-secret"
          ( info
              ( CliExec
                  <$> ( CmdClientRotateSecret
                          <$> strArgument (metavar "CLIENT_ID" <> help "NAS client identifier")
                          <*> strOption (long "secret" <> metavar "NEW_SECRET" <> help "New primary shared secret")
                          <*> optional (option auto (long "grace-seconds" <> metavar "SEC" <> help "Optional dual-secret grace overlap window in seconds"))
                      )
              )
              ( fullDesc
                  <> header "airdash-ctl client rotate-secret — Rotate a client shared secret (POST /v1/clients/<id>/rotate-secret)"
                  <> progDesc "Promote a new primary shared secret while retaining the previous secret during an optional grace window"
                  <> footer "Sends POST /v1/clients/<id>/rotate-secret. Requires admin.allow_client_mutations: true."
              )
          )
        <> command
          "delete"
          ( info
              (CliExec . CmdClientDelete <$> strArgument (metavar "CLIENT_ID" <> help "NAS client identifier"))
              ( fullDesc
                  <> header "airdash-ctl client delete — Delete a NAS client at runtime (DELETE /v1/clients/<id>)"
                  <> progDesc "Remove an active NAS client atomically at runtime"
                  <> footer "Sends DELETE /v1/clients/<id>. Requires admin.allow_client_mutations: true."
              )
          )
    )
