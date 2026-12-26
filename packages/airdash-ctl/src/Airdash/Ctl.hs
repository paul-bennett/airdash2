{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Ctl
-- Description : Remote HTTP/HTTPS Admin API client, formatters, and exit-code semantics
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Implements all remote control operations for @airdash-ctl@ purely over
-- HTTP\/HTTPS with zero dependency on server configuration files or RADIUS
-- wire libraries:
--
--   * Bearer token resolution (@--token@, @--token-file@, @AIRDASH_ADMIN_TOKEN@)
--     with non-loopback plaintext HTTP guardrail.
--   * Typed Admin API calls for @\/healthz@, @\/readyz@, @\/v1\/status@,
--     @\/v1\/reload@, @\/v1\/reload-tls@, @\/v1\/upstreams\/\<id\>\/(un)drain@,
--     @\/v1\/sessions@, @\/v1\/coa\/*@, Prometheus @\/metrics@, and @raw@.
--   * Human-readable aligned table formatting, @--json@ pass-through, and
--     semantic exit codes (@0@ = OK\/ACK, @1@ = CLI\/network\/auth\/5xx error,
--     @2@ = not-ready\/NAK\/not-found\/partial failure).
module Airdash.Ctl
  ( -- * Configuration & Security Guardrails
    CtlConfig (..)
  , defaultCtlAdminUrl
  , defaultCtlConfig
  , isLoopbackHost
  , resolveBearerToken
  , validateTransportSecurity
  , deriveDefaultMetricsUrl
  , parseAvpPair

    -- * Commands & Outcomes
  , CoaAction (..)
  , CoaTarget (..)
  , CtlCommand (..)
  , CtlOutcome (..)
  , runCtlCommand
  , executeCtlCommand

    -- * Formatting & Exit-Code Helpers
  , renderAlignedTable
  , classifyCoaOutcome
  , formatStatusHuman
  , formatSessionsHuman
  , formatSessionDetailHuman
  , formatCoaHuman
  , formatAcctWalHuman
  ) where

import Control.Concurrent (threadDelay)
import Control.Exception (try)
import Data.Aeson (Value (..), eitherDecode, encode, object, (.=))
import Data.Aeson.Key qualified as AKey
import Data.Aeson.KeyMap qualified as AKM
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BL
import Data.CaseInsensitive qualified as CI
import Data.List (transpose)
import Data.Maybe (fromMaybe, isJust)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Time (defaultTimeLocale, formatTime, getCurrentTime)
import Data.Vector qualified as V
import Network.HTTP.Client
  ( HttpException
  , Manager
  , Request (..)
  , RequestBody (..)
  , httpLbs
  , parseRequest
  , responseBody
  , responseStatus
  )
import Network.HTTP.Types (statusCode)
import Network.URI (URI (..), URIAuth (..), escapeURIString, isUnescapedInURIComponent, parseURI)
import System.IO (hFlush, hPutStr, stderr, stdout)
import Airdash.Common.Net (isLoopbackHost, readTrimmedSecretFile, trySync)
import Airdash.Ctl.Tls

-- | Default Admin API base URL when neither @--url@ nor @AIRDASH_ADMIN_URL@ is set.
defaultCtlAdminUrl :: Text
defaultCtlAdminUrl = "http://127.0.0.1:9091"

-- | Runtime connection and formatting options for @airdash-ctl@.
-- The 'Show' instance redacts 'ccBearerToken'.
data CtlConfig = CtlConfig
  { ccUrl :: !Text
  -- ^ Base URL of the Airdash Admin HTTP(S) listener (e.g., @\"https:\/\/10.0.0.5:9091\"@).
  , ccBearerToken :: !(Maybe ByteString)
  -- ^ Optional bearer authentication token sent via @Authorization: Bearer \<tok\>@.
  , ccAllowInsecureHttp :: !Bool
  -- ^ Explicit opt-in allowing bearer token transmission over plaintext @http:\/\/@
  -- to non-loopback hosts.
  , ccTls :: !CtlTlsConfig
  -- ^ TLS\/mTLS and timeout settings.
  , ccJson :: !Bool
  -- ^ When @True@, emit raw JSON output instead of aligned human-readable tables.
  }
  deriving stock (Eq)

instance Show CtlConfig where
  show cfg =
    "CtlConfig {ccUrl = "
      <> show (ccUrl cfg)
      <> ", ccBearerToken = "
      <> maybe "Nothing" (const "Just <redacted>") (ccBearerToken cfg)
      <> ", ccAllowInsecureHttp = "
      <> show (ccAllowInsecureHttp cfg)
      <> ", ccTls = "
      <> show (ccTls cfg)
      <> ", ccJson = "
      <> show (ccJson cfg)
      <> "}"

-- | Default 't:CtlConfig' pointing at 'defaultCtlAdminUrl' with human-readable output.
defaultCtlConfig :: CtlConfig
defaultCtlConfig =
  CtlConfig
    { ccUrl = defaultCtlAdminUrl
    , ccBearerToken = Nothing
    , ccAllowInsecureHttp = False
    , ccTls = defaultCtlTlsConfig
    , ccJson = False
    }

-- | RFC 5176 Dynamic Authorization action initiated via @airdash-ctl coa@.
data CoaAction
  = CoaDisconnect
  -- ^ @POST \/v1\/coa\/disconnect@
  | CoaChange
  -- ^ @POST \/v1\/coa\/change@
  | CoaAuthorizeOnly
  -- ^ @POST \/v1\/coa\/authorize-only@
  deriving stock (Eq, Ord, Show)

-- | Target selector for @airdash-ctl coa@ (single session or all sessions for a user).
data CoaTarget
  = CoaTargetSession !Text
  -- ^ Target a specific @Acct-Session-Id@ (@--session@).
  | CoaTargetUser !Text
  -- ^ Target all active sessions for a @User-Name@ (@--user@).
  deriving stock (Eq, Ord, Show)

-- | Parsed @airdash-ctl@ subcommand.
data CtlCommand
  = CmdHealth
  -- ^ @GET \/healthz@
  | CmdReady
  -- ^ @GET \/readyz@
  | CmdStatus !(Maybe Int)
  -- ^ @GET \/v1\/status@ with optional @--watch \<seconds\>@ polling interval.
  | CmdReload
  -- ^ @POST \/v1\/reload@
  | CmdReloadTls
  -- ^ @POST \/v1\/reload-tls@
  | CmdUpstreamDrain !Text
  -- ^ @POST \/v1\/upstreams\/\<id\>\/drain@
  | CmdUpstreamUndrain !Text
  -- ^ @POST \/v1\/upstreams\/\<id\>\/undrain@
  | CmdSessionList !(Maybe Text) !Int
  -- ^ @GET \/v1\/sessions@ with optional @--user@ filter and @--limit@.
  | CmdSessionGet !Text
  -- ^ @GET \/v1\/sessions\/\<acct-session-id\>@
  | CmdCoa !CoaAction !CoaTarget ![Text] !Bool !Int
  -- ^ @POST \/v1\/coa\/\<action\>@ with repeatable @-a \"Attr=Value\"@, @--dry-run@, and @--timeout-ms@.
  | CmdAcctWalStatus
  -- ^ @GET \/v1\/acct-wal@ — inspect durable accounting WAL queue depth and disk usage.
  | CmdAcctWalFlush
  -- ^ @POST \/v1\/acct-wal\/flush@ — trigger an immediate WAL replay flush pass.
  | CmdClientList
  -- ^ @GET \/v1\/clients@ — list all active NAS clients (secrets redacted).
  | CmdClientGet !Text
  -- ^ @GET \/v1\/clients\/\<id\>@ — inspect a single NAS client (secrets redacted).
  | CmdClientUpsert !Text !Text !Text !(Maybe Text) !(Maybe Text)
  -- ^ @PUT \/v1\/clients\/\<id\>@ — create or update a runtime NAS client (id, address, secret, optional name, optional attr_filter).
  | CmdClientRotateSecret !Text !Text !(Maybe Int)
  -- ^ @POST \/v1\/clients\/\<id\>\/rotate-secret@ — rotate a client's shared secret with optional grace window in seconds.
  | CmdClientDelete !Text
  -- ^ @DELETE \/v1\/clients\/\<id\>@ — delete a NAS client at runtime.
  | CmdMetrics !(Maybe Text)
  -- ^ Fetch Prometheus @\/metrics@ exposition output (optional @--metrics-url@ override).
  | CmdRaw !Text !Text !(Maybe Text)
  -- ^ Authenticated escape hatch: @raw \<METHOD\> \<PATH\> [--body \<JSON\>]@.
  deriving stock (Eq, Show)

-- | Result of executing a single @airdash-ctl@ command.
--
-- Semantic exit codes:
--
--   * @0@ — operation succeeded (HTTP 200, ready, all CoA requests ACKed or dry-run clean).
--   * @1@ — CLI validation, TLS, transport, authentication (401\/403), or server 5xx error.
--   * @2@ — remote negative or partial result (@\/readyz@ 503, @CoA-NAK@\/@Disconnect-NAK@,
--     unknown target\/session 404, or partial batch failure).
data CtlOutcome = CtlOutcome
  { coExitCode :: !Int
  -- ^ Process exit code (@0@, @1@, or @2@).
  , coStdout :: !Text
  -- ^ Text to emit on standard output.
  , coStderr :: !Text
  -- ^ Error or diagnostic text to emit on standard error.
  }
  deriving stock (Eq, Show)

-- | Resolve the optional bearer token from @--token@, @--token-file@, and
-- @AIRDASH_ADMIN_TOKEN@ (rejecting simultaneous @--token@ and @--token-file@
-- and trimming trailing CR\/LF from token files).
resolveBearerToken ::
  Maybe Text ->
  Maybe FilePath ->
  Maybe Text ->
  IO (Either Text (Maybe ByteString))
resolveBearerToken mCliTok mTokFile mEnvTok =
  case (mCliTok, mTokFile) of
    (Just _, Just _) ->
      pure (Left "--token and --token-file are mutually exclusive")
    (Just tok, Nothing)
      | T.null (T.strip tok) -> pure (Left "--token must not be empty")
      | otherwise -> pure (Right (Just (TE.encodeUtf8 tok)))
    (Nothing, Just fp) ->
      fmap Just <$> readTrimmedSecretFile "--token-file" fp
    (Nothing, Nothing) ->
      case mEnvTok of
        Just tok | not (T.null (T.strip tok)) -> pure (Right (Just (TE.encodeUtf8 (T.strip tok))))
        _ -> pure (Right Nothing)

-- | Validate the Admin API base URL scheme and enforce that bearer tokens are
-- never sent over plaintext @http:\/\/@ to non-loopback hosts unless
-- @allowInsecureHttp@ is @True@.
validateTransportSecurity :: Text -> Maybe ByteString -> Bool -> Either Text ()
validateTransportSecurity rawUrl mToken allowInsecureHttp =
  case parseURI (T.unpack (T.strip rawUrl)) of
    Nothing -> Left ("Invalid Admin API URL: " <> rawUrl)
    Just uri ->
      let scheme = T.toLower (T.pack (uriScheme uri))
          host = maybe "" (T.pack . uriRegName) (uriAuthority uri)
       in if scheme /= "http:" && scheme /= "https:"
            then Left ("Unsupported URL scheme (expected http:// or https://): " <> rawUrl)
            else
              if T.null host
                then Left ("Admin API URL is missing host: " <> rawUrl)
                else
                  if scheme == "http:" && isJust mToken && not (isLoopbackHost host) && not allowInsecureHttp
                    then
                      Left
                        ( "Refusing to send bearer token over plaintext http:// to non-loopback host '"
                            <> host
                            <> "'; use https:// or pass --allow-insecure-http"
                        )
                    else Right ()

-- | Derive the default Prometheus @\/metrics@ URL from the Admin API base URL
-- (using the same host with port @9090@ and @http:\/\/@ scheme).
deriveDefaultMetricsUrl :: Text -> Text
deriveDefaultMetricsUrl adminUrl =
  case parseURI (T.unpack (T.strip adminUrl)) of
    Just uri ->
      case uriAuthority uri of
        Just auth | not (null (uriRegName auth)) ->
          "http://" <> T.pack (uriRegName auth) <> ":9090/metrics"
        _ -> "http://127.0.0.1:9090/metrics"
    Nothing -> "http://127.0.0.1:9090/metrics"

-- | Validate and split a @\"Name=Value\"@ attribute specification passed via @-a@.
parseAvpPair :: Text -> Either Text (Text, Text)
parseAvpPair raw =
  let (k, rest) = T.breakOn "=" raw
   in if T.null rest || T.null (T.strip k)
        then Left ("Invalid attribute specification (expected 'Name=Value'): " <> raw)
        else Right (T.strip k, T.drop 1 rest)

-- | Render a clean space-padded table with header separator.
renderAlignedTable :: [Text] -> [[Text]] -> Text
renderAlignedTable headers rows =
  let allRows = headers : rows
      colCount = length headers
      padRow r = take colCount (r <> repeat "")
      normRows = map padRow allRows
      widths =
        case normRows of
          [] -> []
          _ -> map (maximum . map T.length) (transpose normRows)
      padCell w cell = cell <> T.replicate (max 0 (w - T.length cell)) " "
      fmtRow r = T.stripEnd (T.intercalate "  " (zipWith padCell widths r))
      sepRow = T.intercalate "  " [T.replicate w "-" | w <- widths]
   in T.unlines (fmtRow (padRow headers) : sepRow : map (fmtRow . padRow) rows)

-- | Execute a 't:CtlCommand', supporting live @--watch@ streaming for 'CmdStatus',
-- writing output directly to @stdout@\/@stderr@ and returning the process exit code.
runCtlCommand :: CtlConfig -> CtlCommand -> IO Int
runCtlCommand cfg cmd =
  case validateTransportSecurity (ccUrl cfg) (ccBearerToken cfg) (ccAllowInsecureHttp cfg) of
    Left err -> do
      hPutStr stderr (T.unpack (ensureNewline err))
      pure 1
    Right () -> do
      eMgr <- newCtlHttpManager (ccTls cfg)
      case eMgr of
        Left err -> do
          hPutStr stderr (T.unpack (ensureNewline err))
          pure 1
        Right mgr ->
          case cmd of
            CmdStatus (Just intervalSec) | intervalSec > 0 ->
              watchStatusLoop mgr cfg intervalSec
            _ -> do
              out <- executeCtlCommand mgr cfg cmd
              unless (T.null (coStdout out)) $ do
                putStr (T.unpack (ensureNewline (coStdout out)))
                hFlush stdout
              unless (T.null (coStderr out)) $ do
                hPutStr stderr (T.unpack (ensureNewline (coStderr out)))
                hFlush stderr
              pure (coExitCode out)
  where
    unless True _ = pure ()
    unless False act = act

watchStatusLoop :: Manager -> CtlConfig -> Int -> IO Int
watchStatusLoop mgr cfg intervalSec = go
  where
    go = do
      out <- executeCtlCommand mgr cfg (CmdStatus Nothing)
      if coExitCode out /= 0
        then do
          hPutStr stderr (T.unpack (ensureNewline (coStderr out)))
          pure (coExitCode out)
        else do
          now <- getCurrentTime
          let ts = T.pack (formatTime defaultTimeLocale "%Y-%m-%dT%H:%M:%SZ" now)
          if ccJson cfg
            then putStr (T.unpack (ensureNewline (coStdout out)))
            else putStr (T.unpack ("=== " <> ts <> " ===\n" <> ensureNewline (coStdout out) <> "\n"))
          hFlush stdout
          threadDelay (max 1 intervalSec * 1_000_000)
          go

-- | Execute a single non-streaming 't:CtlCommand' using an existing 'Manager'
-- and return a pure 't:CtlOutcome' (ideal for programmatic callers and tests).
executeCtlCommand :: Manager -> CtlConfig -> CtlCommand -> IO CtlOutcome
executeCtlCommand mgr cfg cmd =
  case validateTransportSecurity (ccUrl cfg) (ccBearerToken cfg) (ccAllowInsecureHttp cfg) of
    Left err -> pure (CtlOutcome 1 "" err)
    Right () ->
      case cmd of
        CmdHealth -> do
          eResp <- sendApiRequest mgr cfg "GET" "/healthz" False Nothing
          pure (handleHealthReady False eResp)
        CmdReady -> do
          eResp <- sendApiRequest mgr cfg "GET" "/readyz" False Nothing
          pure (handleHealthReady True eResp)
        CmdStatus _ -> do
          eResp <- sendApiRequest mgr cfg "GET" "/v1/status" True Nothing
          pure (handleJsonResponse cfg formatStatusHuman eResp)
        CmdReload -> do
          eResp <- sendApiRequest mgr cfg "POST" "/v1/reload" True (Just "")
          pure (handleJsonResponse cfg formatSimpleResultHuman eResp)
        CmdReloadTls -> do
          eResp <- sendApiRequest mgr cfg "POST" "/v1/reload-tls" True (Just "")
          pure (handleJsonResponse cfg formatSimpleResultHuman eResp)
        CmdUpstreamDrain tid -> do
          let path = "/v1/upstreams/" <> encodePathSeg tid <> "/drain"
          eResp <- sendApiRequest mgr cfg "POST" path True (Just "")
          pure (handleNotFoundAwareJson cfg formatSimpleResultHuman eResp)
        CmdUpstreamUndrain tid -> do
          let path = "/v1/upstreams/" <> encodePathSeg tid <> "/undrain"
          eResp <- sendApiRequest mgr cfg "POST" path True (Just "")
          pure (handleNotFoundAwareJson cfg formatSimpleResultHuman eResp)
        CmdSessionList mUser limit -> do
          let qParams =
                [("limit", T.pack (show (max 1 limit)))]
                  <> maybe [] (\u -> [("user", u)]) mUser
              qs = T.intercalate "&" [k <> "=" <> encodePathSeg v | (k, v) <- qParams]
              path = "/v1/sessions?" <> qs
          eResp <- sendApiRequest mgr cfg "GET" path True Nothing
          pure (handleJsonResponse cfg formatSessionsHuman eResp)
        CmdSessionGet sid -> do
          let path = "/v1/sessions/" <> encodePathSeg sid
          eResp <- sendApiRequest mgr cfg "GET" path True Nothing
          pure (handleNotFoundAwareJson cfg formatSessionDetailHuman eResp)
        CmdAcctWalStatus -> do
          eResp <- sendApiRequest mgr cfg "GET" "/v1/acct-wal" True Nothing
          pure (handleJsonResponse cfg formatAcctWalHuman eResp)
        CmdAcctWalFlush -> do
          eResp <- sendApiRequest mgr cfg "POST" "/v1/acct-wal/flush" True (Just "")
          pure (handleJsonResponse cfg formatAcctWalHuman eResp)
        CmdClientList -> do
          eResp <- sendApiRequest mgr cfg "GET" "/v1/clients" True Nothing
          pure (handleJsonResponse cfg formatSimpleResultHuman eResp)
        CmdClientGet cid -> do
          let path = "/v1/clients/" <> encodePathSeg cid
          eResp <- sendApiRequest mgr cfg "GET" path True Nothing
          pure (handleNotFoundAwareJson cfg formatSimpleResultHuman eResp)
        CmdClientUpsert cid addr sec mName mFilter -> do
          let path = "/v1/clients/" <> encodePathSeg cid
              payload =
                BL.toStrict $
                  encode $
                    object $
                      [ "address" .= addr
                      , "secret" .= sec
                      ]
                        <> maybe [] (\n -> ["name" .= n]) mName
                        <> maybe [] (\f -> ["attr_filter" .= f]) mFilter
          eResp <- sendApiRequest mgr cfg "PUT" path True (Just payload)
          pure (handleJsonResponse cfg formatSimpleResultHuman eResp)
        CmdClientRotateSecret cid newSec mGrace -> do
          let path = "/v1/clients/" <> encodePathSeg cid <> "/rotate-secret"
              payload =
                BL.toStrict $
                  encode $
                    object $
                      ["secret" .= newSec]
                        <> maybe [] (\g -> ["grace_seconds" .= g]) mGrace
          eResp <- sendApiRequest mgr cfg "POST" path True (Just payload)
          pure (handleNotFoundAwareJson cfg formatSimpleResultHuman eResp)
        CmdClientDelete cid -> do
          let path = "/v1/clients/" <> encodePathSeg cid
          eResp <- sendApiRequest mgr cfg "DELETE" path True Nothing
          pure (handleNotFoundAwareJson cfg formatSimpleResultHuman eResp)
        CmdCoa action target rawAttrs dryRun timeoutMs ->
          case traverse parseAvpPair rawAttrs of
            Left err -> pure (CtlOutcome 1 "" err)
            Right _ -> do
              let path =
                    case action of
                      CoaDisconnect -> "/v1/coa/disconnect"
                      CoaChange -> "/v1/coa/change"
                      CoaAuthorizeOnly -> "/v1/coa/authorize-only"
                  targetField =
                    case target of
                      CoaTargetSession sid -> ("session_id", sid)
                      CoaTargetUser u -> ("user_name", u)
                  payload =
                    BL.toStrict $
                      encode $
                        object
                          [ AKey.fromText (fst targetField) .= snd targetField
                          , "attrs" .= rawAttrs
                          , "dry_run" .= dryRun
                          , "timeout_ms" .= timeoutMs
                          ]
              eResp <- sendApiRequest mgr cfg "POST" path True (Just payload)
              pure (handleCoaResponse cfg eResp)
        CmdMetrics mMetricsUrl -> do
          let targetUrl = fromMaybe (deriveDefaultMetricsUrl (ccUrl cfg)) mMetricsUrl
          eResp <- sendRawUrlRequest mgr targetUrl "GET" Nothing Nothing
          pure $ case eResp of
            Left err -> CtlOutcome 1 "" err
            Right (code, body)
              | code >= 200 && code < 300 -> CtlOutcome 0 (TE.decodeUtf8Lenient body) ""
              | otherwise -> CtlOutcome 1 "" ("Metrics request failed with HTTP " <> T.pack (show code) <> ": " <> TE.decodeUtf8Lenient body)
        CmdRaw method path mBody -> do
          let normMethod = T.toUpper (T.strip method)
              normPath = if "/" `T.isPrefixOf` path then path else "/" <> path
          case mBody of
            Just bTxt ->
              case eitherDecode @Value (BL.fromStrict (TE.encodeUtf8 bTxt)) of
                Left err -> pure (CtlOutcome 1 "" ("Invalid JSON --body: " <> T.pack err))
                Right _ -> do
                  eResp <- sendApiRequest mgr cfg (TE.encodeUtf8 normMethod) normPath True (Just (TE.encodeUtf8 bTxt))
                  pure (handleRawResponse eResp)
            Nothing -> do
              eResp <- sendApiRequest mgr cfg (TE.encodeUtf8 normMethod) normPath True Nothing
              pure (handleRawResponse eResp)

  where
    handleHealthReady isReady eResp =
      case eResp of
        Left err -> CtlOutcome 1 "" err
        Right (code, body)
          | code == 200 ->
              if ccJson cfg
                then CtlOutcome 0 (TE.decodeUtf8Lenient body) ""
                else CtlOutcome 0 (formatSimpleResultHuman (decodeJsonOrString body)) ""
          | code == 503 && isReady ->
              if ccJson cfg
                then CtlOutcome 2 (TE.decodeUtf8Lenient body) ""
                else CtlOutcome 2 (formatSimpleResultHuman (decodeJsonOrString body)) ""
          | otherwise ->
              CtlOutcome 1 "" ("HTTP " <> T.pack (show code) <> ": " <> TE.decodeUtf8Lenient body)

    handleJsonResponse c fmt eResp =
      case eResp of
        Left err -> CtlOutcome 1 "" err
        Right (code, body)
          | code >= 200 && code < 300 ->
              if ccJson c
                then CtlOutcome 0 (TE.decodeUtf8Lenient body) ""
                else CtlOutcome 0 (fmt (decodeJsonOrString body)) ""
          | otherwise ->
              CtlOutcome 1 "" ("HTTP " <> T.pack (show code) <> ": " <> extractErrorText body)

    handleNotFoundAwareJson c fmt eResp =
      case eResp of
        Left err -> CtlOutcome 1 "" err
        Right (code, body)
          | code >= 200 && code < 300 ->
              if ccJson c
                then CtlOutcome 0 (TE.decodeUtf8Lenient body) ""
                else CtlOutcome 0 (fmt (decodeJsonOrString body)) ""
          | code == 404 ->
              if ccJson c
                then CtlOutcome 2 (TE.decodeUtf8Lenient body) ""
                else CtlOutcome 2 "" ("Not found: " <> extractErrorText body)
          | otherwise ->
              CtlOutcome 1 "" ("HTTP " <> T.pack (show code) <> ": " <> extractErrorText body)

    handleCoaResponse c eResp =
      case eResp of
        Left err -> CtlOutcome 1 "" err
        Right (code, body)
          | code == 404 ->
              if ccJson c
                then CtlOutcome 2 (TE.decodeUtf8Lenient body) ""
                else CtlOutcome 2 "" ("Not found: " <> extractErrorText body)
          | code >= 200 && code < 300 ->
              let val = decodeJsonOrString body
                  exitCode = classifyCoaOutcome val
                  rendered =
                    if ccJson c
                      then TE.decodeUtf8Lenient body
                      else formatCoaHuman val
               in CtlOutcome exitCode rendered ""
          | otherwise ->
              CtlOutcome 1 "" ("HTTP " <> T.pack (show code) <> ": " <> extractErrorText body)

    handleRawResponse eResp =
      case eResp of
        Left err -> CtlOutcome 1 "" err
        Right (code, body)
          | code >= 200 && code < 300 -> CtlOutcome 0 (TE.decodeUtf8Lenient body) ""
          | code == 404 || code == 503 -> CtlOutcome 2 (TE.decodeUtf8Lenient body) ""
          | otherwise -> CtlOutcome 1 "" ("HTTP " <> T.pack (show code) <> ": " <> TE.decodeUtf8Lenient body)

-- | Classify the semantic exit code (@0@ vs @2@) for a JSON response returned
-- by @POST \/v1\/coa\/(disconnect|change|authorize-only)@.
classifyCoaOutcome :: Value -> Int
classifyCoaOutcome (Object obj) =
  let dryRun = lookupBool "dry_run" obj
      total = lookupInt "total" obj
      acked = lookupInt "acked" obj
      naked = lookupInt "naked" obj
      errs = lookupInt "errors" obj
   in if dryRun
        then if errs == 0 && total > 0 then 0 else 2
        else if total > 0 && acked == total && naked == 0 && errs == 0 then 0 else 2
classifyCoaOutcome _ = 1

sendApiRequest ::
  Manager ->
  CtlConfig ->
  ByteString ->
  Text ->
  Bool ->
  Maybe ByteString ->
  IO (Either Text (Int, ByteString))
sendApiRequest mgr cfg method path includeAuth mBody =
  let baseUrl = T.dropWhileEnd (== '/') (T.strip (ccUrl cfg))
      fullUrl = baseUrl <> path
      mTok = if includeAuth then ccBearerToken cfg else Nothing
   in sendRawUrlRequest mgr fullUrl method mTok mBody

sendRawUrlRequest ::
  Manager ->
  Text ->
  ByteString ->
  Maybe ByteString ->
  Maybe ByteString ->
  IO (Either Text (Int, ByteString))
sendRawUrlRequest mgr urlTxt method mTok mBody = do
  eReq <- trySync (parseRequest (T.unpack urlTxt))
  case eReq of
    Left ex -> pure (Left ("Invalid request URL " <> urlTxt <> ": " <> T.pack (show ex)))
    Right baseReq -> do
      let authHdr = maybe [] (\t -> [(CI.mk "Authorization", "Bearer " <> t)]) mTok
          ctHdr = maybe [] (const [(CI.mk "Content-Type", "application/json")]) mBody
          req =
            baseReq
              { method = method
              , requestHeaders = authHdr <> ctHdr <> requestHeaders baseReq
              , requestBody = maybe (RequestBodyBS BS.empty) RequestBodyBS mBody
              }
      eResp <- try @HttpException (httpLbs req mgr)
      pure $ case eResp of
        Left ex -> Left ("HTTP request failed (" <> urlTxt <> "): " <> T.pack (show ex))
        Right resp -> Right (statusCode (responseStatus resp), BL.toStrict (responseBody resp))

encodePathSeg :: Text -> Text
encodePathSeg = T.pack . escapeURIString isUnescapedInURIComponent . T.unpack

decodeJsonOrString :: ByteString -> Value
decodeJsonOrString bs =
  case eitherDecode (BL.fromStrict bs) of
    Right v -> v
    Left _ -> String (TE.decodeUtf8Lenient bs)

extractErrorText :: ByteString -> Text
extractErrorText bs =
  case eitherDecode (BL.fromStrict bs) of
    Right (Object obj) ->
      case AKM.lookup "error" obj of
        Just (String e) -> e
        _ -> TE.decodeUtf8Lenient bs
    _ -> TE.decodeUtf8Lenient bs

ensureNewline :: Text -> Text
ensureNewline t
  | T.null t = t
  | "\n" `T.isSuffixOf` t = t
  | otherwise = t <> "\n"

formatJsonNumber :: Value -> Text
formatJsonNumber v = TE.decodeUtf8Lenient (BL.toStrict (encode v))

lookupText :: Text -> AKM.KeyMap Value -> Text
lookupText k obj =
  case AKM.lookup (AKey.fromText k) obj of
    Just (String t) -> t
    Just n@(Number _) -> formatJsonNumber n
    Just (Bool b) -> if b then "true" else "false"
    Just Null -> "-"
    Nothing -> "-"
    Just v -> formatJsonNumber v

lookupInt :: Text -> AKM.KeyMap Value -> Int
lookupInt k obj =
  case AKM.lookup (AKey.fromText k) obj of
    Just (Number n) -> round n
    _ -> 0

lookupBool :: Text -> AKM.KeyMap Value -> Bool
lookupBool k obj =
  case AKM.lookup (AKey.fromText k) obj of
    Just (Bool b) -> b
    _ -> False

formatSimpleResultHuman :: Value -> Text
formatSimpleResultHuman (Object obj) =
  renderAlignedTable ["FIELD", "VALUE"] [[AKey.toText k, valueToCell v] | (k, v) <- AKM.toList obj]
formatSimpleResultHuman v = valueToCell v

valueToCell :: Value -> Text
valueToCell (String t) = t
valueToCell n@(Number _) = formatJsonNumber n
valueToCell (Bool b) = if b then "true" else "false"
valueToCell Null = "-"
valueToCell v = formatJsonNumber v

-- | Format a @GET \/v1\/status@ JSON snapshot into aligned human-readable tables.
formatStatusHuman :: Value -> Text
formatStatusHuman (Object obj) =
  let summary =
        renderAlignedTable
          ["METRIC", "VALUE"]
          [ ["generation", lookupText "generation" obj]
          , ["draining", lookupText "draining" obj]
          , ["inflight_requests", lookupText "inflight_requests" obj]
          , ["admin_port", lookupText "admin_port" obj]
          , ["sessions_enabled", lookupText "sessions_enabled" obj]
          ]
      listenersSection =
        case AKM.lookup "listeners" obj of
          Just (Object lObj) | not (AKM.null lObj) ->
            "\nListeners:\n"
              <> renderAlignedTable ["NAME", "PORT"] [[AKey.toText k, valueToCell v] | (k, v) <- AKM.toList lObj]
          _ -> ""
      upstreamsSection =
        case AKM.lookup "upstreams" obj of
          Just (Array vec) | not (V.null vec) ->
            let rows =
                  [ case u of
                      Object uo ->
                        [ lookupText "id" uo
                        , lookupText "host" uo <> ":" <> lookupText "port" uo
                        , lookupText "transport" uo
                        , lookupText "health" uo
                        , lookupText "drained" uo
                        , lookupText "pool_slots" uo
                        ]
                      other -> [valueToCell other, "-", "-", "-", "-", "-"]
                  | u <- V.toList vec
                  ]
             in "\nUpstreams:\n" <> renderAlignedTable ["ID", "ENDPOINT", "TRANSPORT", "HEALTH", "DRAINED", "SLOTS"] rows
          _ -> ""
      cachesSection =
        case AKM.lookup "caches" obj of
          Just (Object cObj) | not (AKM.null cObj) ->
            "\nCaches:\n"
              <> renderAlignedTable ["CACHE", "ENTRIES"] [[AKey.toText k, valueToCell v] | (k, v) <- AKM.toList cObj]
          _ -> ""
   in summary <> listenersSection <> upstreamsSection <> cachesSection
formatStatusHuman v = valueToCell v

-- | Format a @GET \/v1\/sessions@ JSON response into an aligned session table.
formatSessionsHuman :: Value -> Text
formatSessionsHuman (Object obj) =
  case AKM.lookup "sessions" obj of
    Just (Array vec)
      | V.null vec -> "No active sessions.\n"
      | otherwise ->
          let rows =
                [ case s of
                    Object so ->
                      [ lookupText "acct_session_id" so
                      , lookupText "user_name" so
                      , lookupText "client_id" so
                      , lookupText "framed_ip_address" so
                      , lookupText "nas_identifier" so
                      , lookupText "last_seen_at" so
                      ]
                    other -> [valueToCell other, "-", "-", "-", "-", "-"]
                | s <- V.toList vec
                ]
           in renderAlignedTable ["SESSION_ID", "USER", "CLIENT", "FRAMED_IP", "NAS_ID", "LAST_SEEN"] rows
    _ -> formatSimpleResultHuman (Object obj)
formatSessionsHuman v = valueToCell v

-- | Format a single @GET \/v1\/sessions\/\<id\>@ JSON record as an aligned key\/value table.
formatSessionDetailHuman :: Value -> Text
formatSessionDetailHuman = formatSimpleResultHuman

-- | Format a @POST \/v1\/coa\/*@ JSON summary and per-session result rows into
-- an aligned human-readable table.
formatCoaHuman :: Value -> Text
formatCoaHuman (Object obj) =
  let headerLine =
        "CoA "
          <> lookupText "kind" obj
          <> (if lookupBool "dry_run" obj then " (dry-run)" else "")
          <> ": total="
          <> lookupText "total" obj
          <> " acked="
          <> lookupText "acked" obj
          <> " naked="
          <> lookupText "naked" obj
          <> " errors="
          <> lookupText "errors" obj
          <> "\n"
      rowsSection =
        case AKM.lookup "results" obj of
          Just (Array vec) | not (V.null vec) ->
            let rows =
                  [ case r of
                      Object ro ->
                        [ lookupText "session_id" ro
                        , lookupText "transport" ro
                        , lookupText "target" ro
                        , lookupText "request_code" ro
                        , if lookupBool "dry_run" ro
                            then "DRY-RUN"
                            else lookupText "response_code" ro
                        , lookupText "error_cause" ro
                        , lookupText "error" ro
                        ]
                      other -> [valueToCell other, "-", "-", "-", "-", "-", "-"]
                  | r <- V.toList vec
                  ]
             in renderAlignedTable ["SESSION_ID", "TRANSPORT", "TARGET", "REQUEST", "RESPONSE", "CAUSE", "ERROR"] rows
          _ -> ""
   in headerLine <> rowsSection
formatCoaHuman v = valueToCell v

-- | Format @GET \/v1\/acct-wal@ or @POST \/v1\/acct-wal\/flush@ JSON response for human operators.
formatAcctWalHuman :: Value -> Text
formatAcctWalHuman (Object o) =
  let valText (String t) = t
      valText (Bool True) = "true"
      valText (Bool False) = "false"
      valText other = TE.decodeUtf8 (BL.toStrict (encode other))
      rows =
        concat
          [ maybe [] (\v -> [("Enabled", valText v)]) (AKM.lookup (AKey.fromText "enabled") o)
          , maybe [] (\v -> [("Directory", valText v)]) (AKM.lookup (AKey.fromText "directory") o)
          , maybe [] (\v -> [("Queue Depth", valText v)]) (AKM.lookup (AKey.fromText "queue_depth") o)
          , maybe [] (\v -> [("Spooled Bytes", valText v)]) (AKM.lookup (AKey.fromText "spooled_bytes") o)
          , maybe [] (\v -> [("Max Disk Bytes", valText v)]) (AKM.lookup (AKey.fromText "max_disk_bytes") o)
          , maybe [] (\v -> [("Write Segment", valText v)]) (AKM.lookup (AKey.fromText "write_segment") o)
          , maybe [] (\v -> [("Read Segment", valText v)]) (AKM.lookup (AKey.fromText "read_segment") o)
          , maybe [] (\v -> [("Read Offset", valText v)]) (AKM.lookup (AKey.fromText "read_offset") o)
          , maybe [] (\v -> [("Flushed", valText v)]) (AKM.lookup (AKey.fromText "flushed") o)
          ]
   in if null rows
        then TE.decodeUtf8 (BL.toStrict (encode (Object o)))
        else renderAlignedTable ["FIELD", "VALUE"] [[k, v] | (k, v) <- rows]
formatAcctWalHuman other = TE.decodeUtf8 (BL.toStrict (encode other))
