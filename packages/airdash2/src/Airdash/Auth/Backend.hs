{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Auth.Backend
-- Description : Pluggable local authentication and attribute-lookup backend drivers
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Defines the 't:AuthBackendDriver' interface, a concurrent 't:BackendRegistry',
-- and built-in in-memory, YAML/JSON file, and HTTP/REST JSON drivers.
module Airdash.Auth.Backend
  ( -- * Pluggable Backend Driver Interface
    AuthBackendDriver (..)
  , BackendRegistry
  , newBackendRegistry
  , registerBackend
  , replaceBackendRegistry
  , unregisterBackend
  , lookupBackend
  , withBackend
  , closeBackendRegistry

    -- * Built-In Backend Drivers
  , newInMemoryAuthBackend
  , newFileAuthBackend
  , RestBackendConfig (..)
  , newRestAuthBackend
  ) where

import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, catch, displayException, finally, fromException, mask, mask_, throwIO, try)
import Control.Monad (when)
import Data.Aeson (FromJSON (..), decode, encode, object, withObject, (.!=), (.:), (.:?), (.=))
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BL
import Data.CaseInsensitive qualified as CI
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word8)
import Data.Yaml qualified as Yaml
import GHC.Generics (Generic)
import Network.HTTP.Client
import Network.HTTP.Types.Header (hContentType)
import Network.HTTP.Types.Status (statusCode)
import System.Timeout (timeout)
import Text.Printf (printf)
import Airdash.Transport.RadSec (newTlsHttpManager)
import Airdash.Types

-- | Pluggable IO backend driver for local end-server authentication and
-- dynamic attribute lookups (file, REST, SQL, LDAP, Redis, etc.).
data AuthBackendDriver = AuthBackendDriver
  { abdLookupUser :: Text -> IO (Either Text (Maybe UserRecord))
  , abdVerifyExternal :: ExternalAuthCheck -> IO (Either Text AuthOutcome)
  , abdQueryAttrs :: Text -> [(Text, Text)] -> IO (Either Text (Map Text Text))
  , abdClose :: IO ()
  }

data BackendEntry = BackendEntry
  { beDriver :: !AuthBackendDriver
  , beActive :: !(TVar Int)
  , beRetired :: !(TVar Bool)
  }

mkBackendEntry :: AuthBackendDriver -> IO BackendEntry
mkBackendEntry drv = BackendEntry drv <$> newTVarIO 0 <*> newTVarIO False

trySync :: IO a -> IO (Either SomeException a)
trySync act = do
  eRes <- try act
  case eRes of
    Left ex ->
      case fromException @SomeAsyncException ex of
        Just _ -> throwIO ex
        Nothing -> pure (Left ex)
    Right x -> pure (Right x)

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

retireBackendEntry :: BackendEntry -> IO ()
retireBackendEntry entry = do
  closeNow <- atomically $ do
    already <- readTVar (beRetired entry)
    if already
      then pure False
      else do
        writeTVar (beRetired entry) True
        act <- readTVar (beActive entry)
        pure (act == 0)
  when closeNow $
    abdClose (beDriver entry) `catchSync` (\_ -> pure ())

-- | Thread-safe STM registry mapping 't:BackendId' values to live 't:AuthBackendDriver' instances.
newtype BackendRegistry = BackendRegistry (TVar (Map BackendId BackendEntry))

-- | Create an empty 't:BackendRegistry'.
newBackendRegistry :: IO BackendRegistry
newBackendRegistry = BackendRegistry <$> newTVarIO Map.empty

-- | Register or replace an 't:AuthBackendDriver' under the given 't:BackendId',
-- retiring any previously registered driver for the same ID once in-flight calls drain.
registerBackend :: BackendRegistry -> BackendId -> AuthBackendDriver -> IO ()
registerBackend (BackendRegistry var) bid drv = mask_ $ do
  entry <- mkBackendEntry drv
  mOld <- atomically $ do
    m <- readTVar var
    writeTVar var (Map.insert bid entry m)
    pure (Map.lookup bid m)
  maybe (pure ()) retireBackendEntry mOld

-- | Atomically replace the entire 't:BackendRegistry' contents with a freshly built
-- map of drivers and retire every replaced or removed driver afterward.
replaceBackendRegistry :: BackendRegistry -> Map BackendId AuthBackendDriver -> IO ()
replaceBackendRegistry (BackendRegistry var) newMap = mask_ $ do
  entries <- traverse mkBackendEntry newMap
  oldEntries <- atomically $ do
    old <- readTVar var
    writeTVar var entries
    pure (Map.elems old)
  mapM_ retireBackendEntry oldEntries

-- | Remove a backend from the registry and retire its 'abdClose' hook once in-flight calls drain.
unregisterBackend :: BackendRegistry -> BackendId -> IO ()
unregisterBackend (BackendRegistry var) bid = mask_ $ do
  mOld <- atomically $ do
    m <- readTVar var
    writeTVar var (Map.delete bid m)
    pure (Map.lookup bid m)
  maybe (pure ()) retireBackendEntry mOld

-- | Look up a registered 't:AuthBackendDriver' by 't:BackendId'.
lookupBackend :: BackendRegistry -> BackendId -> IO (Maybe AuthBackendDriver)
lookupBackend (BackendRegistry var) bid = fmap beDriver . Map.lookup bid <$> readTVarIO var

-- | Run an action with a registered 't:AuthBackendDriver' while holding an active
-- reference count so concurrent reloads/shutdowns defer 'abdClose' until the call completes.
withBackend :: BackendRegistry -> BackendId -> (AuthBackendDriver -> IO a) -> IO (Maybe a)
withBackend (BackendRegistry var) bid action = mask $ \restore -> do
  mEntry <- atomically $ do
    m <- readTVar var
    case Map.lookup bid m of
      Nothing -> pure Nothing
      Just entry -> do
        modifyTVar' (beActive entry) (+ 1)
        pure (Just entry)
  case mEntry of
    Nothing -> pure Nothing
    Just entry ->
      (Just <$> restore (action (beDriver entry)))
        `finally` do
          shouldClose <- atomically $ do
            cur <- readTVar (beActive entry)
            let next = max 0 (cur - 1)
            writeTVar (beActive entry) next
            retired <- readTVar (beRetired entry)
            pure (retired && next == 0)
          when shouldClose $
            abdClose (beDriver entry) `catchSync` (\_ -> pure ())

-- | Clear the registry and retire all currently registered backend drivers.
closeBackendRegistry :: BackendRegistry -> IO ()
closeBackendRegistry (BackendRegistry var) = mask_ $ do
  entries <- atomically $ do
    m <- readTVar var
    writeTVar var Map.empty
    pure (Map.elems m)
  mapM_ retireBackendEntry entries

-- | Simple in-memory backend backed by an immutable or TVar user map.
newInMemoryAuthBackend :: Map Text UserRecord -> AuthBackendDriver
newInMemoryAuthBackend users =
  AuthBackendDriver
    { abdLookupUser = \u -> pure (Right (Map.lookup u users))
    , abdVerifyExternal = \_ -> pure (Left "In-memory backend does not implement external verify")
    , abdQueryAttrs = \u _ ->
        pure $ Right (maybe Map.empty urReplyAttrs (Map.lookup u users))
    , abdClose = pure ()
    }

-- YAML / JSON File User Store Backend

newtype UserFileDoc = UserFileDoc
  { ufdUsers :: Map Text UserRecord
  }
  deriving stock (Eq, Show)

instance FromJSON UserFileDoc where
  parseJSON = withObject "UserFileDoc" $ \o -> do
    rawMap <- o .: "users"
    let normalized = Map.mapWithKey (\k rec -> if T.null (urUsername rec) then rec {urUsername = k} else rec) rawMap
    pure (UserFileDoc normalized)

-- | Load a YAML or JSON user database file into an in-memory 't:AuthBackendDriver'.
newFileAuthBackend :: FilePath -> IO (Either Text AuthBackendDriver)
newFileAuthBackend path = do
  eBytes <- trySync (BS.readFile path)
  case eBytes of
    Left ex ->
      pure (Left ("Failed to read auth file " <> T.pack path <> ": " <> T.pack (show ex)))
    Right bs ->
      case Yaml.decodeEither' bs of
        Left err ->
          pure (Left ("Invalid auth file " <> T.pack path <> ": " <> T.pack (Yaml.prettyPrintParseException err)))
        Right (UserFileDoc users) ->
          pure (Right (newInMemoryAuthBackend users))

-- HTTP/REST JSON Backend

-- | Configuration for the HTTP/REST JSON authentication and attribute backend.
data RestBackendConfig = RestBackendConfig
  { rbcBaseUrl :: !Text
  , rbcHeaders :: !(Map Text Text)
  , rbcTimeoutMs :: !Int
  , rbcTls :: !(Maybe TlsConfig)
  -- ^ Optional TLS/mTLS settings (custom CA, client certificate, SNI override) for @https://@ endpoints.
  }
  deriving stock (Eq, Generic)

instance Show RestBackendConfig where
  show cfg =
    "RestBackendConfig {rbcBaseUrl = "
      <> show (rbcBaseUrl cfg)
      <> ", rbcHeaders = <"
      <> show (Map.size (rbcHeaders cfg))
      <> " redacted>, rbcTimeoutMs = "
      <> show (rbcTimeoutMs cfg)
      <> ", rbcTls = "
      <> show (rbcTls cfg)
      <> "}"

instance FromJSON RestBackendConfig where
  parseJSON = withObject "RestBackendConfig" $ \o ->
    RestBackendConfig
      <$> o .: "base_url"
      <*> o .:? "headers" .!= Map.empty
      <*> o .:? "timeout_ms" .!= 2000
      <*> o .:? "tls"

data RestVerifyResponse = RestVerifyResponse !Bool !(Map Text Text) !(Maybe Text)

instance FromJSON RestVerifyResponse where
  parseJSON = withObject "RestVerifyResponse" $ \o ->
    RestVerifyResponse
      <$> o .: "accept"
      <*> o .:? "reply_attrs" .!= Map.empty
      <*> o .:? "reason"

-- | Maximum HTTP response body size accepted from REST auth backends (64 KiB).
maxRestResponseBytes :: Int
maxRestResponseBytes = 65536

-- | Format an exception from 'Network.HTTP.Client' without printing the 'Request'
-- record or its headers (preventing custom API key / token header leakage into logs).
sanitizeRestException :: SomeException -> Text
sanitizeRestException ex =
  case fromException ex of
    Just (HttpExceptionRequest _ content) ->
      case content of
        StatusCodeException resp _ ->
          "HTTP status " <> T.pack (show (statusCode (responseStatus resp)))
        TooManyRedirects _ -> "too many redirects"
        OverlongHeaders -> "response headers too long"
        ResponseTimeout -> "response timed out"
        ConnectionTimeout -> "connection timed out"
        ConnectionFailure _ -> "connection failed"
        InvalidStatusLine _ -> "invalid HTTP status line"
        InvalidHeader _ -> "invalid HTTP header"
        InvalidRequestHeader _ -> "invalid HTTP request header"
        InternalException _ -> "internal TLS/transport error"
        ProxyConnectException {} -> "proxy connect failed"
        NoResponseDataReceived -> "no response data received"
        TlsNotSupported -> "TLS not supported by HTTP manager"
        WrongRequestBodyStreamSize _ _ -> "request body stream size mismatch"
        ResponseBodyTooShort _ _ -> "response body too short"
        InvalidChunkHeaders -> "invalid chunked encoding"
        IncompleteHeaders -> "incomplete response headers"
        InvalidDestinationHost _ -> "invalid destination host"
        HttpZlibException _ -> "HTTP decompression error"
        InvalidProxyEnvironmentVariable _ _ -> "invalid proxy environment variable"
        ConnectionClosed -> "connection closed unexpectedly"
        InvalidProxySettings _ -> "invalid proxy settings"
        _ -> "HTTP client error"
    Just (InvalidUrlException _ reason) ->
      "invalid URL: " <> T.pack reason
    Nothing ->
      T.pack (displayException ex)

-- | Create an HTTP/HTTPS REST JSON 't:AuthBackendDriver':
--
--   * @LookupUser@: @GET <base_url>/users/<percent-encoded-username>@ (404 -> @Nothing@)
--   * @VerifyExternal@: @POST <base_url>/verify@ returning @{ "accept": bool, "reply_attrs": {...}, "reason": "..." }@
--   * @QueryAttrs@: @POST <base_url>/attrs@ returning a JSON object of attribute name -> value strings.
newRestAuthBackend :: RestBackendConfig -> IO AuthBackendDriver
newRestAuthBackend cfg = do
  mgr <- newTlsHttpManager (rbcTls cfg)
  let baseUrl = T.dropWhileEnd (== '/') (rbcBaseUrl cfg)
      extraHdrs = [(CI.mk (TE.encodeUtf8 k), TE.encodeUtf8 v) | (k, v) <- Map.toList (rbcHeaders cfg)]
      timeoutUs = max 100 (rbcTimeoutMs cfg) * 1000

      execBounded req = do
        eTimed <-
          trySync $
            timeout timeoutUs $
              withResponse req mgr $ \resp -> do
                eBody <- readBodyBounded maxRestResponseBytes (responseBody resp)
                pure (statusCode (responseStatus resp), eBody)
        case eTimed of
          Left ex -> pure (Left (sanitizeRestException ex))
          Right Nothing -> pure (Left "request timed out")
          Right (Just res) -> pure (Right res)

      doLookup uname
        | T.null uname || uname == "." || uname == ".." =
            pure (Left "Invalid username for REST lookup")
        | otherwise = do
            let encodedUser = percentEncodePathSegment uname
                url = T.unpack (baseUrl <> "/users/" <> encodedUser)
            eRes <- trySync (parseRequest url) >>= \case
              Left ex -> pure (Left (sanitizeRestException ex))
              Right req0 ->
                execBounded
                  req0
                    { method = "GET"
                    , requestHeaders = extraHdrs
                    , redirectCount = 0
                    , responseTimeout = responseTimeoutMicro timeoutUs
                    }
            case eRes of
              Left err -> pure (Left ("REST lookup error: " <> err))
              Right (404, _) -> pure (Right Nothing)
              Right (code, Left sizeErr) ->
                pure (Left ("REST lookup HTTP " <> T.pack (show code) <> ": " <> sizeErr))
              Right (code, Right body)
                | code >= 200 && code < 300 ->
                    case decode body of
                      Just urec -> pure (Right (Just urec))
                      Nothing -> pure (Left "Invalid JSON UserRecord from REST backend")
                | otherwise ->
                    pure (Left ("REST lookup HTTP " <> T.pack (show code)))

      doVerify chk = do
        let url = T.unpack (baseUrl <> "/verify")
            ePayload =
              case chk of
                CheckPapPassword u pw ->
                  case TE.decodeUtf8' pw of
                    Left _ -> Left (AuthRejected (Just "Invalid credential encoding"))
                    Right pwTxt ->
                      Right (object ["method" .= ("pap" :: Text), "username" .= u, "password" .= pwTxt])
                CheckChapChallenge u cid respBytes chalBytes ->
                  Right
                    ( object
                        [ "method" .= ("chap" :: Text)
                        , "username" .= u
                        , "chap_id" .= cid
                        , "response" .= encodeHex respBytes
                        , "challenge" .= encodeHex chalBytes
                        ]
                    )
                CheckCustom u kvs ->
                  Right (object ["method" .= ("custom" :: Text), "username" .= u, "params" .= Map.fromList kvs])
        case ePayload of
          Left outcome -> pure (Right outcome)
          Right payload -> do
            eRes <- trySync (parseRequest url) >>= \case
              Left ex -> pure (Left (sanitizeRestException ex))
              Right req0 ->
                execBounded
                  req0
                    { method = "POST"
                    , requestHeaders = (hContentType, "application/json") : extraHdrs
                    , requestBody = RequestBodyLBS (encode payload)
                    , redirectCount = 0
                    , responseTimeout = responseTimeoutMicro timeoutUs
                    }
            case eRes of
              Left err -> pure (Left ("REST verify error: " <> err))
              Right (code, Left sizeErr) ->
                pure (Left ("REST verify HTTP " <> T.pack (show code) <> ": " <> sizeErr))
              Right (code, Right body)
                | code >= 200 && code < 300 ->
                    case decode body of
                      Just (RestVerifyResponse True attrs _) -> pure (Right (AuthAccepted attrs))
                      Just (RestVerifyResponse False _ reason) -> pure (Right (AuthRejected reason))
                      Nothing -> pure (Left "Invalid JSON verify response from REST backend")
                | otherwise -> pure (Left ("REST verify HTTP " <> T.pack (show code)))

      doQueryAttrs key params = do
        let url = T.unpack (baseUrl <> "/attrs")
            payload = object ["key" .= key, "params" .= Map.fromList params]
        eRes <- trySync (parseRequest url) >>= \case
          Left ex -> pure (Left (sanitizeRestException ex))
          Right req0 ->
            execBounded
              req0
                { method = "POST"
                , requestHeaders = (hContentType, "application/json") : extraHdrs
                , requestBody = RequestBodyLBS (encode payload)
                , redirectCount = 0
                , responseTimeout = responseTimeoutMicro timeoutUs
                }
        case eRes of
          Left err -> pure (Left ("REST attrs error: " <> err))
          Right (code, Left sizeErr) ->
            pure (Left ("REST attrs HTTP " <> T.pack (show code) <> ": " <> sizeErr))
          Right (code, Right body)
            | code >= 200 && code < 300 ->
                case decode body of
                  Just attrMap -> pure (Right attrMap)
                  Nothing -> pure (Left "Invalid JSON attribute map from REST backend")
            | otherwise -> pure (Left ("REST attrs HTTP " <> T.pack (show code)))

  pure
    AuthBackendDriver
      { abdLookupUser = doLookup
      , abdVerifyExternal = doVerify
      , abdQueryAttrs = doQueryAttrs
      , abdClose = pure ()
      }

readBodyBounded :: Int -> BodyReader -> IO (Either Text BL.ByteString)
readBodyBounded limit reader = go 0 []
  where
    go total chunks = do
      chunk <- brRead reader
      if BS.null chunk
        then pure (Right (BL.fromChunks (reverse chunks)))
        else
          let nextTotal = total + BS.length chunk
           in if nextTotal > limit
                then pure (Left ("REST response body exceeded " <> T.pack (show limit) <> "-byte limit"))
                else go nextTotal (chunk : chunks)

-- | Percent-encode a single URL path segment (RFC 3986), ensuring untrusted
-- @User-Name@ values cannot inject @/@, @?@, @#@, or dot-segment path traversals.
percentEncodePathSegment :: Text -> Text
percentEncodePathSegment "." = "%2E"
percentEncodePathSegment ".." = "%2E%2E"
percentEncodePathSegment txt = T.concatMap encodeChar txt
  where
    isSafe :: Word8 -> Bool
    isSafe b =
      (b >= 0x41 && b <= 0x5A) -- A-Z
        || (b >= 0x61 && b <= 0x7A) -- a-z
        || (b >= 0x30 && b <= 0x39) -- 0-9
        || b `elem` [0x2D, 0x5F, 0x2E, 0x7E, 0x40] -- - _ . ~ @
    encodeChar c =
      let bs = TE.encodeUtf8 (T.singleton c)
       in T.concat [if isSafe b then T.singleton (toEnum (fromIntegral b)) else T.pack (printf "%%%02X" b) | b <- BS.unpack bs]

encodeHex :: BS.ByteString -> Text
encodeHex = T.pack . concatMap (\b -> printf "%02x" b :: String) . BS.unpack
