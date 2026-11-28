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
  , unregisterBackend
  , lookupBackend
  , closeBackendRegistry

    -- * Built-In Backend Drivers
  , newInMemoryAuthBackend
  , newFileAuthBackend
  , RestBackendConfig (..)
  , newRestAuthBackend
  ) where

import Control.Concurrent.STM
import Control.Exception (SomeException, try)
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
import Text.Printf (printf)
import Airdash.Types

-- | Pluggable IO backend driver for local end-server authentication and
-- dynamic attribute lookups (file, REST, SQL, LDAP, Redis, etc.).
data AuthBackendDriver = AuthBackendDriver
  { abdLookupUser :: Text -> IO (Either Text (Maybe UserRecord))
  , abdVerifyExternal :: ExternalAuthCheck -> IO (Either Text AuthOutcome)
  , abdQueryAttrs :: Text -> [(Text, Text)] -> IO (Either Text (Map Text Text))
  , abdClose :: IO ()
  }

-- | Thread-safe STM registry mapping 't:BackendId' values to live 't:AuthBackendDriver' instances.
newtype BackendRegistry = BackendRegistry (TVar (Map BackendId AuthBackendDriver))

-- | Create an empty 't:BackendRegistry'.
newBackendRegistry :: IO BackendRegistry
newBackendRegistry = BackendRegistry <$> newTVarIO Map.empty

-- | Register or replace an 't:AuthBackendDriver' under the given 't:BackendId'.
registerBackend :: BackendRegistry -> BackendId -> AuthBackendDriver -> IO ()
registerBackend (BackendRegistry var) bid drv =
  atomically $ modifyTVar' var (Map.insert bid drv)

-- | Remove a backend from the registry and invoke its 'abdClose' hook if present.
unregisterBackend :: BackendRegistry -> BackendId -> IO ()
unregisterBackend (BackendRegistry var) bid = do
  mOld <- atomically $ do
    m <- readTVar var
    writeTVar var (Map.delete bid m)
    pure (Map.lookup bid m)
  maybe (pure ()) abdClose mOld

-- | Look up a registered 't:AuthBackendDriver' by 't:BackendId'.
lookupBackend :: BackendRegistry -> BackendId -> IO (Maybe AuthBackendDriver)
lookupBackend (BackendRegistry var) bid = Map.lookup bid <$> readTVarIO var

-- | Clear the registry and close all currently registered backend drivers.
closeBackendRegistry :: BackendRegistry -> IO ()
closeBackendRegistry (BackendRegistry var) = do
  drvs <- atomically $ do
    m <- readTVar var
    writeTVar var Map.empty
    pure (Map.elems m)
  mapM_ abdClose drvs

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
  eBytes <- try (BS.readFile path)
  case eBytes of
    Left (ex :: SomeException) ->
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
  }
  deriving stock (Eq, Show, Generic)

instance FromJSON RestBackendConfig where
  parseJSON = withObject "RestBackendConfig" $ \o ->
    RestBackendConfig
      <$> o .: "base_url"
      <*> o .:? "headers" .!= Map.empty
      <*> o .:? "timeout_ms" .!= 2000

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

-- | Create an HTTP/REST JSON 't:AuthBackendDriver':
--
--   * @LookupUser@: @GET <base_url>/users/<percent-encoded-username>@ (404 -> @Nothing@)
--   * @VerifyExternal@: @POST <base_url>/verify@ returning @{ "accept": bool, "reply_attrs": {...}, "reason": "..." }@
--   * @QueryAttrs@: @POST <base_url>/attrs@ returning a JSON object of attribute name -> value strings.
newRestAuthBackend :: RestBackendConfig -> IO AuthBackendDriver
newRestAuthBackend cfg = do
  mgr <- newManager defaultManagerSettings
  let baseUrl = T.dropWhileEnd (== '/') (rbcBaseUrl cfg)
      extraHdrs = [(CI.mk (TE.encodeUtf8 k), TE.encodeUtf8 v) | (k, v) <- Map.toList (rbcHeaders cfg)]
      timeoutUs = max 100 (rbcTimeoutMs cfg) * 1000

      execBounded req =
        try $
          withResponse req mgr $ \resp -> do
            eBody <- readBodyBounded maxRestResponseBytes (responseBody resp)
            pure (statusCode (responseStatus resp), eBody)

      doLookup uname = do
        let encodedUser = percentEncodePathSegment uname
            url = T.unpack (baseUrl <> "/users/" <> encodedUser)
        eRes <- try (parseRequest url) >>= \case
          Left (ex :: SomeException) -> pure (Left ex)
          Right req0 ->
            execBounded
              req0
                { method = "GET"
                , requestHeaders = extraHdrs
                , responseTimeout = responseTimeoutMicro timeoutUs
                }
        case eRes of
          Left (ex :: SomeException) -> pure (Left ("REST lookup error: " <> T.pack (show ex)))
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
            payload =
              case chk of
                CheckPapPassword u pw ->
                  object ["method" .= ("pap" :: Text), "username" .= u, "password" .= TE.decodeUtf8Lenient pw]
                CheckChapChallenge u cid respBytes chalBytes ->
                  object
                    [ "method" .= ("chap" :: Text)
                    , "username" .= u
                    , "chap_id" .= cid
                    , "response" .= encodeHex respBytes
                    , "challenge" .= encodeHex chalBytes
                    ]
                CheckCustom u kvs ->
                  object ["method" .= ("custom" :: Text), "username" .= u, "params" .= Map.fromList kvs]
        eRes <- try (parseRequest url) >>= \case
          Left (ex :: SomeException) -> pure (Left ex)
          Right req0 ->
            execBounded
              req0
                { method = "POST"
                , requestHeaders = (hContentType, "application/json") : extraHdrs
                , requestBody = RequestBodyLBS (encode payload)
                , responseTimeout = responseTimeoutMicro timeoutUs
                }
        case eRes of
          Left (ex :: SomeException) -> pure (Left ("REST verify error: " <> T.pack (show ex)))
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
        eRes <- try (parseRequest url) >>= \case
          Left (ex :: SomeException) -> pure (Left ex)
          Right req0 ->
            execBounded
              req0
                { method = "POST"
                , requestHeaders = (hContentType, "application/json") : extraHdrs
                , requestBody = RequestBodyLBS (encode payload)
                , responseTimeout = responseTimeoutMicro timeoutUs
                }
        case eRes of
          Left (ex :: SomeException) -> pure (Left ("REST attrs error: " <> T.pack (show ex)))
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
-- @User-Name@ values cannot inject @/@, @?@, @#@, or path-traversal segments.
percentEncodePathSegment :: Text -> Text
percentEncodePathSegment = T.concatMap encodeChar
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
