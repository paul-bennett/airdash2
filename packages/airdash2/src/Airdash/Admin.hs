{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Admin
-- Description : Lightweight bounded HTTP/HTTPS Admin & Control API server
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Exposes Airdash2's optional control-plane HTTP\/1.1 (or HTTPS\/mTLS) listener
-- with zero additional Hackage dependencies:
--
--   * @GET \/healthz@ — unauthenticated liveness probe
--   * @GET \/readyz@ — unauthenticated readiness probe
--   * @GET \/v1\/status@ — runtime status snapshot (generation, listeners, upstreams, caches)
--   * @POST \/v1\/reload@ — serialized config hot-reload
--   * @POST \/v1\/reload-tls@ — zero-downtime TLS certificate reload
--   * @POST \/v1\/upstreams\/\<id\>\/drain@ & @undrain@ — administrative upstream quarantine
--   * Extensible via 'ahExtraRoute' for @\/v1\/sessions@ and @\/v1\/coa\/*@ endpoints.
module Airdash.Admin
  ( AdminHandle
  , AdminHandlers (..)
  , startAdminServer
  , stopAdminServer
  , adminBoundPort
  , reloadAdminTls
  , isLoopbackHost
  , resolveAdminBearerToken
  ) where

import Control.Concurrent (threadDelay)
import Control.Concurrent.Async (Async, async, uninterruptibleCancel)
import Control.Concurrent.STM (TVar, atomically, modifyTVar', newTVarIO, readTVar, readTVarIO, writeTVar)
import Control.Exception (IOException, SomeAsyncException, SomeException, bracketOnError, catch, finally, fromException, mask, onException, throwIO, try)
import Control.Monad (unless)
import Data.Aeson (Value, encode, object, (.=))
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Char8 qualified as BS8
import Data.ByteString.Lazy qualified as BL
import Data.Char (isHexDigit, toLower)
import Data.IORef (atomicModifyIORef', newIORef)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word8)
import Network.Radius'.Crypto (constTimeEq)
import Network.Socket (AddrInfo (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import Network.TLS qualified as TLS
import System.IO.Error (ioeGetErrorType, isEOFError, isIllegalOperation)
import System.Timeout (timeout)
import Text.Read (readMaybe)
import Airdash.Telemetry.Prometheus (parseListenHostPort)
import Airdash.Transport.RadSec (RadSecServerContext (..), buildServerRadSecContext)
import Airdash.Transport.Stream (ConnRegistry, applyIpv6OnlyOption, closeAllTrackedConns, newConnRegistry, spawnTrackedConnWithUnmask)
import Airdash.Types (AdminConfig (..), TargetId (..), TlsConfig (..))

-- | Server callbacks supplied by @Airdash.Server@ to fulfill Admin API requests.
data AdminHandlers = AdminHandlers
  { ahIsReady :: !(IO (Bool, Text))
  -- ^ Readiness check: returns @(True, \"ready\")@ or @(False, reason)@.
  , ahGetStatus :: !(IO Value)
  -- ^ JSON status snapshot for @GET \/v1\/status@.
  , ahReload :: !(IO (Either Text Int))
  -- ^ Trigger full config reload; returns new generation number or error.
  , ahReloadTls :: !(IO (Either Text Int))
  -- ^ Trigger TLS certificate reload; returns count of reloaded contexts or error.
  , ahDrainUpstream :: !(TargetId -> IO Bool)
  -- ^ Administratively drain an upstream target; returns @False@ if target unknown.
  , ahUndrainUpstream :: !(TargetId -> IO Bool)
  -- ^ Clear administrative drain on an upstream target; returns @False@ if target unknown.
  , ahExtraRoute :: !(ByteString -> [Text] -> [(Text, Text)] -> ByteString -> IO (Maybe (Int, Value)))
  -- ^ Extension router @(method, pathSegments, queryParams, body) -> Maybe (httpStatus, jsonValue)@.
  }

-- | Opaque handle to a running Admin HTTP(S) listener.
data AdminHandle = AdminHandle
  { adPort :: !Int
  , adSocket :: !Socket
  , adWorker :: !(Async ())
  , adConns :: !ConnRegistry
  , adTlsVar :: !(Maybe (TVar RadSecServerContext))
  }

data AdminConn = AdminConn
  { connRecv :: !(IO ByteString)
  , connSendAll :: !(ByteString -> IO ())
  , connClose :: !(IO ())
  }

data HttpRequest = HttpRequest
  { hrMethod :: !ByteString
  , hrPathSegments :: ![Text]
  , hrQuery :: ![(Text, Text)]
  , hrHeaders :: ![(ByteString, ByteString)]
  , hrBody :: !ByteString
  }

maxAdminHeaderBytes :: Int
maxAdminHeaderBytes = 16384

maxAdminBodyBytes :: Int
maxAdminBodyBytes = 65536

-- | Return @True@ if @host@ refers to a local loopback address
-- (@\"127.0.0.1\"@, @\"::1\"@, @\"[::1]\"@, @\"localhost\"@, or @127.x.y.z@).
isLoopbackHost :: Text -> Bool
isLoopbackHost raw =
  let h = T.toLower (T.strip raw)
      unbracketed =
        if "[" `T.isPrefixOf` h && "]" `T.isSuffixOf` h
          then T.drop 1 (T.dropEnd 1 h)
          else h
   in unbracketed == "localhost"
        || unbracketed == "::1"
        || "127." `T.isPrefixOf` unbracketed

-- | Resolve the optional bearer token from 'acBearerToken' or 'acBearerTokenFile'
-- (trimming trailing CR\/LF from file contents).
resolveAdminBearerToken :: AdminConfig -> IO (Either Text (Maybe ByteString))
resolveAdminBearerToken cfg =
  case (acBearerToken cfg, acBearerTokenFile cfg) of
    (Just _, Just _) ->
      pure (Left "admin.bearer_token and admin.bearer_token_file are mutually exclusive")
    (Just tok, Nothing)
      | T.null (T.strip tok) -> pure (Left "admin.bearer_token must not be empty")
      | otherwise -> pure (Right (Just (TE.encodeUtf8 tok)))
    (Nothing, Just fp) -> do
      eRaw <- try @IOException (BS.readFile fp)
      pure $ case eRaw of
        Left ex -> Left ("Failed to read admin.bearer_token_file " <> T.pack fp <> ": " <> T.pack (show ex))
        Right bs ->
          let trimmed = fst (BS.spanEnd (\b -> b == 10 || b == 13) bs)
           in if BS.null trimmed
                then Left ("admin.bearer_token_file is empty: " <> T.pack fp)
                else Right (Just trimmed)
    (Nothing, Nothing) -> pure (Right Nothing)

-- | Start the bounded Admin HTTP(S) server on the configured 'acListen' address.
startAdminServer :: AdminConfig -> AdminHandlers -> IO (Either Text AdminHandle)
startAdminServer cfg handlers =
  case parseListenHostPort (acListen cfg) of
    Left err ->
      pure (Left ("Invalid admin.listen address (" <> err <> "): " <> acListen cfg))
    Right (hostStr, portInt) -> do
      eTok <- resolveAdminBearerToken cfg
      case eTok of
        Left err -> pure (Left err)
        Right mToken -> do
          eTlsVar <-
            case acTls cfg of
              Nothing -> pure (Right Nothing)
              Just tlsCfg -> do
                let httpsTlsCfg = tlsCfg {tlsAlpnProtocols = [], tlsRequireAlpn = False}
                eCtx <- buildServerRadSecContext httpsTlsCfg
                case eCtx of
                  Left err -> pure (Left ("Admin HTTPS TLS error: " <> err))
                  Right ctx -> Right . Just <$> newTVarIO ctx
          case eTlsVar of
            Left err -> pure (Left err)
            Right mTlsVar -> do
              eStart <- try @SomeException (bindAndServe hostStr portInt mToken mTlsVar)
              pure $ case eStart of
                Left ex -> Left ("Failed to start Admin API listener on " <> acListen cfg <> ": " <> T.pack (show ex))
                Right h -> Right h
  where
    maxConns = max 1 (acMaxConnections cfg)
    readTimeoutUs = max 100 (acReadTimeoutMs cfg) * 1000
    writeTimeoutUs = max 100 (acWriteTimeoutMs cfg) * 1000
    hsTimeoutUs = max 1000 (acReadTimeoutMs cfg) * 1000

    bindAndServe hostStr portInt mToken mTlsVar = do
      let hints = Sock.defaultHints {addrFlags = [Sock.AI_PASSIVE], addrSocketType = Stream}
      ais <- Sock.getAddrInfo (Just hints) (Just hostStr) (Just (show portInt))
      ai <-
        case ais of
          (a : _) -> pure a
          [] -> ioError (userError ("Unable to resolve admin.listen address: " <> hostStr))
      bracketOnError (Sock.openSocket ai) Sock.close $ \sock -> do
        Sock.setSocketOption sock Sock.ReuseAddr 1
        applyIpv6OnlyOption sock ai (acIpv6Only cfg)
        Sock.bind sock (addrAddress ai)
        Sock.listen sock 64
        boundPort <- fromIntegral <$> Sock.socketPort sock
        conns <- newConnRegistry
        activeConns <- newTVarIO (0 :: Int)
        worker <- async (acceptLoop sock conns activeConns mToken mTlsVar `finally` closeAllTrackedConns conns)
        pure
          AdminHandle
            { adPort = boundPort
            , adSocket = sock
            , adWorker = worker
            , adConns = conns
            , adTlsVar = mTlsVar
            }

    acceptLoop sock conns activeConns mToken mTlsVar = do
      eAcc <- try @IOException (Sock.accept sock)
      case eAcc of
        Left ex ->
          if isIllegalOperation ex || isEOFError ex || show (ioeGetErrorType ex) == "invalid argument"
            then pure ()
            else do
              threadDelay 50_000
              acceptLoop sock conns activeConns mToken mTlsVar
        Right (cSock, _) -> do
          admitted <-
            ( atomically $ do
                cur <- readTVar activeConns
                if cur >= maxConns
                  then pure False
                  else do
                    writeTVar activeConns (cur + 1)
                    pure True
            )
              `onException` (Sock.close cSock `catchSync` (\_ -> pure ()))
          if not admitted
            then Sock.close cSock `catchSync` (\_ -> pure ())
            else
              spawnTrackedConnWithUnmask
                conns
                cSock
                ( \restore ->
                    ( restore (serveOne cSock mToken mTlsVar)
                        `catchSync` (\_ -> pure ())
                    )
                      `finally` atomically (modifyTVar' activeConns (\c -> max 0 (c - 1)))
                )
                `onException` do
                  atomically (modifyTVar' activeConns (\c -> max 0 (c - 1)))
                  Sock.close cSock `catchSync` (\_ -> pure ())
          acceptLoop sock conns activeConns mToken mTlsVar

    serveOne cSock mToken mTlsVar = do
      eConn <- openAdminConn cSock mTlsVar
      case eConn of
        Left _ -> Sock.close cSock `catchSync` (\_ -> pure ())
        Right conn ->
          ( do
              eReq <- readHttpRequest readTimeoutUs conn
              case eReq of
                Left (stCode, msg) ->
                  writeJsonResponse writeTimeoutUs conn stCode (object ["error" .= msg])
                Right req -> do
                  (stCode, extraHdrs, val) <- dispatchAdminRequest mToken handlers req
                  writeJsonResponseWithHeaders writeTimeoutUs conn stCode extraHdrs val
          )
            `finally` connClose conn

    openAdminConn cSock Nothing = do
      closedRef <- newIORef False
      let closeOnce = do
            already <- atomicModifyIORef' closedRef (\c -> (True, c))
            unless already (Sock.close cSock `catchSync` (\_ -> pure ()))
      pure $
        Right
          AdminConn
            { connRecv = SB.recv cSock 4096
            , connSendAll = SB.sendAll cSock
            , connClose = closeOnce
            }
    openAdminConn cSock (Just tlsVar) = do
      eRes <- try @SomeException $ mask $ \restore -> do
        rsc <- readTVarIO tlsVar
        tlsCtx <- TLS.contextNew cSock (rscServerParams rsc)
        ( do
            mHs <- restore (timeout hsTimeoutUs (TLS.handshake tlsCtx))
            case mHs of
              Just () -> pure ()
              Nothing -> ioError (userError "Admin HTTPS TLS handshake timed out")
          )
          `onException` (TLS.contextClose tlsCtx `catchSync` (\_ -> pure ()))
        closedRef <- newIORef False
        let closeOnce = do
              already <- atomicModifyIORef' closedRef (\c -> (True, c))
              unless already $
                ( do
                    _ <- timeout 100_000 (TLS.bye tlsCtx `catchSync` (\_ -> pure ()))
                    pure ()
                )
                  `finally` ( (TLS.contextClose tlsCtx `catchSync` (\_ -> pure ()))
                                `finally` (Sock.close cSock `catchSync` (\_ -> pure ()))
                            )
        pure
          AdminConn
            { connRecv = TLS.recvData tlsCtx
            , connSendAll = \bs -> TLS.sendData tlsCtx (BL.fromStrict bs)
            , connClose = closeOnce
            }
      pure $ either (Left . T.pack . show) Right eRes

-- | Gracefully stop the Admin HTTP(S) listener and close all active connections.
stopAdminServer :: AdminHandle -> IO ()
stopAdminServer h = do
  Sock.close (adSocket h) `catchSync` (\_ -> pure ())
  uninterruptibleCancel (adWorker h)
  closeAllTrackedConns (adConns h)

-- | Return the OS-bound TCP port for the Admin HTTP(S) listener.
adminBoundPort :: AdminHandle -> Int
adminBoundPort = adPort

-- | Atomically reload TLS certificates for an HTTPS Admin listener (no-op returning
-- @Right False@ if the Admin listener is plain HTTP).
reloadAdminTls :: AdminHandle -> Maybe TlsConfig -> IO (Either Text Bool)
reloadAdminTls h mTlsCfg =
  case (adTlsVar h, mTlsCfg) of
    (Just tlsVar, Just tlsCfg) -> do
      let httpsTlsCfg = tlsCfg {tlsAlpnProtocols = [], tlsRequireAlpn = False}
      eCtx <- buildServerRadSecContext httpsTlsCfg
      case eCtx of
        Left err -> pure (Left ("Admin HTTPS TLS reload error: " <> err))
        Right ctx -> do
          atomically (writeTVar tlsVar ctx)
          pure (Right True)
    _ -> pure (Right False)

dispatchAdminRequest ::
  Maybe ByteString ->
  AdminHandlers ->
  HttpRequest ->
  IO (Int, [(ByteString, ByteString)], Value)
dispatchAdminRequest mToken handlers req =
  case (hrMethod req, hrPathSegments req) of
    ("GET", ["healthz"]) ->
      pure (200, [], object ["status" .= ("ok" :: Text)])
    ("GET", ["readyz"]) -> do
      (ready, reason) <- ahIsReady handlers
      if ready
        then pure (200, [], object ["status" .= ("ready" :: Text)])
        else pure (503, [], object ["status" .= ("not_ready" :: Text), "reason" .= reason])
    (_, ["healthz"]) ->
      pure (405, [("Allow", "GET")], object ["error" .= ("method not allowed" :: Text)])
    (_, ["readyz"]) ->
      pure (405, [("Allow", "GET")], object ["error" .= ("method not allowed" :: Text)])
    _ ->
      if not (checkBearerAuth mToken (hrHeaders req))
        then
          pure
            ( 401
            , [("WWW-Authenticate", "Bearer realm=\"airdash2-admin\"")]
            , object ["error" .= ("unauthorized" :: Text)]
            )
        else case (hrMethod req, hrPathSegments req) of
          ("GET", ["v1", "status"]) -> do
            st <- ahGetStatus handlers
            pure (200, [], st)
          ("POST", ["v1", "reload"]) -> do
            eGen <- ahReload handlers
            pure $ case eGen of
              Right gen -> (200, [], object ["status" .= ("reloaded" :: Text), "generation" .= gen])
              Left err -> (400, [], object ["error" .= err])
          ("POST", ["v1", "reload-tls"]) -> do
            eCnt <- ahReloadTls handlers
            pure $ case eCnt of
              Right cnt -> (200, [], object ["status" .= ("reloaded" :: Text), "tls_contexts" .= cnt])
              Left err -> (400, [], object ["error" .= err])
          ("POST", ["v1", "upstreams", tidTxt, "drain"]) -> do
            ok <- ahDrainUpstream handlers (TargetId tidTxt)
            pure $
              if ok
                then (200, [], object ["id" .= tidTxt, "drained" .= True])
                else (404, [], object ["error" .= ("upstream not found: " <> tidTxt)])
          ("POST", ["v1", "upstreams", tidTxt, "undrain"]) -> do
            ok <- ahUndrainUpstream handlers (TargetId tidTxt)
            pure $
              if ok
                then (200, [], object ["id" .= tidTxt, "drained" .= False])
                else (404, [], object ["error" .= ("upstream not found: " <> tidTxt)])
          _ -> do
            mExtra <- ahExtraRoute handlers (hrMethod req) (hrPathSegments req) (hrQuery req) (hrBody req)
            pure $ case mExtra of
              Just (code, val) -> (code, [], val)
              Nothing -> (404, [], object ["error" .= ("not found" :: Text)])

checkBearerAuth :: Maybe ByteString -> [(ByteString, ByteString)] -> Bool
checkBearerAuth Nothing _ = True
checkBearerAuth (Just expectedTok) hdrs =
  case lookup "authorization" hdrs of
    Nothing -> False
    Just rawVal ->
      let trimmed = trimAscii rawVal
          (scheme, rest) = BS8.break (== ' ') trimmed
          provided = trimAscii rest
       in BS8.map toLower scheme == "bearer" && constTimeEq provided expectedTok

readHttpRequest :: Int -> AdminConn -> IO (Either (Int, Text) HttpRequest)
readHttpRequest readTimeoutUs conn = do
  mRes <- timeout readTimeoutUs (readHeaders BS.empty)
  case mRes of
    Nothing -> pure (Left (408, "request timeout"))
    Just (Left err) -> pure (Left err)
    Just (Right (hdrBytes, leftover)) ->
      case parseRequestHead hdrBytes of
        Left err -> pure (Left err)
        Right (method, segs, query, hdrs) ->
          case lookup "content-length" hdrs of
            Nothing -> pure (Right (HttpRequest method segs query hdrs BS.empty))
            Just clRaw ->
              case readMaybe (BS8.unpack (trimAscii clRaw)) :: Maybe Int of
                Nothing -> pure (Left (400, "invalid Content-Length header"))
                Just cl
                  | cl < 0 -> pure (Left (400, "negative Content-Length header"))
                  | cl > maxAdminBodyBytes -> pure (Left (413, "request body too large"))
                  | otherwise -> do
                      mBody <- timeout readTimeoutUs (readExactBody cl leftover)
                      pure $ case mBody of
                        Nothing -> Left (408, "request body timeout")
                        Just (Left err) -> Left err
                        Just (Right body) -> Right (HttpRequest method segs query hdrs body)
  where
    readHeaders acc =
      case BS.breakSubstring "\r\n\r\n" acc of
        (hdrs, rest) | not (BS.null rest) ->
          pure (Right (hdrs, BS.drop 4 rest))
        _ ->
          if BS.length acc > maxAdminHeaderBytes
            then pure (Left (431, "request headers too large"))
            else do
              chunk <- connRecv conn
              if BS.null chunk
                then pure (Left (400, "unexpected EOF while reading headers"))
                else readHeaders (acc <> chunk)

    readExactBody targetLen acc
      | BS.length acc >= targetLen = pure (Right (BS.take targetLen acc))
      | otherwise = do
          chunk <- connRecv conn
          if BS.null chunk
            then pure (Left (400, "unexpected EOF while reading body"))
            else readExactBody targetLen (acc <> chunk)

parseRequestHead :: ByteString -> Either (Int, Text) (ByteString, [Text], [(Text, Text)], [(ByteString, ByteString)])
parseRequestHead raw =
  case splitCrLf raw of
    [] -> Left (400, "empty HTTP request")
    (reqLine : hdrLines) ->
      case BS8.words reqLine of
        (method : target : _proto : _) ->
          let (rawPath, rawQuery) = BS8.break (== '?') target
              segs =
                [ decodeUrlText seg
                | seg <- BS8.split '/' rawPath
                , not (BS.null seg)
                ]
              query =
                if BS.null rawQuery
                  then []
                  else parseQueryString (BS.drop 1 rawQuery)
              hdrs = map parseHeaderLine hdrLines
           in Right (BS8.map (\c -> if c >= 'a' && c <= 'z' then toEnum (fromEnum c - 32) else c) method, segs, query, hdrs)
        _ -> Left (400, "malformed HTTP request line")
  where
    splitCrLf bs
      | BS.null bs = []
      | otherwise =
          let (line, rest) = BS.breakSubstring "\r\n" bs
           in line : if BS.null rest then [] else splitCrLf (BS.drop 2 rest)

    parseHeaderLine line =
      let (k, v) = BS8.break (== ':') line
       in (BS8.map toLower (trimAscii k), trimAscii (BS.drop 1 v))

parseQueryString :: ByteString -> [(Text, Text)]
parseQueryString bs =
  [ let (k, v) = BS8.break (== '=') pair
     in (decodeUrlText k, decodeUrlText (BS.drop 1 v))
  | pair <- BS8.split '&' bs
  , not (BS.null pair)
  ]

decodeUrlText :: ByteString -> Text
decodeUrlText bs =
  case TE.decodeUtf8' (percentDecode bs) of
    Right t -> t
    Left _ -> TE.decodeLatin1 bs
  where
    percentDecode input =
      case BS.uncons input of
        Nothing -> BS.empty
        Just (43, rest) -> BS.cons 32 (percentDecode rest) -- '+' -> ' '
        Just (37, rest)
          | BS.length rest >= 2 ->
              let h1 = toEnum (fromIntegral (BS.index rest 0)) :: Char
                  h2 = toEnum (fromIntegral (BS.index rest 1)) :: Char
               in if isHexDigit h1 && isHexDigit h2
                    then BS.cons ((hexVal h1 `shiftL` 4) .|. hexVal h2) (percentDecode (BS.drop 2 rest))
                    else BS.cons 37 (percentDecode rest)
        Just (b, rest) -> BS.cons b (percentDecode rest)

    hexVal :: Char -> Word8
    hexVal c
      | c >= '0' && c <= '9' = fromIntegral (fromEnum c - fromEnum '0')
      | c >= 'a' && c <= 'f' = fromIntegral (10 + fromEnum c - fromEnum 'a')
      | otherwise = fromIntegral (10 + fromEnum c - fromEnum 'A')

trimAscii :: ByteString -> ByteString
trimAscii = fst . BS8.spanEnd isSpace . BS8.dropWhile isSpace
  where
    isSpace c = c == ' ' || c == '\t' || c == '\r' || c == '\n'

writeJsonResponse :: Int -> AdminConn -> Int -> Value -> IO ()
writeJsonResponse writeTimeoutUs conn code =
  writeJsonResponseWithHeaders writeTimeoutUs conn code []

writeJsonResponseWithHeaders :: Int -> AdminConn -> Int -> [(ByteString, ByteString)] -> Value -> IO ()
writeJsonResponseWithHeaders writeTimeoutUs conn code extraHdrs val = do
  let body = BL.toStrict (encode val)
      extraBlock =
        BS.concat [k <> ": " <> v <> "\r\n" | (k, v) <- extraHdrs]
      wire =
        "HTTP/1.1 "
          <> BS8.pack (show code)
          <> " "
          <> statusReason code
          <> "\r\nContent-Type: application/json\r\n"
          <> extraBlock
          <> "Content-Length: "
          <> BS8.pack (show (BS.length body))
          <> "\r\nConnection: close\r\n\r\n"
          <> body
  _ <- timeout writeTimeoutUs (connSendAll conn wire)
  pure ()

statusReason :: Int -> ByteString
statusReason 200 = "OK"
statusReason 400 = "Bad Request"
statusReason 401 = "Unauthorized"
statusReason 404 = "Not Found"
statusReason 405 = "Method Not Allowed"
statusReason 408 = "Request Timeout"
statusReason 413 = "Payload Too Large"
statusReason 431 = "Request Header Fields Too Large"
statusReason 500 = "Internal Server Error"
statusReason 503 = "Service Unavailable"
statusReason _ = "Status"

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync action handler =
  action `catch` \ex ->
    case fromException ex :: Maybe SomeAsyncException of
      Just _ -> throwIO ex
      Nothing -> handler ex
