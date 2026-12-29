{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Auth.Postgres
-- Description : Pure-Haskell PostgreSQL v3 wire protocol AuthBackendDriver (#140)
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Implements a zero-C-FFI PostgreSQL v3.0 wire protocol authentication and
-- attribute-lookup backend supporting:
--
--   * Optional PostgreSQL @SSLRequest@ TLS upgrade via "Airdash.Common.Tls".
--   * @AuthenticationOk@, @AuthenticationCleartextPassword@,
--     @AuthenticationMD5Password@, and @AuthenticationSASL@
--     (@SCRAM-SHA-256@, RFC 5802 \/ RFC 7677).
--   * Parameterised Extended Query Protocol (@Parse@ \/ @Bind@ \/ @Execute@ \/
--     @Sync@) with @$1@ parameter binding (immune to SQL injection).
module Airdash.Auth.Postgres
  ( -- * Configuration & Driver
    PostgresBackendConfig (..)
  , defaultPostgresBackendConfig
  , newPostgresAuthBackend

    -- * Pure PostgreSQL v3 Wire Codec
  , PgMessage (..)
  , encodePgStartup
  , encodePgSslRequest
  , encodePgPasswordMessage
  , encodePgSaslInitialResponse
  , encodePgSaslResponse
  , scramSha256ClientFinal
  , encodePgExtendedQuery
  , encodePgTerminate
  , decodePgMessage
  ) where

import Airdash.Auth.Backend (AuthBackendDriver (..))
import Airdash.Common.Dial (dialTcpHappyEyeballs)
import Airdash.Common.Tls (buildBasicClientTlsParams)
import Airdash.Types
import Control.Exception (SomeAsyncException, SomeException, bracket, catch, fromException, throwIO, try)
import Crypto.Hash (Digest, MD5, SHA256 (..), hashWith)
import Crypto.Hash qualified as Hash
import Crypto.KDF.PBKDF2 qualified as PBKDF2
import Crypto.MAC.HMAC (HMAC, hmac)
import Crypto.Random (getRandomBytes)
import Data.Aeson (FromJSON (..), withObject, (.!=), (.:), (.:?))
import Data.Bits (shiftL, shiftR, xor, (.&.), (.|.))
import Data.ByteArray (constEq, convert)
import Data.ByteArray.Encoding (Base (Base64), convertFromBase, convertToBase)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Char8 qualified as BS8
import Data.ByteString.Lazy qualified as BL
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word32, Word8)
import Network.Socket (Socket)
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import Network.TLS qualified as TLS
import System.Timeout (timeout)
import Text.Printf (printf)
import Text.Read (readMaybe)

-- | Configuration for the pure-Haskell PostgreSQL v3 backend driver (#140).
data PostgresBackendConfig = PostgresBackendConfig
  { pbcHost :: !String
  , pbcPort :: !Int
  , pbcDatabase :: !Text
  , pbcUser :: !Text
  , pbcPassword :: !(Maybe Text)
  , pbcTls :: !(Maybe TlsConfig)
  , pbcLookupQuery :: !Text
  -- ^ Parameterised SQL query with @$1@ = username. Column 1 = password hash
  -- (or cleartext), optional column 2 = RADIUS attr name, column 3 = attr value.
  , pbcAttrsQuery :: !(Maybe Text)
  -- ^ Optional parameterised SQL query with @$1@ = username returning @(attr_name, attr_value)@ rows.
  , pbcTimeoutMs :: !Int
  }
  deriving stock (Eq)

instance Show PostgresBackendConfig where
  show c =
    "PostgresBackendConfig {pbcHost = "
      <> show (pbcHost c)
      <> ", pbcPort = "
      <> show (pbcPort c)
      <> ", pbcDatabase = "
      <> show (pbcDatabase c)
      <> ", pbcUser = "
      <> show (pbcUser c)
      <> ", pbcPassword = "
      <> maybe "Nothing" (const "Just \"<redacted>\"") (pbcPassword c)
      <> ", pbcTimeoutMs = "
      <> show (pbcTimeoutMs c)
      <> "}"

-- | Default 't:PostgresBackendConfig' targeting @127.0.0.1:5432@.
defaultPostgresBackendConfig :: PostgresBackendConfig
defaultPostgresBackendConfig =
  PostgresBackendConfig
    { pbcHost = "127.0.0.1"
    , pbcPort = 5432
    , pbcDatabase = "radius"
    , pbcUser = "airdash"
    , pbcPassword = Nothing
    , pbcTls = Nothing
    , pbcLookupQuery = "SELECT password_hash FROM radius_users WHERE username = $1"
    , pbcAttrsQuery = Just "SELECT attr_name, attr_value FROM radius_reply_attrs WHERE username = $1"
    , pbcTimeoutMs = 3000
    }

instance FromJSON PostgresBackendConfig where
  parseJSON = withObject "PostgresBackendConfig" $ \o ->
    PostgresBackendConfig
      <$> o .:? "host" .!= pbcHost defaultPostgresBackendConfig
      <*> o .:? "port" .!= pbcPort defaultPostgresBackendConfig
      <*> o .: "database"
      <*> o .: "user"
      <*> o .:? "password"
      <*> o .:? "tls"
      <*> o .:? "lookup_query" .!= pbcLookupQuery defaultPostgresBackendConfig
      <*> o .:? "attrs_query" .!= pbcAttrsQuery defaultPostgresBackendConfig
      <*> o .:? "timeout_ms" .!= pbcTimeoutMs defaultPostgresBackendConfig

-- ---------------------------------------------------------------------------
-- Pure PostgreSQL v3.0 Wire Codec
-- ---------------------------------------------------------------------------

-- | Decoded PostgreSQL v3 backend message.
data PgMessage
  = PgAuthOk
  | PgAuthCleartext
  | PgAuthMd5 !ByteString
  | PgAuthSasl ![ByteString]
  | PgAuthSaslContinue !ByteString
  | PgAuthSaslFinal !ByteString
  | PgReadyForQuery !Word8
  | PgDataRow ![Maybe ByteString]
  | PgCommandComplete !ByteString
  | PgErrorResponse !Text
  | PgOther !Word8 !ByteString
  deriving stock (Eq, Show)

be32 :: Word32 -> ByteString
be32 w =
  BS.pack
    [ fromIntegral (w `shiftR` 24)
    , fromIntegral ((w `shiftR` 16) .&. 0xFF)
    , fromIntegral ((w `shiftR` 8) .&. 0xFF)
    , fromIntegral (w .&. 0xFF)
    ]

be16 :: Int -> ByteString
be16 n = BS.pack [fromIntegral ((n `shiftR` 8) .&. 0xFF), fromIntegral (n .&. 0xFF)]

getBe32 :: ByteString -> Int -> Word32
getBe32 bs off =
  (fromIntegral (BS.index bs off) `shiftL` 24)
    .|. (fromIntegral (BS.index bs (off + 1)) `shiftL` 16)
    .|. (fromIntegral (BS.index bs (off + 2)) `shiftL` 8)
    .|. fromIntegral (BS.index bs (off + 3))

getBe16 :: ByteString -> Int -> Int
getBe16 bs off =
  (fromIntegral (BS.index bs off) `shiftL` 8)
    .|. fromIntegral (BS.index bs (off + 1))

framedMsg :: Word8 -> ByteString -> ByteString
framedMsg tag body = BS.cons tag (be32 (fromIntegral (BS.length body + 4))) <> body

-- | Encode a PostgreSQL v3 @SSLRequest@ packet (length 8, code @80877103@).
encodePgSslRequest :: ByteString
encodePgSslRequest = be32 8 <> be32 80877103

-- | Encode a PostgreSQL v3.0 @StartupMessage@.
encodePgStartup :: Text -> Text -> ByteString
encodePgStartup user db =
  let params =
        "user\0"
          <> TE.encodeUtf8 user
          <> "\0database\0"
          <> TE.encodeUtf8 db
          <> "\0\0"
      body = be32 196608 <> params
   in be32 (fromIntegral (BS.length body + 4)) <> body

-- | Encode a PostgreSQL @PasswordMessage@ (tag @0x70@).
encodePgPasswordMessage :: ByteString -> ByteString
encodePgPasswordMessage pw = framedMsg 112 (pw <> "\0")

-- | Encode a PostgreSQL @SASLInitialResponse@ message (tag @0x70@) with the
-- selected mechanism name and initial client payload.
encodePgSaslInitialResponse :: ByteString -> ByteString -> ByteString
encodePgSaslInitialResponse mech clientFirst =
  framedMsg 112 (mech <> "\0" <> be32 (fromIntegral (BS.length clientFirst)) <> clientFirst)

-- | Encode a PostgreSQL @SASLResponse@ message (tag @0x70@) carrying raw SASL
-- continuation bytes (no trailing NUL).
encodePgSaslResponse :: ByteString -> ByteString
encodePgSaslResponse = framedMsg 112

-- | Parse comma-separated @k=v@ attributes from a SCRAM message.
parseScramAttrs :: ByteString -> [(ByteString, ByteString)]
parseScramAttrs bs =
  [ (k, BS.drop 1 v)
  | part <- BS8.split ',' bs
  , not (BS.null part)
  , let (k, v) = BS8.break (== '=') part
  , not (BS.null v)
  ]

-- | Compute the RFC 5802 \/ RFC 7677 @SCRAM-SHA-256@ @client-final-message@
-- and expected Base64-encoded @ServerSignature@ from the user password,
-- @client-first-message-bare@ (e.g. @n=,r=\<nonce\>@), and
-- @server-first-message@ (e.g. @r=\<nonce\>,s=\<b64salt\>,i=\<iters\>@).
scramSha256ClientFinal ::
  -- | Password bytes (UTF-8)
  ByteString ->
  -- | @client-first-message-bare@ (without @n,,@ GS2 header)
  ByteString ->
  -- | @server-first-message@ from @AuthenticationSASLContinue@
  ByteString ->
  Either Text (ByteString, ByteString)
scramSha256ClientFinal password clientFirstBare serverFirstMsg = do
  let cAttrs = parseScramAttrs clientFirstBare
      sAttrs = parseScramAttrs serverFirstMsg
  cNonce <- maybe (Left "SCRAM-SHA-256: missing client nonce") Right (lookup "r" cAttrs)
  sNonce <- maybe (Left "SCRAM-SHA-256: missing server nonce (r=)") Right (lookup "r" sAttrs)
  if BS.null cNonce || not (cNonce `BS.isPrefixOf` sNonce) || BS.length sNonce <= BS.length cNonce
    then Left "SCRAM-SHA-256: server nonce does not extend client nonce"
    else Right ()
  sSaltB64 <- maybe (Left "SCRAM-SHA-256: missing salt (s=)") Right (lookup "s" sAttrs)
  salt <-
    case convertFromBase Base64 sSaltB64 of
      Left err -> Left ("SCRAM-SHA-256: invalid base64 salt: " <> T.pack err)
      Right raw -> Right (raw :: ByteString)
  iRaw <- maybe (Left "SCRAM-SHA-256: missing iteration count (i=)") Right (lookup "i" sAttrs)
  iters <-
    case readMaybe (BS8.unpack iRaw) :: Maybe Int of
      Just n | n >= 1 && n <= 1_000_000 -> Right n
      _ -> Left "SCRAM-SHA-256: invalid or out-of-range iteration count"
  let clientFinalWithoutProof = "c=biws,r=" <> sNonce
      authMessage = clientFirstBare <> "," <> serverFirstMsg <> "," <> clientFinalWithoutProof
      saltedPassword =
        PBKDF2.fastPBKDF2_SHA256 (PBKDF2.Parameters iters 32) password salt :: ByteString
      clientKey = convert (hmac saltedPassword ("Client Key" :: ByteString) :: HMAC SHA256) :: ByteString
      storedKey = convert (hashWith SHA256 clientKey :: Digest SHA256) :: ByteString
      clientSignature = convert (hmac storedKey authMessage :: HMAC SHA256) :: ByteString
      clientProof = BS.pack (BS.zipWith xor clientKey clientSignature)
      clientFinalMsg = clientFinalWithoutProof <> ",p=" <> convertToBase Base64 clientProof
      serverKey = convert (hmac saltedPassword ("Server Key" :: ByteString) :: HMAC SHA256) :: ByteString
      serverSignature = convert (hmac serverKey authMessage :: HMAC SHA256) :: ByteString
      expectedServerSigB64 = convertToBase Base64 serverSignature
  Right (clientFinalMsg, expectedServerSigB64)

-- | Encode a parameterised Extended Query sequence (@Parse@ + @Bind@ + @Execute@ + @Sync@).
encodePgExtendedQuery :: Text -> [Text] -> ByteString
encodePgExtendedQuery sql params =
  let parseBody = "\0" <> TE.encodeUtf8 sql <> "\0" <> be16 0
      paramBss = map TE.encodeUtf8 params
      bindParams = BS.concat [be32 (fromIntegral (BS.length p)) <> p | p <- paramBss]
      bindBody = "\0\0" <> be16 0 <> be16 (length paramBss) <> bindParams <> be16 0
      execBody = "\0" <> be32 0
   in framedMsg 80 parseBody -- 'P' Parse
        <> framedMsg 66 bindBody -- 'B' Bind
        <> framedMsg 69 execBody -- 'E' Execute
        <> framedMsg 83 BS.empty -- 'S' Sync

-- | Encode a PostgreSQL @Terminate@ message (tag @0x58@).
encodePgTerminate :: ByteString
encodePgTerminate = framedMsg 88 BS.empty

-- | Decode one PostgreSQL v3 backend message from a strict 'ByteString'.
decodePgMessage :: ByteString -> Either Text (Maybe (PgMessage, ByteString))
decodePgMessage bs
  | BS.length bs < 5 = Right Nothing
  | otherwise =
      let tag = BS.index bs 0
          msgLen = fromIntegral (getBe32 bs 1) :: Int
       in if msgLen < 4
            then Left "Invalid PostgreSQL message length (< 4)"
            else
              if BS.length bs < 1 + msgLen
                then Right Nothing
                else
                  let body = BS.take (msgLen - 4) (BS.drop 5 bs)
                      rest = BS.drop (1 + msgLen) bs
                   in case tag of
                        82 -> parseAuth body rest -- 'R'
                        90 -> Right (Just (PgReadyForQuery (if BS.null body then 73 else BS.index body 0), rest)) -- 'Z'
                        68 -> fmap (\row -> Just (PgDataRow row, rest)) (parseDataRow body) -- 'D'
                        67 -> Right (Just (PgCommandComplete (BS.takeWhile (/= 0) body), rest)) -- 'C'
                        69 -> Right (Just (PgErrorResponse (parsePgError body), rest)) -- 'E'
                        _ -> Right (Just (PgOther tag body, rest))
  where
    parseAuth body rest
      | BS.length body < 4 = Left "Truncated PostgreSQL Authentication message"
      | otherwise =
          case getBe32 body 0 of
            0 -> Right (Just (PgAuthOk, rest))
            3 -> Right (Just (PgAuthCleartext, rest))
            5 | BS.length body >= 8 -> Right (Just (PgAuthMd5 (BS.take 4 (BS.drop 4 body)), rest))
            10 ->
              let mechs = filter (not . BS.null) (BS.split 0 (BS.drop 4 body))
               in Right (Just (PgAuthSasl mechs, rest))
            11 -> Right (Just (PgAuthSaslContinue (BS.drop 4 body), rest))
            12 -> Right (Just (PgAuthSaslFinal (BS.drop 4 body), rest))
            other -> Left ("Unsupported PostgreSQL auth method code: " <> T.pack (show other))

    parseDataRow body
      | BS.length body < 2 = Left "Truncated PostgreSQL DataRow"
      | otherwise = goCols (getBe16 body 0) 2 []
      where
        goCols 0 _ acc = Right (reverse acc)
        goCols k off acc
          | off + 4 > BS.length body = Left "Truncated DataRow column length"
          | otherwise =
              let rawLen = getBe32 body off
               in if rawLen == 0xFFFFFFFF
                    then goCols (k - 1) (off + 4) (Nothing : acc)
                    else
                      let n = fromIntegral rawLen :: Int
                       in if off + 4 + n > BS.length body
                            then Left "Truncated DataRow column value"
                            else goCols (k - 1) (off + 4 + n) (Just (BS.take n (BS.drop (off + 4) body)) : acc)

    parsePgError body =
      let parts = BS.split 0 body
          msgs = [TE.decodeUtf8With (\_ _ -> Just '?') (BS.drop 1 p) | p <- parts, BS.length p > 1, BS.index p 0 == 77] -- 'M'
       in case msgs of
            (m : _) -> m
            [] -> "PostgreSQL error"

-- ---------------------------------------------------------------------------
-- Live Transport & AuthBackendDriver Implementation
-- ---------------------------------------------------------------------------

data PgConn = PgConn
  { pgSend :: ByteString -> IO ()
  , pgRecv :: IO ByteString
  , pgClose :: IO ()
  , pgBuf :: !(IORef ByteString)
  }

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

trySync :: IO a -> IO (Either SomeException a)
trySync act = do
  e <- try act
  case e of
    Left ex ->
      case fromException @SomeAsyncException ex of
        Just _ -> throwIO ex
        Nothing -> pure (Left ex)
    Right v -> pure (Right v)

recvPgOne :: PgConn -> IO (Either Text PgMessage)
recvPgOne conn = loop
  where
    loop = do
      acc <- readIORef (pgBuf conn)
      case decodePgMessage acc of
        Left err -> pure (Left err)
        Right (Just (msg, rest)) -> do
          writeIORef (pgBuf conn) rest
          pure (Right msg)
        Right Nothing -> do
          chunk <- pgRecv conn
          if BS.null chunk
            then pure (Left "PostgreSQL server closed connection")
            else do
              writeIORef (pgBuf conn) (acc <> chunk)
              loop

md5Hex :: ByteString -> ByteString
md5Hex bs =
  let d = convert (hashWith Hash.MD5 bs :: Digest MD5) :: ByteString
   in BS8.pack (concatMap (printf "%02x") (BS.unpack d))

withPgConn :: PostgresBackendConfig -> (PgConn -> IO (Either Text a)) -> IO (Either Text a)
withPgConn cfg action = do
  let timeoutUs = max 100_000 (pbcTimeoutMs cfg * 1000)
  eSock <- dialTcpHappyEyeballs timeoutUs (pbcHost cfg) (pbcPort cfg)
  case eSock of
    Left err -> pure (Left ("PostgreSQL connect failed: " <> err))
    Right (sock, _) ->
      bracket
        (openAndAuth sock timeoutUs)
        (either (const (pure ())) (\c -> (pgSend c encodePgTerminate `catchSync` (\_ -> pure ())) >> (pgClose c `catchSync` (\_ -> pure ()))))
        $ \eConn ->
          case eConn of
            Left err -> pure (Left err)
            Right conn -> do
              mRes <- timeout timeoutUs (trySync (action conn))
              case mRes of
                Nothing -> pure (Left "PostgreSQL operation timed out")
                Just (Left ex) -> pure (Left ("PostgreSQL I/O error: " <> T.pack (show ex)))
                Just (Right r) -> pure r
  where
    mkPlain sock = do
      buf <- newIORef BS.empty
      pure
        PgConn
          { pgSend = SB.sendAll sock
          , pgRecv = SB.recv sock 4096
          , pgClose = Sock.close sock `catchSync` (\_ -> pure ())
          , pgBuf = buf
          }

    openAndAuth :: Socket -> Int -> IO (Either Text PgConn)
    openAndAuth sock timeoutUs = do
      eConn <-
        case pbcTls cfg of
          Nothing -> Right <$> mkPlain sock
          Just tlsCfg -> do
            SB.sendAll sock encodePgSslRequest
            resp <- SB.recv sock 1
            if resp /= "S"
              then do
                Sock.close sock `catchSync` (\_ -> pure ())
                pure (Left "PostgreSQL server rejected SSLRequest")
              else do
                eParams <- buildBasicClientTlsParams (pbcHost cfg) (pbcPort cfg) (Just tlsCfg)
                case eParams of
                  Left err -> do
                    Sock.close sock `catchSync` (\_ -> pure ())
                    pure (Left err)
                  Right (params, _, _) -> do
                    eTls <- trySync $ do
                      ctx <- TLS.contextNew sock params
                      mHs <- timeout timeoutUs (TLS.handshake ctx)
                      case mHs of
                        Nothing -> ioError (userError "PostgreSQL TLS handshake timed out")
                        Just () -> do
                          buf <- newIORef BS.empty
                          pure
                            PgConn
                              { pgSend = TLS.sendData ctx . BL.fromStrict
                              , pgRecv = TLS.recvData ctx
                              , pgClose =
                                  (TLS.bye ctx `catchSync` (\_ -> pure ()))
                                    >> (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
                                    >> (Sock.close sock `catchSync` (\_ -> pure ()))
                              , pgBuf = buf
                              }
                    case eTls of
                      Left ex -> do
                        Sock.close sock `catchSync` (\_ -> pure ())
                        pure (Left ("PostgreSQL TLS handshake failed: " <> T.pack (show ex)))
                      Right c -> pure (Right c)
      case eConn of
        Left err -> pure (Left err)
        Right conn -> do
          pgSend conn (encodePgStartup (pbcUser cfg) (pbcDatabase cfg))
          waitAuth conn

    waitAuth conn = do
      eMsg <- recvPgOne conn
      case eMsg of
        Left err -> pgClose conn >> pure (Left err)
        Right (PgErrorResponse err) -> pgClose conn >> pure (Left err)
        Right PgAuthOk -> waitReady conn
        Right PgAuthCleartext -> do
          let pw = maybe BS.empty TE.encodeUtf8 (pbcPassword cfg)
          pgSend conn (encodePgPasswordMessage pw)
          waitAuth conn
        Right (PgAuthMd5 salt) -> do
          let pw = maybe BS.empty TE.encodeUtf8 (pbcPassword cfg)
              u = TE.encodeUtf8 (pbcUser cfg)
              inner = md5Hex (pw <> u)
              outer = "md5" <> md5Hex (inner <> salt)
          pgSend conn (encodePgPasswordMessage outer)
          waitAuth conn
        Right (PgAuthSasl mechs)
          | "SCRAM-SHA-256" `elem` mechs -> do
              nonceRaw <- getRandomBytes 18 :: IO ByteString
              let cNonce = convertToBase Base64 nonceRaw :: ByteString
                  clientFirstBare = "n=,r=" <> cNonce
                  clientFirstMsg = "n,," <> clientFirstBare
                  pw = maybe BS.empty TE.encodeUtf8 (pbcPassword cfg)
              pgSend conn (encodePgSaslInitialResponse "SCRAM-SHA-256" clientFirstMsg)
              eCont <- recvPgOne conn
              case eCont of
                Left err -> pgClose conn >> pure (Left err)
                Right (PgErrorResponse err) -> pgClose conn >> pure (Left err)
                Right (PgAuthSaslContinue serverFirst) ->
                  case scramSha256ClientFinal pw clientFirstBare serverFirst of
                    Left err -> pgClose conn >> pure (Left err)
                    Right (clientFinalMsg, expectedServerSigB64) -> do
                      pgSend conn (encodePgSaslResponse clientFinalMsg)
                      eFinal <- recvPgOne conn
                      case eFinal of
                        Left err -> pgClose conn >> pure (Left err)
                        Right (PgErrorResponse err) -> pgClose conn >> pure (Left err)
                        Right (PgAuthSaslFinal serverFinal) ->
                          let attrs = parseScramAttrs serverFinal
                           in case lookup "e" attrs of
                                Just errVal ->
                                  pgClose conn
                                    >> pure (Left ("PostgreSQL SCRAM-SHA-256 server error: " <> TE.decodeUtf8With (\_ _ -> Just '?') errVal))
                                Nothing ->
                                  case lookup "v" attrs of
                                    Just actualV
                                      | constEq actualV expectedServerSigB64 -> waitAuth conn
                                    _ ->
                                      pgClose conn >> pure (Left "PostgreSQL SCRAM-SHA-256 server signature verification failed")
                        Right other ->
                          pgClose conn >> pure (Left ("Unexpected PostgreSQL message during SCRAM-SHA-256 final: " <> T.pack (show other)))
                Right other ->
                  pgClose conn >> pure (Left ("Unexpected PostgreSQL message during SCRAM-SHA-256 continue: " <> T.pack (show other)))
          | otherwise ->
              pgClose conn >> pure (Left ("PostgreSQL server does not offer SCRAM-SHA-256: " <> T.pack (show mechs)))
        Right _ -> waitAuth conn

    waitReady conn = do
      eMsg <- recvPgOne conn
      case eMsg of
        Left err -> pgClose conn >> pure (Left err)
        Right (PgErrorResponse err) -> pgClose conn >> pure (Left err)
        Right (PgReadyForQuery _) -> pure (Right conn)
        Right _ -> waitReady conn

pgRunQuery :: PgConn -> Text -> [Text] -> IO (Either Text [[Maybe Text]])
pgRunQuery conn sql params = do
  pgSend conn (encodePgExtendedQuery sql params)
  collect []
  where
    collect acc = do
      eMsg <- recvPgOne conn
      case eMsg of
        Left err -> pure (Left err)
        Right (PgErrorResponse err) -> pure (Left err)
        Right (PgDataRow cols) ->
          collect (map (fmap (TE.decodeUtf8With (\_ _ -> Just '?'))) cols : acc)
        Right (PgReadyForQuery _) -> pure (Right (reverse acc))
        Right _ -> collect acc

-- | Create a pure-Haskell PostgreSQL v3 't:AuthBackendDriver' (#140).
newPostgresAuthBackend :: PostgresBackendConfig -> IO AuthBackendDriver
newPostgresAuthBackend cfg =
  pure
    AuthBackendDriver
      { abdLookupUser = \uname ->
          withPgConn cfg $ \conn -> do
            eRows <- pgRunQuery conn (pbcLookupQuery cfg) [uname]
            case eRows of
              Left err -> pure (Left err)
              Right [] -> pure (Right Nothing)
              Right (firstRow : _) -> do
                let mHash = case firstRow of
                      (Just h : _) -> Just h
                      _ -> Nothing
                eAttrs <-
                  case pbcAttrsQuery cfg of
                    Nothing -> pure (Right Map.empty)
                    Just aq -> do
                      er <- pgRunQuery conn aq [uname]
                      pure $ fmap rowsToMap er
                pure $ case eAttrs of
                  Left err -> Left err
                  Right attrMap ->
                    Right $
                      Just
                        UserRecord
                          { urUsername = uname
                          , urPassword = Nothing
                          , urPasswordHash = mHash
                          , urEnabled = True
                          , urGroups = []
                          , urReplyAttrs = attrMap
                          }
      , abdVerifyExternal = \_ ->
          pure (Right (AuthRejected (Just "PostgreSQL backend uses LookupUser + local KDF verification")))
      , abdQueryAttrs = \uname _ ->
          case pbcAttrsQuery cfg of
            Nothing -> pure (Right Map.empty)
            Just aq ->
              withPgConn cfg $ \conn ->
                fmap rowsToMap <$> pgRunQuery conn aq [uname]
      , abdClose = pure ()
      }
  where
    rowsToMap rows =
      Map.fromList
        [ (k, v)
        | (Just k : Just v : _) <- rows
        ]
