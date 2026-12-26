{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Auth.LDAP
-- Description : Pure-Haskell RFC 4511 LDAPv3 / LDAPS / StartTLS AuthBackendDriver (#140)
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Implements a zero-C-FFI LDAPv3 authentication and attribute-lookup backend
-- supporting:
--
--   * Implicit TLS (@ldaps:\/\/@) and RFC 4511 @StartTLS@ upgrade.
--   * RFC 4515 search-filter escaping ('escapeLdapFilter') and RFC 4514 DN
--     value escaping ('escapeLdapDnValue') to prevent LDAP injection.
--   * Pure BER encoding\/decoding of LDAPv3 @BindRequest@, @SearchRequest@,
--     @ExtendedRequest@ (@StartTLS@), @UnbindRequest@, and server responses.
--   * 't:AuthBackendDriver' integration for 'abdLookupUser', 'abdVerifyExternal'
--     (user simple bind), and 'abdQueryAttrs'.
module Airdash.Auth.LDAP
  ( -- * Configuration
    LdapBackendConfig (..)
  , defaultLdapBackendConfig
  , newLdapAuthBackend

    -- * Pure RFC 4514 \/ RFC 4515 Escaping
  , escapeLdapFilter
  , escapeLdapDnValue

    -- * Pure RFC 4511 BER Wire Codec
  , LdapResponse (..)
  , LdapEntry (..)
  , encodeBerTlv
  , decodeBerTlv
  , encodeLdapBindRequest
  , encodeLdapStartTlsRequest
  , encodeLdapSearchRequest
  , encodeLdapUnbindRequest
  , decodeLdapMessage
  ) where

import Airdash.Auth.Backend (AuthBackendDriver (..))
import Airdash.Common.Dial (dialTcpHappyEyeballs)
import Airdash.Common.Tls (buildBasicClientTlsParams)
import Airdash.Types
import Control.Exception (SomeAsyncException, SomeException, bracket, catch, fromException, throwIO, try)
import Data.Aeson (FromJSON (..), withObject, (.!=), (.:), (.:?))
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BL
import Data.Char (ord)
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (listToMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word8)
import Network.Socket (Socket)
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import Network.TLS qualified as TLS
import System.Timeout (timeout)
import Text.Printf (printf)

-- | Configuration for the pure-Haskell LDAPv3 \/ LDAPS backend driver (#140).
data LdapBackendConfig = LdapBackendConfig
  { lbcHost :: !String
  , lbcPort :: !Int
  -- ^ Default @636@ for LDAPS or @389@ for LDAP \/ StartTLS.
  , lbcUseTls :: !Bool
  -- ^ Use implicit TLS (@ldaps:\/\/@) immediately after TCP connect (default @True@).
  , lbcStartTls :: !Bool
  -- ^ Negotiate RFC 4511 @StartTLS@ over plaintext TCP when 'lbcUseTls' is @False@.
  , lbcTls :: !(Maybe TlsConfig)
  , lbcBindDn :: !(Maybe Text)
  -- ^ Optional service-account DN for searching user entries.
  , lbcBindPassword :: !(Maybe Text)
  -- ^ Optional service-account bind password (redacted in 'Show').
  , lbcBaseDn :: !Text
  -- ^ Base DN for user searches (e.g. @\"ou=users,dc=example,dc=com\"@).
  , lbcUserAttr :: !Text
  -- ^ LDAP attribute matched against RADIUS @User-Name@ (default @\"uid\"@).
  , lbcPasswordAttr :: !Text
  -- ^ LDAP attribute carrying stored password\/hash for 'abdLookupUser' (default @\"userPassword\"@).
  , lbcAttrMap :: !(Map Text Text)
  -- ^ Mapping from LDAP attribute name to RADIUS reply attribute name.
  , lbcTimeoutMs :: !Int
  -- ^ Per-operation timeout in milliseconds (default @3000@).
  }
  deriving stock (Eq)

instance Show LdapBackendConfig where
  show c =
    "LdapBackendConfig {lbcHost = "
      <> show (lbcHost c)
      <> ", lbcPort = "
      <> show (lbcPort c)
      <> ", lbcUseTls = "
      <> show (lbcUseTls c)
      <> ", lbcStartTls = "
      <> show (lbcStartTls c)
      <> ", lbcBindDn = "
      <> show (lbcBindDn c)
      <> ", lbcBindPassword = "
      <> maybe "Nothing" (const "Just \"<redacted>\"") (lbcBindPassword c)
      <> ", lbcBaseDn = "
      <> show (lbcBaseDn c)
      <> ", lbcUserAttr = "
      <> show (lbcUserAttr c)
      <> ", lbcTimeoutMs = "
      <> show (lbcTimeoutMs c)
      <> "}"

-- | Default 't:LdapBackendConfig' targeting @127.0.0.1:636@ with LDAPS enabled.
defaultLdapBackendConfig :: LdapBackendConfig
defaultLdapBackendConfig =
  LdapBackendConfig
    { lbcHost = "127.0.0.1"
    , lbcPort = 636
    , lbcUseTls = True
    , lbcStartTls = False
    , lbcTls = Nothing
    , lbcBindDn = Nothing
    , lbcBindPassword = Nothing
    , lbcBaseDn = ""
    , lbcUserAttr = "uid"
    , lbcPasswordAttr = "userPassword"
    , lbcAttrMap = Map.empty
    , lbcTimeoutMs = 3000
    }

instance FromJSON LdapBackendConfig where
  parseJSON = withObject "LdapBackendConfig" $ \o -> do
    useTls <- o .:? "use_tls" .!= True
    startTls <- o .:? "start_tls" .!= False
    defPort <- pure (if useTls then 636 else 389)
    LdapBackendConfig
      <$> o .: "host"
      <*> o .:? "port" .!= defPort
      <*> pure useTls
      <*> pure startTls
      <*> o .:? "tls"
      <*> o .:? "bind_dn"
      <*> o .:? "bind_password"
      <*> o .: "base_dn"
      <*> o .:? "user_attr" .!= "uid"
      <*> o .:? "password_attr" .!= "userPassword"
      <*> o .:? "attr_map" .!= Map.empty
      <*> o .:? "timeout_ms" .!= 3000

-- | RFC 4515 §3 LDAP search filter value escaping (prevents LDAP filter injection).
escapeLdapFilter :: Text -> Text
escapeLdapFilter = T.concatMap esc
  where
    esc '\\' = "\\5c"
    esc '*' = "\\2a"
    esc '(' = "\\28"
    esc ')' = "\\29"
    esc '\NUL' = "\\00"
    esc c = T.singleton c

-- | RFC 4514 §2.4 LDAP Distinguished Name attribute value escaping (prevents DN injection).
escapeLdapDnValue :: Text -> Text
escapeLdapDnValue txt =
  T.concat
    [ escChar i c
    | (i, c) <- zip [0 ..] (T.unpack txt)
    ]
  where
    len0 = T.length txt
    escChar i c
      | c `elem` ['\\', ',', '+', '"', '<', '>', ';', '='] = "\\" <> T.singleton c
      | c == '\NUL' = "\\00"
      | i == 0 && (c == ' ' || c == '#') = "\\" <> T.singleton c
      | i == len0 - 1 && c == ' ' = "\\ "
      | ord c < 0x20 = T.pack ("\\" <> printf "%02x" (ord c))
      | otherwise = T.singleton c

-- ---------------------------------------------------------------------------
-- Pure RFC 4511 BER Encoding / Decoding
-- ---------------------------------------------------------------------------

-- | Encode one ASN.1 BER TLV element.
encodeBerTlv :: Word8 -> ByteString -> ByteString
encodeBerTlv tag val = BS.cons tag (encodeBerLen (BS.length val)) <> val

encodeBerLen :: Int -> ByteString
encodeBerLen n
  | n < 0x80 = BS.singleton (fromIntegral n)
  | n < 0x100 = BS.pack [0x81, fromIntegral n]
  | n < 0x10000 = BS.pack [0x82, fromIntegral (n `shiftR` 8), fromIntegral (n .&. 0xFF)]
  | otherwise =
      BS.pack
        [ 0x83
        , fromIntegral ((n `shiftR` 16) .&. 0xFF)
        , fromIntegral ((n `shiftR` 8) .&. 0xFF)
        , fromIntegral (n .&. 0xFF)
        ]

encodeBerInt :: Int -> ByteString
encodeBerInt n = encodeBerTlv 0x02 (encodeIntBytes n)

encodeBerEnum :: Int -> ByteString
encodeBerEnum n = encodeBerTlv 0x0A (encodeIntBytes n)

encodeIntBytes :: Int -> ByteString
encodeIntBytes n
  | n == 0 = BS.singleton 0
  | n > 0 =
      let raw = goPos n []
       in case raw of
            (b : _) | b >= 0x80 -> BS.pack (0 : raw)
            _ -> BS.pack raw
  | otherwise = BS.singleton (fromIntegral (n .&. 0xFF))
  where
    goPos 0 acc = acc
    goPos x acc = goPos (x `shiftR` 8) (fromIntegral (x .&. 0xFF) : acc)

encodeBerOctet :: ByteString -> ByteString
encodeBerOctet = encodeBerTlv 0x04

encodeBerBool :: Bool -> ByteString
encodeBerBool b = encodeBerTlv 0x01 (BS.singleton (if b then 0xFF else 0x00))

encodeBerSeq :: [ByteString] -> ByteString
encodeBerSeq = encodeBerTlv 0x30 . BS.concat

-- | Decode one BER TLV from a strict 'ByteString'.
-- Returns @Right Nothing@ when more bytes are needed.
decodeBerTlv :: ByteString -> Either Text (Maybe (Word8, ByteString, ByteString))
decodeBerTlv bs
  | BS.length bs < 2 = Right Nothing
  | otherwise =
      let tag = BS.index bs 0
          lenByte = BS.index bs 1
       in if lenByte < 0x80
            then sliceBody tag (fromIntegral lenByte) (BS.drop 2 bs)
            else
              let numLenBytes = fromIntegral (lenByte .&. 0x7F) :: Int
               in if numLenBytes == 0 || numLenBytes > 4
                    then Left "Unsupported BER length encoding"
                    else
                      if BS.length bs < 2 + numLenBytes
                        then Right Nothing
                        else
                          let lenSlice = BS.take numLenBytes (BS.drop 2 bs)
                              totalLen = BS.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) (0 :: Int) lenSlice
                           in sliceBody tag totalLen (BS.drop (2 + numLenBytes) bs)
  where
    sliceBody tag bodyLen rest
      | BS.length rest < bodyLen = Right Nothing
      | otherwise = Right (Just (tag, BS.take bodyLen rest, BS.drop bodyLen rest))

decodeBerIntVal :: ByteString -> Int
decodeBerIntVal = BS.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) 0

-- | Parsed LDAPv3 entry returned by @SearchResultEntry@.
data LdapEntry = LdapEntry
  { leDn :: !Text
  , leAttrs :: !(Map Text [Text])
  }
  deriving stock (Eq, Show)

-- | Decoded LDAPv3 server response message.
data LdapResponse
  = LdapBindResp !Int !Int !Text
  -- ^ @(messageId, resultCode, diagnosticMessage)@
  | LdapSearchEntry !Int !LdapEntry
  -- ^ @(messageId, entry)@
  | LdapSearchDone !Int !Int !Text
  -- ^ @(messageId, resultCode, diagnosticMessage)@
  | LdapExtendedResp !Int !Int !Text
  -- ^ @(messageId, resultCode, diagnosticMessage)@
  deriving stock (Eq, Show)

-- | Encode an LDAPv3 Simple @BindRequest@ (RFC 4511 §4.2).
encodeLdapBindRequest :: Int -> Text -> Text -> ByteString
encodeLdapBindRequest msgId dn pw =
  let bindOp =
        encodeBerTlv 0x60 $
          encodeBerInt 3
            <> encodeBerOctet (TE.encodeUtf8 dn)
            <> encodeBerTlv 0x80 (TE.encodeUtf8 pw)
   in encodeBerSeq [encodeBerInt msgId, bindOp]

-- | Encode an RFC 4511 §4.14 @StartTLS@ @ExtendedRequest@ (OID @1.3.6.1.4.1.1466.20037@).
encodeLdapStartTlsRequest :: Int -> ByteString
encodeLdapStartTlsRequest msgId =
  let extOp = encodeBerTlv 0x77 (encodeBerTlv 0x80 "1.3.6.1.4.1.1466.20037")
   in encodeBerSeq [encodeBerInt msgId, extOp]

-- | Encode an LDAPv3 subtree @SearchRequest@ with an equality filter @(attr=val)@.
encodeLdapSearchRequest :: Int -> Text -> Text -> Text -> [Text] -> ByteString
encodeLdapSearchRequest msgId baseDn attrName attrVal reqAttrs =
  let eqFilter =
        encodeBerTlv 0xA3 $
          encodeBerOctet (TE.encodeUtf8 attrName)
            <> encodeBerOctet (TE.encodeUtf8 attrVal)
      attrSeq = encodeBerSeq (map (encodeBerOctet . TE.encodeUtf8) reqAttrs)
      searchOp =
        encodeBerTlv 0x63 $
          encodeBerOctet (TE.encodeUtf8 baseDn)
            <> encodeBerEnum 2 -- wholeSubtree
            <> encodeBerEnum 0 -- neverDerefAliases
            <> encodeBerInt 2 -- sizeLimit
            <> encodeBerInt 5 -- timeLimit
            <> encodeBerBool False -- typesOnly
            <> eqFilter
            <> attrSeq
   in encodeBerSeq [encodeBerInt msgId, searchOp]

-- | Encode an LDAPv3 @UnbindRequest@.
encodeLdapUnbindRequest :: Int -> ByteString
encodeLdapUnbindRequest msgId =
  encodeBerSeq [encodeBerInt msgId, encodeBerTlv 0x42 BS.empty]

-- | Decode one LDAPv3 server message from a strict 'ByteString'.
decodeLdapMessage :: ByteString -> Either Text (Maybe (LdapResponse, ByteString))
decodeLdapMessage bs = do
  mOuter <- decodeBerTlv bs
  case mOuter of
    Nothing -> Right Nothing
    Just (0x30, body, rest) -> do
      mId <- decodeBerTlv body
      case mId of
        Just (0x02, idBs, afterId) -> do
          let msgId = decodeBerIntVal idBs
          mOp <- decodeBerTlv afterId
          case mOp of
            Just (0x61, opBody, _) -> do
              (rc, diag) <- parseLdapResult opBody
              Right (Just (LdapBindResp msgId rc diag, rest))
            Just (0x64, opBody, _) -> do
              entry <- parseSearchEntry opBody
              Right (Just (LdapSearchEntry msgId entry, rest))
            Just (0x65, opBody, _) -> do
              (rc, diag) <- parseLdapResult opBody
              Right (Just (LdapSearchDone msgId rc diag, rest))
            Just (0x78, opBody, _) -> do
              (rc, diag) <- parseLdapResult opBody
              Right (Just (LdapExtendedResp msgId rc diag, rest))
            Just (otherTag, _, _) ->
              Left ("Unsupported LDAP response tag: " <> T.pack (show otherTag))
            Nothing -> Left "Truncated LDAP protocolOp"
        _ -> Left "Missing LDAP messageID"
    Just (otherTag, _, _) ->
      Left ("Expected LDAPMessage SEQUENCE (0x30), got tag " <> T.pack (show otherTag))
  where
    parseLdapResult opBody = do
      mRc <- decodeBerTlv opBody
      case mRc of
        Just (0x0A, rcBs, afterRc) -> do
          let rc = decodeBerIntVal rcBs
          mMatched <- decodeBerTlv afterRc
          case mMatched of
            Just (_, _, afterMatched) -> do
              mDiag <- decodeBerTlv afterMatched
              let diag = case mDiag of
                    Just (0x04, dBs, _) -> TE.decodeUtf8With (\_ _ -> Just '?') dBs
                    _ -> ""
              Right (rc, diag)
            Nothing -> Right (rc, "")
        _ -> Left "Malformed LDAPResult"

    parseSearchEntry opBody = do
      mDn <- decodeBerTlv opBody
      case mDn of
        Just (0x04, dnBs, afterDn) -> do
          let dnTxt = TE.decodeUtf8With (\_ _ -> Just '?') dnBs
          mAttrsSeq <- decodeBerTlv afterDn
          case mAttrsSeq of
            Just (0x30, attrsBody, _) -> do
              attrs <- parsePartialAttrs attrsBody Map.empty
              Right (LdapEntry dnTxt attrs)
            _ -> Right (LdapEntry dnTxt Map.empty)
        _ -> Left "Malformed SearchResultEntry"

    parsePartialAttrs remBs acc
      | BS.null remBs = Right acc
      | otherwise = do
          mOne <- decodeBerTlv remBs
          case mOne of
            Just (0x30, pairBody, nextBs) -> do
              mTyp <- decodeBerTlv pairBody
              case mTyp of
                Just (0x04, typBs, afterTyp) -> do
                  let k = T.toLower (TE.decodeUtf8With (\_ _ -> Just '?') typBs)
                  mValsSet <- decodeBerTlv afterTyp
                  vals <- case mValsSet of
                    Just (0x31, valsBody, _) -> parseOctetList valsBody []
                    _ -> Right []
                  parsePartialAttrs nextBs (Map.insertWith (<>) k vals acc)
                _ -> parsePartialAttrs nextBs acc
            _ -> Right acc

    parseOctetList remBs acc
      | BS.null remBs = Right (reverse acc)
      | otherwise = do
          mV <- decodeBerTlv remBs
          case mV of
            Just (0x04, vBs, nextBs) ->
              parseOctetList nextBs (TE.decodeUtf8With (\_ _ -> Just '?') vBs : acc)
            _ -> Right (reverse acc)

-- ---------------------------------------------------------------------------
-- Live Transport & AuthBackendDriver Implementation
-- ---------------------------------------------------------------------------

data LdapConn = LdapConn
  { lcSend :: ByteString -> IO ()
  , lcRecv :: IO ByteString
  , lcClose :: IO ()
  , lcBuf :: !(IORef ByteString)
  , lcMsgId :: !(IORef Int)
  }

nextLdapId :: LdapConn -> IO Int
nextLdapId c = do
  i <- readIORef (lcMsgId c)
  writeIORef (lcMsgId c) (i + 1)
  pure i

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

withLdapConn :: LdapBackendConfig -> (LdapConn -> IO (Either Text a)) -> IO (Either Text a)
withLdapConn cfg action = do
  let timeoutUs = max 100_000 (lbcTimeoutMs cfg * 1000)
  eSock <- dialTcpHappyEyeballs timeoutUs (lbcHost cfg) (lbcPort cfg)
  case eSock of
    Left err -> pure (Left ("LDAP connect failed: " <> err))
    Right (sock, _) ->
      bracket
        (openConn sock timeoutUs)
        (either (const (pure ())) (\c -> lcClose c `catchSync` (\_ -> pure ())))
        $ \eConn ->
          case eConn of
            Left err -> pure (Left err)
            Right conn -> do
              mRes <- timeout timeoutUs (trySync (action conn))
              case mRes of
                Nothing -> pure (Left "LDAP operation timed out")
                Just (Left ex) -> pure (Left ("LDAP I/O error: " <> T.pack (show ex)))
                Just (Right r) -> pure r
  where
    mkPlain :: Socket -> IO LdapConn
    mkPlain sock = do
      buf <- newIORef BS.empty
      mid <- newIORef 1
      pure
        LdapConn
          { lcSend = SB.sendAll sock
          , lcRecv = SB.recv sock 4096
          , lcClose = Sock.close sock `catchSync` (\_ -> pure ())
          , lcBuf = buf
          , lcMsgId = mid
          }

    upgradeTls :: Socket -> Int -> IO (Either Text LdapConn)
    upgradeTls sock timeoutUs = do
      eParams <- buildBasicClientTlsParams (lbcHost cfg) (lbcPort cfg) (lbcTls cfg)
      case eParams of
        Left err -> do
          Sock.close sock `catchSync` (\_ -> pure ())
          pure (Left err)
        Right (params, _, _) -> do
          eTls <- trySync $ do
            ctx <- TLS.contextNew sock params
            mHs <- timeout timeoutUs (TLS.handshake ctx)
            case mHs of
              Nothing -> ioError (userError "LDAP TLS handshake timed out")
              Just () -> do
                buf <- newIORef BS.empty
                mid <- newIORef 2
                pure
                  LdapConn
                    { lcSend = TLS.sendData ctx . BL.fromStrict
                    , lcRecv = TLS.recvData ctx
                    , lcClose =
                        (TLS.bye ctx `catchSync` (\_ -> pure ()))
                          >> (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
                          >> (Sock.close sock `catchSync` (\_ -> pure ()))
                    , lcBuf = buf
                    , lcMsgId = mid
                    }
          case eTls of
            Left ex -> do
              Sock.close sock `catchSync` (\_ -> pure ())
              pure (Left ("LDAP TLS handshake failed: " <> T.pack (show ex)))
            Right c -> pure (Right c)

    openConn :: Socket -> Int -> IO (Either Text LdapConn)
    openConn sock timeoutUs
      | lbcUseTls cfg = upgradeTls sock timeoutUs
      | lbcStartTls cfg = do
          plain <- mkPlain sock
          mid <- nextLdapId plain
          lcSend plain (encodeLdapStartTlsRequest mid)
          eResp <- recvLdapOne plain
          case eResp of
            Right (LdapExtendedResp _ 0 _) -> upgradeTls sock timeoutUs
            Right (LdapExtendedResp _ rc diag) -> do
              lcClose plain
              pure (Left ("LDAP StartTLS rejected (rc=" <> T.pack (show rc) <> "): " <> diag))
            Left err -> do
              lcClose plain
              pure (Left err)
            Right other -> do
              lcClose plain
              pure (Left ("Unexpected LDAP StartTLS response: " <> T.pack (show other)))
      | otherwise = Right <$> mkPlain sock

recvLdapOne :: LdapConn -> IO (Either Text LdapResponse)
recvLdapOne conn = loop
  where
    loop = do
      acc <- readIORef (lcBuf conn)
      case decodeLdapMessage acc of
        Left err -> pure (Left err)
        Right (Just (msg, rest)) -> do
          writeIORef (lcBuf conn) rest
          pure (Right msg)
        Right Nothing -> do
          chunk <- lcRecv conn
          if BS.null chunk
            then pure (Left "LDAP server closed connection")
            else do
              writeIORef (lcBuf conn) (acc <> chunk)
              loop

ldapBind :: LdapConn -> Text -> Text -> IO (Either Text Int)
ldapBind conn dn pw = do
  mid <- nextLdapId conn
  lcSend conn (encodeLdapBindRequest mid dn pw)
  eResp <- recvLdapOne conn
  pure $ case eResp of
    Left err -> Left err
    Right (LdapBindResp _ rc _) -> Right rc
    Right other -> Left ("Unexpected LDAP Bind response: " <> T.pack (show other))

ldapSearchUser :: LdapBackendConfig -> LdapConn -> Text -> IO (Either Text (Maybe LdapEntry))
ldapSearchUser cfg conn uname = do
  eSvcBind <-
    case (lbcBindDn cfg, lbcBindPassword cfg) of
      (Just dn, Just pw) -> ldapBind conn dn pw
      _ -> pure (Right 0)
  case eSvcBind of
    Left err -> pure (Left err)
    Right rc | rc /= 0 -> pure (Left ("LDAP service bind failed with resultCode=" <> T.pack (show rc)))
    Right _ -> do
      mid <- nextLdapId conn
      let reqAttrs = lbcPasswordAttr cfg : Map.keys (lbcAttrMap cfg)
      lcSend conn (encodeLdapSearchRequest mid (lbcBaseDn cfg) (lbcUserAttr cfg) uname reqAttrs)
      collect Nothing
  where
    collect mEntry = do
      eResp <- recvLdapOne conn
      case eResp of
        Left err -> pure (Left err)
        Right (LdapSearchEntry _ entry) -> collect (Just entry)
        Right (LdapSearchDone _ 0 _) -> pure (Right mEntry)
        Right (LdapSearchDone _ rc diag) ->
          pure (Left ("LDAP search failed (rc=" <> T.pack (show rc) <> "): " <> diag))
        Right other -> pure (Left ("Unexpected LDAP search response: " <> T.pack (show other)))

extractMappedAttrs :: LdapBackendConfig -> LdapEntry -> Map Text Text
extractMappedAttrs cfg entry =
  Map.fromList
    [ (radAttr, val)
    | (ldapAttr, radAttr) <- Map.toList (lbcAttrMap cfg)
    , Just vals <- [Map.lookup (T.toLower ldapAttr) (leAttrs entry)]
    , Just val <- [listToMaybe vals]
    ]

-- | Create a pure-Haskell LDAPv3 \/ LDAPS 't:AuthBackendDriver' (#140).
newLdapAuthBackend :: LdapBackendConfig -> IO AuthBackendDriver
newLdapAuthBackend cfg =
  pure
    AuthBackendDriver
      { abdLookupUser = \uname ->
          withLdapConn cfg $ \conn -> do
            eEntry <- ldapSearchUser cfg conn uname
            pure $ case eEntry of
              Left err -> Left err
              Right Nothing -> Right Nothing
              Right (Just entry) ->
                let mPw = Map.lookup (T.toLower (lbcPasswordAttr cfg)) (leAttrs entry) >>= listToMaybe
                    replyAttrs = extractMappedAttrs cfg entry
                    uRec =
                      UserRecord
                        { urUsername = uname
                        , urPassword = Nothing
                        , urPasswordHash = mPw
                        , urEnabled = True
                        , urGroups = []
                        , urReplyAttrs = replyAttrs
                        }
                 in Right (Just uRec)
      , abdVerifyExternal = \chk ->
          case chk of
            CheckPapPassword uname pwBs ->
              withLdapConn cfg $ \conn -> do
                eEntry <- ldapSearchUser cfg conn uname
                case eEntry of
                  Left err -> pure (Left err)
                  Right Nothing -> pure (Right (AuthRejected (Just "User not found in LDAP")))
                  Right (Just entry) -> do
                    eBind <- ldapBind conn (leDn entry) (TE.decodeUtf8With (\_ _ -> Just '?') pwBs)
                    pure $ case eBind of
                      Left err -> Left err
                      Right 0 -> Right (AuthAccepted (extractMappedAttrs cfg entry))
                      Right _ -> Right (AuthRejected (Just "Invalid LDAP credentials"))
            _ ->
              pure (Right (AuthRejected (Just "LDAP simple bind only supports PAP credentials")))
      , abdQueryAttrs = \uname _ ->
          withLdapConn cfg $ \conn -> do
            eEntry <- ldapSearchUser cfg conn uname
            pure $ case eEntry of
              Left err -> Left err
              Right Nothing -> Right Map.empty
              Right (Just entry) -> Right (extractMappedAttrs cfg entry)
      , abdClose = pure ()
      }
