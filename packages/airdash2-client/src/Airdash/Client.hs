{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Client
-- Description : Programmatic RADIUS client supporting UDP, TCP (RFC 6613), and RadSec (RFC 6614)
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Provides pure RADIUS request construction, @radclient@-compatible attribute
-- parsing, response formatting (human-readable text and JSON), and live request
-- execution with RFC 5080 retransmissions and cryptographic verification.
module Airdash.Client
  ( -- * Client Target & Exchange Result
    ClientTarget (..)
  , ClientExchangeResult (..)
  , defaultPortFor
  , isPositiveResponse

    -- * Pure Packet Code & Attribute/Value Parsing
  , parsePacketCode
  , parseAttrPairs
  , parsePacketBatch
  , extractPacketTypeOverride
  , buildClientRequest
  , buildClientRequestWithMaxLen
  , buildClientRequestRadius11WithMaxLen

    -- * Response Formatting (Text & JSON)
  , formatResponseText
  , formatResponseJson
  , decodeResponseAvps

    -- * Live Request Execution (UDP, TCP, RadSec with RFC 5080 Retransmits)
  , resolveClientSecret
  , sendClientRequest
  ) where

import Control.Exception (IOException, bracket, finally, mask, onException, try)
import Control.Monad (unless, when)
import Data.Aeson (encode, object, (.=))
import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Lazy qualified as BL
import Data.Char (isHexDigit)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef, writeIORef)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word64, Word8)
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict
import Network.Radius'
import Network.Socket (Socket)
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import Network.TLS qualified as TLS
import System.Timeout (timeout)
import Text.Printf (printf)
import Text.Read (readMaybe)
import Airdash.Common.Dial (dialTcpHappyEyeballs, dialUdpHappyEyeballs)
import Airdash.Common.Net (catchSync, trySync)
import Airdash.Common.Tls (buildBasicClientTlsParams)
import Airdash.Common.Types (TlsConfig (..), TransportKind (..))
import Airdash.Retransmit

-- | Remote RADIUS server endpoint, shared secret, transport, and optional TLS configuration.
data ClientTarget = ClientTarget
  { ctHost :: !String
  , ctPort :: !Int
  , ctSecret :: !SharedSecret
  , ctTransport :: !TransportKind
  , ctTls :: !(Maybe TlsConfig)
  }
  deriving stock (Eq, Show)

-- | Result of a completed RADIUS client request/response exchange, including
-- timing, retransmission counts, and authenticator validation outcomes.
data ClientExchangeResult = ClientExchangeResult
  { cerRequest :: !Packet
  , cerResponse :: !Packet
  , cerAttempts :: !Int
  , cerRetransmits :: !Int
  , cerElapsedMs :: !Double
  , cerResponseAuthValid :: !Bool
  , cerResponseCodeValid :: !Bool
  , cerMessageAuthValid :: !(Maybe Bool)
  -- ^ @Nothing@ if response carried no @Message-Authenticator@; @Just True/False@ otherwise.
  }
  deriving stock (Eq, Show)

-- | Standard default port for a given transport & packet code.
defaultPortFor :: TransportKind -> PacketCode -> Int
defaultPortFor TransportRadSec _ = 2083
defaultPortFor _ AccountingRequest = 1813
defaultPortFor _ CoARequest = 3799
defaultPortFor _ DisconnectRequest = 3799
defaultPortFor _ _ = 1812

-- | Return @True@ if the response 'PacketCode' represents a positive
-- acknowledgment ('AccessAccept', 'AccountingResponse', 'DisconnectAck', or 'CoAAck').
isPositiveResponse :: PacketCode -> Bool
isPositiveResponse AccessAccept = True
isPositiveResponse AccountingResponse = True
isPositiveResponse DisconnectAck = True
isPositiveResponse CoAAck = True
isPositiveResponse _ = False

-- | Resolve the RADIUS 't:SharedSecret' for @airdash2-client@ from CLI flags and
-- environment variables without exposing secrets on the command line:
--
--   1. Rejects simultaneous @--secret@ and @--secret-file@.
--   2. Reads @--secret-file@ (trimming trailing CR/LF).
--   3. Uses explicit @--secret@ if provided.
--   4. Falls back to @AIRDASH_SECRET@ environment variable when non-empty.
--   5. Defaults to @"radsec"@ for 'TransportRadSec' per RFC 6614 §3.4.3.
resolveClientSecret ::
  Maybe String ->
  Maybe FilePath ->
  Maybe String ->
  TransportKind ->
  IO (Either Text SharedSecret)
resolveClientSecret mCliSecret mSecretFile mEnvSecret transport =
  case (mCliSecret, mSecretFile) of
    (Just _, Just _) ->
      pure (Left "--secret and --secret-file are mutually exclusive")
    (Nothing, Just fp) -> do
      eBytes <- try @IOException (BS.readFile fp)
      pure $ case eBytes of
        Left ex -> Left ("Failed to read --secret-file " <> T.pack fp <> ": " <> T.pack (show ex))
        Right bs ->
          let trimmed = fst (BS.spanEnd (\b -> b == 10 || b == 13) bs)
           in if BS.null trimmed
                then Left ("Secret file is empty: " <> T.pack fp)
                else Right (SharedSecret trimmed)
    (Just s, Nothing) ->
      pure (Right (SharedSecret (TE.encodeUtf8 (T.pack s))))
    (Nothing, Nothing) ->
      case mEnvSecret of
        Just envVal | not (null envVal) ->
          pure (Right (SharedSecret (TE.encodeUtf8 (T.pack envVal))))
        _ ->
          case transport of
            TransportRadSec -> pure (Right (SharedSecret "radsec"))
            _ -> pure (Left "Missing --secret, --secret-file, or AIRDASH_SECRET (required for UDP and TCP transports)")

-- | Parse a RADIUS packet code by name, short alias, or numeric wire code (1..255).
parsePacketCode :: Text -> Either Text PacketCode
parsePacketCode raw =
  let norm = T.toLower (T.strip raw)
   in case norm of
        "access-request" -> Right AccessRequest
        "auth" -> Right AccessRequest
        "access" -> Right AccessRequest
        "access-accept" -> Right AccessAccept
        "access-reject" -> Right AccessReject
        "accounting-request" -> Right AccountingRequest
        "acct" -> Right AccountingRequest
        "accounting" -> Right AccountingRequest
        "accounting-response" -> Right AccountingResponse
        "access-challenge" -> Right AccessChallenge
        "status-server" -> Right StatusServer
        "status" -> Right StatusServer
        "disconnect-request" -> Right DisconnectRequest
        "disconnect" -> Right DisconnectRequest
        "dm" -> Right DisconnectRequest
        "disconnect-ack" -> Right DisconnectAck
        "disconnect-nak" -> Right DisconnectNak
        "coa-request" -> Right CoARequest
        "coa" -> Right CoARequest
        "coa-ack" -> Right CoAAck
        "coa-nak" -> Right CoANak
        "protocol-error" -> Right ProtocolError
        _ ->
          case readMaybe (T.unpack norm) :: Maybe Int of
            Just n | n >= 1 && n <= 255 -> Right (word8ToCode (fromIntegral n))
            _ -> Left ("Unknown RADIUS packet code: " <> raw)

-- | Parse a concatenated string of @Attribute = Value@ pairs separated by commas
-- and/or newlines. Supports single- and double-quoted strings (allowing commas,
-- spaces, @=@, and @#@ inside quotes), @=@ / @:=@ / @+=@ operators, and @#@ comments.
parseAttrPairs :: Text -> Either Text [(Text, Text)]
parseAttrPairs input = do
  entries <- splitEntries input
  traverse parseOneEntry entries

-- | Parse one or more packet specs from stdin/file input.
-- Packets may be separated by blank lines (just like FreeRADIUS @radclient@);
-- each packet block may use comma-separated, newline-separated, or mixed @Attr = Val@ pairs.
parsePacketBatch :: Text -> Either Text [[(Text, Text)]]
parsePacketBatch input =
  let blocks = splitBlankLineBlocks (T.lines input)
   in case blocks of
        [] -> Right [[]]
        _ -> traverse (parseAttrPairs . T.unlines) blocks
  where
    splitBlankLineBlocks :: [Text] -> [[Text]]
    splitBlankLineBlocks = go [] []
      where
        go acc cur [] =
          reverse (if null cur then acc else reverse cur : acc)
        go acc cur (l : ls)
          | T.null (T.strip l) =
              if null cur
                then go acc [] ls
                else go (reverse cur : acc) [] ls
          | "#" `T.isPrefixOf` T.stripStart l =
              go acc cur ls
          | otherwise =
              go acc (l : cur) ls

-- | Allow an inline @Packet-Type = ...@ pseudo-attribute to override the packet code.
extractPacketTypeOverride :: PacketCode -> [(Text, Text)] -> Either Text (PacketCode, [(Text, Text)])
extractPacketTypeOverride defaultCode pairs =
  case partitionPacketType pairs of
    ([], rest) -> Right (defaultCode, rest)
    (codes, rest) ->
      case reverse codes of
        (lastCode : _) -> do
          c <- parsePacketCode lastCode
          Right (c, rest)
        [] -> Right (defaultCode, rest)
  where
    partitionPacketType =
      foldr
        ( \(k, v) (cs, rs) ->
            if T.toLower k == "packet-type"
              then (v : cs, rs)
              else (cs, (k, v) : rs)
        )
        ([], [])

splitEntries :: Text -> Either Text [Text]
splitEntries txt = go Nothing False [] [] (T.unpack txt)
  where
    emit cur acc =
      let s = T.strip (T.pack (reverse cur))
       in if T.null s then acc else s : acc

    go (Just q) _ _ _ [] =
      Left ("Unterminated quoted string (" <> T.singleton q <> ") in attributes")
    go Nothing _ cur acc [] =
      Right (reverse (emit cur acc))
    go (Just q) True cur acc (c : cs) =
      go (Just q) False (c : '\\' : cur) acc cs
    go (Just q) False cur acc (c : cs)
      | c == '\\' = go (Just q) True cur acc cs
      | c == q = go Nothing False (c : cur) acc cs
      | otherwise = go (Just q) False (c : cur) acc cs
    go Nothing _ cur acc (c : cs)
      | c == '"' || c == '\'' = go (Just c) False (c : cur) acc cs
      | c == '#' =
          let rest = dropWhile (/= '\n') cs
           in go Nothing False [] (emit cur acc) rest
      | c == ',' || c == '\n' || c == '\r' =
          go Nothing False [] (emit cur acc) cs
      | otherwise = go Nothing False (c : cur) acc cs

parseOneEntry :: Text -> Either Text (Text, Text)
parseOneEntry entry =
  case breakOperator (T.unpack entry) of
    Nothing -> Left ("Expected 'Attribute = Value', got: " <> entry)
    Just (lhs, rhs) -> do
      let k = T.strip (T.pack lhs)
      v <- unquoteValue (T.strip (T.pack rhs))
      if T.null k
        then Left ("Empty attribute name in: " <> entry)
        else Right (k, v)
  where
    breakOperator :: String -> Maybe (String, String)
    breakOperator = go []
      where
        go _ [] = Nothing
        go acc (':' : '=' : rest) = Just (reverse acc, rest)
        go acc ('+' : '=' : rest) = Just (reverse acc, rest)
        go acc ('=' : rest) = Just (reverse acc, rest)
        go acc (c : cs) = go (c : acc) cs

unquoteValue :: Text -> Either Text Text
unquoteValue t
  | T.length t >= 2 && T.head t == '"' && T.last t == '"' =
      unescape (T.unpack (T.drop 1 (T.dropEnd 1 t)))
  | T.length t >= 2 && T.head t == '\'' && T.last t == '\'' =
      unescape (T.unpack (T.drop 1 (T.dropEnd 1 t)))
  | otherwise = Right t
  where
    unescape = go []
    go acc [] = Right (T.pack (reverse acc))
    go acc ['\\'] = Right (T.pack (reverse ('\\' : acc)))
    go acc ('\\' : c : cs) =
      let ch =
            case c of
              'n' -> '\n'
              'r' -> '\r'
              't' -> '\t'
              '"' -> '"'
              '\'' -> '\''
              '\\' -> '\\'
              other -> other
       in go (ch : acc) cs
    go acc (c : cs) = go (c : acc) cs

-- | Purely construct and finalize a signed RADIUS request packet from dictionary-resolved
-- @(AttributeName, ValueText)@ pairs under the RFC 2865 4,096-octet maximum.
-- Automatically encrypts @encrypt=1/2/3@ attributes (e.g., @User-Password@,
-- @Tunnel-Password@, @MS-MPPE-*@) and supports cleartext @CHAP-Password@
-- convenience hashing per RFC 2865 §5.3.
buildClientRequest ::
  Dictionary ->
  SharedSecret ->
  PacketCode ->
  PacketId ->
  Authenticator ->
  Bool ->
  [(Text, Text)] ->
  Either Text Packet
buildClientRequest = buildClientRequestWithMaxLen maxPacketLength

-- | Like 'buildClientRequest', enforcing a caller-supplied RFC 7930 maximum
-- packet length (clamped to @[4096..65535]@).
buildClientRequestWithMaxLen ::
  Int ->
  Dictionary ->
  SharedSecret ->
  PacketCode ->
  PacketId ->
  Authenticator ->
  Bool ->
  [(Text, Text)] ->
  Either Text Packet
buildClientRequestWithMaxLen maxLen dict secret code pid reqAuth forceMa rawPairs = do
  let effMax = min maxStreamPacketLength (max maxPacketLength maxLen)
  (finalCode, pairs) <- extractPacketTypeOverride code rawPairs
  let chapChal = findChapChallenge pairs (unAuthenticator reqAuth)
  pktWithAvps <- foldMWithIdx (addOneAttr chapChal) (Packet finalCode pid reqAuth []) pairs
  let needMa = forceMa || finalCode == StatusServer || hasEapMessage dict pktWithAvps
      withoutMaLen = sum [BS.length (avpValue a) + 2 | a <- pktAvps pktWithAvps, avpType a /= 80]
      estLen = 20 + withoutMaLen + (if needMa || hasMessageAuthenticator dict pktWithAvps then 18 else 0)
  if estLen > effMax
    then Left ("Crafted RADIUS packet exceeds " <> T.pack (show effMax) <> "-byte maximum (" <> T.pack (show estLen) <> " bytes)")
    else
      let finalPkt = finalizeRequest dict secret needMa pktWithAvps
       in case encodePacketWithMaxLen effMax finalPkt of
            Left (CodecPacketTooLong wireLen) ->
              Left ("Crafted RADIUS packet exceeds " <> T.pack (show effMax) <> "-byte maximum (" <> T.pack (show wireLen) <> " bytes)")
            Left err ->
              Left ("Failed to encode crafted RADIUS packet: " <> T.pack (show err))
            Right _ -> Right finalPkt
  where
    foldMWithIdx f z xs = go 0 z xs
      where
        go _ acc [] = Right acc
        go i acc (y : ys) = f i acc y >>= \acc' -> go (i + 1) acc' ys

    findChapChallenge :: [(Text, Text)] -> ByteString -> ByteString
    findChapChallenge pairs fallback =
      case [v | (k, v) <- pairs, T.toLower k == "chap-challenge"] of
        (v : _) ->
          case parseAttrValueText dict "CHAP-Challenge" v of
            Just (ValOctets bs) -> bs
            _ -> TE.encodeUtf8 v
        [] -> fallback

    isPreHashedChapHex :: Text -> Bool
    isPreHashedChapHex txt =
      case T.stripPrefix "0x" (T.toLower txt) of
        Just hex -> T.length hex == 34 && T.all isHexDigit hex
        Nothing -> False

    addOneAttr :: ByteString -> Int -> Packet -> (Text, Text) -> Either Text Packet
    addOneAttr chapChal idx pkt (attrName, valTxt) =
      case lookupByName attrName dict of
        Nothing -> Left ("Unknown RADIUS attribute in dictionary: " <> attrName)
        Just ad ->
          case flagEncrypt (adFlags ad) of
            EncryptNone
              | T.toLower (adName ad) == "chap-password"
                  && not (isPreHashedChapHex valTxt) ->
                  let resp16 = computeChapResponse pid (TE.encodeUtf8 valTxt) chapChal
                      chapBytes = BS.cons pid resp16
                   in mapLeft (T.pack . show) (addAttrByName dict (adName ad) (ValOctets chapBytes) pkt)
              | otherwise ->
                  case parseAttrValueText dict (adName ad) valTxt of
                    Nothing ->
                      Left ("Invalid value '" <> valTxt <> "' for attribute " <> adName ad <> " (" <> T.pack (show (adType ad)) <> ")")
                    Just av ->
                      mapLeft (T.pack . show) (addAttrByName dict (adName ad) av pkt)
            _ ->
              let (mTag, plainTxt) =
                    if flagHasTag (adFlags ad)
                      then splitTagPrefix valTxt
                      else (Nothing, valTxt)
                  -- Deterministic per-attribute salt derived from Request Authenticator + index (MSB set per RFC 2868 §3.5)
                  ra = unAuthenticator reqAuth
                  s0 = (if BS.length ra > 0 then BS.index ra (idx `mod` BS.length ra) else 0x80) .|. 0x80
                  s1 = fromIntegral ((idx * 37 + fromIntegral pid) `mod` 256) :: Word8
                  salt = BS.pack [s0, s1]
               in mapLeft (T.pack . show) (addEncryptedAttr dict (adOid ad) secret reqAuth salt mTag (TE.encodeUtf8 plainTxt) pkt)

    splitTagPrefix :: Text -> (Maybe Word8, Text)
    splitTagPrefix txt =
      case T.breakOn ":" txt of
        (tagPart, rest)
          | not (T.null rest) ->
              case readMaybe (T.unpack tagPart) :: Maybe Int of
                Just n | n >= 1 && n <= 31 -> (Just (fromIntegral n), T.drop 1 rest)
                _ -> (Nothing, txt)
        _ -> (Nothing, txt)

    mapLeft :: (a -> b) -> Either a c -> Either b c
    mapLeft f (Left e) = Left (f e)
    mapLeft _ (Right x) = Right x

-- | Purely construct an MD5-free RFC 9765 RADIUS/1.1 request packet with
-- @Reserved = 0x00@, 16-byte @Token@, plaintext @encrypt=1..3@ attributes,
-- and zero @Message-Authenticator@.
buildClientRequestRadius11WithMaxLen ::
  Int ->
  Dictionary ->
  PacketCode ->
  RadiusToken ->
  [(Text, Text)] ->
  Either Text Packet
buildClientRequestRadius11WithMaxLen maxLen dict code reqTok rawPairs = do
  let effMax = min maxStreamPacketLength (max maxPacketLength maxLen)
  (finalCode, pairs) <- extractPacketTypeOverride code rawPairs
  pktWithAvps <- foldM addOneAttr (Packet finalCode 0 reqTok []) pairs
  let finalPkt = (stripMessageAuthenticator dict pktWithAvps) {pktId = 0, pktAuthenticator = reqTok}
  case encodeRadius11PacketWithMaxLen effMax finalPkt of
    Left (CodecPacketTooLong wireLen) ->
      Left ("Crafted RADIUS/1.1 packet exceeds " <> T.pack (show effMax) <> "-byte maximum (" <> T.pack (show wireLen) <> " bytes)")
    Left err ->
      Left ("Failed to encode crafted RADIUS/1.1 packet: " <> T.pack (show err))
    Right _ -> Right finalPkt
  where
    foldM _ z [] = Right z
    foldM f z (x : xs) = f z x >>= \z' -> foldM f z' xs

    addOneAttr pkt (attrName, valTxt) =
      case lookupByName attrName dict of
        Nothing -> Left ("Unknown RADIUS attribute in dictionary: " <> attrName)
        Just ad ->
          case flagEncrypt (adFlags ad) of
            EncryptNone ->
              case parseAttrValueText dict (adName ad) valTxt of
                Nothing ->
                  Left ("Invalid value '" <> valTxt <> "' for attribute " <> adName ad <> " (" <> T.pack (show (adType ad)) <> ")")
                Just av ->
                  either (Left . T.pack . show) Right (addAttrByName dict (adName ad) av pkt)
            _ ->
              let (mTag, plainTxt) =
                    if flagHasTag (adFlags ad)
                      then splitTagPrefix valTxt
                      else (Nothing, valTxt)
               in either (Left . T.pack . show) Right (addRadius11PlainAttr dict (adOid ad) mTag (TE.encodeUtf8 plainTxt) pkt)

    splitTagPrefix :: Text -> (Maybe Word8, Text)
    splitTagPrefix txt =
      case T.breakOn ":" txt of
        (tagPart, rest)
          | not (T.null rest) ->
              case readMaybe (T.unpack tagPart) :: Maybe Int of
                Just n | n >= 1 && n <= 31 -> (Just (fromIntegral n), T.drop 1 rest)
                _ -> (Nothing, txt)
        _ -> (Nothing, txt)

-- | Send a crafted RADIUS request to a server over UDP, TCP (RFC 6613), or RadSec (RFC 6614 / RFC 9765),
-- applying an RFC 5080 't:RetransmitPolicy' (with preserved 'PacketId' & 't:Authenticator' across
-- UDP retransmissions), and verify the server's Response Authenticator and Message-Authenticator
-- (or 16-byte Token correlation when ALPN @radius/1.1@ is negotiated).
sendClientRequest ::
  Dictionary ->
  ClientTarget ->
  RetransmitPolicy ->
  Maybe PacketId ->
  Bool ->
  PacketCode ->
  [(Text, Text)] ->
  (Int -> Int -> IO ()) ->
  IO (Either Text ClientExchangeResult)
sendClientRequest dict target policy mFixedId forceMa code pairs onAttempt = do
  reqAuth <- generateRequestAuthenticator
  let pid = fromMaybe (if BS.null (unAuthenticator reqAuth) then 1 else BS.index (unAuthenticator reqAuth) 0) mFixedId
      maxLen =
        case ctTransport target of
          TransportUDP -> maxPacketLength
          _ -> maxStreamPacketLength
      buildForVer ver =
        case ver of
          Radius11 ->
            buildClientRequestRadius11WithMaxLen maxLen dict code reqAuth pairs
          Radius10 ->
            buildClientRequestWithMaxLen maxLen dict (ctSecret target) code pid reqAuth forceMa pairs
  t0 <- getMonotonicTimeNSec
  eRes <-
    case ctTransport target of
      TransportUDP ->
        case buildForVer Radius10 of
          Left err -> pure (Left err)
          Right reqPkt0 -> fmap (\(s, r, n) -> (Radius10, s, r, n)) <$> sendUdpClient dict target policy reqPkt0 forceMa onAttempt
      TransportTCP ->
        sendStreamClientVersioned target policy buildForVer onAttempt (fmap (fmap (,Radius10)) . openTcpStream)
      TransportRadSec ->
        sendStreamClientVersioned target policy buildForVer onAttempt openRadSecStreamVersioned
  t1 <- getMonotonicTimeNSec
  let elapsedMs = if t1 >= t0 then fromIntegral (t1 - t0) / 1_000_000.0 else 0.0
  case eRes of
    Left err -> pure (Left err)
    Right (ver, sentReqPkt, respPkt, retxCount) -> do
      let respCodeOk = pktCode respPkt `elem` expectedResponseCodes (pktCode sentReqPkt)
          (respAuthOk, maValid) =
            case ver of
              Radius11 ->
                (pktAuthenticator respPkt == pktAuthenticator sentReqPkt, Nothing)
              Radius10 ->
                ( verifyResponseAuth (ctSecret target) (pktAuthenticator sentReqPkt) respPkt
                , if hasMessageAuthenticator dict respPkt
                    then Just (verifyMessageAuthenticator dict (ctSecret target) (pktAuthenticator sentReqPkt) respPkt)
                    else Nothing
                )
      pure $
        Right
          ClientExchangeResult
            { cerRequest = sentReqPkt
            , cerResponse = respPkt
            , cerAttempts = retxCount + 1
            , cerRetransmits = retxCount
            , cerElapsedMs = elapsedMs
            , cerResponseAuthValid = respAuthOk
            , cerResponseCodeValid = respCodeOk
            , cerMessageAuthValid = maValid
            }

sendUdpClient ::
  Dictionary ->
  ClientTarget ->
  RetransmitPolicy ->
  Packet ->
  Bool ->
  (Int -> Int -> IO ()) ->
  IO (Either Text (Packet, Packet, Int))
sendUdpClient dict target policy reqPkt0 forceMa onAttempt =
  bracket
    (dialUdpHappyEyeballs (ctHost target) (ctPort target) 0)
    (either (const (pure ())) (\(s, _) -> Sock.close s `catchSync` (\_ -> pure ())))
    $ \eDial ->
      case eDial of
        Left err -> pure (Left err)
        Right (s, _) -> do
          startNs <- getMonotonicTimeNSec
          loop s startNs 1 0
  where
    updateAcct = rpUpdateAcctDelayTime policy && pktCode reqPkt0 == AccountingRequest
    needMa = forceMa || hasMessageAuthenticator dict reqPkt0

    loop sock startNs attempt prevDelay = do
      nowNs <- getMonotonicTimeNSec
      let elapsedMs :: Int
          elapsedMs = if nowNs >= startNs then fromIntegral ((nowNs - startNs) `div` 1_000_000) else 0
      if not (shouldContinueRetransmit policy attempt elapsedMs)
        then pure (Left ("No response from " <> T.pack (ctHost target) <> ":" <> T.pack (show (ctPort target)) <> " after " <> T.pack (show (attempt - 1)) <> " attempt(s)"))
        else do
          u <- sampleUnitJitter
          let plannedMs = nextRetransmitDelayMs policy attempt prevDelay u
          case clampToRemainingDuration policy elapsedMs plannedMs of
            Nothing ->
              pure (Left ("Reached max duration (MRD=" <> T.pack (show (rpMaxDurationMs policy)) <> "ms) after " <> T.pack (show (attempt - 1)) <> " attempt(s)"))
            Just waitMs -> do
              onAttempt attempt waitMs
              let sentPkt =
                    if updateAcct && attempt > 1
                      then
                        let elapsedSec = max 1 (elapsedMs `div` 1000)
                            nextId = pktId reqPkt0 + fromIntegral (attempt - 1)
                            updated = applyAcctDelayTime dict (fromIntegral elapsedSec) (reqPkt0 {pktId = nextId})
                         in finalizeRequest dict (ctSecret target) needMa updated
                      else reqPkt0
                  wire = encodePacket sentPkt
              eSend <- trySync (SB.sendAll sock wire)
              case eSend of
                Left ex -> pure (Left ("UDP send failed: " <> T.pack (show ex)))
                Right () -> do
                  deadlineNs <- (+ (fromIntegral waitMs * 1_000_000)) <$> getMonotonicTimeNSec
                  mResp <- recvMatchingUdp sock (ctSecret target) (pktAuthenticator sentPkt) (pktId sentPkt) deadlineNs
                  case mResp of
                    Right (Just resp) -> pure (Right (sentPkt, resp, attempt - 1))
                    Right Nothing -> loop sock startNs (attempt + 1) plannedMs
                    Left err -> pure (Left err)

recvMatchingUdp :: Socket -> SharedSecret -> Authenticator -> PacketId -> Word64 -> IO (Either Text (Maybe Packet))
recvMatchingUdp sock secret reqAuth expectedId deadlineNs = go
  where
    go = do
      nowNs <- getMonotonicTimeNSec
      if nowNs >= deadlineNs
        then pure (Right Nothing)
        else do
          let remUs = fromIntegral ((deadlineNs - nowNs) `div` 1000) :: Int
          eRecv <- trySync (timeout (max 1000 remUs) (SB.recv sock 4096))
          case eRecv of
            Left ex -> pure (Left ("UDP recv failed: " <> T.pack (show ex)))
            Right Nothing -> pure (Right Nothing)
            Right (Just raw) ->
              case decodePacket raw of
                Right pkt
                  | pktId pkt == expectedId
                      && verifyResponseAuth secret reqAuth pkt ->
                      pure (Right (Just pkt))
                _ -> go

data ClientStream = ClientStream
  { csRecv :: !(IO ByteString)
  , csSendAll :: !(ByteString -> IO ())
  , csClose :: !(IO ())
  , csBuf :: !(IORef ByteString)
  }

recvExact :: ClientStream -> Int -> IO (Either Text ByteString)
recvExact cs wanted = go
  where
    go = do
      buf <- readIORef (csBuf cs)
      if BS.length buf >= wanted
        then do
          let (chunk, rest) = BS.splitAt wanted buf
          writeIORef (csBuf cs) rest
          pure (Right chunk)
        else do
          more <- csRecv cs
          if BS.null more
            then pure (Left "Unexpected EOF on RADIUS stream")
            else do
              writeIORef (csBuf cs) (buf <> more)
              go

recvFramedClient :: Int -> ClientStream -> IO (Either Text ByteString)
recvFramedClient maxLen cs = do
  eHdr <- recvExact cs 4
  case eHdr of
    Left err -> pure (Left err)
    Right hdr ->
      let pktLen = (fromIntegral (BS.index hdr 2) `shiftL` 8) .|. fromIntegral (BS.index hdr 3) :: Int
       in if pktLen < 20 || pktLen > maxLen
            then pure (Left ("Invalid RADIUS stream packet length: " <> T.pack (show pktLen)))
            else do
              eBody <- recvExact cs (pktLen - 4)
              pure $ case eBody of
                Left err -> Left err
                Right body -> Right (hdr <> body)

mkSocketClientStream :: Socket -> IO ClientStream
mkSocketClientStream sock = do
  closedRef <- newIORef False
  bufRef <- newIORef BS.empty
  let closeOnce = do
        already <- atomicModifyIORef' closedRef (\c -> (True, c))
        unless already (Sock.close sock `catchSync` (\_ -> pure ()))
  pure
    ClientStream
      { csRecv = SB.recv sock 4096
      , csSendAll = SB.sendAll sock
      , csClose = closeOnce
      , csBuf = bufRef
      }

mkTlsClientStream :: TLS.Context -> Socket -> IO ClientStream
mkTlsClientStream ctx sock = do
  closedRef <- newIORef False
  bufRef <- newIORef BS.empty
  let closeOnce = do
        already <- atomicModifyIORef' closedRef (\c -> (True, c))
        unless already $
          ( do
              _ <- timeout 150_000 (TLS.bye ctx `catchSync` (\_ -> pure ()))
              pure ()
          )
            `finally` ( (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
                          `finally` (Sock.close sock `catchSync` (\_ -> pure ()))
                      )
  pure
    ClientStream
      { csRecv = TLS.recvData ctx
      , csSendAll = \bs -> TLS.sendData ctx (BL.fromStrict bs)
      , csClose = closeOnce
      , csBuf = bufRef
      }

openTcpStream :: ClientTarget -> IO (Either Text ClientStream)
openTcpStream = openTcpStreamWithTimeout 10000

openTcpStreamWithTimeout :: Int -> ClientTarget -> IO (Either Text ClientStream)
openTcpStreamWithTimeout connectTimeoutMs target = mask $ \restore -> do
  eDial <- restore (dialTcpHappyEyeballs connectTimeoutMs (ctHost target) (ctPort target))
  case eDial of
    Left err -> pure (Left err)
    Right (sock, _) -> do
      let closeQuietly s = Sock.close s `catchSync` (\_ -> pure ())
      eBs <- trySync (mkSocketClientStream sock `onException` closeQuietly sock)
      pure $ case eBs of
        Left ex -> Left ("TCP stream setup failed: " <> T.pack (show ex))
        Right bs -> Right bs

openRadSecStreamVersioned :: ClientTarget -> IO (Either Text (ClientStream, RadiusProtocolVersion))
openRadSecStreamVersioned = openRadSecStreamVersionedWithTimeout 10000

openRadSecStreamVersionedWithTimeout :: Int -> ClientTarget -> IO (Either Text (ClientStream, RadiusProtocolVersion))
openRadSecStreamVersionedWithTimeout connectTimeoutMs target = do
  eParams <- buildBasicClientTlsParams (ctHost target) (ctPort target) (ctTls target)
  case eParams of
    Left err -> pure (Left err)
    Right (tlsParams, requireAlpn, offeredAlpn) -> mask $ \restore -> do
      eDial <- restore (dialTcpHappyEyeballs connectTimeoutMs (ctHost target) (ctPort target))
      case eDial of
        Left err -> pure (Left err)
        Right (sock, _) -> do
          let closeQuietly s = Sock.close s `catchSync` (\_ -> pure ())
          eRes <- trySync $
            ( do
                ctx <- TLS.contextNew sock tlsParams `onException` closeQuietly sock
                ( do
                    mDone <- restore (timeout (connectTimeoutMs * 1000) (TLS.handshake ctx))
                    case mDone of
                      Just () -> pure ()
                      Nothing -> ioError (userError "RadSec client TLS handshake timed out")
                    mAlpn <- TLS.getNegotiatedProtocol ctx
                    when (requireAlpn && maybe True (`notElem` offeredAlpn) mAlpn) $
                      ioError (userError "RadSec peer did not negotiate a required ALPN protocol")
                    let protoVer =
                          if mAlpn == Just "radius/1.1"
                            then Radius11
                            else Radius10
                    when (protoVer == Radius11) $ do
                      mVer <- fmap TLS.infoVersion <$> TLS.contextGetInformation ctx
                      when (mVer /= Just TLS.TLS13) $
                        ioError (userError "RFC 9765 §3.4 requires TLS 1.3 or later for radius/1.1")
                    cs <- mkTlsClientStream ctx sock
                    pure (cs, protoVer)
                  )
                  `onException` ( (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
                                    `finally` closeQuietly sock
                                )
            )
          pure $ case eRes of
            Left ex -> Left ("RadSec connect failed: " <> T.pack (show ex))
            Right ok -> Right ok

sendStreamClientVersioned ::
  ClientTarget ->
  RetransmitPolicy ->
  (RadiusProtocolVersion -> Either Text Packet) ->
  (Int -> Int -> IO ()) ->
  (ClientTarget -> IO (Either Text (ClientStream, RadiusProtocolVersion))) ->
  IO (Either Text (RadiusProtocolVersion, Packet, Packet, Int))
sendStreamClientVersioned target policy buildForVer onAttempt openFn = do
  startNs <- getMonotonicTimeNSec
  loop startNs 1 0 Nothing
  where
    loop startNs attempt prevDelay mLastErr = do
      nowNs <- getMonotonicTimeNSec
      let elapsedMs :: Int
          elapsedMs = if nowNs >= startNs then fromIntegral ((nowNs - startNs) `div` 1_000_000) else 0
      if not (shouldContinueRetransmit policy attempt elapsedMs)
        then pure (Left (fromMaybe "Stream request timed out" mLastErr))
        else do
          u <- sampleUnitJitter
          let plannedMs = nextRetransmitDelayMs policy attempt prevDelay u
          case clampToRemainingDuration policy elapsedMs plannedMs of
            Nothing -> pure (Left (fromMaybe "Stream request reached MRD" mLastErr))
            Just waitMs -> do
              onAttempt attempt waitMs
              eOne <- tryOnce waitMs
              case eOne of
                Right (ver, reqPkt, respPkt) -> pure (Right (ver, reqPkt, respPkt, attempt - 1))
                Left err -> loop startNs (attempt + 1) plannedMs (Just err)

    tryOnce waitMs = do
      mRes <- timeout (max 50 waitMs * 1000) $
        bracket
          (openFn target)
          (either (const (pure ())) (\(s, _) -> csClose s `catchSync` (\_ -> pure ())))
          $ \eConn ->
            case eConn of
              Left err -> pure (Left err)
              Right (s, ver) ->
                case buildForVer ver of
                  Left err -> pure (Left err)
                  Right reqPkt ->
                    let eWire =
                          case ver of
                            Radius11 -> encodeRadius11PacketWithMaxLen maxStreamPacketLength reqPkt
                            Radius10 -> encodePacketWithMaxLen maxStreamPacketLength reqPkt
                     in case eWire of
                          Left err -> pure (Left ("Invalid stream request packet: " <> T.pack (show err)))
                          Right wire -> do
                            eIo <- trySync $ do
                              csSendAll s wire
                              recvFramedClient maxStreamPacketLength s
                            case eIo of
                              Left ex -> pure (Left ("Stream I/O failed: " <> T.pack (show ex)))
                              Right (Left err) -> pure (Left err)
                              Right (Right raw) ->
                                let eDec =
                                      case ver of
                                        Radius11 -> decodeRadius11PacketWithMaxLen maxStreamPacketLength raw
                                        Radius10 -> decodePacketWithMaxLen maxStreamPacketLength raw
                                 in case eDec of
                                      Left err -> pure (Left ("Invalid RADIUS response: " <> T.pack (show err)))
                                      Right pkt -> pure (Right (ver, reqPkt, pkt))
      pure $ case mRes of
        Nothing -> Left "Stream request timed out"
        Just res -> res

-- | Pretty-print a RADIUS response packet, verification status, RTT, and decoded AVPs.
formatResponseText ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  ClientExchangeResult ->
  Text
formatResponseText dict secret reqAuth res =
  let resp = cerResponse res
      authStatus = if cerResponseAuthValid res then "valid" else "INVALID"
      maStatus =
        case cerMessageAuthValid res of
          Nothing -> "absent"
          Just True -> "valid"
          Just False -> "INVALID"
      respLen = either (const 0) BS.length (encodePacketWithMaxLen maxStreamPacketLength resp)
      header =
        T.pack $
          printf
            "Received %s (Id %d, %d bytes, %.2f ms, attempts=%d, retransmits=%d, resp-auth=%s, msg-auth=%s)"
            (show (pktCode resp))
            (fromIntegral (pktId resp) :: Int)
            respLen
            (cerElapsedMs res)
            (cerAttempts res)
            (cerRetransmits res)
            (authStatus :: String)
            (maStatus :: String)
      attrLines = map formatOneAvp (decodeResponseAvps dict secret reqAuth resp)
   in T.unlines (header : attrLines)
  where
    formatOneAvp (name, val) = "  " <> name <> " = " <> val

-- | Format a RADIUS exchange result as compact JSON for automation/scripting.
formatResponseJson ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  ClientExchangeResult ->
  ByteString
formatResponseJson dict secret reqAuth res =
  let resp = cerResponse res
      attrs = decodeResponseAvps dict secret reqAuth resp
   in BL.toStrict $
        encode $
          object
            [ "code" .= show (pktCode resp)
            , "code_num" .= codeToWord8 (pktCode resp)
            , "id" .= pktId resp
            , "attempts" .= cerAttempts res
            , "retransmits" .= cerRetransmits res
            , "elapsed_ms" .= cerElapsedMs res
            , "response_auth_valid" .= cerResponseAuthValid res
            , "response_code_valid" .= cerResponseCodeValid res
            , "message_auth_valid" .= cerMessageAuthValid res
            , "attributes" .= [object ["name" .= k, "value" .= v] | (k, v) <- attrs]
            ]

-- | Decode all response AVPs into @(name, formattedValue)@ pairs, decrypting each
-- encrypted attribute occurrence individually using the request authenticator and shared secret.
decodeResponseAvps :: Dictionary -> SharedSecret -> Authenticator -> Packet -> [(Text, Text)]
decodeResponseAvps dict secret reqAuth resp =
  go Map.empty Map.empty (decodeAllAttrs dict resp)
  where
    go _ _ [] = []
    go cache idxMap (d : rest) =
      case d of
        DecodedUnknown (RawAvp t v) ->
          ("Attr-" <> T.pack (show t), "0x" <> bytesToHex v) : go cache idxMap rest
        DecodedKnown ad av ->
          case flagEncrypt (adFlags ad) of
            EncryptNone ->
              (adName ad, renderValue (adName ad) av) : go cache idxMap rest
            _ ->
              let oid = adOid ad
                  occIdx = Map.findWithDefault 0 oid idxMap
                  idxMap' = Map.insert oid (occIdx + 1) idxMap
                  (vals, cache') =
                    case Map.lookup oid cache of
                      Just cached -> (cached, cache)
                      Nothing ->
                        let decoded =
                              case getDecryptedAttrs dict oid secret reqAuth resp of
                                Right xs -> xs
                                Left _ -> []
                         in (decoded, Map.insert oid decoded cache)
                  rendered =
                    case drop occIdx vals of
                      ((Just tag, plain) : _) -> T.pack (show tag) <> ":" <> TE.decodeUtf8Lenient plain
                      ((Nothing, plain) : _) -> TE.decodeUtf8Lenient plain
                      [] -> renderValue (adName ad) av
               in (adName ad, rendered) : go cache' idxMap' rest

    renderValue aName av =
      case av of
        ValOctets bs -> "0x" <> bytesToHex bs
        ValTagged t (ValOctets bs) -> T.pack (show t) <> ":0x" <> bytesToHex bs
        _ -> formatAttrValue dict aName av

bytesToHex :: ByteString -> Text
bytesToHex = T.pack . concatMap hexByte . BS.unpack
  where
    hexByte :: Word8 -> String
    hexByte = printf "%02x"
