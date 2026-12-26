{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.Auth
-- Description : Pure PAP, CHAP, and stored password hash verification (Argon2id, scrypt, PBKDF2, bcrypt)
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure, constant-time RFC 2865 §5.2 PAP and §5.3 CHAP credential verification
-- helpers together with DoS-bounded PHC \/ modular crypt KDF verification
-- (Argon2id\/i\/d, scrypt, PBKDF2-HMAC-SHA256\/SHA512, bcrypt) and legacy
-- SHA-256 \/ salted-SHA-256 stored password hash checks.
module Network.Radius'.Auth
  ( -- * Pure PAP Authentication (RFC 2865 §5.2 & RFC 9765 §5.1.1)
    extractPapPassword
  , extractPapPasswordRadius11
  , verifyPap
  , verifyPapRadius11

    -- * Pure CHAP Authentication (RFC 2865 §5.3 & RFC 9765 §5.1.2)
  , computeChapResponse
  , verifyChap
  , verifyChapStrict

    -- * Pure Stored Password Hash Verification & KDF Formatters
  , constTimePasswordEq
  , sha256Hex
  , formatArgon2idHash
  , formatScryptHash
  , formatPbkdf2Sha256Hash
  , formatPbkdf2Sha512Hash
  , formatBcryptHash
  , verifyPasswordHash
  ) where

import Crypto.Error (CryptoFailable (..))
import Crypto.Hash (Digest, SHA256 (..), hashWith)
import Crypto.KDF.Argon2 qualified as Argon2
import Crypto.KDF.BCrypt qualified as BCrypt
import Crypto.KDF.PBKDF2 qualified as PBKDF2
import Crypto.KDF.Scrypt qualified as Scrypt
import Crypto.MAC.HMAC (HMAC (..), hmac)
import Data.Bits (bit)
import Data.ByteArray (constEq, convert)
import Data.ByteArray.Encoding (Base (Base64), convertFromBase, convertToBase)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Char (isDigit)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word32, Word64, Word8)
import Network.ProtoDict.Compile (lookupByName)
import Network.ProtoDict.Types (AttrDef (..), AttrOid (..), Dictionary, EncryptMethod (..))
import Network.Radius'.Crypto (constTimeEq, getDecryptedAttrs, md5)
import Network.Radius'.Types
import Numeric (showHex)
import Text.Read (readMaybe)

-- | Constant-time password equality that hides plaintext password length by
-- comparing fixed 32-byte domain-separated HMAC-SHA256 tags with 'constEq'
-- instead of short-circuiting on 'BS.length'.
constTimePasswordEq :: ByteString -> ByteString -> Bool
constTimePasswordEq a b =
  let key :: ByteString
      key = "airdash-const-time-password-eq-v1"
      tagA :: ByteString
      tagA = convert (hmacGetDigest (hmac key a :: HMAC SHA256))
      tagB :: ByteString
      tagB = convert (hmacGetDigest (hmac key b :: HMAC SHA256))
   in constEq tagA tagB

-- | Decrypt and extract the single cleartext PAP @User-Password@ (Attr 2) from an
-- @Access-Request@ packet using the dictionary and client 't:SharedSecret'.
-- Returns @Right Nothing@ for non-@Access-Request@ packets and fails closed on
-- duplicate @User-Password@ attributes.
extractPapPassword ::
  Dictionary ->
  SharedSecret ->
  Packet ->
  Either CryptoError (Maybe ByteString)
extractPapPassword dict secret pkt
  | pktCode pkt /= AccessRequest = Right Nothing
  | otherwise =
      let oid =
            case lookupByName "User-Password" dict of
              Just def -> adOid def
              Nothing -> StandardAttr 2
       in case getDecryptedAttrs dict oid secret (pktAuthenticator pkt) pkt of
            Left (CodecCryptoError ce) -> Left ce
            Left other -> Left (CryptoCodecError (T.pack (show other)))
            Right [] -> Right Nothing
            Right [(_, plain)] -> Right (Just plain)
            Right _ -> Left (CryptoCodecError "Duplicate User-Password attribute in Access-Request")

-- | Extract the single plaintext PAP @User-Password@ (Attr 2) from an RFC 9765
-- RADIUS/1.1 @Access-Request@ (zero MD5; RFC 9765 §5.1.1 permits 1..128 octets
-- directly inside TLS 1.3).
extractPapPasswordRadius11 ::
  Dictionary ->
  Packet ->
  Either CryptoError (Maybe ByteString)
extractPapPasswordRadius11 dict pkt
  | pktCode pkt /= AccessRequest = Right Nothing
  | otherwise =
      let pwCode = resolveStdCode dict "User-Password" 2
          vals = [avpValue a | a <- pktAvps pkt, avpType a == pwCode]
       in case vals of
            [] -> Right Nothing
            [plain]
              | BS.length plain > 128 ->
                  Left (CryptoInvalidCiphertext EncryptUserPassword "RADIUS/1.1 User-Password exceeds 128-octet limit")
              | otherwise -> Right (Just plain)
            _ -> Left (CryptoCodecError "Duplicate User-Password attribute in Access-Request")

-- | Pure RFC 2865 §5.2 PAP verification against an expected cleartext password
-- using length-hiding constant-time equality ('constTimePasswordEq'). Requires
-- @Access-Request@ packet code and at most one @User-Password@ attribute.
verifyPap ::
  Dictionary ->
  SharedSecret ->
  Packet ->
  ByteString ->
  Either CryptoError Bool
verifyPap dict secret pkt expectedPlain
  | pktCode pkt /= AccessRequest = Right False
  | otherwise = do
      mPlain <- extractPapPassword dict secret pkt
      pure $ case mPlain of
        Nothing -> False
        Just provided -> constTimePasswordEq provided expectedPlain

-- | Pure RFC 9765 §5.1.1 MD5-free PAP verification for RADIUS/1.1 over TLS 1.3
-- using length-hiding constant-time equality ('constTimePasswordEq').
verifyPapRadius11 ::
  Dictionary ->
  Packet ->
  ByteString ->
  Either CryptoError Bool
verifyPapRadius11 dict pkt expectedPlain
  | pktCode pkt /= AccessRequest = Right False
  | otherwise = do
      mPlain <- extractPapPasswordRadius11 dict pkt
      pure $ case mPlain of
        Nothing -> False
        Just provided -> constTimePasswordEq provided expectedPlain

-- | Compute the 16-byte MD5 CHAP response per RFC 2865 §5.3:
-- @MD5(CHAP-Ident || secret || CHAP-Challenge)@.
computeChapResponse :: Word8 -> ByteString -> ByteString -> ByteString
computeChapResponse chapId secret challenge =
  md5 (BS.cons chapId (secret <> challenge))

-- | Pure RFC 2865 §5.3 CHAP verification.
-- Requires @Access-Request@, a single 17-byte @CHAP-Password@ (1-byte ident + 16-byte hash),
-- and at most one non-empty @CHAP-Challenge@ (falling back to the 16-byte Request
-- Authenticator if Attr 60 is absent).
verifyChap :: Dictionary -> Packet -> ByteString -> Bool
verifyChap = verifyChapWith True

-- | Pure RFC 9765 §5.1.2 strict CHAP verification requiring an explicit
-- @CHAP-Challenge@ (Attr 60) attribute (never falling back to the 16-byte
-- RADIUS/1.1 Token).
verifyChapStrict :: Dictionary -> Packet -> ByteString -> Bool
verifyChapStrict = verifyChapWith False

verifyChapWith :: Bool -> Dictionary -> Packet -> ByteString -> Bool
verifyChapWith allowReqAuthFallback dict pkt expectedSecret
  | pktCode pkt /= AccessRequest = False
  | otherwise =
      let chapPwCode = resolveStdCode dict "CHAP-Password" 3
          chapChalCode = resolveStdCode dict "CHAP-Challenge" 60
          chapPws = [avpValue a | a <- pktAvps pkt, avpType a == chapPwCode]
          chapChals = [avpValue a | a <- pktAvps pkt, avpType a == chapChalCode]
          mChallenge =
            case chapChals of
              []
                | allowReqAuthFallback ->
                    let ra = unAuthenticator (pktAuthenticator pkt)
                     in if BS.length ra == 16 then Just ra else Nothing
                | otherwise -> Nothing
              [c] | not (BS.null c) -> Just c
              _ -> Nothing
       in case (chapPws, mChallenge) of
            ([raw], Just challenge) | BS.length raw == 17 ->
              let chapId = BS.index raw 0
                  providedHash = BS.drop 1 raw
                  expectedHash = computeChapResponse chapId expectedSecret challenge
               in constTimeEq providedHash expectedHash
            _ -> False

resolveStdCode :: Dictionary -> Text -> Word8 -> Word8
resolveStdCode dict name fallback =
  case lookupByName name dict of
    Just AttrDef {adOid = StandardAttr w} -> w
    _ -> fallback

-- | Compute lower-case hexadecimal SHA-256 digest of a strict 'ByteString'.
sha256Hex :: ByteString -> Text
sha256Hex bs =
  let raw :: ByteString
      raw = convert (hashWith SHA256 bs :: Digest SHA256)
   in T.pack (concatMap toHex2 (BS.unpack raw))
  where
    toHex2 :: Word8 -> String
    toHex2 w =
      let s = showHex w ""
       in if length s == 1 then '0' : s else s

-- ---------------------------------------------------------------------------
-- DoS-Bounded PHC & Modular Crypt KDF Helpers
-- ---------------------------------------------------------------------------

maxArgon2MemKiB :: Word32
maxArgon2MemKiB = 262144 -- 256 MiB

maxArgon2Iters :: Word32
maxArgon2Iters = 64

maxArgon2Par :: Word32
maxArgon2Par = 16

maxScryptLogN :: Word8
maxScryptLogN = 20

maxScryptMemBytes :: Integer
maxScryptMemBytes = 256 * 1024 * 1024 -- 256 MiB

maxPbkdf2Iters :: Int
maxPbkdf2Iters = 5_000_000

minBcryptCost :: Int
minBcryptCost = 4

maxBcryptCost :: Int
maxBcryptCost = 16

encodePhcB64 :: ByteString -> Text
encodePhcB64 bs =
  T.dropWhileEnd (== '=') (TE.decodeLatin1 (convertToBase Base64 bs))

decodePhcB64 :: Text -> Maybe ByteString
decodePhcB64 raw
  | T.null stripped = Nothing
  | rem4 == 1 = Nothing
  | otherwise =
      let pad = case rem4 of
            0 -> ""
            2 -> "=="
            _ -> "="
       in either (const Nothing) Just (convertFromBase Base64 (TE.encodeUtf8 (stripped <> pad)))
  where
    stripped = T.dropWhileEnd (== '=') raw
    rem4 = T.length stripped `mod` 4

validSaltAndHashLen :: Int -> Int -> Bool
validSaltAndHashLen saltLen hashLen =
  saltLen >= 8 && saltLen <= 64 && hashLen >= 16 && hashLen <= 64

-- | Format an Argon2id PHC string (@$argon2id$v=19$m=\<memKiB\>,t=\<iters\>,p=\<par\>$\<b64-salt\>$\<b64-hash\>@)
-- using explicit parameters and salt. Enforces RFC 9106 and DoS resource bounds.
formatArgon2idHash ::
  Word32 -> -- ^ Memory cost in KiB (@8..262144@, @>= 8 * parallelism@)
  Word32 -> -- ^ Time cost \/ iterations (@1..64@)
  Word32 -> -- ^ Parallelism (@1..16@)
  Int -> -- ^ Output hash length in octets (@16..64@)
  ByteString -> -- ^ Salt (@8..64@ octets)
  ByteString -> -- ^ Password
  Either Text Text
formatArgon2idHash memKiB iters par hashLen salt pw
  | iters < 1 || iters > maxArgon2Iters = Left "Argon2id iterations out of range (1..64)"
  | par < 1 || par > maxArgon2Par = Left "Argon2id parallelism out of range (1..16)"
  | memKiB < 8 * par || memKiB > maxArgon2MemKiB = Left "Argon2id memory out of range (8*p..262144 KiB)"
  | not (validSaltAndHashLen (BS.length salt) hashLen) = Left "Argon2id salt (8..64B) or hash length (16..64B) out of range"
  | otherwise =
      let opts =
            Argon2.Options
              { Argon2.iterations = iters
              , Argon2.memory = memKiB
              , Argon2.parallelism = par
              , Argon2.variant = Argon2.Argon2id
              , Argon2.version = Argon2.Version13
              }
       in case Argon2.hash opts pw salt hashLen of
            CryptoPassed (digest :: ByteString) ->
              Right $
                "$argon2id$v=19$m="
                  <> T.pack (show memKiB)
                  <> ",t="
                  <> T.pack (show iters)
                  <> ",p="
                  <> T.pack (show par)
                  <> "$"
                  <> encodePhcB64 salt
                  <> "$"
                  <> encodePhcB64 digest
            CryptoFailed err -> Left ("Argon2id hashing failed: " <> T.pack (show err))

-- | Format a scrypt PHC string (@$scrypt$ln=\<logN\>,r=\<r\>,p=\<p\>$\<b64-salt\>$\<b64-hash\>@)
-- using explicit parameters and salt. Enforces RFC 7914 and 256 MiB DoS bounds.
formatScryptHash ::
  Word8 -> -- ^ @log2(N)@ (@1..20@)
  Int -> -- ^ Block size @r@ (@1..32@)
  Int -> -- ^ Parallelism @p@ (@1..16@)
  Int -> -- ^ Output hash length in octets (@16..64@)
  ByteString -> -- ^ Salt (@8..64@ octets)
  ByteString -> -- ^ Password
  Either Text Text
formatScryptHash logN r p hashLen salt pw
  | logN < 1 || logN > maxScryptLogN = Left "scrypt logN out of range (1..20)"
  | r < 1 || r > 32 = Left "scrypt r out of range (1..32)"
  | p < 1 || p > 16 = Left "scrypt p out of range (1..16)"
  | 128 * (2 ^ (fromIntegral logN :: Int)) * fromIntegral r * fromIntegral p > maxScryptMemBytes =
      Left "scrypt memory footprint exceeds 256 MiB DoS cap"
  | not (validSaltAndHashLen (BS.length salt) hashLen) = Left "scrypt salt (8..64B) or hash length (16..64B) out of range"
  | otherwise =
      let nVal :: Word64
          nVal = bit (fromIntegral logN)
          params = Scrypt.Parameters nVal r p hashLen
       in case Scrypt.tryGenerate params pw salt of
            CryptoPassed (digest :: ByteString) ->
              Right $
                "$scrypt$ln="
                  <> T.pack (show logN)
                  <> ",r="
                  <> T.pack (show r)
                  <> ",p="
                  <> T.pack (show p)
                  <> "$"
                  <> encodePhcB64 salt
                  <> "$"
                  <> encodePhcB64 digest
            CryptoFailed err -> Left ("scrypt hashing failed: " <> T.pack (show err))

-- | Format a PBKDF2-HMAC-SHA256 PHC string (@$pbkdf2-sha256$i=\<iters\>$\<b64-salt\>$\<b64-hash\>@).
formatPbkdf2Sha256Hash ::
  Int -> -- ^ Iteration count (@1..5000000@)
  Int -> -- ^ Output hash length in octets (@16..64@)
  ByteString -> -- ^ Salt (@8..64@ octets)
  ByteString -> -- ^ Password
  Either Text Text
formatPbkdf2Sha256Hash iters hashLen salt pw
  | iters < 1 || iters > maxPbkdf2Iters = Left "PBKDF2-SHA256 iterations out of range (1..5000000)"
  | not (validSaltAndHashLen (BS.length salt) hashLen) = Left "PBKDF2-SHA256 salt (8..64B) or hash length (16..64B) out of range"
  | otherwise =
      let digest :: ByteString
          digest = PBKDF2.fastPBKDF2_SHA256 (PBKDF2.Parameters iters hashLen) pw salt
       in Right $
            "$pbkdf2-sha256$i="
              <> T.pack (show iters)
              <> "$"
              <> encodePhcB64 salt
              <> "$"
              <> encodePhcB64 digest

-- | Format a PBKDF2-HMAC-SHA512 PHC string (@$pbkdf2-sha512$i=\<iters\>$\<b64-salt\>$\<b64-hash\>@).
formatPbkdf2Sha512Hash ::
  Int -> -- ^ Iteration count (@1..5000000@)
  Int -> -- ^ Output hash length in octets (@16..64@)
  ByteString -> -- ^ Salt (@8..64@ octets)
  ByteString -> -- ^ Password
  Either Text Text
formatPbkdf2Sha512Hash iters hashLen salt pw
  | iters < 1 || iters > maxPbkdf2Iters = Left "PBKDF2-SHA512 iterations out of range (1..5000000)"
  | not (validSaltAndHashLen (BS.length salt) hashLen) = Left "PBKDF2-SHA512 salt (8..64B) or hash length (16..64B) out of range"
  | otherwise =
      let digest :: ByteString
          digest = PBKDF2.fastPBKDF2_SHA512 (PBKDF2.Parameters iters hashLen) pw salt
       in Right $
            "$pbkdf2-sha512$i="
              <> T.pack (show iters)
              <> "$"
              <> encodePhcB64 salt
              <> "$"
              <> encodePhcB64 digest

-- | Format a bcrypt modular crypt string (@$2b$\<cost\>$\<salt+hash\>@) using an explicit
-- 16-octet salt. Enforces cost bounds (@4..16@).
formatBcryptHash ::
  Int -> -- ^ Cost factor (@4..16@)
  ByteString -> -- ^ 16-octet salt
  ByteString -> -- ^ Password
  Either Text Text
formatBcryptHash cost salt16 pw
  | cost < minBcryptCost || cost > maxBcryptCost = Left "bcrypt cost out of range (4..16)"
  | BS.length salt16 /= 16 = Left "bcrypt salt must be exactly 16 octets"
  | otherwise =
      case BCrypt.tryBcrypt cost salt16 pw of
        CryptoPassed (out :: ByteString) -> Right (TE.decodeLatin1 out)
        CryptoFailed err -> Left ("bcrypt hashing failed: " <> T.pack (show err))

parseStrictUint :: Read a => Text -> Maybe a
parseStrictUint t
  | T.null t || not (T.all isDigit t) = Nothing
  | otherwise = readMaybe (T.unpack t)

parseKvParams :: Text -> Maybe [(Text, Text)]
parseKvParams txt = traverse parsePair (T.splitOn "," txt)
  where
    parsePair item =
      case T.breakOn "=" item of
        (k, rest) | not (T.null k) && T.length rest >= 2 -> Just (k, T.drop 1 rest)
        _ -> Nothing

verifyArgon2Phc :: Argon2.Variant -> [Text] -> ByteString -> Bool
verifyArgon2Phc variant parts provided =
  case parts of
    [verPart, paramPart, saltB64, hashB64] ->
      case parseVersion verPart of
        Just ver -> check ver paramPart saltB64 hashB64
        Nothing -> False
    [paramPart, saltB64, hashB64] ->
      check Argon2.Version10 paramPart saltB64 hashB64
    _ -> False
  where
    parseVersion t =
      case T.stripPrefix "v=" t of
        Just "19" -> Just Argon2.Version13
        Just "16" -> Just Argon2.Version10
        _ -> Nothing

    check ver paramPart saltB64 hashB64 =
      case (parseKvParams paramPart, decodePhcB64 saltB64, decodePhcB64 hashB64) of
        (Just kvs, Just salt, Just expected)
          | validSaltAndHashLen (BS.length salt) (BS.length expected) ->
              case ( lookup "m" kvs >>= parseStrictUint
                   , lookup "t" kvs >>= parseStrictUint
                   , lookup "p" kvs >>= parseStrictUint
                   ) of
                (Just m, Just t, Just p)
                  | t >= 1
                      && t <= maxArgon2Iters
                      && p >= 1
                      && p <= maxArgon2Par
                      && m >= 8 * p
                      && m <= maxArgon2MemKiB ->
                      let opts =
                            Argon2.Options
                              { Argon2.iterations = t
                              , Argon2.memory = m
                              , Argon2.parallelism = p
                              , Argon2.variant = variant
                              , Argon2.version = ver
                              }
                       in case Argon2.hash opts provided salt (BS.length expected) of
                            CryptoPassed (computed :: ByteString) -> constTimeEq computed expected
                            CryptoFailed _ -> False
                _ -> False
        _ -> False

verifyScryptPhc :: [Text] -> ByteString -> Bool
verifyScryptPhc parts provided =
  case parts of
    [paramPart, saltB64, hashB64] ->
      case (parseKvParams paramPart, decodePhcB64 saltB64, decodePhcB64 hashB64) of
        (Just kvs, Just salt, Just expected)
          | validSaltAndHashLen (BS.length salt) (BS.length expected) ->
              case ( lookup "ln" kvs >>= parseStrictUint @Word8
                   , lookup "r" kvs >>= parseStrictUint @Int
                   , lookup "p" kvs >>= parseStrictUint @Int
                   ) of
                (Just logN, Just r, Just p)
                  | logN >= 1
                      && logN <= maxScryptLogN
                      && r >= 1
                      && r <= 32
                      && p >= 1
                      && p <= 16
                      && 128 * (2 ^ (fromIntegral logN :: Int)) * fromIntegral r * fromIntegral p <= maxScryptMemBytes ->
                      let params = Scrypt.Parameters (bit (fromIntegral logN)) r p (BS.length expected)
                       in case Scrypt.tryGenerate params provided salt of
                            CryptoPassed (computed :: ByteString) -> constTimeEq computed expected
                            CryptoFailed _ -> False
                _ -> False
        _ -> False
    _ -> False

verifyPbkdf2Phc :: Bool -> [Text] -> ByteString -> Bool
verifyPbkdf2Phc useSha512 parts provided =
  case parts of
    [paramPart, saltB64, hashB64] ->
      case (parseKvParams paramPart, decodePhcB64 saltB64, decodePhcB64 hashB64) of
        (Just kvs, Just salt, Just expected)
          | validSaltAndHashLen (BS.length salt) (BS.length expected) ->
              case lookup "i" kvs >>= parseStrictUint @Int of
                Just iters
                  | iters >= 1 && iters <= maxPbkdf2Iters ->
                      let params = PBKDF2.Parameters iters (BS.length expected)
                          computed :: ByteString
                          computed =
                            if useSha512
                              then PBKDF2.fastPBKDF2_SHA512 params provided salt
                              else PBKDF2.fastPBKDF2_SHA256 params provided salt
                       in constTimeEq computed expected
                _ -> False
        _ -> False
    _ -> False

verifyBcryptModular :: Text -> ByteString -> Bool
verifyBcryptModular spec provided =
  case T.splitOn "$" spec of
    ["", alg, costTxt, body]
      | alg `elem` ["2a", "2b", "2y"]
          && T.length costTxt == 2
          && T.length body == 53 ->
          case parseStrictUint @Int costTxt of
            Just cost
              | cost >= minBcryptCost && cost <= maxBcryptCost ->
                  BCrypt.validatePassword provided (TE.encodeUtf8 spec)
            _ -> False
    _ -> False

-- | Pure constant-time verification against a stored password hash specification:
--
--   * @\$argon2id\$v=19\$m=\<mem\>,t=\<iters\>,p=\<par\>\$\<b64-salt\>\$\<b64-hash\>@ (also @\$argon2i\$@ \/ @\$argon2d\$@)
--   * @\$scrypt\$ln=\<logN\>,r=\<r\>,p=\<p\>\$\<b64-salt\>\$\<b64-hash\>@
--   * @\$pbkdf2-sha256\$i=\<iters\>\$\<b64-salt\>\$\<b64-hash\>@ and @\$pbkdf2-sha512\$...@
--   * @\$2b\$\<cost\>\$\<salt+hash\>@ (bcrypt, also @\$2a\$@ \/ @\$2y\$@, cost @4..16@)
--   * @plain:\<cleartext\>@ (uses length-hiding 'constTimePasswordEq')
--   * @sha256:\<hex-digest\>@
--   * @salted-sha256:\<salt\>:\<hex-digest\>@ (computes @SHA256(salt || password)@; splits on the last @:@ so salts may contain colons)
verifyPasswordHash :: Text -> ByteString -> Bool
verifyPasswordHash spec provided
  | "$" `T.isPrefixOf` spec =
      case T.splitOn "$" spec of
        ("" : "argon2id" : rest) -> verifyArgon2Phc Argon2.Argon2id rest provided
        ("" : "argon2i" : rest) -> verifyArgon2Phc Argon2.Argon2i rest provided
        ("" : "argon2d" : rest) -> verifyArgon2Phc Argon2.Argon2d rest provided
        ("" : "scrypt" : rest) -> verifyScryptPhc rest provided
        ("" : "pbkdf2-sha256" : rest) -> verifyPbkdf2Phc False rest provided
        ("" : "pbkdf2-sha512" : rest) -> verifyPbkdf2Phc True rest provided
        ("" : alg : _) | alg `elem` ["2a", "2b", "2y"] -> verifyBcryptModular spec provided
        _ -> False
  | otherwise =
      case T.stripPrefix "plain:" spec of
        Just expected -> constTimePasswordEq provided (TE.encodeUtf8 expected)
        Nothing ->
          case T.stripPrefix "sha256:" spec of
            Just hexDigest ->
              constTimeEq (TE.encodeUtf8 (sha256Hex provided)) (TE.encodeUtf8 (T.toLower hexDigest))
            Nothing ->
              case T.stripPrefix "salted-sha256:" spec of
                Just rest ->
                  case T.breakOnEnd ":" rest of
                    (saltWithColon, hexDigest)
                      | not (T.null saltWithColon) && not (T.null hexDigest) ->
                          let saltTxt = T.dropEnd 1 saltWithColon
                              computed = sha256Hex (TE.encodeUtf8 saltTxt <> provided)
                           in constTimeEq (TE.encodeUtf8 computed) (TE.encodeUtf8 (T.toLower hexDigest))
                    _ -> False
                Nothing -> False
