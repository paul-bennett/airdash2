{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.Auth
-- Description : Pure PAP, CHAP, and stored password hash verification
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure, constant-time RFC 2865 §5.2 PAP and §5.3 CHAP credential verification
-- helpers together with SHA-256 / salted-SHA-256 stored password hash checks.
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

    -- * Pure Stored Password Hash Verification
  , sha256Hex
  , verifyPasswordHash
  ) where

import Crypto.Hash (Digest, SHA256 (..), hashWith)
import Data.ByteArray (convert)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word8)
import Network.ProtoDict.Compile (lookupByName)
import Network.ProtoDict.Types (AttrDef (..), AttrOid (..), Dictionary, EncryptMethod (..))
import Network.Radius'.Crypto (constTimeEq, getDecryptedAttrs, md5)
import Network.Radius'.Types
import Numeric (showHex)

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
-- using constant-time equality. Requires @Access-Request@ packet code and at most
-- one @User-Password@ attribute.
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
        Just provided -> constTimeEq provided expectedPlain

-- | Pure RFC 9765 §5.1.1 MD5-free PAP verification for RADIUS/1.1 over TLS 1.3.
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
        Just provided -> constTimeEq provided expectedPlain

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

-- | Pure constant-time verification against a stored password hash specification:
--
--   * @plain:<cleartext>@
--   * @sha256:<hex-digest>@
--   * @salted-sha256:<salt>:<hex-digest>@ (computes @SHA256(salt || password)@; splits on the last @:@ so salts may contain colons)
verifyPasswordHash :: Text -> ByteString -> Bool
verifyPasswordHash spec provided =
  case T.stripPrefix "plain:" spec of
    Just expected -> constTimeEq provided (TE.encodeUtf8 expected)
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
