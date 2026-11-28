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
  ( -- * Pure PAP Authentication (RFC 2865 §5.2)
    extractPapPassword
  , verifyPap

    -- * Pure CHAP Authentication (RFC 2865 §5.3)
  , computeChapResponse
  , verifyChap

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
import Network.ProtoDict.Types (AttrDef (..), AttrOid (..), Dictionary)
import Network.Radius'.Crypto (constTimeEq, getDecryptedAttr, md5)
import Network.Radius'.Types
import Numeric (showHex)

-- | Decrypt and extract the cleartext PAP @User-Password@ (Attr 2) from an
-- @Access-Request@ packet using the dictionary and client 't:SharedSecret'.
extractPapPassword ::
  Dictionary ->
  SharedSecret ->
  Packet ->
  Either CryptoError (Maybe ByteString)
extractPapPassword dict secret pkt =
  let oid =
        case lookupByName "User-Password" dict of
          Just def -> adOid def
          Nothing -> StandardAttr 2
   in case getDecryptedAttr dict oid secret (pktAuthenticator pkt) pkt of
        Left (CodecCryptoError ce) -> Left ce
        Left other -> Left (CryptoCodecError (T.pack (show other)))
        Right Nothing -> Right Nothing
        Right (Just (_, plain)) -> Right (Just plain)

-- | Pure RFC 2865 §5.2 PAP verification against an expected cleartext password
-- using constant-time equality.
verifyPap ::
  Dictionary ->
  SharedSecret ->
  Packet ->
  ByteString ->
  Either CryptoError Bool
verifyPap dict secret pkt expectedPlain = do
  mPlain <- extractPapPassword dict secret pkt
  pure $ case mPlain of
    Nothing -> False
    Just provided -> constTimeEq provided expectedPlain

-- | Compute the 16-byte MD5 CHAP response per RFC 2865 §5.3:
-- @MD5(CHAP-Ident || secret || CHAP-Challenge)@.
computeChapResponse :: Word8 -> ByteString -> ByteString -> ByteString
computeChapResponse chapId secret challenge =
  md5 (BS.cons chapId (secret <> challenge))

-- | Pure RFC 2865 §5.3 CHAP verification.
-- Reads @CHAP-Password@ (1-byte ident + 16-byte hash) and @CHAP-Challenge@
-- (falling back to the 16-byte Request Authenticator if Attr 60 is absent).
verifyChap :: Dictionary -> Packet -> ByteString -> Bool
verifyChap dict pkt expectedSecret =
  let chapPwCode = resolveStdCode dict "CHAP-Password" 3
      chapChalCode = resolveStdCode dict "CHAP-Challenge" 60
      mChapPw = [avpValue a | a <- pktAvps pkt, avpType a == chapPwCode]
      challenge =
        case [avpValue a | a <- pktAvps pkt, avpType a == chapChalCode] of
          (c : _) -> c
          [] -> unAuthenticator (pktAuthenticator pkt)
   in case mChapPw of
        (raw : _) | BS.length raw == 17 ->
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
--   * @salted-sha256:<salt>:<hex-digest>@ (computes @SHA256(salt || password)@)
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
              case T.splitOn ":" rest of
                [saltTxt, hexDigest] ->
                  let computed = sha256Hex (TE.encodeUtf8 saltTxt <> provided)
                   in constTimeEq (TE.encodeUtf8 computed) (TE.encodeUtf8 (T.toLower hexDigest))
                _ -> False
            Nothing -> False
