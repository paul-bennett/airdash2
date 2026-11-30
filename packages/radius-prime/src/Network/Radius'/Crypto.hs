{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.Crypto
-- Description : RADIUS authenticators, Message-Authenticator, Blast-RADIUS, encryption, and re-keying
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure cryptographic operations for RADIUS packets: Request and Response
-- Authenticators (RFC 2865, RFC 2866, RFC 5176), @Message-Authenticator@
-- HMAC-MD5 signing and Blast-RADIUS (CVE-2024-3596) enforcement, attribute
-- encryption (@encrypt=1..3@), and dictionary-driven cross-secret re-keying.
module Network.Radius'.Crypto
  ( -- * Cryptographic Primitives
    md5
  , hmacMd5
  , constTimeEq
  , generateRequestAuthenticator

    -- * Request & Response Authenticators (RFC 2865, 2866, 5176)
  , computeAccountingRequestAuth
  , computeResponseAuth
  , verifyRequestAuth
  , verifyResponseAuth
  , signRequest
  , signResponse

    -- * Message-Authenticator, RFC 3579 EAP & Blast-RADIUS (CVE-2024-3596)
  , hasMessageAuthenticator
  , hasEapMessage
  , hasProxyState
  , isMessageAuthenticatorFirst
  , computeMessageAuthenticator
  , signMessageAuthenticator
  , verifyMessageAuthenticator
  , validateEapSecurity
  , validateBlastRadius
  , validateStrictMessageAuthenticator
  , finalizeRequest
  , finalizeResponse

    -- * Attribute Encryption (encrypt=1, 2, 3)
  , encryptUserPassword
  , decryptUserPassword
  , decryptUserPasswordRaw
  , encryptTunnelPassword
  , decryptTunnelPassword
  , encryptAscendSecret
  , decryptAscendSecret
  , encryptRawAttr
  , decryptRawAttr
  , getDecryptedAttr
  , getDecryptedAttrs
  , setEncryptedAttr
  , addEncryptedAttr

    -- * Cross-Secret Dictionary-Driven Re-Keying
  , rekeyRequestPure
  , rekeyResponsePure
  , rekeyRequest
  , rekeyResponse
  ) where

import Crypto.Hash (Digest, MD5 (..), hashWith)
import Crypto.MAC.HMAC (HMAC, hmac, hmacGetDigest)
import Crypto.Random (getRandomBytes)
import Data.Bits (shiftL, shiftR, xor, (.&.), (.|.))
import Data.ByteArray (constEq, convert)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Set qualified as Set
import Data.Text qualified as T
import Data.Word (Word16, Word8)
import Network.ProtoDict.Compile
import Network.ProtoDict.Types
import Network.Radius'.Attribute (deleteAttrDef, encodeRawDefAvps, extractRawValues)
import Network.Radius'.Extended (isShortExtended)
import Network.Radius'.Types
import Network.Radius'.Wire

-- | Compute the 16-octet raw MD5 digest of a 'ByteString'.
md5 :: ByteString -> ByteString
md5 bs = convert (hashWith MD5 bs :: Digest MD5)

-- | Compute the 16-octet raw HMAC-MD5 MAC of a message under the given key.
hmacMd5 :: ByteString -> ByteString -> ByteString
hmacMd5 key msg = convert (hmacGetDigest (hmac key msg :: HMAC MD5))

-- | Constant-time equality check for two equal-length 'ByteString' values.
constTimeEq :: ByteString -> ByteString -> Bool
constTimeEq a b = BS.length a == BS.length b && constEq a b

-- | Generate a cryptographically random 16-octet Request Authenticator via CSPRNG.
generateRequestAuthenticator :: IO Authenticator
generateRequestAuthenticator = Authenticator <$> getRandomBytes 16

-- | Compute RFC 2866 §3 / RFC 5176 §2.2 Request Authenticator for Accounting-Request,
-- CoA-Request, and Disconnect-Request: @MD5(Code + ID + Len + 16*0x00 + Attrs + Secret)@.
computeAccountingRequestAuth :: SharedSecret -> Packet -> Authenticator
computeAccountingRequestAuth (SharedSecret secret) pkt =
  let wire = encodePacket pkt {pktAuthenticator = zeroAuthenticator}
   in Authenticator (md5 (wire <> secret))

-- | Compute RFC 2865 §3 Response Authenticator:
-- @MD5(Code + ID + Len + RequestAuth + ResponseAttrs + Secret)@.
computeResponseAuth :: SharedSecret -> Authenticator -> Packet -> Authenticator
computeResponseAuth (SharedSecret secret) reqAuth pkt =
  let wire = encodePacket pkt {pktAuthenticator = reqAuth}
   in Authenticator (md5 (wire <> secret))

-- | Verify a request packet's Request Authenticator (validating the MD5 hash for
-- Accounting, CoA, and Disconnect requests, and 16-byte length for Access/Status).
verifyRequestAuth :: SharedSecret -> Packet -> Bool
verifyRequestAuth secret pkt
  | usesZeroAuthRequestHash (pktCode pkt) =
      let provided = unAuthenticator (pktAuthenticator pkt)
          expected = unAuthenticator (computeAccountingRequestAuth secret pkt)
       in BS.length provided == 16 && constTimeEq provided expected
  | otherwise = BS.length (unAuthenticator (pktAuthenticator pkt)) == 16

-- | Verify a response packet's Response Authenticator against the originating request authenticator in constant time.
verifyResponseAuth :: SharedSecret -> Authenticator -> Packet -> Bool
verifyResponseAuth secret reqAuth pkt =
  let provided = unAuthenticator (pktAuthenticator pkt)
      expected = unAuthenticator (computeResponseAuth secret reqAuth pkt)
   in BS.length provided == 16 && constTimeEq provided expected

-- | Populate the Request Authenticator on Accounting, CoA, and Disconnect requests; no-op for Access requests.
signRequest :: SharedSecret -> Packet -> Packet
signRequest secret pkt
  | usesZeroAuthRequestHash (pktCode pkt) =
      pkt {pktAuthenticator = computeAccountingRequestAuth secret pkt}
  | otherwise = pkt

-- | Compute and attach the RFC 2865 §3 Response Authenticator to a response packet.
signResponse :: SharedSecret -> Authenticator -> Packet -> Packet
signResponse secret reqAuth pkt =
  pkt {pktAuthenticator = computeResponseAuth secret reqAuth pkt}

-- Dictionary-resolved Message-Authenticator & EAP-Message OIDs (no hardcoded tables).

resolveMsgAuthCode :: Dictionary -> Word8
resolveMsgAuthCode dict =
  case lookupByName "Message-Authenticator" dict of
    Just AttrDef {adOid = StandardAttr w} -> w
    _ -> 80

resolveEapMsgCode :: Dictionary -> Word8
resolveEapMsgCode dict =
  case lookupByName "EAP-Message" dict of
    Just AttrDef {adOid = StandardAttr w} -> w
    _ -> 79

resolveProxyStateCode :: Dictionary -> Word8
resolveProxyStateCode dict =
  case lookupByName "Proxy-State" dict of
    Just AttrDef {adOid = StandardAttr w} -> w
    _ -> 33

-- | Return 'True' if the packet contains a @Message-Authenticator@ attribute (Attr 80).
hasMessageAuthenticator :: Dictionary -> Packet -> Bool
hasMessageAuthenticator dict pkt =
  let maCode = resolveMsgAuthCode dict
   in any (\a -> avpType a == maCode) (pktAvps pkt)

-- | Return 'True' if the packet contains an @EAP-Message@ attribute (Attr 79).
hasEapMessage :: Dictionary -> Packet -> Bool
hasEapMessage dict pkt =
  let eapCode = resolveEapMsgCode dict
   in any (\a -> avpType a == eapCode) (pktAvps pkt)

-- | Return 'True' if the packet contains a @Proxy-State@ attribute (Attr 33).
hasProxyState :: Dictionary -> Packet -> Bool
hasProxyState dict pkt =
  let psCode = resolveProxyStateCode dict
   in any (\a -> avpType a == psCode) (pktAvps pkt)

-- | Check whether @Message-Authenticator@ is present as the very first attribute
-- (per CVE-2024-3596 / Blast-RADIUS mitigation).
isMessageAuthenticatorFirst :: Dictionary -> Packet -> Bool
isMessageAuthenticatorFirst dict pkt =
  let maCode = resolveMsgAuthCode dict
   in case pktAvps pkt of
        (RawAvp t _ : _) -> t == maCode
        [] -> False

-- | Compute the HMAC-MD5 @Message-Authenticator@ for verification (preserving the
-- attribute's existing position if already present, or placing it first per Blast-RADIUS).
computeMessageAuthenticator :: Dictionary -> SharedSecret -> Authenticator -> Packet -> ByteString
computeMessageAuthenticator dict (SharedSecret secret) authForHmac pkt =
  let maCode = resolveMsgAuthCode dict
      zero16 = unAuthenticator zeroAuthenticator
      zeroedAvps =
        if any (\a -> avpType a == maCode) (pktAvps pkt)
          then map (\a -> if avpType a == maCode then RawAvp maCode zero16 else a) (pktAvps pkt)
          else RawAvp maCode zero16 : pktAvps pkt
      wire = encodePacket pkt {pktAuthenticator = authForHmac, pktAvps = zeroedAvps}
   in hmacMd5 secret wire

-- | Sign a packet with @Message-Authenticator@, always placing it as the **first**
-- attribute per Blast-RADIUS (CVE-2024-3596 / @draft-ietf-radext-deprecating-radius@)
-- and removing any duplicate occurrences.
signMessageAuthenticator :: Dictionary -> SharedSecret -> Authenticator -> Packet -> Packet
signMessageAuthenticator dict secret authForHmac pkt =
  let maCode = resolveMsgAuthCode dict
      zero16 = unAuthenticator zeroAuthenticator
      withoutMa = filter (\a -> avpType a /= maCode) (pktAvps pkt)
      prepPkt = pkt {pktAvps = RawAvp maCode zero16 : withoutMa}
      mac = computeMessageAuthenticator dict secret authForHmac prepPkt
   in pkt {pktAvps = RawAvp maCode mac : withoutMa}

-- | Verify a packet's single 16-octet @Message-Authenticator@ in constant time.
verifyMessageAuthenticator :: Dictionary -> SharedSecret -> Authenticator -> Packet -> Bool
verifyMessageAuthenticator dict secret authForHmac pkt =
  let maCode = resolveMsgAuthCode dict
   in case [avpValue a | a <- pktAvps pkt, avpType a == maCode] of
        [provided] | BS.length provided == 16 ->
          constTimeEq provided (computeMessageAuthenticator dict secret authForHmac pkt)
        _ -> False

-- | RFC 3579 §3.2 & RFC 5997 §3.2 enforcement:
-- Requires a valid Message-Authenticator whenever EAP-Message is present or packet is Status-Server,
-- and validates Message-Authenticator whenever present on any packet.
validateEapSecurity :: Dictionary -> SharedSecret -> Authenticator -> Packet -> Either CryptoError ()
validateEapSecurity dict secret authForHmac pkt =
  validateBlastRadius dict secret authForHmac False False pkt

-- | Full RFC 3579, RFC 5997, and Blast-RADIUS (CVE-2024-3596) @Message-Authenticator@ validation:
--
--   * Always requires valid @Message-Authenticator@ on @EAP-Message@ and @Status-Server@.
--   * When @requireMa@ is @True@, requires valid @Message-Authenticator@ on all Access packets
--     (@Access-Request@, @Access-Accept@, @Access-Reject@, @Access-Challenge@).
--   * When @limitProxyState@ is @True@, rejects @Access-Request@ carrying @Proxy-State@ without
--     @Message-Authenticator@.
--   * Whenever @Message-Authenticator@ is present on any packet, verifies it in constant time.
validateBlastRadius ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  Bool ->
  Bool ->
  Packet ->
  Either CryptoError ()
validateBlastRadius dict secret authForHmac requireMa limitProxyState pkt =
  validateStrictMessageAuthenticator dict secret authForHmac requireMa False limitProxyState pkt

-- | Strict post-Blast-RADIUS (@draft-ietf-radext-deprecating-radius@) @Message-Authenticator@
-- validation extending 'validateBlastRadius':
--
--   * When @requireMaAll@ is @True@, requires a valid @Message-Authenticator@ placed as the
--     **first** AVP on **all** packet codes (including @Accounting-*@, @CoA-*@, and @Disconnect-*@).
--   * When @requireMaAccess@ is @True@, requires a valid @Message-Authenticator@ placed as the
--     **first** AVP on all @Access-*@ packets (per CVE-2024-3596).
--   * When @limitProxyState@ is @True@, rejects @Access-Request@ carrying @Proxy-State@ without
--     @Message-Authenticator@.
validateStrictMessageAuthenticator ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  Bool ->
  Bool ->
  Bool ->
  Packet ->
  Either CryptoError ()
validateStrictMessageAuthenticator dict secret authForHmac requireMaAccess requireMaAll limitProxyState pkt =
  let isAccess = pktCode pkt `elem` [AccessRequest, AccessAccept, AccessReject, AccessChallenge]
      required =
        requireMaAll
          || hasEapMessage dict pkt
          || pktCode pkt == StatusServer
          || (requireMaAccess && isAccess)
          || (limitProxyState && pktCode pkt == AccessRequest && hasProxyState dict pkt)
      requireFirst = requireMaAll || (requireMaAccess && isAccess)
      present = hasMessageAuthenticator dict pkt
   in if required && not present
        then Left CryptoMissingMessageAuthenticator
        else
          if present
            then
              if requireFirst && not (isMessageAuthenticatorFirst dict pkt)
                then Left CryptoInvalidMessageAuthenticator
                else
                  if verifyMessageAuthenticator dict secret authForHmac pkt
                    then Right ()
                    else Left CryptoInvalidMessageAuthenticator
            else Right ()

-- | Finalize an outgoing request by signing @Message-Authenticator@ (when requested or required)
-- and computing the Request Authenticator for Accounting/CoA/Disconnect packets.
finalizeRequest :: Dictionary -> SharedSecret -> Bool -> Packet -> Packet
finalizeRequest dict secret includeMa pkt =
  let needMa = includeMa || hasEapMessage dict pkt || pktCode pkt == StatusServer || hasMessageAuthenticator dict pkt
      authForHmac =
        if usesZeroAuthRequestHash (pktCode pkt)
          then zeroAuthenticator
          else pktAuthenticator pkt
      withMa =
        if needMa
          then signMessageAuthenticator dict secret authForHmac pkt
          else pkt
   in signRequest secret withMa

-- | Finalize an outgoing response by signing @Message-Authenticator@ (when requested or required)
-- and computing the RFC 2865 §3 Response Authenticator.
finalizeResponse :: Dictionary -> SharedSecret -> Authenticator -> Bool -> Packet -> Packet
finalizeResponse dict secret reqAuth includeMa pkt =
  let needMa = includeMa || hasEapMessage dict pkt || hasMessageAuthenticator dict pkt
      withMa =
        if needMa
          then signMessageAuthenticator dict secret reqAuth pkt
          else pkt
   in signResponse secret reqAuth withMa

-- Pure Attribute Encryption (encrypt=1, 2, 3)

xorBS :: ByteString -> ByteString -> ByteString
xorBS a b = BS.pack (BS.zipWith xor a b)

splitBlocks16 :: ByteString -> [ByteString]
splitBlocks16 bs
  | BS.null bs = []
  | otherwise =
      let (blk, rest) = BS.splitAt 16 bs
       in blk : splitBlocks16 rest

-- | Encrypt a plaintext password using RFC 2865 §5.2 @User-Password@ hiding (@encrypt=1@).
encryptUserPassword :: SharedSecret -> Authenticator -> ByteString -> Either CryptoError ByteString
encryptUserPassword (SharedSecret secret) (Authenticator reqAuth) plain
  | BS.length reqAuth /= 16 = Left (CryptoInvalidAuthenticatorLength (BS.length reqAuth))
  | otherwise =
      let padded = padTo16 plain
          go _ [] = []
          go prev (p : ps) =
            let b = md5 (secret <> prev)
                c = xorBS p b
             in c : go c ps
       in Right (BS.concat (go reqAuth (splitBlocks16 padded)))
  where
    padTo16 bs
      | BS.null bs = BS.replicate 16 0
      | otherwise =
          let r = BS.length bs `mod` 16
           in if r == 0 then bs else bs <> BS.replicate (16 - r) 0

-- | Decrypt an RFC 2865 §5.2 @User-Password@ ciphertext (@encrypt=1@) without stripping trailing NUL padding.
decryptUserPasswordRaw :: SharedSecret -> Authenticator -> ByteString -> Either CryptoError ByteString
decryptUserPasswordRaw (SharedSecret secret) (Authenticator reqAuth) cipher
  | BS.length reqAuth /= 16 = Left (CryptoInvalidAuthenticatorLength (BS.length reqAuth))
  | BS.null cipher || BS.length cipher `mod` 16 /= 0 =
      Left (CryptoInvalidCiphertext EncryptUserPassword "Ciphertext must be non-empty multiple of 16 bytes")
  | otherwise =
      let go _ [] = []
          go prev (c : cs) =
            let b = md5 (secret <> prev)
                p = xorBS c b
             in p : go c cs
       in Right (BS.concat (go reqAuth (splitBlocks16 cipher)))

-- | Decrypt an RFC 2865 §5.2 @User-Password@ ciphertext (@encrypt=1@) and strip trailing NUL padding.
decryptUserPassword :: SharedSecret -> Authenticator -> ByteString -> Either CryptoError ByteString
decryptUserPassword secret reqAuth cipher =
  fst . BS.spanEnd (== 0) <$> decryptUserPasswordRaw secret reqAuth cipher

-- | Encrypt a plaintext secret using RFC 2868 §3.5 / RFC 2548 salted @Tunnel-Password@ hiding (@encrypt=2@).
encryptTunnelPassword ::
  SharedSecret ->
  Authenticator ->
  ByteString ->
  Maybe Word8 ->
  ByteString ->
  Either CryptoError ByteString
encryptTunnelPassword (SharedSecret secret) (Authenticator reqAuth) saltRaw mTag plain
  | BS.length reqAuth /= 16 = Left (CryptoInvalidAuthenticatorLength (BS.length reqAuth))
  | BS.length saltRaw /= 2 = Left (CryptoInvalidSalt "Salt must be exactly 2 bytes")
  | BS.length plain > 255 = Left (CryptoInvalidCiphertext EncryptTunnelPassword "Plaintext exceeds 255 bytes")
  | otherwise =
      let salt = BS.pack [BS.index saltRaw 0 .|. 0x80, BS.index saltRaw 1]
          lenPrefixed = BS.cons (fromIntegral (BS.length plain)) plain
          remLen = BS.length lenPrefixed `mod` 16
          padded = if remLen == 0 then lenPrefixed else lenPrefixed <> BS.replicate (16 - remLen) 0
          go _ _ [] = []
          go True _ (p : ps) =
            let c = xorBS p (md5 (secret <> reqAuth <> salt))
             in c : go False c ps
          go False prev (p : ps) =
            let c = xorBS p (md5 (secret <> prev))
             in c : go False c ps
          encBody = salt <> BS.concat (go True BS.empty (splitBlocks16 padded))
       in Right (maybe encBody (`BS.cons` encBody) mTag)

-- | Decrypt an RFC 2868 §3.5 / RFC 2548 salted @Tunnel-Password@ ciphertext (@encrypt=2@),
-- returning the optional RFC 2868 tag and recovered plaintext.
decryptTunnelPassword ::
  Bool ->
  SharedSecret ->
  Authenticator ->
  ByteString ->
  Either CryptoError (Maybe Word8, ByteString)
decryptTunnelPassword hasTag (SharedSecret secret) (Authenticator reqAuth) raw
  | BS.length reqAuth /= 16 = Left (CryptoInvalidAuthenticatorLength (BS.length reqAuth))
  | otherwise = do
      (mTag, body) <-
        if hasTag
          then case BS.uncons raw of
            Nothing -> Left (CryptoInvalidCiphertext EncryptTunnelPassword "Empty tagged ciphertext")
            Just (t, rest) -> Right (Just t, rest)
          else Right (Nothing, raw)
      if BS.length body < 18 || (BS.length body - 2) `mod` 16 /= 0
        then Left (CryptoInvalidCiphertext EncryptTunnelPassword "Invalid salt+ciphertext length")
        else do
          let (salt, cipher) = BS.splitAt 2 body
              go _ _ [] = []
              go True _ (c : cs) =
                let p = xorBS c (md5 (secret <> reqAuth <> salt))
                 in p : go False c cs
              go False prev (c : cs) =
                let p = xorBS c (md5 (secret <> prev))
                 in p : go False c cs
              plainPadded = BS.concat (go True BS.empty (splitBlocks16 cipher))
          case BS.uncons plainPadded of
            Nothing -> Left (CryptoInvalidCiphertext EncryptTunnelPassword "Empty decrypted buffer")
            Just (pLenW, rest) ->
              let pLen = fromIntegral pLenW :: Int
               in if pLen > BS.length rest
                    then Left (CryptoInvalidCiphertext EncryptTunnelPassword "Declared plaintext length exceeds block")
                    else Right (mTag, BS.take pLen rest)

-- | Encrypt a plaintext value using Ascend @Send-Secret@ encryption (@encrypt=3@).
encryptAscendSecret :: SharedSecret -> Authenticator -> ByteString -> Either CryptoError ByteString
encryptAscendSecret (SharedSecret secret) (Authenticator reqAuth) plain
  | BS.length reqAuth /= 16 = Left (CryptoInvalidAuthenticatorLength (BS.length reqAuth))
  | otherwise = Right (BS.concat (go reqAuth (splitBlocks16 plain)))
  where
    go _ [] = []
    go prev (p : ps) =
      let b = md5 (prev <> secret)
          c = xorBS p (BS.take (BS.length p) b)
       in c : go c ps

-- | Decrypt an Ascend @Send-Secret@ ciphertext (@encrypt=3@).
decryptAscendSecret :: SharedSecret -> Authenticator -> ByteString -> Either CryptoError ByteString
decryptAscendSecret (SharedSecret secret) (Authenticator reqAuth) cipher
  | BS.length reqAuth /= 16 = Left (CryptoInvalidAuthenticatorLength (BS.length reqAuth))
  | otherwise = Right (BS.concat (go reqAuth (splitBlocks16 cipher)))
  where
    go _ [] = []
    go prev (c : cs) =
      let b = md5 (prev <> secret)
          p = xorBS c (BS.take (BS.length c) b)
       in p : go c cs

-- | Encrypt a raw attribute payload using the 'EncryptMethod' specified in its 't:AttrDef'.
encryptRawAttr ::
  AttrDef ->
  SharedSecret ->
  Authenticator ->
  ByteString ->
  Maybe Word8 ->
  ByteString ->
  Either CryptoError ByteString
encryptRawAttr def secret reqAuth salt2 mTag plain =
  case flagEncrypt (adFlags def) of
    EncryptNone -> Right plain
    EncryptUserPassword -> encryptUserPassword secret reqAuth plain
    EncryptTunnelPassword ->
      let tagOpt = if flagHasTag (adFlags def) then Just (maybe 0 id mTag) else Nothing
       in encryptTunnelPassword secret reqAuth salt2 tagOpt plain
    EncryptAscend -> encryptAscendSecret secret reqAuth plain

-- | Decrypt a raw attribute payload using the 'EncryptMethod' specified in its 't:AttrDef'.
decryptRawAttr ::
  AttrDef ->
  SharedSecret ->
  Authenticator ->
  ByteString ->
  Either CryptoError (Maybe Word8, ByteString)
decryptRawAttr def secret reqAuth raw =
  case flagEncrypt (adFlags def) of
    EncryptNone -> Right (Nothing, raw)
    EncryptUserPassword ->
      case adType def of
        DtText -> (Nothing,) <$> decryptUserPassword secret reqAuth raw
        _ -> (Nothing,) <$> decryptUserPasswordRaw secret reqAuth raw
    EncryptTunnelPassword ->
      decryptTunnelPassword (flagHasTag (adFlags def)) secret reqAuth raw
    EncryptAscend ->
      (Nothing,) <$> decryptAscendSecret secret reqAuth raw

-- | Extract and decrypt the first occurrence of an encrypted attribute identified by 'AttrOid'.
getDecryptedAttr ::
  Dictionary ->
  AttrOid ->
  SharedSecret ->
  Authenticator ->
  Packet ->
  Either CodecError (Maybe (Maybe Word8, ByteString))
getDecryptedAttr dict oid secret reqAuth pkt =
  case lookupByOid oid dict of
    Nothing -> Left (CodecOidNotFoundInDict oid)
    Just def -> do
      raws <- extractRawValues dict def (pktAvps pkt)
      case raws of
        [] -> Right Nothing
        (r : _) -> Just <$> either (Left . CodecCryptoError) Right (decryptRawAttr def secret reqAuth r)

-- | Extract and decrypt all occurrences of an encrypted attribute identified by 'AttrOid'.
getDecryptedAttrs ::
  Dictionary ->
  AttrOid ->
  SharedSecret ->
  Authenticator ->
  Packet ->
  Either CodecError [(Maybe Word8, ByteString)]
getDecryptedAttrs dict oid secret reqAuth pkt =
  case lookupByOid oid dict of
    Nothing -> Left (CodecOidNotFoundInDict oid)
    Just def -> do
      raws <- extractRawValues dict def (pktAvps pkt)
      traverse (\r -> either (Left . CodecCryptoError) Right (decryptRawAttr def secret reqAuth r)) raws

-- | Encrypt a plaintext payload according to its dictionary 'AttrOid' and replace it in the packet.
setEncryptedAttr ::
  Dictionary ->
  AttrOid ->
  SharedSecret ->
  Authenticator ->
  ByteString ->
  Maybe Word8 ->
  ByteString ->
  Packet ->
  Either CodecError Packet
setEncryptedAttr dict oid secret reqAuth salt2 mTag plain pkt =
  case lookupByOid oid dict of
    Nothing -> Left (CodecOidNotFoundInDict oid)
    Just def -> do
      enc <- either (Left . CodecCryptoError) Right (encryptRawAttr def secret reqAuth salt2 mTag plain)
      newAvps <- encodeRawDefAvps dict def enc
      let cleaned = deleteAttrDef dict def pkt
      Right cleaned {pktAvps = pktAvps cleaned <> newAvps}

-- | Encrypt a plaintext payload according to its dictionary 'AttrOid' and append it to the packet.
addEncryptedAttr ::
  Dictionary ->
  AttrOid ->
  SharedSecret ->
  Authenticator ->
  ByteString ->
  Maybe Word8 ->
  ByteString ->
  Packet ->
  Either CodecError Packet
addEncryptedAttr dict oid secret reqAuth salt2 mTag plain pkt =
  case lookupByOid oid dict of
    Nothing -> Left (CodecOidNotFoundInDict oid)
    Just def -> do
      enc <- either (Left . CodecCryptoError) Right (encryptRawAttr def secret reqAuth salt2 mTag plain)
      newAvps <- encodeRawDefAvps dict def enc
      Right pkt {pktAvps = pktAvps pkt <> newAvps}

-- Cross-Secret Re-Keying with O(1) dictEncryptedOids fast-path skip

-- | Pure dictionary-driven cross-secret request re-keying.
-- Uses 'dictEncryptedOids' for an O(1) fast-path skip whenever the packet carries no
-- encrypted attributes (such as all Accounting-Request packets).
rekeyRequestPure ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  SharedSecret ->
  Authenticator ->
  ByteString ->
  Packet ->
  Either CryptoError Packet
rekeyRequestPure dict oldSec oldReqAuth newSec newReqAuth saltSeed pkt = do
  avps' <- rekeyAvpsFast dict oldSec oldReqAuth newSec newReqAuth saltSeed (pktAvps pkt)
  let base =
        pkt
          { pktAuthenticator =
              if usesZeroAuthRequestHash (pktCode pkt)
                then zeroAuthenticator
                else newReqAuth
          , pktAvps = avps'
          }
  Right (finalizeRequest dict newSec (hasMessageAuthenticator dict pkt) base)

-- | Pure dictionary-driven cross-secret response re-keying.
rekeyResponsePure ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  SharedSecret ->
  Authenticator ->
  ByteString ->
  Packet ->
  Either CryptoError Packet
rekeyResponsePure dict oldSec oldReqAuth newSec newReqAuth saltSeed pkt = do
  avps' <- rekeyAvpsFast dict oldSec oldReqAuth newSec newReqAuth saltSeed (pktAvps pkt)
  let base = pkt {pktAvps = avps'}
  Right (finalizeResponse dict newSec newReqAuth (hasMessageAuthenticator dict pkt) base)

-- | IO wrapper around 'rekeyRequestPure' drawing a fresh CSPRNG salt seed.
rekeyRequest ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  SharedSecret ->
  Authenticator ->
  Packet ->
  IO (Either CryptoError Packet)
rekeyRequest dict oldSec oldReqAuth newSec newReqAuth pkt = do
  saltSeed <- getRandomBytes 8
  pure (rekeyRequestPure dict oldSec oldReqAuth newSec newReqAuth saltSeed pkt)

-- | IO wrapper around 'rekeyResponsePure' drawing a fresh CSPRNG salt seed.
rekeyResponse ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  SharedSecret ->
  Authenticator ->
  Packet ->
  IO (Either CryptoError Packet)
rekeyResponse dict oldSec oldReqAuth newSec newReqAuth pkt = do
  saltSeed <- getRandomBytes 8
  pure (rekeyResponsePure dict oldSec oldReqAuth newSec newReqAuth saltSeed pkt)

rekeyAvpsFast ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  SharedSecret ->
  Authenticator ->
  ByteString ->
  [RawAvp] ->
  Either CryptoError [RawAvp]
rekeyAvpsFast dict oldSec oldReqAuth newSec newReqAuth saltSeed avps
  | BS.length (unAuthenticator oldReqAuth) /= 16 =
      Left (CryptoInvalidAuthenticatorLength (BS.length (unAuthenticator oldReqAuth)))
  | BS.length (unAuthenticator newReqAuth) /= 16 =
      Left (CryptoInvalidAuthenticatorLength (BS.length (unAuthenticator newReqAuth)))
  | Set.null (dictEncryptedOids dict) = Right avps
  | not (any mayBeEncrypted avps) = Right avps
  | otherwise = go (0 :: Int) avps
  where
    mayBeEncrypted (RawAvp ty _) =
      ty == 26 || isShortExtended ty || isEncryptedOid (StandardAttr ty) dict

    -- Derive a single random 15-bit starting salt per packet and increment
    -- monotonically across every re-keyed attribute and packed VSA sub-attribute
    -- (guaranteeing zero collisions for up to 32,768 attributes per packet,
    -- per RFC 2868 §3.5 / RFC 2548 §2.4.2).
    baseSalt15 :: Word16
    baseSalt15 =
      let h = md5 saltSeed
       in ((fromIntegral (BS.index h 0) `shiftL` 8) .|. fromIntegral (BS.index h 1)) .&. 0x7fff

    deriveSalt :: Int -> ByteString
    deriveSalt idx =
      let s :: Word16
          s = ((baseSalt15 + fromIntegral idx) .&. 0x7fff) .|. 0x8000
       in BS.pack [fromIntegral (s `shiftR` 8), fromIntegral (s .&. 0xff)]

    go _ [] = Right []
    go idx (avp@(RawAvp ty val) : rest)
      | ty == 26 = do
          (nextIdx, out) <- rekeyVsa idx avp
          restOut <- go nextIdx rest
          Right (out <> restOut)
      | isShortExtended ty && BS.length val >= 1 = do
          let sub = BS.index val 0
              oid = ExtendedAttr ty sub
          (nextIdx, avp') <-
            case lookupByOid oid dict of
              Just def | flagEncrypt (adFlags def) /= EncryptNone -> do
                (mTag, plain) <- decryptRawAttr def oldSec oldReqAuth (BS.drop 1 val)
                enc <- encryptRawAttr def newSec newReqAuth (deriveSalt idx) mTag plain
                Right (idx + 1, RawAvp ty (BS.cons sub enc))
              _ -> Right (idx, avp)
          (avp' :) <$> go nextIdx rest
      | otherwise = do
          let oid = StandardAttr ty
          (nextIdx, avp') <-
            case lookupByOid oid dict of
              Just def | flagEncrypt (adFlags def) /= EncryptNone -> do
                (mTag, plain) <- decryptRawAttr def oldSec oldReqAuth val
                enc <- encryptRawAttr def newSec newReqAuth (deriveSalt idx) mTag plain
                Right (idx + 1, RawAvp ty enc)
              _ -> Right (idx, avp)
          (avp' :) <$> go nextIdx rest

    rekeyVsa idx avp@(RawAvp _ val) =
      case extractVsaVendorId val of
        Nothing -> Right (idx, [avp])
        Just vid ->
          let fmt = maybe defaultVendorFormat vdFormat (lookupVendorById vid dict)
           in case decodeVsa fmt val of
                Left _ -> Right (idx, [avp])
                Right (_, subs) ->
                  if not (any (\(vt, _) -> isEncryptedOid (VsaAttr vid vt) dict) subs)
                    then Right (idx, [avp])
                    else rekeySubs fmt vid idx subs

    rekeySubs _ _ idx [] = Right (idx, [])
    rekeySubs fmt vid idx ((vType, subVal) : more) = do
      (idx', avp') <-
        case lookupVsaAttr vid vType dict of
          Just def | flagEncrypt (adFlags def) /= EncryptNone -> do
            (mTag, plain) <- decryptRawAttr def oldSec oldReqAuth subVal
            enc <- encryptRawAttr def newSec newReqAuth (deriveSalt idx) mTag plain
            encoded <- either (Left . CryptoCodecError . T.pack . show) Right (encodeVsa fmt vid vType enc)
            Right (idx + 1, encoded)
          _ -> do
            encoded <- either (Left . CryptoCodecError . T.pack . show) Right (encodeVsa fmt vid vType subVal)
            Right (idx, encoded)
      (finalIdx, restAvps) <- rekeySubs fmt vid idx' more
      Right (finalIdx, avp' : restAvps)
