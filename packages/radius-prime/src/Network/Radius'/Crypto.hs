{-# LANGUAGE OverloadedStrings #-}
{-# OPTIONS_GHC -O2 #-}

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
  , finaliseRequest
  , finalizeRequest
  , finaliseResponse
  , finalizeResponse
  , buildProtocolError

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

    -- * RFC 9765 RADIUS/1.1 MD5-Free Codecs & 1.0 <-> 1.1 Bridging
  , stripMessageAuthenticator
  , encodeRadius11PlainAttr
  , decodeRadius11PlainAttr
  , setRadius11PlainAttr
  , addRadius11PlainAttr
  , finaliseRadius11Response
  , finalizeRadius11Response
  , buildRadius11ProtocolError
  , materialiseChapChallenge
  , materializeChapChallenge
  , bridgeRequestTo11
  , bridgeRequestTo10Pure
  , bridgeRequestTo10
  , bridgeResponseTo11
  , bridgeResponseTo10Pure
  , bridgeResponseTo10
  ) where

import Crypto.Hash (Digest, MD5 (..), hashWith)
import Crypto.MAC.HMAC (HMAC, hmac, hmacGetDigest)
import Crypto.Random (getRandomBytes)
import Data.Bits (shiftL, shiftR, testBit, xor, (.&.), (.|.))
import Data.ByteArray (constEq, convert)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Set qualified as Set
import Data.Text qualified as T
import Data.Word (Word16, Word32, Word8)
import Network.ProtoDict.Compile
import Network.ProtoDict.Types
import Network.Radius'.Attribute (deleteAttrDef, encodeRawDefAvps, extractRawValues)
import Network.Radius'.Extended
import Network.Radius'.Types
import Network.Radius'.Wire

encodeForCrypto :: Packet -> ByteString
encodeForCrypto pkt =
  case encodePacketWithMaxLen maxStreamPacketLength pkt of
    Right bs -> bs
    Left err -> error ("Network.Radius'.Crypto: invalid packet: " <> show err)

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
  let wire = encodeForCrypto pkt {pktAuthenticator = zeroAuthenticator}
   in Authenticator (md5 (wire <> secret))

-- | Compute RFC 2865 §3 Response Authenticator:
-- @MD5(Code + ID + Len + RequestAuth + ResponseAttrs + Secret)@.
computeResponseAuth :: SharedSecret -> Authenticator -> Packet -> Authenticator
computeResponseAuth (SharedSecret secret) reqAuth pkt =
  let wire = encodeForCrypto pkt {pktAuthenticator = reqAuth}
   in Authenticator (md5 (wire <> secret))

-- | Verify a request packet's Request Authenticator (validating the MD5 hash for
-- Accounting, CoA, and Disconnect requests, and 16-byte length for Access/Status).
verifyRequestAuth :: SharedSecret -> Packet -> Bool
verifyRequestAuth (SharedSecret secret) pkt
  | usesZeroAuthRequestHash (pktCode pkt) =
      let provided = unAuthenticator (pktAuthenticator pkt)
       in BS.length provided == 16
            && case encodePacketWithMaxLen maxStreamPacketLength pkt {pktAuthenticator = zeroAuthenticator} of
              Left _ -> False
              Right wire -> constTimeEq provided (md5 (wire <> secret))
  | otherwise = BS.length (unAuthenticator (pktAuthenticator pkt)) == 16

-- | Verify a response packet's Response Authenticator against the originating request authenticator in constant time.
verifyResponseAuth :: SharedSecret -> Authenticator -> Packet -> Bool
verifyResponseAuth (SharedSecret secret) reqAuth pkt =
  let provided = unAuthenticator (pktAuthenticator pkt)
   in BS.length provided == 16
        && case encodePacketWithMaxLen maxStreamPacketLength pkt {pktAuthenticator = reqAuth} of
          Left _ -> False
          Right wire -> constTimeEq provided (md5 (wire <> secret))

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
      wire = encodeForCrypto pkt {pktAuthenticator = authForHmac, pktAvps = zeroedAvps}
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
verifyMessageAuthenticator dict (SharedSecret secret) authForHmac pkt =
  let maCode = resolveMsgAuthCode dict
      zero16 = unAuthenticator zeroAuthenticator
   in case [avpValue a | a <- pktAvps pkt, avpType a == maCode] of
        [provided] | BS.length provided == 16 ->
          let zeroedAvps = map (\a -> if avpType a == maCode then RawAvp maCode zero16 else a) (pktAvps pkt)
           in case encodePacketWithMaxLen maxStreamPacketLength pkt {pktAuthenticator = authForHmac, pktAvps = zeroedAvps} of
                Left _ -> False
                Right wire -> constTimeEq provided (hmacMd5 secret wire)
        _ -> False

-- | RFC 3579 §3.2 & RFC 5997 §3.2 enforcement:
-- Requires a valid Message-Authenticator whenever EAP-Message is present or packet is Status-Server,
-- and validates Message-Authenticator whenever present on any packet.
validateEapSecurity :: Dictionary -> SharedSecret -> Authenticator -> Packet -> Either CryptoError ()
validateEapSecurity dict secret authForHmac pkt =
  validateBlastRadius dict secret authForHmac False False pkt

-- | Full RFC 3579, RFC 5997, and Blast-RADIUS (CVE-2024-3596) @Message-Authenticator@ validation:
--
--   * Always requires valid @Message-Authenticator@ on @EAP-Message@, @Status-Server@,
--     and RFC 7930 @Protocol-Error@ packets.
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
          || pktCode pkt == ProtocolError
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

-- | Finalise an outgoing request by signing @Message-Authenticator@ (when requested or required)
-- and computing the Request Authenticator for Accounting/CoA/Disconnect packets.
finaliseRequest :: Dictionary -> SharedSecret -> Bool -> Packet -> Packet
finaliseRequest dict secret includeMa pkt =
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

-- | US-spelling alias for 'finaliseRequest'.
finalizeRequest :: Dictionary -> SharedSecret -> Bool -> Packet -> Packet
finalizeRequest = finaliseRequest

-- | Finalise an outgoing response by signing @Message-Authenticator@ (when requested or required)
-- and computing the RFC 2865 §3 Response Authenticator.
finaliseResponse :: Dictionary -> SharedSecret -> Authenticator -> Bool -> Packet -> Packet
finaliseResponse dict secret reqAuth includeMa pkt =
  let needMa = includeMa || hasEapMessage dict pkt || pktCode pkt == ProtocolError || hasMessageAuthenticator dict pkt
      withMa =
        if needMa
          then signMessageAuthenticator dict secret reqAuth pkt
          else pkt
   in signResponse secret reqAuth withMa

-- | US-spelling alias for 'finaliseResponse'.
finalizeResponse :: Dictionary -> SharedSecret -> Authenticator -> Bool -> Packet -> Packet
finalizeResponse = finaliseResponse

-- | Build a signed RFC 7930 §4 @Protocol-Error@ (Code 52) response for an
-- originating RADIUS request packet.
--
-- Attaches @Original-Packet-Code@ (Extended-Attribute-1, @241.4@) set to the
-- originating request code, @Error-Cause@ (Attr 101) set to the supplied cause
-- code (e.g., @601@ for @Response-Too-Big@ or @404@ for @Invalid-Request@),
-- any caller-provided extra AVPs, and all inbound @Proxy-State@ (Attr 33)
-- attributes echoed in order. Always signs both @Message-Authenticator@ (placed
-- first) and the RFC 2865 Response Authenticator.
buildProtocolError ::
  Dictionary ->
  SharedSecret ->
  Packet ->
  Word32 ->
  [RawAvp] ->
  Packet
buildProtocolError dict secret req errorCause extraAvps =
  let origCode = fromIntegral (codeToWord8 (pktCode req)) :: Word32
      origCodeAvps =
        case lookupByName "Original-Packet-Code" dict of
          Just def ->
            case encodeRawDefAvps dict def (putWord32BE origCode) of
              Right avps -> avps
              Left _ -> [RawAvp 241 (BS.cons 4 (putWord32BE origCode))]
          Nothing -> [RawAvp 241 (BS.cons 4 (putWord32BE origCode))]
      errCauseAvps =
        case lookupByName "Error-Cause" dict of
          Just def ->
            case encodeRawDefAvps dict def (putWord32BE errorCause) of
              Right avps -> avps
              Left _ -> [RawAvp 101 (putWord32BE errorCause)]
          Nothing -> [RawAvp 101 (putWord32BE errorCause)]
      psCode = resolveProxyStateCode dict
      echoedPs = [a | a <- pktAvps req, avpType a == psCode]
      rawPkt =
        Packet
          { pktCode = ProtocolError
          , pktId = pktId req
          , pktAuthenticator = pktAuthenticator req
          , pktAvps = origCodeAvps <> errCauseAvps <> extraAvps <> echoedPs
          }
   in finaliseResponse dict secret (pktAuthenticator req) True rawPkt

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
-- Rejects plaintexts longer than the RFC 2865 128-octet maximum.
encryptUserPassword :: SharedSecret -> Authenticator -> ByteString -> Either CryptoError ByteString
encryptUserPassword (SharedSecret secret) (Authenticator reqAuth) plain
  | BS.length reqAuth /= 16 = Left (CryptoInvalidAuthenticatorLength (BS.length reqAuth))
  | BS.length plain > 128 = Left (CryptoInvalidCiphertext EncryptUserPassword "Plaintext exceeds RFC 2865 128-byte limit")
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
-- Rejects plaintexts longer than 239 octets (which would overflow the 253-octet AVP value limit)
-- and RFC 2868 tags outside @0..31@.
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
  | Just t <- mTag, t > 0x1f = Left (CryptoInvalidCiphertext EncryptTunnelPassword "RFC 2868 tag must be in 0..31")
  | BS.length plain > 239 = Left (CryptoInvalidCiphertext EncryptTunnelPassword "Plaintext exceeds 239-byte AVP limit")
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
            Just (t, rest)
              | t > 0x1f -> Left (CryptoInvalidCiphertext EncryptTunnelPassword "RFC 2868 tag must be in 0..31")
              | otherwise -> Right (Just t, rest)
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

-- | Encrypt a plaintext value using Ascend @Send-Secret@ encryption (@encrypt=3@),
-- chaining @b_1 = MD5(reqAuth || secret)@ and @b_{i+1} = MD5(reqAuth || secret || b_i)@.
encryptAscendSecret :: SharedSecret -> Authenticator -> ByteString -> Either CryptoError ByteString
encryptAscendSecret (SharedSecret secret) (Authenticator reqAuth) plain
  | BS.length reqAuth /= 16 = Left (CryptoInvalidAuthenticatorLength (BS.length reqAuth))
  | otherwise = Right (BS.concat (go Nothing (splitBlocks16 plain)))
  where
    go _ [] = []
    go mPrevDigest (p : ps) =
      let b =
            case mPrevDigest of
              Nothing -> md5 (reqAuth <> secret)
              Just prevDigest -> md5 (reqAuth <> secret <> prevDigest)
          c = xorBS p (BS.take (BS.length p) b)
       in c : go (Just b) ps

-- | Decrypt an Ascend @Send-Secret@ ciphertext (@encrypt=3@).
decryptAscendSecret :: SharedSecret -> Authenticator -> ByteString -> Either CryptoError ByteString
decryptAscendSecret = encryptAscendSecret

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
-- Rejects Accounting/CoA/Disconnect requests carrying encrypted attributes because
-- their Request Authenticator is an MD5 packet hash rather than a random nonce.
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
  (rekeyedCount, avps') <- rekeyAvpsFast dict oldSec oldReqAuth newSec newReqAuth saltSeed (pktAvps pkt)
  if usesZeroAuthRequestHash (pktCode pkt) && rekeyedCount > 0
    then
      Left
        ( CryptoCodecError
            "Cannot re-key encrypted attributes in Accounting/CoA/Disconnect requests (Request Authenticator is a packet hash)"
        )
    else do
      let base =
            pkt
              { pktAuthenticator =
                  if usesZeroAuthRequestHash (pktCode pkt)
                    then zeroAuthenticator
                    else newReqAuth
              , pktAvps = avps'
              }
      Right (finaliseRequest dict newSec (hasMessageAuthenticator dict pkt) base)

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
  (_, avps') <- rekeyAvpsFast dict oldSec oldReqAuth newSec newReqAuth saltSeed (pktAvps pkt)
  let base = pkt {pktAvps = avps'}
  Right (finaliseResponse dict newSec newReqAuth (hasMessageAuthenticator dict pkt) base)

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
  Either CryptoError (Int, [RawAvp])
rekeyAvpsFast dict oldSec oldReqAuth newSec newReqAuth saltSeed avps
  | BS.length (unAuthenticator oldReqAuth) /= 16 =
      Left (CryptoInvalidAuthenticatorLength (BS.length (unAuthenticator oldReqAuth)))
  | BS.length (unAuthenticator newReqAuth) /= 16 =
      Left (CryptoInvalidAuthenticatorLength (BS.length (unAuthenticator newReqAuth)))
  | otherwise =
      transformEncryptedAvpsFast dict transformOne avps
  where
    baseSalt15 :: Word16
    baseSalt15 = deriveBaseSalt15 saltSeed

    transformOne def idx rawVal = do
      (mTag, plain) <- decryptRawAttr def oldSec oldReqAuth rawVal
      encryptRawAttr def newSec newReqAuth (deriveSaltFromBase baseSalt15 idx) mTag plain

-- RFC 9765 RADIUS/1.1 MD5-Free Codecs & 1.0 <-> 1.1 Bridging

-- | Remove all @Message-Authenticator@ (Attr 80) attributes from a packet.
-- Per RFC 9765 §1, @Message-Authenticator@ is never sent in RADIUS/1.1 and
-- MUST be stripped/ignored if received.
stripMessageAuthenticator :: Dictionary -> Packet -> Packet
stripMessageAuthenticator dict pkt =
  let maCode = resolveMsgAuthCode dict
   in pkt {pktAvps = filter (\a -> avpType a /= maCode) (pktAvps pkt)}

-- | Encode a plaintext payload for a dictionary attribute in RFC 9765 RADIUS/1.1
-- wire format (zero MD5):
--
--   * @encrypt=1@ (@User-Password@, RFC 9765 §5.1.1): raw 1..128 octets (no padding).
--   * @encrypt=2@ tagged (@Tunnel-Password@, RFC 9765 §5.1.3): optional 1-byte tag
--     followed by raw plaintext (no 2-byte Salt, no Data-Length, no MD5 XOR).
--   * @encrypt=2@ untagged (@MS-MPPE-*@) & @encrypt=3@: raw plaintext octets.
encodeRadius11PlainAttr ::
  AttrDef ->
  Maybe Word8 ->
  ByteString ->
  Either CryptoError ByteString
encodeRadius11PlainAttr def mTag plain =
  case flagEncrypt (adFlags def) of
    EncryptNone -> Right plain
    EncryptUserPassword
      | BS.length plain > 128 ->
          Left (CryptoInvalidCiphertext EncryptUserPassword "RADIUS/1.1 User-Password exceeds 128-octet limit")
      | otherwise -> Right plain
    EncryptTunnelPassword
      | flagHasTag (adFlags def) ->
          case mTag of
            Just t
              | t > 0x1f -> Left (CryptoInvalidCiphertext EncryptTunnelPassword "RFC 2868 tag must be in 0..31")
              | t >= 1 -> Right (BS.cons t plain)
              | otherwise ->
                  Right $
                    if not (BS.null plain) && BS.index plain 0 <= 0x1f
                      then BS.cons 0 plain
                      else plain
            Nothing ->
              Right $
                if not (BS.null plain) && BS.index plain 0 <= 0x1f
                  then BS.cons 0 plain
                  else plain
      | otherwise -> Right plain
    EncryptAscend -> Right plain

-- | Decode an RFC 9765 RADIUS/1.1 plaintext attribute value (zero MD5),
-- recovering an optional RFC 2868 tag (@1..31@) for tagged @encrypt=2@ attributes.
decodeRadius11PlainAttr ::
  AttrDef ->
  ByteString ->
  Either CryptoError (Maybe Word8, ByteString)
decodeRadius11PlainAttr def raw =
  case flagEncrypt (adFlags def) of
    EncryptNone -> Right (Nothing, raw)
    EncryptUserPassword
      | BS.length raw > 128 ->
          Left (CryptoInvalidCiphertext EncryptUserPassword "RADIUS/1.1 User-Password exceeds 128-octet limit")
      | otherwise -> Right (Nothing, raw)
    EncryptTunnelPassword
      | flagHasTag (adFlags def) ->
          case BS.uncons raw of
            Just (t, rest) | t <= 0x1f -> Right (if t == 0 then Nothing else Just t, rest)
            _ -> Right (Nothing, raw)
      | otherwise -> Right (Nothing, raw)
    EncryptAscend -> Right (Nothing, raw)

-- | Encode a plaintext payload for an encrypted dictionary attribute using RFC 9765
-- RADIUS/1.1 wire format (zero MD5) and replace any existing occurrences in the packet.
setRadius11PlainAttr ::
  Dictionary ->
  AttrOid ->
  Maybe Word8 ->
  ByteString ->
  Packet ->
  Either CodecError Packet
setRadius11PlainAttr dict oid mTag plain pkt =
  case lookupByOid oid dict of
    Nothing -> Left (CodecOidNotFoundInDict oid)
    Just def -> do
      val <- either (Left . CodecCryptoError) Right (encodeRadius11PlainAttr def mTag plain)
      newAvps <- encodeRawDefAvps dict def val
      let cleaned = deleteAttrDef dict def pkt
      Right cleaned {pktAvps = pktAvps cleaned <> newAvps}

-- | Like 'setRadius11PlainAttr', appending the encoded AVP without removing existing ones.
addRadius11PlainAttr ::
  Dictionary ->
  AttrOid ->
  Maybe Word8 ->
  ByteString ->
  Packet ->
  Either CodecError Packet
addRadius11PlainAttr dict oid mTag plain pkt =
  case lookupByOid oid dict of
    Nothing -> Left (CodecOidNotFoundInDict oid)
    Just def -> do
      val <- either (Left . CodecCryptoError) Right (encodeRadius11PlainAttr def mTag plain)
      newAvps <- encodeRawDefAvps dict def val
      Right pkt {pktAvps = pktAvps pkt <> newAvps}

-- | Finalise an RFC 9765 RADIUS/1.1 response packet (zero MD5): forces @Reserved = 0@,
-- copies the originating request's 16-byte @Token@, and strips any @Message-Authenticator@.
finaliseRadius11Response :: Dictionary -> RadiusToken -> Packet -> Packet
finaliseRadius11Response dict reqToken pkt =
  stripMessageAuthenticator dict $
    pkt
      { pktId = 0
      , pktAuthenticator = reqToken
      }

-- | US-spelling alias for 'finaliseRadius11Response'.
finalizeRadius11Response :: Dictionary -> RadiusToken -> Packet -> Packet
finalizeRadius11Response = finaliseRadius11Response

-- | Build an MD5-free RFC 9765 / RFC 7930 @Protocol-Error@ (Code 52) packet
-- (including RFC 9765 §3.3.1 zero-Token ALPN failure notifications when
-- @reqToken = zeroAuthenticator@ and @mOrigCode = Nothing@).
buildRadius11ProtocolError ::
  Dictionary ->
  RadiusToken ->
  Maybe PacketCode ->
  Word32 ->
  [RawAvp] ->
  Packet
buildRadius11ProtocolError dict reqToken mOrigCode errorCause extraAvps =
  let origCodeAvps =
        case mOrigCode of
          Nothing -> []
          Just code ->
            let origCode = fromIntegral (codeToWord8 code) :: Word32
             in case lookupByName "Original-Packet-Code" dict of
                  Just def ->
                    case encodeRawDefAvps dict def (putWord32BE origCode) of
                      Right avps -> avps
                      Left _ -> [RawAvp 241 (BS.cons 4 (putWord32BE origCode))]
                  Nothing -> [RawAvp 241 (BS.cons 4 (putWord32BE origCode))]
      errCauseAvps =
        case lookupByName "Error-Cause" dict of
          Just def ->
            case encodeRawDefAvps dict def (putWord32BE errorCause) of
              Right avps -> avps
              Left _ -> [RawAvp 101 (putWord32BE errorCause)]
          Nothing -> [RawAvp 101 (putWord32BE errorCause)]
   in finaliseRadius11Response dict reqToken $
        Packet
          { pktCode = ProtocolError
          , pktId = 0
          , pktAuthenticator = reqToken
          , pktAvps = origCodeAvps <> errCauseAvps <> extraAvps
          }

-- | Per RFC 9765 §5.1.2, when bridging a RADIUS/1.0 @Access-Request@ carrying
-- @CHAP-Password@ (Attr 3) without an explicit @CHAP-Challenge@ (Attr 60) into
-- RADIUS/1.1, materialise @CHAP-Challenge := reqAuth10@ so downstream CHAP
-- verification succeeds without relying on the RADIUS/1.0 Request Authenticator.
materialiseChapChallenge :: Dictionary -> Authenticator -> Packet -> Packet
materialiseChapChallenge dict (Authenticator reqAuth10) pkt
  | pktCode pkt /= AccessRequest || BS.length reqAuth10 /= 16 = pkt
  | otherwise =
      let chapPwCode =
            case lookupByName "CHAP-Password" dict of
              Just AttrDef {adOid = StandardAttr w} -> w
              _ -> 3
          chapChalCode =
            case lookupByName "CHAP-Challenge" dict of
              Just AttrDef {adOid = StandardAttr w} -> w
              _ -> 60
          hasChapPw = any (\a -> avpType a == chapPwCode) (pktAvps pkt)
          hasChapChal = any (\a -> avpType a == chapChalCode) (pktAvps pkt)
       in if hasChapPw && not hasChapChal
            then pkt {pktAvps = pktAvps pkt <> [RawAvp chapChalCode reqAuth10]}
            else pkt

-- | US-spelling alias for 'materialiseChapChallenge'.
materializeChapChallenge :: Dictionary -> Authenticator -> Packet -> Packet
materializeChapChallenge = materialiseChapChallenge

-- | Bridge a RADIUS/1.0 request packet into an RFC 9765 RADIUS/1.1 request:
-- decrypts @encrypt=1..3@ attributes under @(secret10, reqAuth10)@ to RFC 9765
-- plaintext, materialises @CHAP-Challenge@ if needed, strips @Message-Authenticator@,
-- and sets @Reserved = 0@ with @newToken@.
bridgeRequestTo11 ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  RadiusToken ->
  Packet ->
  Either CryptoError Packet
bridgeRequestTo11 dict secret10 reqAuth10 newToken pkt
  | BS.length (unAuthenticator reqAuth10) /= 16 =
      Left (CryptoInvalidAuthenticatorLength (BS.length (unAuthenticator reqAuth10)))
  | BS.length (unAuthenticator newToken) /= 16 =
      Left (CryptoInvalidAuthenticatorLength (BS.length (unAuthenticator newToken)))
  | otherwise = do
      (encCount, avps') <- transformEncryptedAvpsFast dict decryptTo11 (pktAvps pkt)
      if usesZeroAuthRequestHash (pktCode pkt) && encCount > 0
        then
          Left
            ( CryptoCodecError
                "Cannot bridge encrypted attributes in RADIUS/1.0 Accounting/CoA/Disconnect requests"
            )
        else
          let materialised = materialiseChapChallenge dict reqAuth10 (pkt {pktAvps = avps'})
              stripped = stripMessageAuthenticator dict materialised
           in Right stripped {pktId = 0, pktAuthenticator = newToken}
  where
    decryptTo11 def _ rawVal = do
      (mTag, plain) <- decryptRawAttr def secret10 reqAuth10 rawVal
      encodeRadius11PlainAttr def mTag plain

-- | Pure bridge from an RFC 9765 RADIUS/1.1 request into a RADIUS/1.0 request:
-- encrypts any @encrypt=1..3@ attributes under @(secret10, newReqAuth10, saltSeed)@
-- and signs the RADIUS/1.0 Request Authenticator / @Message-Authenticator@.
bridgeRequestTo10Pure ::
  Dictionary ->
  SharedSecret ->
  PacketId ->
  Authenticator ->
  ByteString ->
  Bool ->
  Packet ->
  Either CryptoError Packet
bridgeRequestTo10Pure dict secret10 newPid newReqAuth10 saltSeed includeMa pkt
  | BS.length (unAuthenticator newReqAuth10) /= 16 =
      Left (CryptoInvalidAuthenticatorLength (BS.length (unAuthenticator newReqAuth10)))
  | otherwise = do
      (encCount, avps') <- transformEncryptedAvpsFast dict encryptFrom11 (pktAvps pkt)
      if usesZeroAuthRequestHash (pktCode pkt) && encCount > 0
        then
          Left
            ( CryptoCodecError
                "Cannot bridge encrypted attributes into RADIUS/1.0 Accounting/CoA/Disconnect requests"
            )
        else
          let base =
                pkt
                  { pktId = newPid
                  , pktAuthenticator =
                      if usesZeroAuthRequestHash (pktCode pkt)
                        then zeroAuthenticator
                        else newReqAuth10
                  , pktAvps = avps'
                  }
           in Right (finaliseRequest dict secret10 includeMa base)
  where
    baseSalt15 = deriveBaseSalt15 saltSeed
    encryptFrom11 def idx rawVal = do
      (mTag, plain) <- decodeRadius11PlainAttr def rawVal
      encryptRawAttr def secret10 newReqAuth10 (deriveSaltFromBase baseSalt15 idx) mTag plain

-- | IO wrapper around 'bridgeRequestTo10Pure' drawing a fresh CSPRNG salt seed.
bridgeRequestTo10 ::
  Dictionary ->
  SharedSecret ->
  PacketId ->
  Authenticator ->
  Bool ->
  Packet ->
  IO (Either CryptoError Packet)
bridgeRequestTo10 dict secret10 newPid newReqAuth10 includeMa pkt = do
  saltSeed <- getRandomBytes 8
  pure (bridgeRequestTo10Pure dict secret10 newPid newReqAuth10 saltSeed includeMa pkt)

-- | Bridge a RADIUS/1.0 response packet into an RFC 9765 RADIUS/1.1 response:
-- decrypts reply @encrypt=1..3@ attributes (e.g. @Tunnel-Password@, @MS-MPPE-*@)
-- under @(upSecret10, upReqAuth10)@ to RFC 9765 plaintext, strips
-- @Message-Authenticator@, and echoes @clientToken@.
bridgeResponseTo11 ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  RadiusToken ->
  Packet ->
  Either CryptoError Packet
bridgeResponseTo11 dict upSecret10 upReqAuth10 clientToken pkt
  | BS.length (unAuthenticator upReqAuth10) /= 16 =
      Left (CryptoInvalidAuthenticatorLength (BS.length (unAuthenticator upReqAuth10)))
  | BS.length (unAuthenticator clientToken) /= 16 =
      Left (CryptoInvalidAuthenticatorLength (BS.length (unAuthenticator clientToken)))
  | otherwise = do
      (_, avps') <- transformEncryptedAvpsFast dict decryptTo11 (pktAvps pkt)
      Right (finaliseRadius11Response dict clientToken (pkt {pktAvps = avps'}))
  where
    decryptTo11 def _ rawVal = do
      (mTag, plain) <- decryptRawAttr def upSecret10 upReqAuth10 rawVal
      encodeRadius11PlainAttr def mTag plain

-- | Pure bridge from an RFC 9765 RADIUS/1.1 response into a RADIUS/1.0 response:
-- encrypts reply @encrypt=1..3@ attributes under @(clientSec10, clientReqAuth10, saltSeed)@
-- and signs the RADIUS/1.0 Response Authenticator / @Message-Authenticator@.
bridgeResponseTo10Pure ::
  Dictionary ->
  SharedSecret ->
  PacketId ->
  Authenticator ->
  ByteString ->
  Bool ->
  Packet ->
  Either CryptoError Packet
bridgeResponseTo10Pure dict clientSec10 clientPid clientReqAuth10 saltSeed includeMa pkt
  | BS.length (unAuthenticator clientReqAuth10) /= 16 =
      Left (CryptoInvalidAuthenticatorLength (BS.length (unAuthenticator clientReqAuth10)))
  | otherwise = do
      (_, avps') <- transformEncryptedAvpsFast dict encryptFrom11 (pktAvps pkt)
      let base = pkt {pktId = clientPid, pktAvps = avps'}
      Right (finaliseResponse dict clientSec10 clientReqAuth10 includeMa base)
  where
    baseSalt15 = deriveBaseSalt15 saltSeed
    encryptFrom11 def idx rawVal = do
      (mTag, plain) <- decodeRadius11PlainAttr def rawVal
      encryptRawAttr def clientSec10 clientReqAuth10 (deriveSaltFromBase baseSalt15 idx) mTag plain

-- | IO wrapper around 'bridgeResponseTo10Pure' drawing a fresh CSPRNG salt seed.
bridgeResponseTo10 ::
  Dictionary ->
  SharedSecret ->
  PacketId ->
  Authenticator ->
  Bool ->
  Packet ->
  IO (Either CryptoError Packet)
bridgeResponseTo10 dict clientSec10 clientPid clientReqAuth10 includeMa pkt = do
  saltSeed <- getRandomBytes 8
  pure (bridgeResponseTo10Pure dict clientSec10 clientPid clientReqAuth10 saltSeed includeMa pkt)

-- Derive a single random 15-bit starting salt per packet and increment
-- monotonically across every re-keyed attribute and packed VSA sub-attribute
-- (guaranteeing zero collisions for up to 32,768 attributes per packet,
-- per RFC 2868 §3.5 / RFC 2548 §2.4.2).
deriveBaseSalt15 :: ByteString -> Word16
deriveBaseSalt15 saltSeed =
  let h = md5 saltSeed
   in ((fromIntegral (BS.index h 0) `shiftL` 8) .|. fromIntegral (BS.index h 1)) .&. 0x7fff

deriveSaltFromBase :: Word16 -> Int -> ByteString
deriveSaltFromBase baseSalt15 idx =
  let s :: Word16
      s = ((baseSalt15 + fromIntegral idx) .&. 0x7fff) .|. 0x8000
   in BS.pack [fromIntegral (s `shiftR` 8), fromIntegral (s .&. 0xff)]

transformEncryptedAvpsFast ::
  Dictionary ->
  (AttrDef -> Int -> ByteString -> Either CryptoError ByteString) ->
  [RawAvp] ->
  Either CryptoError (Int, [RawAvp])
transformEncryptedAvpsFast dict transformOne avps
  | Set.null (dictEncryptedOids dict) = Right (0, avps)
  | not (any mayBeEncrypted avps) = Right (0, avps)
  | otherwise = go (0 :: Int) avps
  where
    encAncestors :: Set.Set AttrOid
    encAncestors = Set.fromList (concatMap ancestorOids (Set.toList (dictEncryptedOids dict)))

    ancestorOids :: AttrOid -> [AttrOid]
    ancestorOids oid =
      case oid of
        TlvChild parent _ -> parent : ancestorOids parent
        _ -> []

    hasEncryptedDescendant :: AttrOid -> Bool
    hasEncryptedDescendant oid = Set.member oid encAncestors

    mayBeEncrypted (RawAvp ty _) =
      ty == 26
        || isShortExtended ty
        || isLongExtended ty
        || isEncryptedOid (StandardAttr ty) dict
        || hasEncryptedDescendant (StandardAttr ty)

    mapCodecErr :: Either CodecError a -> Either CryptoError a
    mapCodecErr = either (Left . CryptoCodecError . T.pack . show) Right

    rekeyPayload :: AttrOid -> Int -> ByteString -> Either CryptoError (Int, ByteString)
    rekeyPayload oid idx rawVal =
      case lookupByOid oid dict of
        Just def | flagEncrypt (adFlags def) /= EncryptNone -> do
          outVal <- transformOne def idx rawVal
          Right (idx + 1, outVal)
        Just _ | hasEncryptedDescendant oid ->
          rekeyTlvBody oid idx rawVal
        _ -> Right (idx, rawVal)

    rekeyTlvBody :: AttrOid -> Int -> ByteString -> Either CryptoError (Int, ByteString)
    rekeyTlvBody parentOid idx body = do
      entries <- mapCodecErr (decodeTlvEntries body)
      (nextIdx, entries') <- goEntries idx entries
      outBody <- mapCodecErr (encodeTlvEntries entries')
      Right (nextIdx, outBody)
      where
        goEntries i [] = Right (i, [])
        goEntries i (TlvEntry ty val : more) = do
          let childOid = TlvChild parentOid ty
          (i', val') <- rekeyPayload childOid i val
          (iFinal, more') <- goEntries i' more
          Right (iFinal, TlvEntry ty val' : more')

    go idx [] = Right (idx, [])
    go idx (avp@(RawAvp ty val) : rest)
      | ty == 26 = do
          (nextIdx, out, remaining) <- rekeyVsa idx avp rest
          (finalIdx, restOut) <- go nextIdx remaining
          Right (finalIdx, out <> restOut)
      | isShortExtended ty =
          if BS.length val < 1
            then Left (CryptoCodecError "Truncated RFC 6929 Short-Extended attribute")
            else do
              let sub = BS.index val 0
                  payload = BS.drop 1 val
              (nextIdx, outAvps) <-
                if sub == 26
                  then rekeyEvsShort ty idx payload avp
                  else do
                    let oid = ExtendedAttr ty sub
                    (i', payload') <- rekeyPayload oid idx payload
                    if i' == idx
                      then Right (idx, [avp])
                      else do
                        encAvps <- mapCodecErr (encodeExtendedAvp ty sub payload')
                        Right (i', encAvps)
              (finalIdx, restOut) <- go nextIdx rest
              Right (finalIdx, outAvps <> restOut)
      | isLongExtended ty =
          if BS.length val < 2
            then Left (CryptoCodecError "Truncated RFC 6929 Long-Extended attribute")
            else do
              let sub = BS.index val 0
              (grp, remaining) <- collectLongGroup ty sub avp rest
              let payload = BS.concat [BS.drop 2 (avpValue x) | x <- grp]
              (nextIdx, outAvps) <-
                if sub == 26
                  then rekeyEvsLong ty idx payload grp
                  else do
                    let oid = ExtendedAttr ty sub
                    (i', payload') <- rekeyPayload oid idx payload
                    if i' == idx
                      then Right (idx, grp)
                      else do
                        encAvps <- mapCodecErr (encodeExtendedAvp ty sub payload')
                        Right (i', encAvps)
              (finalIdx, restOut) <- go nextIdx remaining
              Right (finalIdx, outAvps <> restOut)
      | otherwise = do
          let oid = StandardAttr ty
          (nextIdx, val') <- rekeyPayload oid idx val
          let avp' = if nextIdx == idx then avp else RawAvp ty val'
          (finalIdx, restOut) <- go nextIdx rest
          Right (finalIdx, avp' : restOut)

    rekeyEvsShort ty idx payload origAvp
      | BS.length payload < 5 = Left (CryptoCodecError "Truncated RFC 6929 EVS attribute")
      | otherwise = do
          let vid = getWord32BE payload 0
              vType = BS.index payload 4
              vVal = BS.drop 5 payload
              oid = EvsAttr ty vid vType
          (i', vVal') <- rekeyPayload oid idx vVal
          if i' == idx
            then Right (idx, [origAvp])
            else do
              encAvps <- mapCodecErr (encodeEvsAvp ty vid vType vVal')
              Right (i', encAvps)

    rekeyEvsLong ty idx payload origGrp
      | BS.length payload < 5 = Left (CryptoCodecError "Truncated RFC 6929 Long-Extended EVS attribute")
      | otherwise = do
          let vid = getWord32BE payload 0
              vType = BS.index payload 4
              vVal = BS.drop 5 payload
              oid = EvsAttr ty vid vType
          (i', vVal') <- rekeyPayload oid idx vVal
          if i' == idx
            then Right (idx, origGrp)
            else do
              encAvps <- mapCodecErr (encodeEvsAvp ty vid vType vVal')
              Right (i', encAvps)

    collectLongGroup ty sub firstAvp rest =
      if not (testBit (BS.index (avpValue firstAvp) 1) 7)
        then Right ([firstAvp], rest)
        else goFrag [firstAvp] rest
      where
        goFrag _ [] = Left (CryptoCodecError "Unterminated RFC 6929 Long-Extended fragment sequence")
        goFrag acc (a@(RawAvp t v) : rs)
          | t == ty && BS.length v >= 2 && BS.index v 0 == sub =
              if testBit (BS.index v 1) 7
                then goFrag (a : acc) rs
                else Right (reverse (a : acc), rs)
          | otherwise = Left (CryptoCodecError "Interrupted RFC 6929 Long-Extended fragment sequence")

    rekeyVsa idx avp@(RawAvp _ val) rest =
      case extractVsaVendorId val of
        Nothing -> Left (CryptoCodecError "Malformed VSA shorter than 4-byte vendor ID")
        Just vid ->
          let fmt = maybe defaultVendorFormat vdFormat (lookupVendorById vid dict)
           in if vfHasContinuation fmt
                then do
                  (_, frags0) <- mapCodecErr (decodeVsaFragments fmt val)
                  (allFrags, grpAvps, remaining) <- gatherWimaxFrags vid fmt frags0 [avp] rest
                  subs <- reassembleFrags allFrags
                  if not (any (\(vt, _) -> isEncryptedOid (VsaAttr vid vt) dict || hasEncryptedDescendant (VsaAttr vid vt)) subs)
                    then Right (idx, grpAvps, remaining)
                    else do
                      (nextIdx, out) <- rekeySubs fmt vid idx subs
                      Right (nextIdx, out, remaining)
                else do
                  (_, subs) <- mapCodecErr (decodeVsa fmt val)
                  if not (any (\(vt, _) -> isEncryptedOid (VsaAttr vid vt) dict || hasEncryptedDescendant (VsaAttr vid vt)) subs)
                    then Right (idx, [avp], rest)
                    else do
                      (nextIdx, out) <- rekeySubs fmt vid idx subs
                      Right (nextIdx, out, rest)

    gatherWimaxFrags vid fmt frags accAvps remAvps =
      case reverse frags of
        ((_, True, _) : _) ->
          case remAvps of
            (nextAvp@(RawAvp 26 nextBody) : more)
              | extractVsaVendorId nextBody == Just vid -> do
                  (_, nextFrags) <- mapCodecErr (decodeVsaFragments fmt nextBody)
                  gatherWimaxFrags vid fmt (frags <> nextFrags) (accAvps <> [nextAvp]) more
            _ -> Left (CryptoCodecError "Unterminated WiMAX VSA continuation fragment")
        _ -> Right (frags, accAvps, remAvps)

    reassembleFrags [] = Right []
    reassembleFrags ((vt, False, v) : more) = ((vt, v) :) <$> reassembleFrags more
    reassembleFrags ((vt, True, v) : more) = collectF vt [v] more
      where
        collectF _ _ [] = Left (CryptoCodecError "Unterminated WiMAX VSA continuation fragment")
        collectF expected acc ((vt', cont, val') : rs)
          | vt' /= expected = Left (CryptoCodecError "Interrupted WiMAX VSA continuation fragment")
          | cont = collectF expected (val' : acc) rs
          | otherwise = ((expected, BS.concat (reverse (val' : acc))) :) <$> reassembleFrags rs

    rekeySubs :: VendorFormat -> Word32 -> Int -> [(Word32, ByteString)] -> Either CryptoError (Int, [RawAvp])
    rekeySubs _ _ idx [] = Right (idx, [])
    rekeySubs fmt vid idx ((vType, subVal) : more) = do
      let oid = VsaAttr vid vType
          effFmt =
            case lookupVsaAttr vid vType dict of
              Just def -> maybe fmt id (adVendorFormat def)
              Nothing -> fmt
      (idx', subVal') <- rekeyPayload oid idx subVal
      encoded <- mapCodecErr (encodeVsaFragments effFmt vid vType subVal')
      (finalIdx, restAvps) <- rekeySubs fmt vid idx' more
      Right (finalIdx, encoded <> restAvps)
