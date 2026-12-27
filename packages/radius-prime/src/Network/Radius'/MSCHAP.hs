{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.MSCHAP
-- Description : Pure RFC 2433 MS-CHAPv1, RFC 2759 MS-CHAPv2, and RFC 3079 MPPE key derivation
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- 100% pure-Haskell implementation of Microsoft CHAP v1 (RFC 2433 \/ RFC 2548),
-- Microsoft CHAP v2 (RFC 2759 \/ RFC 2548), and RFC 3079 MPPE session key
-- derivation (@MS-MPPE-Send-Key@ \/ @MS-MPPE-Recv-Key@ with @encrypt=2@).
--
-- Supports both cleartext passwords and pre-computed NT password hashes
-- (@nt-hash:<32-hex>@, @nthash:<32-hex>@, or @{NT}<32-hex>@).
module Network.Radius'.MSCHAP
  ( -- * NT Password Hash Helpers
    ntPasswordHash
  , ntPasswordHashHash
  , parseNtHash
  , formatNtHash

    -- * Core DES \/ SHA-1 Primitives (RFC 2433 & RFC 2759)
  , desKeyFrom7Bytes
  , challengeResponse
  , challengeHash
  , generateNtResponse
  , generateAuthenticatorResponse

    -- * RFC 3079 MPPE Key Derivation
  , mppeMasterKeyV2
  , mppeAsymmetricStartKey
  , mppeSessionKeyV1
  , buildMppeKeyAvps

    -- * RADIUS Packet MS-CHAPv1 \/ MS-CHAPv2 Verification
  , MsChapVersion (..)
  , MsChapOutcome (..)
  , verifyMsChapPacket
  , verifyMsChapV2Raw
  ) where

import Crypto.Cipher.DES (DES)
import Crypto.Cipher.Types (BlockCipher (..), Cipher (..))
import Crypto.Error (CryptoFailable (..))
import Crypto.Hash (Digest, MD4 (..), SHA1 (..), SHA256 (..), hashWith)
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteArray (convert)
import Data.ByteArray.Encoding (Base (Base16), convertFromBase, convertToBase)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word8)
import Network.ProtoDict.Types (AttrOid (..), Dictionary)
import Network.Radius'.Attribute (getAttrByName, setAttrByName)
import Network.Radius'.Crypto (constTimeEq, setEncryptedAttr)
import Network.Radius'.Types

-- | Which MS-CHAP protocol version was detected in an @Access-Request@.
data MsChapVersion
  = MsChapV1
  -- ^ Legacy RFC 2433 \/ RFC 2548 MS-CHAPv1 (@MS-CHAP-Response@).
  | MsChapV2
  -- ^ RFC 2759 \/ RFC 2548 MS-CHAPv2 (@MS-CHAP2-Response@).
  deriving stock (Eq, Ord, Show)

-- | Result of verifying an MS-CHAPv1 or MS-CHAPv2 @Access-Request@.
data MsChapOutcome
  = MsChapNotPresent
  -- ^ Packet does not contain MS-CHAPv1 or MS-CHAPv2 attributes.
  | MsChapAccepted !MsChapVersion ![RawAvp]
  -- ^ Verification succeeded; carries protocol version and Microsoft reply AVPs
  -- (@MS-CHAP2-Success@, encrypted @MS-MPPE-Send-Key@\/@MS-MPPE-Recv-Key@,
  -- @MS-MPPE-Encryption-Policy@, and @MS-MPPE-Encryption-Type@).
  | MsChapRejected !MsChapVersion ![RawAvp]
  -- ^ Verification failed; carries protocol version and @MS-CHAP-Error@ VSA.
  deriving stock (Eq, Show)

md4 :: ByteString -> ByteString
md4 bs = convert (hashWith MD4 bs :: Digest MD4)

sha1 :: ByteString -> ByteString
sha1 bs = convert (hashWith SHA1 bs :: Digest SHA1)

sha256 :: ByteString -> ByteString
sha256 bs = convert (hashWith SHA256 bs :: Digest SHA256)

-- | Compute the 16-byte NT password hash: @MD4(UTF-16LE(password))@ (RFC 2759 §8.4).
ntPasswordHash :: Text -> ByteString
ntPasswordHash = md4 . TE.encodeUtf16LE

-- | Compute the 16-byte double NT hash: @MD4(ntHash)@ (RFC 2759 §8.5).
ntPasswordHashHash :: ByteString -> ByteString
ntPasswordHashHash = md4

-- | Format a 16-byte NT hash as @\"nt-hash:<32-lower-hex>\"@.
formatNtHash :: ByteString -> Text
formatNtHash h =
  "nt-hash:" <> TE.decodeUtf8 (convertToBase Base16 h)

-- | Parse a stored NT password hash string in @\"nt-hash:<32-hex>\"@,
-- @\"nthash:<32-hex>\"@, or @\"{NT}<32-hex>\"@ format into a raw 16-byte digest.
parseNtHash :: Text -> Maybe ByteString
parseNtHash raw =
  let s = T.strip raw
      mHex =
        case T.stripPrefix "nt-hash:" (T.toLower s) of
          Just h -> Just h
          Nothing ->
            case T.stripPrefix "nthash:" (T.toLower s) of
              Just h -> Just h
              Nothing -> T.stripPrefix "{nt}" (T.toLower s)
   in case mHex of
        Just hexTxt
          | T.length hexTxt == 32 ->
              case convertFromBase Base16 (TE.encodeUtf8 hexTxt) of
                Right bs | BS.length bs == 16 -> Just bs
                _ -> Nothing
        _ -> Nothing

-- | Expand a 7-byte (56-bit) DES key into an 8-byte (64-bit) DES key per
-- RFC 2759 §8.6 (@DesEncrypt@).
desKeyFrom7Bytes :: ByteString -> ByteString
desKeyFrom7Bytes k
  | BS.length k /= 7 = error "Network.Radius'.MSCHAP.desKeyFrom7Bytes: expected 7 bytes"
  | otherwise =
      let b0 = BS.index k 0
          b1 = BS.index k 1
          b2 = BS.index k 2
          b3 = BS.index k 3
          b4 = BS.index k 4
          b5 = BS.index k 5
          b6 = BS.index k 6
       in BS.pack
            [ b0 .&. 0xFE
            , ((b0 `shiftL` 7) .|. (b1 `shiftR` 1)) .&. 0xFE
            , ((b1 `shiftL` 6) .|. (b2 `shiftR` 2)) .&. 0xFE
            , ((b2 `shiftL` 5) .|. (b3 `shiftR` 3)) .&. 0xFE
            , ((b3 `shiftL` 4) .|. (b4 `shiftR` 4)) .&. 0xFE
            , ((b4 `shiftL` 3) .|. (b5 `shiftR` 5)) .&. 0xFE
            , ((b5 `shiftL` 2) .|. (b6 `shiftR` 6)) .&. 0xFE
            , (b6 `shiftL` 1) .&. 0xFE
            ]

desEncryptBlock :: ByteString -> ByteString -> ByteString
desEncryptBlock key7 block8 =
  let key8 = desKeyFrom7Bytes key7
   in case cipherInit key8 :: CryptoFailable DES of
        CryptoPassed ctx -> ecbEncrypt ctx block8
        CryptoFailed err -> error ("Network.Radius'.MSCHAP.desEncryptBlock: " <> show err)

-- | Compute the 24-byte DES-ECB challenge response from an 8-byte challenge
-- and 16-byte NT password hash per RFC 2759 §8.2 / RFC 2433 §A.1.
challengeResponse :: ByteString -> ByteString -> ByteString
challengeResponse challenge8 ntHash16 =
  let zp = ntHash16 <> BS.replicate 5 0x00
      k1 = BS.take 7 zp
      k2 = BS.take 7 (BS.drop 7 zp)
      k3 = BS.take 7 (BS.drop 14 zp)
   in desEncryptBlock k1 challenge8
        <> desEncryptBlock k2 challenge8
        <> desEncryptBlock k3 challenge8

-- | Strip optional @DOMAIN\\@ prefix from a username per RFC 2759 §8.3.
stripNtDomain :: ByteString -> ByteString
stripNtDomain bs =
  case BS.elemIndex 0x5C bs of -- '\\'
    Just idx -> BS.drop (idx + 1) bs
    Nothing -> bs

-- | Compute the 8-byte MS-CHAPv2 challenge hash per RFC 2759 §8.3:
-- @SHA1(peerChallenge || authChallenge || userName)[0..7]@.
challengeHash :: ByteString -> ByteString -> ByteString -> ByteString
challengeHash peerChal16 authChal16 userName =
  BS.take 8 (sha1 (peerChal16 <> authChal16 <> stripNtDomain userName))

-- | Compute the 24-byte MS-CHAPv2 NT-Response per RFC 2759 §8.1.
generateNtResponse ::
  -- | 16-byte Authenticator Challenge.
  ByteString ->
  -- | 16-byte Peer Challenge.
  ByteString ->
  -- | Raw username bytes.
  ByteString ->
  -- | 16-byte NT password hash.
  ByteString ->
  ByteString
generateNtResponse authChal16 peerChal16 userName ntHash16 =
  challengeResponse (challengeHash peerChal16 authChal16 userName) ntHash16

-- | Compute the 42-character RFC 2759 §8.7 Authenticator Response string
-- (@\"S=<40-uppercase-hex>\"@).
generateAuthenticatorResponse ::
  -- | 16-byte NT password hash.
  ByteString ->
  -- | 24-byte NT-Response.
  ByteString ->
  -- | 16-byte Peer Challenge.
  ByteString ->
  -- | 16-byte Authenticator Challenge.
  ByteString ->
  -- | Raw username bytes.
  ByteString ->
  Text
generateAuthenticatorResponse ntHash16 ntResp24 peerChal16 authChal16 userName =
  let magic1 :: ByteString
      magic1 = "Magic server to client signing constant"
      magic2 :: ByteString
      magic2 = "Pad to make it do more than one iteration"
      hpwHash = ntPasswordHashHash ntHash16
      d1 = sha1 (hpwHash <> ntResp24 <> magic1)
      ch = challengeHash peerChal16 authChal16 userName
      d2 = sha1 (d1 <> ch <> magic2)
   in "S=" <> T.toUpper (TE.decodeUtf8 (convertToBase Base16 d2))

-- | Compute the 16-byte MS-CHAPv2 MPPE Master Key per RFC 3079 §3.3.
mppeMasterKeyV2 ::
  -- | 16-byte NT password hash.
  ByteString ->
  -- | 24-byte NT-Response.
  ByteString ->
  ByteString
mppeMasterKeyV2 ntHash16 ntResp24 =
  let magic1 :: ByteString
      magic1 = "This is the MPPE Master Key"
   in BS.take 16 (sha1 (ntPasswordHashHash ntHash16 <> ntResp24 <> magic1))

-- | Compute the asymmetric MPPE start key per RFC 3079 §3.4.
mppeAsymmetricStartKey ::
  -- | 16-byte MPPE Master Key.
  ByteString ->
  -- | Desired key length in bytes (typically @16@ for 128-bit MPPE).
  Int ->
  -- | @True@ for Send key, @False@ for Receive key.
  Bool ->
  -- | @True@ on the RADIUS server side, @False@ on the supplicant\/client side.
  Bool ->
  ByteString
mppeAsymmetricStartKey masterKey16 keyLen isSend isServer =
  let magic2 :: ByteString
      magic2 = "On the client side, this is the send key; on the server side, it is the receive key."
      magic3 :: ByteString
      magic3 = "On the client side, this is the receive key; on the server side, it is the send key."
      s =
        if isServer
          then if isSend then magic3 else magic2
          else if isSend then magic2 else magic3
      pad1 = BS.replicate 40 0x00
      pad2 = BS.replicate 40 0xF2
   in BS.take keyLen (sha1 (masterKey16 <> pad1 <> s <> pad2))

-- | Compute the 16-byte MS-CHAPv1 MPPE session key per RFC 3079 §3.2:
-- @SHA1(ntHashHash || ntHashHash || challenge8)[0..15]@.
mppeSessionKeyV1 ::
  -- | 16-byte NT password hash.
  ByteString ->
  -- | 8-byte MS-CHAPv1 challenge.
  ByteString ->
  ByteString
mppeSessionKeyV1 ntHash16 challenge8 =
  let hh = ntPasswordHashHash ntHash16
   in BS.take 16 (sha1 (hh <> hh <> challenge8))

-- | Derive deterministic RFC 2548 2-byte salt with MSB set from the Request
-- Authenticator and a domain label (keeps pure policy execution deterministic).
deriveMppeSalt :: Authenticator -> ByteString -> ByteString
deriveMppeSalt (Authenticator ra) label =
  let h = sha256 (ra <> label)
      b0 = BS.index h 0 .|. 0x80
      b1 = BS.index h 1
   in BS.pack [b0, b1]

-- | Build salt-encrypted (@encrypt=2@) @MS-MPPE-Send-Key@ (Vendor 311, Attr 16)
-- and @MS-MPPE-Recv-Key@ (Vendor 311, Attr 17) VSAs along with
-- @MS-MPPE-Encryption-Policy@ and @MS-MPPE-Encryption-Type@.
--
-- Used by both MS-CHAPv1\/v2 (RFC 3079) and EAP-TLS\/TTLS\/PEAP\/PWD (RFC 5216).
buildMppeKeyAvps ::
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  -- | Raw @MS-MPPE-Send-Key@ plaintext (16 bytes for MS-CHAP, 32 bytes for EAP MSK).
  ByteString ->
  -- | Raw @MS-MPPE-Recv-Key@ plaintext (16 bytes for MS-CHAP, 32 bytes for EAP MSK).
  ByteString ->
  [RawAvp]
buildMppeKeyAvps dict secret reqAuth sendKey recvKey =
  let emptyPkt = Packet AccessAccept 0 reqAuth []
      saltSend = deriveMppeSalt reqAuth "airdash-mppe-send-v1"
      saltRecv = deriveMppeSalt reqAuth "airdash-mppe-recv-v1"
      -- RFC 2548 §2.4.2/§2.4.3 plaintext layout: 1-byte key-length prefix + key bytes
      sendPlain = BS.cons (fromIntegral (BS.length sendKey)) sendKey
      recvPlain = BS.cons (fromIntegral (BS.length recvKey)) recvKey
      p1 =
        either (const emptyPkt) id $
          setEncryptedAttr dict (VsaAttr 311 16) secret reqAuth saltSend Nothing sendPlain emptyPkt
      p2 =
        either (const p1) id $
          setEncryptedAttr dict (VsaAttr 311 17) secret reqAuth saltRecv Nothing recvPlain p1
      p3 =
        either (const p2) id $
          setAttrByName dict "MS-MPPE-Encryption-Policy" (ValWord32 1) p2
      p4 =
        either (const p3) id $
          setAttrByName dict "MS-MPPE-Encryption-Type" (ValWord32 6) p3
   in pktAvps p4

-- | Pure standalone MS-CHAPv2 verification (reused by both RADIUS MS-CHAPv2
-- and inner PEAPv0\/EAP-TTLS EAP-MSCHAPv2).
--
-- On success, returns @Right (authenticatorResponseText, serverSendKey16, serverRecvKey16)@.
verifyMsChapV2Raw ::
  -- | 16-byte Authenticator Challenge.
  ByteString ->
  -- | 16-byte Peer Challenge.
  ByteString ->
  -- | Raw username bytes.
  ByteString ->
  -- | 24-byte NT-Response supplied by peer.
  ByteString ->
  -- | 16-byte NT password hash.
  ByteString ->
  Either Text (Text, ByteString, ByteString)
verifyMsChapV2Raw authChal16 peerChal16 userName providedNtResp24 ntHash16
  | BS.length authChal16 /= 16 = Left "Invalid MS-CHAPv2 authenticator challenge length"
  | BS.length peerChal16 /= 16 = Left "Invalid MS-CHAPv2 peer challenge length"
  | BS.length providedNtResp24 /= 24 = Left "Invalid MS-CHAPv2 NT-Response length"
  | BS.length ntHash16 /= 16 = Left "Invalid NT password hash length"
  | otherwise =
      let expectedNt = generateNtResponse authChal16 peerChal16 userName ntHash16
       in if constTimeEq providedNtResp24 expectedNt
            then
              let authResp = generateAuthenticatorResponse ntHash16 providedNtResp24 peerChal16 authChal16 userName
                  masterKey = mppeMasterKeyV2 ntHash16 providedNtResp24
                  sendKey = mppeAsymmetricStartKey masterKey 16 True True
                  recvKey = mppeAsymmetricStartKey masterKey 16 False True
               in Right (authResp, sendKey, recvKey)
            else Left "E=691 R=1 V=3"

-- | Inspect an @Access-Request@ packet for MS-CHAPv2 (@MS-CHAP2-Response@) or
-- MS-CHAPv1 (@MS-CHAP-Response@) attributes and verify against a 16-byte NT
-- password hash.
--
-- Returns 'MsChapNotPresent' when the packet does not carry MS-CHAP attributes.
verifyMsChapPacket ::
  Dictionary ->
  SharedSecret ->
  Packet ->
  -- | Authenticated username (from @User-Name@).
  Text ->
  -- | 16-byte NT password hash (from 'ntPasswordHash' or 'parseNtHash').
  ByteString ->
  MsChapOutcome
verifyMsChapPacket dict secret pkt userName ntHash16
  | pktCode pkt /= AccessRequest = MsChapNotPresent
  | otherwise =
      case (getAttrByName dict "MS-CHAP-Challenge" pkt, getAttrByName dict "MS-CHAP2-Response" pkt, getAttrByName dict "MS-CHAP-Response" pkt) of
        -- RFC 2759 MS-CHAPv2
        (Right (Just (ValOctets chal)), Right (Just (ValOctets resp2)), _) ->
          let ident = if BS.null resp2 then 0 else BS.index resp2 0
           in if BS.length chal == 16 && BS.length resp2 == 50
                then
                  let peerChal = BS.take 16 (BS.drop 2 resp2)
                      ntResp = BS.take 24 (BS.drop 26 resp2)
                   in case verifyMsChapV2Raw chal peerChal (TE.encodeUtf8 userName) ntResp ntHash16 of
                        Right (authRespTxt, sendKey, recvKey) ->
                          let successBytes = BS.cons ident (TE.encodeUtf8 authRespTxt)
                              emptyPkt = Packet AccessAccept 0 (pktAuthenticator pkt) []
                              succPkt =
                                either (const emptyPkt) id $
                                  setAttrByName dict "MS-CHAP2-Success" (ValOctets successBytes) emptyPkt
                              mppeAvps = buildMppeKeyAvps dict secret (pktAuthenticator pkt) sendKey recvKey
                           in MsChapAccepted MsChapV2 (pktAvps succPkt <> mppeAvps)
                        Left errTxt ->
                          MsChapRejected MsChapV2 (mkMsChapError dict (pktAuthenticator pkt) ident errTxt)
                else
                  MsChapRejected MsChapV2 (mkMsChapError dict (pktAuthenticator pkt) ident "E=691 R=1 V=3")
        -- Legacy RFC 2433 MS-CHAPv1
        (Right (Just (ValOctets chal)), _, Right (Just (ValOctets resp1))) ->
          let ident = if BS.null resp1 then 0 else BS.index resp1 0
           in if BS.length chal == 8 && BS.length resp1 == 50
                then
                  let flags = BS.index resp1 1
                      ntResp = BS.take 24 (BS.drop 26 resp1)
                      expectedNt = challengeResponse chal ntHash16
                   in if flags == 1 && constTimeEq ntResp expectedNt
                        then
                          let sessKey = mppeSessionKeyV1 ntHash16 chal
                              mppeAvps = buildMppeKeyAvps dict secret (pktAuthenticator pkt) sessKey sessKey
                           in MsChapAccepted MsChapV1 mppeAvps
                        else
                          MsChapRejected MsChapV1 (mkMsChapError dict (pktAuthenticator pkt) ident "E=691 R=1 V=2")
                else
                  MsChapRejected MsChapV1 (mkMsChapError dict (pktAuthenticator pkt) ident "E=691 R=1 V=2")
        _ -> MsChapNotPresent

mkMsChapError :: Dictionary -> Authenticator -> Word8 -> Text -> [RawAvp]
mkMsChapError dict reqAuth ident msg =
  let emptyPkt = Packet AccessReject 0 reqAuth []
      errVal = TE.decodeUtf8 (BS.cons ident (TE.encodeUtf8 msg))
   in case setAttrByName dict "MS-CHAP-Error" (ValText errVal) emptyPkt of
        Right p -> pktAvps p
        Left _ -> []
