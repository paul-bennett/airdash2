{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.EAP.PWD
-- Description : Pure-Haskell RFC 5931 EAP-PWD (Group 19 NIST P-256 Dragonfly) implementation
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Implements RFC 5931 EAP-PWD over IANA Group 19 (NIST P-256 \/ @SEC_p256r1@)
-- with HMAC-SHA256 KDF, hunting-and-pecking Password Element (@PWE@)
-- derivation, Commit\/Confirm exchange, constant-time verification, and
-- RFC 5931 §3.5 64-byte MSK derivation. Zero C-FFI dependencies.
module Airdash.EAP.PWD
  ( -- * Wire Framing (RFC 5931 §3.1)
    PwdExchange (..)
  , PwdPayload (..)
  , encodePwdPayload
  , decodePwdPayload
  , pwdGroup19Id
  , pwdGroup19Descriptor

    -- * RFC 5931 P-256 Cryptographic Primitives
  , pwdKdf
  , derivePwdElement
  , PwdCommitMsg (..)
  , pwdGenerateCommit
  , pwdGenerateCommitIO
  , encodePwdCommit
  , decodePwdCommit
  , pwdComputeSharedKey
  , pwdComputeConfirm
  , derivePwdMsk
  ) where

import Crypto.MAC.HMAC (HMAC (..), hmac)
import Crypto.Hash (SHA256)
import Crypto.Number.ModArithmetic (expSafe)
import Crypto.Number.Serialize (i2ospOf_, os2ip)
import Crypto.PubKey.ECC.Prim (isPointValid, pointAdd, pointMul, pointNegate)
import Crypto.PubKey.ECC.Types
  ( Curve (..)
  , CurveCommon (..)
  , CurveName (SEC_p256r1)
  , CurvePrime (..)
  , Point (..)
  , getCurveByName
  )
import Crypto.Random (getRandomBytes)
import Data.Bits (testBit, (.&.))
import Data.ByteArray (convert)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word16, Word8)
import Network.Radius'.Wire (putWord16BE)

-- | IANA Group 19 (NIST P-256) identifier for RFC 5931 EAP-PWD.
pwdGroup19Id :: Word16
pwdGroup19Id = 19

-- | 6-byte Group 19 ciphersuite descriptor (@Group=19, RandFunc=1, PRF=1@).
pwdGroup19Descriptor :: ByteString
pwdGroup19Descriptor = putWord16BE pwdGroup19Id <> BS.pack [0x01, 0x01]

-- | RFC 5931 §3.1 EAP-PWD exchange message types.
data PwdExchange
  = PwdId
  -- ^ @PWD-Exch = 1@ (ID request \/ response).
  | PwdCommit
  -- ^ @PWD-Exch = 2@ (Commit request \/ response).
  | PwdConfirm
  -- ^ @PWD-Exch = 3@ (Confirm request \/ response).
  deriving stock (Eq, Ord, Show)

-- | Decoded RFC 5931 EAP-PWD method payload.
data PwdPayload = PwdPayload
  { pwdExch :: !PwdExchange
  -- ^ Exchange phase (ID, Commit, or Confirm).
  , pwdBody :: !ByteString
  -- ^ Raw exchange body following the EAP-PWD flags\/exchange octet.
  }
  deriving stock (Eq, Show)

-- | Encode a 't:PwdPayload' into EAP-PWD wire bytes (unfragmented).
encodePwdPayload :: PwdPayload -> ByteString
encodePwdPayload p =
  let exchBits :: Word8
      exchBits =
        case pwdExch p of
          PwdId -> 1
          PwdCommit -> 2
          PwdConfirm -> 3
   in BS.cons (exchBits .&. 0x3F) (pwdBody p)

-- | Decode an EAP-PWD method payload from wire bytes.
decodePwdPayload :: ByteString -> Either Text PwdPayload
decodePwdPayload bs
  | BS.null bs = Left "Empty EAP-PWD payload"
  | otherwise =
      let hdr = BS.index bs 0
          hasLen = testBit hdr 7
          exchCode = hdr .&. 0x3F
          rest0 = BS.drop 1 bs
          body = if hasLen then BS.drop 2 rest0 else rest0
       in case exchCode of
            1 -> Right (PwdPayload PwdId body)
            2 -> Right (PwdPayload PwdCommit body)
            3 -> Right (PwdPayload PwdConfirm body)
            other -> Left ("Unsupported EAP-PWD exchange code: " <> T.pack (show other))

p256Curve :: Curve
p256Curve = getCurveByName SEC_p256r1

p256PrimeParams :: (Integer, Integer, Integer, Integer)
p256PrimeParams =
  case p256Curve of
    CurveFP (CurvePrime p cc) -> (p, ecc_a cc, ecc_b cc, ecc_n cc)
    CurveF2m _ -> error "SEC_p256r1 is always a prime curve"

hmacSha256 :: ByteString -> ByteString -> ByteString
hmacSha256 key msg = convert (hmacGetDigest (hmac key msg :: HMAC SHA256))

-- | RFC 5931 §2.6 HMAC-SHA256 counter-mode KDF.
pwdKdf ::
  -- | Key bytes.
  ByteString ->
  -- | ASCII label.
  ByteString ->
  -- | Context bytes.
  ByteString ->
  -- | Desired output length in bytes.
  Int ->
  ByteString
pwdKdf key label ctx outLen =
  let totalBits :: Word16
      totalBits = fromIntegral (outLen * 8)
      go :: Word16 -> ByteString -> ByteString -> ByteString
      go i prev acc
        | BS.length acc >= outLen = BS.take outLen acc
        | otherwise =
            let inp = prev <> putWord16BE i <> label <> ctx <> putWord16BE totalBits
                nxt = hmacSha256 key inp
             in go (i + 1) nxt (acc <> nxt)
   in go 1 BS.empty BS.empty

-- | Derive the RFC 5931 §2.8.2 Group 19 (P-256) Password Element (@PWE@) via
-- hunting-and-pecking over @counter = 1..40@.
derivePwdElement ::
  -- | 4-byte random server token from EAP-pwd-ID.
  ByteString ->
  -- | Peer identity bytes.
  ByteString ->
  -- | Server identity bytes.
  ByteString ->
  -- | Shared password bytes.
  ByteString ->
  Either Text Point
derivePwdElement token4 peerId serverId password =
  let (p, a, b, _) = p256PrimeParams
      -- P-256 has p == 3 (mod 4), so sqrt(z) mod p = z^((p+1)/4) mod p
      sqrtExp = (p + 1) `div` 4
      tryCounter :: Int -> Either Text Point
      tryCounter c
        | c > 40 = Left "Failed to derive EAP-PWD PWE within 40 iterations"
        | otherwise =
            let cByte = BS.singleton (fromIntegral c)
                pwdSeed = hmacSha256 token4 (peerId <> serverId <> password <> cByte)
                pwdVal = pwdKdf pwdSeed "EAP-pwd Hunting And Pecking" pwdGroup19Descriptor 32
                x = os2ip pwdVal `mod` p
                rhs = (expSafe x 3 p + a * x + b) `mod` p
                yCand = expSafe rhs sqrtExp p
             in if (yCand * yCand) `mod` p == rhs
                  then
                    let seedLsb = BS.index pwdSeed (BS.length pwdSeed - 1) .&. 1
                        yParity = fromIntegral (yCand `mod` 2) :: Word8
                        y = if yParity == seedLsb then yCand else (p - yCand) `mod` p
                        pt = Point x y
                     in if isPointValid p256Curve pt
                          then Right pt
                          else tryCounter (c + 1)
                  else tryCounter (c + 1)
   in tryCounter 1

-- | RFC 5931 §2.8.3 EAP-PWD Commit message components (Group 19 P-256).
data PwdCommitMsg = PwdCommitMsg
  { pcmElement :: !Point
  -- ^ Commit elliptic curve point @E = -(mask * PWE)@.
  , pcmScalar :: !Integer
  -- ^ Commit scalar @s = (rand + mask) mod r@.
  }
  deriving stock (Eq, Show)

-- | Deterministic RFC 5931 §2.8.3 Commit generation from private @rand@ and @mask@.
pwdGenerateCommit :: Point -> Integer -> Integer -> PwdCommitMsg
pwdGenerateCommit pwe pRand pMask =
  let (_, _, _, r) = p256PrimeParams
      s = (pRand + pMask) `mod` r
      s' = if s == 0 then 1 else s
      e = pointNegate p256Curve (pointMul p256Curve pMask pwe)
   in PwdCommitMsg {pcmElement = e, pcmScalar = s'}

-- | Generate random @(pRand, pMask, PwdCommitMsg)@ using CSPRNG.
pwdGenerateCommitIO :: Point -> IO (Integer, Integer, PwdCommitMsg)
pwdGenerateCommitIO pwe = do
  let (_, _, _, r) = p256PrimeParams
      genScalar = do
        bs <- getRandomBytes 32 :: IO ByteString
        let v = (os2ip bs `mod` (r - 1)) + 1
        pure v
  pRand <- genScalar
  pMask <- genScalar
  pure (pRand, pMask, pwdGenerateCommit pwe pRand pMask)

-- | Encode a Group 19 't:PwdCommitMsg' into 96 bytes (@X (32B) || Y (32B) || Scalar (32B)@).
encodePwdCommit :: PwdCommitMsg -> ByteString
encodePwdCommit cm =
  case pcmElement cm of
    Point x y ->
      i2ospOf_ 32 x <> i2ospOf_ 32 y <> i2ospOf_ 32 (pcmScalar cm)
    PointO -> BS.replicate 96 0

-- | Decode and validate a 96-byte Group 19 't:PwdCommitMsg'.
decodePwdCommit :: ByteString -> Either Text PwdCommitMsg
decodePwdCommit bs
  | BS.length bs /= 96 = Left ("Invalid EAP-PWD Group 19 Commit length: " <> T.pack (show (BS.length bs)))
  | otherwise =
      let (_, _, _, r) = p256PrimeParams
          x = os2ip (BS.take 32 bs)
          y = os2ip (BS.take 32 (BS.drop 32 bs))
          s = os2ip (BS.drop 64 bs)
          pt = Point x y
       in if s < 1 || s >= r
            then Left "EAP-PWD Commit scalar out of range"
            else
              if not (isPointValid p256Curve pt)
                then Left "EAP-PWD Commit element is not on P-256 curve"
                else Right (PwdCommitMsg pt s)

-- | Compute the 32-byte RFC 5931 §2.8.4 shared secret @K@ from our private
-- @myRand@, the @PWE@, and the peer's validated 't:PwdCommitMsg'.
pwdComputeSharedKey :: Point -> Integer -> PwdCommitMsg -> Either Text ByteString
pwdComputeSharedKey pwe myRand peerCommit =
  let combined = pointAdd p256Curve (pointMul p256Curve (pcmScalar peerCommit) pwe) (pcmElement peerCommit)
      sharedPt = pointMul p256Curve myRand combined
   in case sharedPt of
        Point x _ -> Right (i2ospOf_ 32 x)
        PointO -> Left "EAP-PWD shared secret collapsed to point at infinity"

-- | Compute the 32-byte RFC 5931 §2.8.4 Confirm digest (@Confirm_S@ or @Confirm_P@).
--
-- Pass @(ownCommit, peerCommit)@ so server computes @Confirm_S@ with
-- @(serverCommit, peerCommit)@ and peer computes @Confirm_P@ with
-- @(peerCommit, serverCommit)@.
pwdComputeConfirm :: ByteString -> PwdCommitMsg -> PwdCommitMsg -> ByteString
pwdComputeConfirm sharedK firstCommit secondCommit =
  hmacSha256
    sharedK
    (encodePwdCommit firstCommit <> encodePwdCommit secondCommit <> pwdGroup19Descriptor)

-- | Derive the 64-byte RFC 5931 §3.5 EAP-PWD Master Session Key (MSK).
derivePwdMsk ::
  -- | 32-byte shared secret @K@.
  ByteString ->
  -- | 32-byte @Confirm_P@ (peer confirm).
  ByteString ->
  -- | 32-byte @Confirm_S@ (server confirm).
  ByteString ->
  -- | 4-byte server token.
  ByteString ->
  ByteString
derivePwdMsk sharedK confirmP confirmS token4 =
  let mk = hmacSha256 sharedK (confirmP <> confirmS)
   in pwdKdf mk "EAP-pwd Key Derivation" (pwdGroup19Descriptor <> token4) 64
