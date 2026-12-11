{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.Radius'.Extensions
-- Description : Typed RFC 8045 (CGNAT) and RFC 9445 (DHCP) RADIUS extension codecs
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure, dictionary-aligned constructors, extractors, and wire codecs for:
--
--   * __RFC 8045__ (/RADIUS Extensions for IP Port Configuration and Reporting/):
--     @IP-Port-Limit-Info@ (@241.5@), @IP-Port-Range@ (@241.6@), and
--     @IP-Port-Forwarding-Map@ (@241.7@) TLV attributes.
--   * __RFC 9445__ (/RADIUS Extensions for DHCP-Configured Services/):
--     @DHCPv6-Options@ (@245.3@) and @DHCPv4-Options@ (@245.4@) Long Extended
--     attributes with automatic RFC 6929 @M@-bit fragmentation and binary
--     RFC 2132 / RFC 8415 option framing.
module Network.Radius'.Extensions
  ( -- * RFC 8045 CGNAT Types
    IpPortType (..)
  , ipPortTypeToWord32
  , word32ToIpPortType
  , IpPortLimitInfo (..)
  , IpPortRange (..)
  , IpPortForwardingMap (..)

    -- * RFC 8045 CGNAT Codecs & Packet Helpers
  , encodeIpPortLimitInfo
  , decodeIpPortLimitInfo
  , addIpPortLimitInfo
  , getIpPortLimitInfos
  , encodeIpPortRange
  , decodeIpPortRange
  , addIpPortRange
  , getIpPortRanges
  , encodeIpPortForwardingMap
  , decodeIpPortForwardingMap
  , addIpPortForwardingMap
  , getIpPortForwardingMaps

    -- * RFC 9445 DHCP Option Types & Binary Framing
  , Dhcpv4Option (..)
  , encodeDhcpv4Options
  , decodeDhcpv4Options
  , encodeDhcpv4OptionsAvps
  , decodeDhcpv4OptionsAvps
  , addDhcpv4Options
  , getDhcpv4Options
  , Dhcpv6Option (..)
  , encodeDhcpv6Options
  , decodeDhcpv6Options
  , encodeDhcpv6OptionsAvps
  , decodeDhcpv6OptionsAvps
  , addDhcpv6Options
  , getDhcpv6Options
  ) where

import Data.Bits (shiftL, (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Builder qualified as B
import Data.ByteString.Lazy qualified as BL
import Data.Maybe (catMaybes)
import Data.Text qualified as T
import Data.Word (Word16, Word32, Word8)
import Network.Radius'.Extended
  ( decodeTlvEntries
  , encodeExtendedAvp
  , encodeTlvEntries
  , extractExtendedValues
  )
import Network.Radius'.Types
import Network.Radius'.Wire (getWord32BE)

-- ============================================================================
-- RFC 8045 — IP Port Configuration & Reporting (CGNAT)
-- ============================================================================

-- | Protocol type value used by RFC 8045 @IP-Port-Limit-Type@,
-- @IP-Port-Range-Type@, and @IP-Port-Fwd-Type@.
data IpPortType
  = IpPortUdp
  -- ^ UDP (@1@).
  | IpPortTcp
  -- ^ TCP (@2@).
  | IpPortUdpAndTcp
  -- ^ Combined UDP and TCP (@3@).
  | IpPortIcmp
  -- ^ ICMP (@4@).
  | IpPortOther !Word32
  -- ^ Any other IANA / vendor-assigned port-type integer value.
  deriving stock (Eq, Show)

-- | Convert 't:IpPortType' to its RFC 8045 32-bit wire integer.
ipPortTypeToWord32 :: IpPortType -> Word32
ipPortTypeToWord32 = \case
  IpPortUdp -> 1
  IpPortTcp -> 2
  IpPortUdpAndTcp -> 3
  IpPortIcmp -> 4
  IpPortOther w -> w

-- | Decode an RFC 8045 32-bit wire integer to 't:IpPortType'.
word32ToIpPortType :: Word32 -> IpPortType
word32ToIpPortType = \case
  1 -> IpPortUdp
  2 -> IpPortTcp
  3 -> IpPortUdpAndTcp
  4 -> IpPortIcmp
  w -> IpPortOther w

-- | RFC 8045 §3.1 @IP-Port-Limit-Info@ (@241.5@) TLV container.
data IpPortLimitInfo = IpPortLimitInfo
  { ipliLimit :: !Word32
  -- ^ Sub-TLV @1@ (@IP-Port-Limit-Limit@): maximum allocated ports.
  , ipliType :: !(Maybe IpPortType)
  -- ^ Optional sub-TLV @2@ (@IP-Port-Limit-Type@): protocol scope.
  }
  deriving stock (Eq, Show)

-- | RFC 8045 §3.2 @IP-Port-Range@ (@241.6@) TLV container.
data IpPortRange = IpPortRange
  { iprType :: !(Maybe IpPortType)
  -- ^ Optional sub-TLV @1@ (@IP-Port-Range-Type@).
  , iprStart :: !Word16
  -- ^ Sub-TLV @2@ (@IP-Port-Range-Start@): inclusive start port.
  , iprEnd :: !Word16
  -- ^ Sub-TLV @3@ (@IP-Port-Range-End@): inclusive end port (must be @>= iprStart@).
  , iprLocalIp :: !(Maybe Word32)
  -- ^ Optional sub-TLV @4@ (@IP-Port-Range-Local-IP@): subscriber IPv4 address.
  , iprExtIp :: !(Maybe Word32)
  -- ^ Optional sub-TLV @5@ (@IP-Port-Range-Ext-IP@): external CGNAT IPv4 address.
  , iprExtIpv6 :: !(Maybe ByteString)
  -- ^ Optional sub-TLV @6@ (@IP-Port-Range-Ext-IPv6@): 16-byte external IPv6 address.
  }
  deriving stock (Eq, Show)

-- | RFC 8045 §3.3 @IP-Port-Forwarding-Map@ (@241.7@) TLV container.
data IpPortForwardingMap = IpPortForwardingMap
  { ipfmType :: !(Maybe IpPortType)
  -- ^ Optional sub-TLV @1@ (@IP-Port-Fwd-Type@).
  , ipfmIntPort :: !Word16
  -- ^ Sub-TLV @2@ (@IP-Port-Fwd-Int-Port@): internal subscriber port.
  , ipfmExtPort :: !Word16
  -- ^ Sub-TLV @3@ (@IP-Port-Fwd-Ext-Port@): external CGNAT port.
  , ipfmIntIp :: !(Maybe Word32)
  -- ^ Optional sub-TLV @4@ (@IP-Port-Fwd-Int-IP@): internal IPv4 address.
  , ipfmExtIp :: !(Maybe Word32)
  -- ^ Optional sub-TLV @5@ (@IP-Port-Fwd-Ext-IP@): external IPv4 address.
  , ipfmExtIpv6 :: !(Maybe ByteString)
  -- ^ Optional sub-TLV @6@ (@IP-Port-Fwd-Ext-IPv6@): 16-byte external IPv6 address.
  , ipfmIntIpv6 :: !(Maybe ByteString)
  -- ^ Optional sub-TLV @7@ (@IP-Port-Fwd-Int-IPv6@): 16-byte internal IPv6 address.
  }
  deriving stock (Eq, Show)

-- | Encode an RFC 8045 @IP-Port-Limit-Info@ (@241.5@) TLV into Short-Extended 't:RawAvp's.
encodeIpPortLimitInfo :: IpPortLimitInfo -> Either CodecError [RawAvp]
encodeIpPortLimitInfo info = do
  let subTlvs =
        catMaybes
          [ Just (TlvEntry 1 (putWord32BE (ipliLimit info)))
          , (\t -> TlvEntry 2 (putWord32BE (ipPortTypeToWord32 t))) <$> ipliType info
          ]
  payload <- encodeTlvEntries subTlvs
  encodeExtendedAvp 241 5 payload

-- | Decode all RFC 8045 @IP-Port-Limit-Info@ (@241.5@) attributes from a raw AVP list.
decodeIpPortLimitInfo :: [RawAvp] -> Either CodecError [IpPortLimitInfo]
decodeIpPortLimitInfo avps = do
  raws <- extractExtendedValues 241 5 avps
  mapM decodeOne raws
  where
    decodeOne bs = do
      tlvs <- decodeTlvEntries bs
      mLimit <- lookupOptWord32 "IP-Port-Limit-Limit" 1 tlvs
      mType <- fmap word32ToIpPortType <$> lookupOptWord32 "IP-Port-Limit-Type" 2 tlvs
      case mLimit of
        Nothing -> Left (CodecInvalidExtended "IP-Port-Limit-Info missing required sub-TLV 1 (IP-Port-Limit-Limit)")
        Just lim -> Right (IpPortLimitInfo lim mType)

-- | Append an RFC 8045 @IP-Port-Limit-Info@ attribute to a 't:Packet'.
addIpPortLimitInfo :: IpPortLimitInfo -> Packet -> Either CodecError Packet
addIpPortLimitInfo info pkt = do
  avps <- encodeIpPortLimitInfo info
  Right pkt {pktAvps = pktAvps pkt <> avps}

-- | Extract all RFC 8045 @IP-Port-Limit-Info@ attributes from a 't:Packet'.
getIpPortLimitInfos :: Packet -> Either CodecError [IpPortLimitInfo]
getIpPortLimitInfos = decodeIpPortLimitInfo . pktAvps

-- | Encode an RFC 8045 @IP-Port-Range@ (@241.6@) TLV into Short-Extended 't:RawAvp's.
encodeIpPortRange :: IpPortRange -> Either CodecError [RawAvp]
encodeIpPortRange r
  | iprStart r > iprEnd r =
      Left (CodecInvalidExtended "IP-Port-Range start port must be <= end port")
  | otherwise = do
      validateOptIpv6 "IP-Port-Range-Ext-IPv6" (iprExtIpv6 r)
      let subTlvs =
            catMaybes
              [ (\t -> TlvEntry 1 (putWord32BE (ipPortTypeToWord32 t))) <$> iprType r
              , Just (TlvEntry 2 (putWord16BE (iprStart r)))
              , Just (TlvEntry 3 (putWord16BE (iprEnd r)))
              , (\ip -> TlvEntry 4 (putWord32BE ip)) <$> iprLocalIp r
              , (\ip -> TlvEntry 5 (putWord32BE ip)) <$> iprExtIp r
              , TlvEntry 6 <$> iprExtIpv6 r
              ]
      payload <- encodeTlvEntries subTlvs
      encodeExtendedAvp 241 6 payload

-- | Decode all RFC 8045 @IP-Port-Range@ (@241.6@) attributes from a raw AVP list.
decodeIpPortRange :: [RawAvp] -> Either CodecError [IpPortRange]
decodeIpPortRange avps = do
  raws <- extractExtendedValues 241 6 avps
  mapM decodeOne raws
  where
    decodeOne bs = do
      tlvs <- decodeTlvEntries bs
      mType <- fmap word32ToIpPortType <$> lookupOptWord32 "IP-Port-Range-Type" 1 tlvs
      mStart <- lookupOptWord16 "IP-Port-Range-Start" 2 tlvs
      mEnd <- lookupOptWord16 "IP-Port-Range-End" 3 tlvs
      mLocal <- lookupOptWord32 "IP-Port-Range-Local-IP" 4 tlvs
      mExt <- lookupOptWord32 "IP-Port-Range-Ext-IP" 5 tlvs
      mExt6 <- lookupOptIpv6 "IP-Port-Range-Ext-IPv6" 6 tlvs
      case (mStart, mEnd) of
        (Just s, Just e)
          | s > e -> Left (CodecInvalidExtended "IP-Port-Range start port exceeds end port")
          | otherwise -> Right (IpPortRange mType s e mLocal mExt mExt6)
        _ -> Left (CodecInvalidExtended "IP-Port-Range missing required sub-TLVs 2/3 (Start/End)")

-- | Append an RFC 8045 @IP-Port-Range@ attribute to a 't:Packet'.
addIpPortRange :: IpPortRange -> Packet -> Either CodecError Packet
addIpPortRange r pkt = do
  avps <- encodeIpPortRange r
  Right pkt {pktAvps = pktAvps pkt <> avps}

-- | Extract all RFC 8045 @IP-Port-Range@ attributes from a 't:Packet'.
getIpPortRanges :: Packet -> Either CodecError [IpPortRange]
getIpPortRanges = decodeIpPortRange . pktAvps

-- | Encode an RFC 8045 @IP-Port-Forwarding-Map@ (@241.7@) TLV into Short-Extended 't:RawAvp's.
encodeIpPortForwardingMap :: IpPortForwardingMap -> Either CodecError [RawAvp]
encodeIpPortForwardingMap m = do
  validateOptIpv6 "IP-Port-Fwd-Ext-IPv6" (ipfmExtIpv6 m)
  validateOptIpv6 "IP-Port-Fwd-Int-IPv6" (ipfmIntIpv6 m)
  let subTlvs =
        catMaybes
          [ (\t -> TlvEntry 1 (putWord32BE (ipPortTypeToWord32 t))) <$> ipfmType m
          , Just (TlvEntry 2 (putWord16BE (ipfmIntPort m)))
          , Just (TlvEntry 3 (putWord16BE (ipfmExtPort m)))
          , (\ip -> TlvEntry 4 (putWord32BE ip)) <$> ipfmIntIp m
          , (\ip -> TlvEntry 5 (putWord32BE ip)) <$> ipfmExtIp m
          , TlvEntry 6 <$> ipfmExtIpv6 m
          , TlvEntry 7 <$> ipfmIntIpv6 m
          ]
  payload <- encodeTlvEntries subTlvs
  encodeExtendedAvp 241 7 payload

-- | Decode all RFC 8045 @IP-Port-Forwarding-Map@ (@241.7@) attributes from a raw AVP list.
decodeIpPortForwardingMap :: [RawAvp] -> Either CodecError [IpPortForwardingMap]
decodeIpPortForwardingMap avps = do
  raws <- extractExtendedValues 241 7 avps
  mapM decodeOne raws
  where
    decodeOne bs = do
      tlvs <- decodeTlvEntries bs
      mType <- fmap word32ToIpPortType <$> lookupOptWord32 "IP-Port-Fwd-Type" 1 tlvs
      mIntP <- lookupOptWord16 "IP-Port-Fwd-Int-Port" 2 tlvs
      mExtP <- lookupOptWord16 "IP-Port-Fwd-Ext-Port" 3 tlvs
      mIntIp <- lookupOptWord32 "IP-Port-Fwd-Int-IP" 4 tlvs
      mExtIp <- lookupOptWord32 "IP-Port-Fwd-Ext-IP" 5 tlvs
      mExt6 <- lookupOptIpv6 "IP-Port-Fwd-Ext-IPv6" 6 tlvs
      mInt6 <- lookupOptIpv6 "IP-Port-Fwd-Int-IPv6" 7 tlvs
      case (mIntP, mExtP) of
        (Just ip, Just ep) -> Right (IpPortForwardingMap mType ip ep mIntIp mExtIp mExt6 mInt6)
        _ -> Left (CodecInvalidExtended "IP-Port-Forwarding-Map missing required sub-TLVs 2/3 (Int/Ext Port)")

-- | Append an RFC 8045 @IP-Port-Forwarding-Map@ attribute to a 't:Packet'.
addIpPortForwardingMap :: IpPortForwardingMap -> Packet -> Either CodecError Packet
addIpPortForwardingMap m pkt = do
  avps <- encodeIpPortForwardingMap m
  Right pkt {pktAvps = pktAvps pkt <> avps}

-- | Extract all RFC 8045 @IP-Port-Forwarding-Map@ attributes from a 't:Packet'.
getIpPortForwardingMaps :: Packet -> Either CodecError [IpPortForwardingMap]
getIpPortForwardingMaps = decodeIpPortForwardingMap . pktAvps

-- ============================================================================
-- RFC 9445 — RADIUS Extensions for DHCP-Configured Services
-- ============================================================================

-- | A single RFC 2132 DHCPv4 option carried inside RFC 9445 @DHCPv4-Options@ (@245.4@).
data Dhcpv4Option = Dhcpv4Option
  { d4Code :: !Word8
  -- ^ DHCPv4 option code (@1..254@; Pad @0@ and End @255@ are rejected).
  , d4Data :: !ByteString
  -- ^ Option payload bytes (maximum 255 bytes per RFC 2132).
  }
  deriving stock (Eq, Show)

-- | Encode a sequence of DHCPv4 options into RFC 2132 binary wire format
-- (@[code:1][len:1][data:len]@).
encodeDhcpv4Options :: [Dhcpv4Option] -> Either CodecError ByteString
encodeDhcpv4Options opts = do
  chunks <- mapM encodeOne opts
  Right (BS.concat chunks)
  where
    encodeOne (Dhcpv4Option code dat)
      | code == 0 || code == 255 =
          Left (CodecInvalidExtended ("RFC 9445 DHCPv4 option code must be 1..254, got " <> T.pack (show code)))
      | BS.length dat > 255 =
          Left (CodecAvpValueTooLong (BS.length dat))
      | otherwise =
          Right (BS.pack [code, fromIntegral (BS.length dat)] <> dat)

-- | Decode an RFC 2132 binary DHCPv4 option payload from RFC 9445 @DHCPv4-Options@.
decodeDhcpv4Options :: ByteString -> Either CodecError [Dhcpv4Option]
decodeDhcpv4Options = go
  where
    go bs
      | BS.null bs = Right []
      | otherwise =
          let code = BS.index bs 0
              rest = BS.drop 1 bs
           in if code == 0 || code == 255
                then Left (CodecInvalidExtended ("Unexpected Pad/End DHCPv4 option code " <> T.pack (show code)))
                else
                  if BS.null rest
                    then Left (CodecInvalidExtended "Truncated DHCPv4 option length byte")
                    else
                      let len = fromIntegral (BS.index rest 0) :: Int
                          body = BS.drop 1 rest
                       in if BS.length body < len
                            then Left (CodecInvalidExtended "Truncated DHCPv4 option value")
                            else
                              let (val, tailBs) = BS.splitAt len body
                               in (Dhcpv4Option code val :) <$> go tailBs

-- | Encode DHCPv4 options into one or more RFC 9445 @DHCPv4-Options@ (@245.4@)
-- Long-Extended 't:RawAvp's (automatically fragmented via RFC 6929 @M@-bit).
encodeDhcpv4OptionsAvps :: [Dhcpv4Option] -> Either CodecError [RawAvp]
encodeDhcpv4OptionsAvps opts = do
  payload <- encodeDhcpv4Options opts
  encodeExtendedAvp 245 4 payload

-- | Decode all RFC 9445 @DHCPv4-Options@ (@245.4@) attributes from a raw AVP list.
decodeDhcpv4OptionsAvps :: [RawAvp] -> Either CodecError [[Dhcpv4Option]]
decodeDhcpv4OptionsAvps avps = do
  raws <- extractExtendedValues 245 4 avps
  mapM decodeDhcpv4Options raws

-- | Append an RFC 9445 @DHCPv4-Options@ (@245.4@) attribute to a 't:Packet'.
addDhcpv4Options :: [Dhcpv4Option] -> Packet -> Either CodecError Packet
addDhcpv4Options opts pkt = do
  avps <- encodeDhcpv4OptionsAvps opts
  Right pkt {pktAvps = pktAvps pkt <> avps}

-- | Extract all RFC 9445 @DHCPv4-Options@ (@245.4@) attributes from a 't:Packet'.
getDhcpv4Options :: Packet -> Either CodecError [[Dhcpv4Option]]
getDhcpv4Options = decodeDhcpv4OptionsAvps . pktAvps

-- | A single RFC 8415 DHCPv6 option carried inside RFC 9445 @DHCPv6-Options@ (@245.3@).
data Dhcpv6Option = Dhcpv6Option
  { d6Code :: !Word16
  -- ^ 16-bit big-endian DHCPv6 option code.
  , d6Data :: !ByteString
  -- ^ Option payload bytes (maximum 65535 bytes per RFC 8415).
  }
  deriving stock (Eq, Show)

-- | Encode a sequence of DHCPv6 options into RFC 8415 binary wire format
-- (@[code:2 BE][len:2 BE][data:len]@).
encodeDhcpv6Options :: [Dhcpv6Option] -> Either CodecError ByteString
encodeDhcpv6Options opts = do
  chunks <- mapM encodeOne opts
  Right (BS.concat chunks)
  where
    encodeOne (Dhcpv6Option code dat)
      | BS.length dat > 65535 =
          Left (CodecAvpValueTooLong (BS.length dat))
      | otherwise =
          Right (putWord16BE code <> putWord16BE (fromIntegral (BS.length dat)) <> dat)

-- | Decode an RFC 8415 binary DHCPv6 option payload from RFC 9445 @DHCPv6-Options@.
decodeDhcpv6Options :: ByteString -> Either CodecError [Dhcpv6Option]
decodeDhcpv6Options = go
  where
    go bs
      | BS.null bs = Right []
      | BS.length bs < 4 = Left (CodecInvalidExtended "Truncated DHCPv6 option header (< 4 bytes)")
      | otherwise =
          let code = getWord16BE bs
              len = fromIntegral (getWord16BE (BS.drop 2 bs)) :: Int
              body = BS.drop 4 bs
           in if BS.length body < len
                then Left (CodecInvalidExtended "Truncated DHCPv6 option value")
                else
                  let (val, tailBs) = BS.splitAt len body
                   in (Dhcpv6Option code val :) <$> go tailBs

-- | Encode DHCPv6 options into one or more RFC 9445 @DHCPv6-Options@ (@245.3@)
-- Long-Extended 't:RawAvp's (automatically fragmented via RFC 6929 @M@-bit).
encodeDhcpv6OptionsAvps :: [Dhcpv6Option] -> Either CodecError [RawAvp]
encodeDhcpv6OptionsAvps opts = do
  payload <- encodeDhcpv6Options opts
  encodeExtendedAvp 245 3 payload

-- | Decode all RFC 9445 @DHCPv6-Options@ (@245.3@) attributes from a raw AVP list.
decodeDhcpv6OptionsAvps :: [RawAvp] -> Either CodecError [[Dhcpv6Option]]
decodeDhcpv6OptionsAvps avps = do
  raws <- extractExtendedValues 245 3 avps
  mapM decodeDhcpv6Options raws

-- | Append an RFC 9445 @DHCPv6-Options@ (@245.3@) attribute to a 't:Packet'.
addDhcpv6Options :: [Dhcpv6Option] -> Packet -> Either CodecError Packet
addDhcpv6Options opts pkt = do
  avps <- encodeDhcpv6OptionsAvps opts
  Right pkt {pktAvps = pktAvps pkt <> avps}

-- | Extract all RFC 9445 @DHCPv6-Options@ (@245.3@) attributes from a 't:Packet'.
getDhcpv6Options :: Packet -> Either CodecError [[Dhcpv6Option]]
getDhcpv6Options = decodeDhcpv6OptionsAvps . pktAvps

-- ============================================================================
-- Internal helpers
-- ============================================================================

putWord16BE :: Word16 -> ByteString
putWord16BE = BL.toStrict . B.toLazyByteString . B.word16BE

putWord32BE :: Word32 -> ByteString
putWord32BE = BL.toStrict . B.toLazyByteString . B.word32BE

getWord16BE :: ByteString -> Word16
getWord16BE bs =
  (fromIntegral (BS.index bs 0) `shiftL` 8) .|. fromIntegral (BS.index bs 1)

lookupTlv :: Word8 -> [TlvEntry] -> Maybe ByteString
lookupTlv _ [] = Nothing
lookupTlv tag (TlvEntry t v : rest)
  | t == tag = Just v
  | otherwise = lookupTlv tag rest

lookupOptWord16 :: T.Text -> Word8 -> [TlvEntry] -> Either CodecError (Maybe Word16)
lookupOptWord16 name tag tlvs =
  case lookupTlv tag tlvs of
    Nothing -> Right Nothing
    Just bs
      | BS.length bs == 2 -> Right (Just (getWord16BE bs))
      | otherwise -> Left (CodecInvalidExtended (name <> " must be 2 bytes"))

lookupOptWord32 :: T.Text -> Word8 -> [TlvEntry] -> Either CodecError (Maybe Word32)
lookupOptWord32 name tag tlvs =
  case lookupTlv tag tlvs of
    Nothing -> Right Nothing
    Just bs
      | BS.length bs == 4 -> Right (Just (getWord32BE bs 0))
      | otherwise -> Left (CodecInvalidExtended (name <> " must be 4 bytes"))

lookupOptIpv6 :: T.Text -> Word8 -> [TlvEntry] -> Either CodecError (Maybe ByteString)
lookupOptIpv6 name tag tlvs =
  case lookupTlv tag tlvs of
    Nothing -> Right Nothing
    Just bs
      | BS.length bs == 16 -> Right (Just bs)
      | otherwise -> Left (CodecInvalidExtended (name <> " must be 16 bytes"))

validateOptIpv6 :: T.Text -> Maybe ByteString -> Either CodecError ()
validateOptIpv6 _ Nothing = Right ()
validateOptIpv6 name (Just bs)
  | BS.length bs == 16 = Right ()
  | otherwise = Left (CodecInvalidExtended (name <> " must be 16 bytes"))
