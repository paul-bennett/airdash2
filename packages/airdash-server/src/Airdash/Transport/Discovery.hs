{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Transport.Discovery
-- Description : RFC 7585 Dynamic Peer Discovery (DNS NAPTR/SRV) and bounded RadSec peer pool
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure RFC 1035 \/ RFC 2782 (SRV) \/ RFC 3403 (NAPTR) DNS wire codecs, RFC 7585
-- realm-to-RadSec peer discovery with TTL and negative caching, strict X.509
-- CA + SAN hostname validation, and a capacity- and idle-bounded dynamic RadSec
-- upstream pool manager.
module Airdash.Transport.Discovery
  ( -- * Configuration
    DiscoveryConfig (..)
  , defaultDiscoveryConfig
  , defaultRfc7585Services

    -- * DNS Wire Types & Pure RFC 1035 / 2782 / 3403 Codecs
  , dnsTypeSrv
  , dnsTypeNaptr
  , NaptrRecord (..)
  , SrvRecord (..)
  , DiscoveredPeer (..)
  , encodeDnsQuery
  , encodeDnsNaptrResponse
  , encodeDnsSrvResponse
  , decodeDnsNaptrResponse
  , decodeDnsSrvResponse

    -- * Pure RFC 7585 Selection & Realm Validation
  , isSafeRealmForDiscovery
  , selectNaptrRecords
  , orderSrvRecords

    -- * Live Dynamic Peer Manager (TTL Cache + Bounded RadSec Pool)
  , DynamicPeerManager
  , startDynamicPeerManager
  , stopDynamicPeerManager
  , discoverRealmPeers
  , discoverAndSendRadSec
  , activeDynamicPeerCount
  ) where

import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, bracket, catch, fromException, throwIO)
import Crypto.Random (getRandomBytes)
import Data.Aeson (FromJSON (..), withObject, (.!=), (.:?))
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Char (isAlphaNum, isAscii)
import Data.List (minimumBy, sortBy)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (fromMaybe)
import Data.Ord (Down (..), comparing)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word16, Word32, Word64)
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Crypto
  ( bridgeRequestTo10
  , bridgeRequestTo11
  , bridgeResponseTo10
  , bridgeResponseTo11
  , finaliseRadius11Response
  , finaliseRequest
  , generateRequestAuthenticator
  , hasMessageAuthenticator
  , rekeyRequest
  , rekeyResponse
  , stripMessageAuthenticator
  , validateStrictMessageAuthenticator
  , verifyResponseAuth
  )
import Network.Radius'.Types
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import System.Timeout (timeout)
import Text.Read (readMaybe)
import Airdash.Retransmit (singleShotPolicy)
import Airdash.Telemetry (TelemetryHandle, recordCounter)
import Airdash.Transport (UpstreamPoolManager, closeUpstreamPoolManager, newUpstreamPoolManagerWithConfig, sendToUpstreamWithRetransmitVersioned)
import Airdash.Types

-- | DNS QTYPE for SRV records (RFC 2782).
dnsTypeSrv :: Word16
dnsTypeSrv = 33

-- | DNS QTYPE for NAPTR records (RFC 3403).
dnsTypeNaptr :: Word16
dnsTypeNaptr = 35

-- | Default RFC 7585 / eduroam NAPTR service tags in preference order.
defaultRfc7585Services :: [Text]
defaultRfc7585Services = ["aaa+auth:radius.tls.tcp", "x-eduroam:radius.tls"]

-- | Configuration for RFC 7585 Dynamic Peer Discovery (@dynamic_discovery:@ in YAML).
data DiscoveryConfig = DiscoveryConfig
  { ddcEnabled :: !Bool
  , ddcResolvers :: ![Text]
  -- ^ Optional explicit UDP DNS resolvers (@\"host:port\"@ or @\"host\"@; empty reads @\/etc\/resolv.conf@).
  , ddcServices :: ![Text]
  -- ^ Ordered NAPTR service tags to accept (defaults to 'defaultRfc7585Services').
  , ddcAllowedRealms :: ![Text]
  -- ^ Optional realm allowlist (exact domain or @\".suffix\"@) enforced before issuing DNS queries.
  , ddcDnsTimeoutMs :: !Int
  -- ^ Per-query UDP DNS timeout in milliseconds (default @2000@).
  , ddcMinTtlSeconds :: !Int
  -- ^ Floor for positive DNS cache TTL in seconds (default @30@).
  , ddcMaxTtlSeconds :: !Int
  -- ^ Ceiling for positive DNS cache TTL in seconds (default @3600@).
  , ddcNegativeTtlSeconds :: !Int
  -- ^ Negative cache TTL in seconds for NXDOMAIN \/ empty \/ failed lookups (default @60@).
  , ddcMaxCachedRealms :: !Int
  -- ^ Maximum cached realm entries before oldest-entry eviction (default @1024@).
  , ddcMaxDynamicPeers :: !Int
  -- ^ Maximum concurrent dynamically discovered RadSec upstream pools (default @64@).
  , ddcPeerIdleTimeoutSec :: !Int
  -- ^ Idle eviction threshold in seconds for unused dynamic RadSec pools (default @300@).
  , ddcTls :: !(Maybe TlsConfig)
  -- ^ Federation TLS configuration (must specify @ca_file@ and @insecure_skip_verify: false@).
  , ddcRequestTimeoutMs :: !Int
  -- ^ Per-request RadSec forwarding timeout in milliseconds (default @3000@).
  }
  deriving stock (Eq, Show)

-- | Default disabled 't:DiscoveryConfig' with safe bounded defaults.
defaultDiscoveryConfig :: DiscoveryConfig
defaultDiscoveryConfig =
  DiscoveryConfig
    { ddcEnabled = False
    , ddcResolvers = []
    , ddcServices = defaultRfc7585Services
    , ddcAllowedRealms = []
    , ddcDnsTimeoutMs = 2000
    , ddcMinTtlSeconds = 30
    , ddcMaxTtlSeconds = 3600
    , ddcNegativeTtlSeconds = 60
    , ddcMaxCachedRealms = 1024
    , ddcMaxDynamicPeers = 64
    , ddcPeerIdleTimeoutSec = 300
    , ddcTls = Nothing
    , ddcRequestTimeoutMs = 3000
    }

instance FromJSON DiscoveryConfig where
  parseJSON = withObject "DiscoveryConfig" $ \o ->
    DiscoveryConfig
      <$> o .:? "enabled" .!= False
      <*> o .:? "resolvers" .!= []
      <*> o .:? "services" .!= defaultRfc7585Services
      <*> o .:? "allowed_realms" .!= []
      <*> o .:? "dns_timeout_ms" .!= 2000
      <*> o .:? "min_ttl_seconds" .!= 30
      <*> o .:? "max_ttl_seconds" .!= 3600
      <*> o .:? "negative_ttl_seconds" .!= 60
      <*> o .:? "max_cached_realms" .!= 1024
      <*> o .:? "max_dynamic_peers" .!= 64
      <*> o .:? "peer_idle_timeout_seconds" .!= 300
      <*> o .:? "tls"
      <*> o .:? "request_timeout_ms" .!= 3000

-- | Decoded RFC 3403 NAPTR resource record.
data NaptrRecord = NaptrRecord
  { nrOrder :: !Word16
  , nrPreference :: !Word16
  , nrFlags :: !Text
  , nrService :: !Text
  , nrRegexp :: !Text
  , nrReplacement :: !Text
  , nrTtl :: !Word32
  }
  deriving stock (Eq, Show)

-- | Decoded RFC 2782 SRV resource record.
data SrvRecord = SrvRecord
  { srPriority :: !Word16
  , srWeight :: !Word16
  , srPort :: !Int
  , srTarget :: !Text
  , srTtl :: !Word32
  }
  deriving stock (Eq, Show)

-- | Resolved RFC 7585 RadSec peer candidate derived from NAPTR + SRV records.
data DiscoveredPeer = DiscoveredPeer
  { dpRealm :: !Text
  , dpHost :: !Text
  , dpPort :: !Int
  , dpService :: !Text
  , dpTtlSeconds :: !Int
  , dpPriority :: !Int
  , dpWeight :: !Int
  }
  deriving stock (Eq, Show)

-- ---------------------------------------------------------------------------
-- Pure RFC 1035 / RFC 2782 / RFC 3403 DNS Wire Codecs
-- ---------------------------------------------------------------------------

putW16 :: Word16 -> ByteString
putW16 w = BS.pack [fromIntegral (w `shiftR` 8), fromIntegral (w .&. 0xff)]

putW32 :: Word32 -> ByteString
putW32 w =
  BS.pack
    [ fromIntegral (w `shiftR` 24)
    , fromIntegral ((w `shiftR` 16) .&. 0xff)
    , fromIntegral ((w `shiftR` 8) .&. 0xff)
    , fromIntegral (w .&. 0xff)
    ]

getW16 :: ByteString -> Int -> Either Text Word16
getW16 bs off
  | off < 0 || off + 2 > BS.length bs = Left "Truncated DNS 16-bit integer"
  | otherwise =
      Right $
        (fromIntegral (BS.index bs off) `shiftL` 8)
          .|. fromIntegral (BS.index bs (off + 1))

getW32 :: ByteString -> Int -> Either Text Word32
getW32 bs off
  | off < 0 || off + 4 > BS.length bs = Left "Truncated DNS 32-bit integer"
  | otherwise =
      Right $
        (fromIntegral (BS.index bs off) `shiftL` 24)
          .|. (fromIntegral (BS.index bs (off + 1)) `shiftL` 16)
          .|. (fromIntegral (BS.index bs (off + 2)) `shiftL` 8)
          .|. fromIntegral (BS.index bs (off + 3))

encodeDnsName :: Text -> Either Text ByteString
encodeDnsName raw
  | raw == "." = Right (BS.singleton 0)
  | T.null trimmed = Left "DNS name cannot be empty"
  | T.length trimmed > 253 = Left "DNS name exceeds 253 characters"
  | otherwise =
      let labels = T.splitOn "." trimmed
       in if any T.null labels
            then Left ("DNS name contains empty label: " <> raw)
            else do
              encodedLabels <- traverse encodeLabel labels
              Right (BS.concat encodedLabels <> BS.singleton 0)
  where
    trimmed = T.dropWhileEnd (== '.') raw
    encodeLabel lbl
      | T.length lbl > 63 = Left ("DNS label exceeds 63 bytes: " <> lbl)
      | not (T.all isValidDnsChar lbl) = Left ("DNS label contains invalid characters: " <> lbl)
      | otherwise =
          let b = TE.encodeUtf8 lbl
           in Right (BS.cons (fromIntegral (BS.length b)) b)
    isValidDnsChar c = isAscii c && (isAlphaNum c || c == '-' || c == '_')

encodeCharString :: Text -> Either Text ByteString
encodeCharString txt =
  let b = TE.encodeUtf8 txt
   in if BS.length b > 255
        then Left "DNS character-string exceeds 255 bytes"
        else Right (BS.cons (fromIntegral (BS.length b)) b)

-- | Encode a standard RFC 1035 DNS query packet (RD=1, QDCOUNT=1, QCLASS=IN).
encodeDnsQuery :: Word16 -> Text -> Word16 -> Either Text ByteString
encodeDnsQuery txId qname qtype = do
  qwire <- encodeDnsName qname
  let header =
        putW16 txId
          <> putW16 0x0100 -- RD=1
          <> putW16 1 -- QDCOUNT=1
          <> putW16 0 -- ANCOUNT
          <> putW16 0 -- NSCOUNT
          <> putW16 0 -- ARCOUNT
      question = qwire <> putW16 qtype <> putW16 1 -- QCLASS=IN
  Right (header <> question)

-- | Encode a DNS NAPTR response packet (useful for deterministic unit & mock DNS tests).
encodeDnsNaptrResponse :: Word16 -> Text -> [NaptrRecord] -> Either Text ByteString
encodeDnsNaptrResponse txId qname recs = do
  qwire <- encodeDnsName qname
  rrs <- traverse (encodeNaptrRR qwire) recs
  let header =
        putW16 txId
          <> putW16 0x8180 -- QR=1, RD=1, RA=1, RCODE=0
          <> putW16 1
          <> putW16 (fromIntegral (length rrs))
          <> putW16 0
          <> putW16 0
  Right (header <> qwire <> putW16 dnsTypeNaptr <> putW16 1 <> BS.concat rrs)
  where
    encodeNaptrRR ownerWire r = do
      fl <- encodeCharString (nrFlags r)
      sv <- encodeCharString (nrService r)
      rx <- encodeCharString (nrRegexp r)
      rp <- encodeDnsName (nrReplacement r)
      let rdata = putW16 (nrOrder r) <> putW16 (nrPreference r) <> fl <> sv <> rx <> rp
      Right (ownerWire <> putW16 dnsTypeNaptr <> putW16 1 <> putW32 (nrTtl r) <> putW16 (fromIntegral (BS.length rdata)) <> rdata)

-- | Encode a DNS SRV response packet (useful for deterministic unit & mock DNS tests).
encodeDnsSrvResponse :: Word16 -> Text -> [SrvRecord] -> Either Text ByteString
encodeDnsSrvResponse txId qname recs = do
  qwire <- encodeDnsName qname
  rrs <- traverse (encodeSrvRR qwire) recs
  let header =
        putW16 txId
          <> putW16 0x8180
          <> putW16 1
          <> putW16 (fromIntegral (length rrs))
          <> putW16 0
          <> putW16 0
  Right (header <> qwire <> putW16 dnsTypeSrv <> putW16 1 <> BS.concat rrs)
  where
    encodeSrvRR ownerWire r = do
      tgt <- encodeDnsName (srTarget r)
      let rdata = putW16 (srPriority r) <> putW16 (srWeight r) <> putW16 (fromIntegral (srPort r)) <> tgt
      Right (ownerWire <> putW16 dnsTypeSrv <> putW16 1 <> putW32 (srTtl r) <> putW16 (fromIntegral (BS.length rdata)) <> rdata)

decodeDnsName :: ByteString -> Int -> Either Text (Text, Int)
decodeDnsName bs startOff = go 0 startOff Nothing []
  where
    maxJumps :: Int
    maxJumps = 16

    go jumps off mReturnOff acc
      | jumps > maxJumps = Left "DNS compression pointer loop detected"
      | off < 0 || off >= BS.length bs = Left "Truncated DNS name"
      | otherwise =
          let lenByte = BS.index bs off
           in if lenByte == 0
                then
                  let nextOff = fromMaybe (off + 1) mReturnOff
                      name = if null acc then "." else T.intercalate "." (reverse acc)
                   in Right (name, nextOff)
                else
                  if (lenByte .&. 0xC0) == 0xC0
                    then
                      if off + 1 >= BS.length bs
                        then Left "Truncated DNS compression pointer"
                        else
                          let ptr = (fromIntegral (lenByte .&. 0x3F) `shiftL` 8) .|. fromIntegral (BS.index bs (off + 1))
                              retOff = fromMaybe (off + 2) mReturnOff
                           in if ptr >= BS.length bs
                                then Left "Out-of-bounds DNS compression pointer"
                                else go (jumps + 1) ptr (Just retOff) acc
                    else
                      if (lenByte .&. 0xC0) /= 0
                        then Left "Invalid DNS label flags"
                        else
                          let l = fromIntegral lenByte
                              endOff = off + 1 + l
                           in if endOff > BS.length bs
                                then Left "Truncated DNS label"
                                else
                                  let lblBytes = BS.take l (BS.drop (off + 1) bs)
                                   in case TE.decodeUtf8' lblBytes of
                                        Left _ -> Left "Invalid UTF-8 in DNS label"
                                        Right lbl -> go jumps endOff mReturnOff (lbl : acc)

decodeCharString :: ByteString -> Int -> Either Text (Text, Int)
decodeCharString bs off
  | off < 0 || off >= BS.length bs = Left "Truncated DNS character-string"
  | otherwise =
      let l = fromIntegral (BS.index bs off)
          endOff = off + 1 + l
       in if endOff > BS.length bs
            then Left "Truncated DNS character-string payload"
            else case TE.decodeUtf8' (BS.take l (BS.drop (off + 1) bs)) of
              Left _ -> Left "Invalid UTF-8 in DNS character-string"
              Right txt -> Right (txt, endOff)

decodeDnsAnswers :: Word16 -> ByteString -> Either Text [(Word16, Word32, Int, Int)]
decodeDnsAnswers expectedTxId bs
  | BS.length bs < 12 = Left "Truncated DNS header"
  | otherwise = do
      txId <- getW16 bs 0
      flags <- getW16 bs 2
      qdCount <- getW16 bs 4
      anCount <- getW16 bs 6
      if txId /= expectedTxId
        then Left "DNS transaction ID mismatch"
        else
          if (flags .&. 0x8000) == 0
            then Left "DNS packet is not a response"
            else do
              let rcode = flags .&. 0x000F
              if rcode == 3 -- NXDOMAIN
                then Right []
                else
                  if rcode /= 0
                    then Left ("DNS error RCODE=" <> T.pack (show rcode))
                    else do
                      offAfterQ <- skipQuestions (fromIntegral qdCount) 12
                      readAnswers (fromIntegral anCount) offAfterQ []
  where
    skipQuestions :: Int -> Int -> Either Text Int
    skipQuestions 0 off = Right off
    skipQuestions n off = do
      (_, off1) <- decodeDnsName bs off
      if off1 + 4 > BS.length bs
        then Left "Truncated DNS question"
        else skipQuestions (n - 1) (off1 + 4)

    readAnswers :: Int -> Int -> [(Word16, Word32, Int, Int)] -> Either Text [(Word16, Word32, Int, Int)]
    readAnswers 0 _ acc = Right (reverse acc)
    readAnswers n off acc = do
      (_, off1) <- decodeDnsName bs off
      rrType <- getW16 bs off1
      _rrClass <- getW16 bs (off1 + 2)
      ttl <- getW32 bs (off1 + 4)
      rdLen <- getW16 bs (off1 + 8)
      let rdataOff = off1 + 10
          rdataEnd = rdataOff + fromIntegral rdLen
      if rdataEnd > BS.length bs
        then Left "Truncated DNS answer RDATA"
        else readAnswers (n - 1) rdataEnd ((rrType, ttl, rdataOff, rdataEnd) : acc)

-- | Decode NAPTR answer records from a DNS response packet.
decodeDnsNaptrResponse :: Word16 -> ByteString -> Either Text [NaptrRecord]
decodeDnsNaptrResponse expectedTxId bs = do
  answers <- decodeDnsAnswers expectedTxId bs
  let naptrRrs = [(ttl, off, end) | (ty, ttl, off, end) <- answers, ty == dnsTypeNaptr]
  traverse parseNaptr naptrRrs
  where
    parseNaptr (ttl, off, end) = do
      ord <- getW16 bs off
      pref <- getW16 bs (off + 2)
      (fl, off1) <- decodeCharString bs (off + 4)
      (sv, off2) <- decodeCharString bs off1
      (rx, off3) <- decodeCharString bs off2
      (rep, off4) <- decodeDnsName bs off3
      if off4 > end
        then Left "NAPTR RDATA overflow"
        else Right (NaptrRecord ord pref fl sv rx rep ttl)

-- | Decode SRV answer records from a DNS response packet.
decodeDnsSrvResponse :: Word16 -> ByteString -> Either Text [SrvRecord]
decodeDnsSrvResponse expectedTxId bs = do
  answers <- decodeDnsAnswers expectedTxId bs
  let srvRrs = [(ttl, off, end) | (ty, ttl, off, end) <- answers, ty == dnsTypeSrv]
  traverse parseSrv srvRrs
  where
    parseSrv (ttl, off, end) = do
      prio <- getW16 bs off
      wt <- getW16 bs (off + 2)
      port <- getW16 bs (off + 4)
      (tgt, off1) <- decodeDnsName bs (off + 6)
      if off1 > end
        then Left "SRV RDATA overflow"
        else Right (SrvRecord prio wt (fromIntegral port) tgt ttl)

-- ---------------------------------------------------------------------------
-- Pure RFC 7585 Selection & Realm Safety
-- ---------------------------------------------------------------------------

-- | Validate that an NAI realm is syntactically safe for RFC 7585 DNS lookup
-- (multi-label ASCII domain, not an IPv4/IPv6 literal, no leading/trailing dot)
-- and permitted by the optional realm allowlist (exact or @\".suffix\"@ match).
isSafeRealmForDiscovery :: [Text] -> Text -> Bool
isSafeRealmForDiscovery allowedRealms rawRealm
  | T.null realm = False
  | T.length realm > 253 = False
  | "." `T.isPrefixOf` realm || "." `T.isSuffixOf` realm = False
  | parseIPv4 realm /= Nothing || parseIPv6 realm /= Nothing = False
  | length labels < 2 = False
  | any (\l -> T.null l || T.length l > 63 || not (T.all isValidRealmChar l)) labels = False
  | null allowedRealms = True
  | otherwise = any (matchesAllowRule realm) allowedRealms
  where
    realm = T.toLower (T.strip rawRealm)
    labels = T.splitOn "." realm
    isValidRealmChar c = isAscii c && (isAlphaNum c || c == '-')
    matchesAllowRule r pat =
      let p = T.toLower (T.strip pat)
       in case T.stripPrefix "." p of
            Just bare -> not (T.null bare) && (r == bare || ("." <> bare) `T.isSuffixOf` r)
            Nothing -> r == p

-- | Filter and order RFC 7585 NAPTR records: requires @flags == \"s\"@, empty
-- @regexp@, non-root @replacement@, and case-insensitive @service@ match,
-- ordered by @(nrOrder, nrPreference)@.
selectNaptrRecords :: [Text] -> [NaptrRecord] -> [NaptrRecord]
selectNaptrRecords services recs =
  let allowedSvcs = map T.toLower (if null services then defaultRfc7585Services else services)
      isMatch r =
        T.toLower (nrFlags r) == "s"
          && T.null (nrRegexp r)
          && not (T.null (nrReplacement r))
          && nrReplacement r /= "."
          && T.toLower (nrService r) `elem` allowedSvcs
   in sortBy (comparing (\r -> (nrOrder r, nrPreference r))) (filter isMatch recs)

-- | Filter and order RFC 2782 SRV records: drops root @\".\"@ and out-of-range
-- ports, ordered by @(srPriority, Down srWeight, srTarget)@.
orderSrvRecords :: [SrvRecord] -> [SrvRecord]
orderSrvRecords recs =
  let isValid r =
        not (T.null (srTarget r))
          && srTarget r /= "."
          && srPort r >= 1
          && srPort r <= 65535
   in sortBy (comparing (\r -> (srPriority r, Down (srWeight r), srTarget r))) (filter isValid recs)

-- ---------------------------------------------------------------------------
-- Live Dynamic Peer Manager (TTL/Negative Cache + Bounded RadSec Pool)
-- ---------------------------------------------------------------------------

data CacheEntry = CacheEntry
  { ceResult :: !(Either Text [DiscoveredPeer])
  , ceExpiresNs :: !Word64
  }

data DynamicPeerEntry = DynamicPeerEntry
  { dpeTargetId :: !TargetId
  , dpePoolMgr :: !UpstreamPoolManager
  , dpeLastUsedNs :: !Word64
  }

-- | Runtime manager for RFC 7585 DNS caching and bounded dynamic RadSec pools.
data DynamicPeerManager = DynamicPeerManager
  { dpmSecurity :: !SecurityConfig
  , dpmConfig :: !DiscoveryConfig
  , dpmTelemetry :: !TelemetryHandle
  , dpmCache :: !(TVar (Map (Text, [Text]) CacheEntry))
  , dpmPeers :: !(TVar (Map (Text, Int) DynamicPeerEntry))
  }

-- | Start a 't:DynamicPeerManager' with empty TTL cache and bounded dynamic RadSec pool table.
startDynamicPeerManager :: SecurityConfig -> DiscoveryConfig -> TelemetryHandle -> IO DynamicPeerManager
startDynamicPeerManager sec cfg tel = do
  cacheVar <- newTVarIO Map.empty
  peersVar <- newTVarIO Map.empty
  pure
    DynamicPeerManager
      { dpmSecurity = sec
      , dpmConfig = cfg
      , dpmTelemetry = tel
      , dpmCache = cacheVar
      , dpmPeers = peersVar
      }

-- | Stop a 't:DynamicPeerManager' and cleanly close all active dynamic RadSec pools.
stopDynamicPeerManager :: DynamicPeerManager -> IO ()
stopDynamicPeerManager dm = do
  entries <- atomically $ do
    m <- readTVar (dpmPeers dm)
    writeTVar (dpmPeers dm) Map.empty
    writeTVar (dpmCache dm) Map.empty
    pure (Map.elems m)
  mapM_ (\e -> closeUpstreamPoolManager (dpePoolMgr e) `catchSync` (\_ -> pure ())) entries

-- | Return the number of currently active dynamic RadSec peer pools.
activeDynamicPeerCount :: DynamicPeerManager -> IO Int
activeDynamicPeerCount dm = Map.size <$> readTVarIO (dpmPeers dm)

parseResolverAddr :: Text -> (String, Int)
parseResolverAddr raw =
  let t = T.strip raw
   in case T.breakOnEnd ":" t of
        (hWithColon, pTxt)
          | not (T.null hWithColon)
          , Just p <- readMaybe (T.unpack pTxt) :: Maybe Int
          , p >= 1 && p <= 65535 ->
              let host = T.dropEnd 1 hWithColon
                  unbracketed = fromMaybe host (T.stripPrefix "[" host >>= T.stripSuffix "]")
               in (T.unpack unbracketed, p)
        _ -> (T.unpack t, 53)

loadSystemResolvers :: IO [(String, Int)]
loadSystemResolvers =
  (do
    raw <- BS.readFile "/etc/resolv.conf"
    let ls = T.lines (TE.decodeUtf8 raw)
        ns =
          [ (T.unpack host, 53)
          | l <- ls
          , let ws = T.words (T.takeWhile (/= '#') l)
          , ("nameserver" : host : _) <- [ws]
          , not (T.null host)
          ]
    pure (if null ns then [("127.0.0.1", 53)] else ns)
  )
    `catchSync` (\_ -> pure [("127.0.0.1", 53)])

sendDnsUdpQuery :: [(String, Int)] -> Int -> Text -> Word16 -> IO (Either Text (Word16, ByteString))
sendDnsUdpQuery resolvers timeoutMs qname qtype = do
  rnd <- getRandomBytes 2
  let txId = (fromIntegral (BS.index rnd 0) `shiftL` 8) .|. fromIntegral (BS.index rnd 1)
  case encodeDnsQuery txId qname qtype of
    Left err -> pure (Left err)
    Right wire -> go resolvers txId wire
  where
    go [] _ _ = pure (Left ("All DNS resolvers failed for " <> qname))
    go ((host, port) : rest) txId wire = do
      eResp <-
        (do
          let hints = Sock.defaultHints {Sock.addrSocketType = Sock.Datagram}
          ais <- Sock.getAddrInfo (Just hints) (Just host) (Just (show port))
          case ais of
            [] -> pure (Left ("Cannot resolve DNS server: " <> T.pack host))
            (ai : _) ->
              bracket (Sock.openSocket ai) Sock.close $ \sock -> do
                Sock.connect sock (Sock.addrAddress ai)
                SB.sendAll sock wire
                mRaw <- timeout (max 100 timeoutMs * 1000) (SB.recv sock 4096)
                case mRaw of
                  Nothing -> pure (Left ("DNS query timed out for " <> qname))
                  Just resp -> pure (Right (txId, resp))
        )
          `catchSync` (\ex -> pure (Left (T.pack (show ex))))
      case eResp of
        Right ok -> pure (Right ok)
        Left _ | not (null rest) -> go rest txId wire
        Left err -> pure (Left err)

-- | Discover RadSec peers for a realm via RFC 7585 DNS NAPTR -> SRV resolution
-- with bounded positive TTL caching and negative caching.
discoverRealmPeers :: DynamicPeerManager -> Text -> [Text] -> IO (Either Text [DiscoveredPeer])
discoverRealmPeers dm rawRealm svcOverride = do
  let cfg = dpmConfig dm
      tel = dpmTelemetry dm
      realm = T.toLower (T.strip rawRealm)
      svcs = if null svcOverride then ddcServices cfg else svcOverride
      cacheKey = (realm, map T.toLower svcs)
  if not (isSafeRealmForDiscovery (ddcAllowedRealms cfg) realm)
    then do
      recordCounter tel "airdash.discovery.lookups" 1 [("outcome", "disallowed_realm")]
      pure (Left ("Realm '" <> realm <> "' is not permitted for RFC 7585 dynamic discovery"))
    else do
      nowNs <- getMonotonicTimeNSec
      mCached <- atomically $ do
        m <- readTVar (dpmCache dm)
        pure $ case Map.lookup cacheKey m of
          Just ce | ceExpiresNs ce > nowNs -> Just (ceResult ce)
          _ -> Nothing
      case mCached of
        Just (Right peers) -> do
          recordCounter tel "airdash.discovery.lookups" 1 [("outcome", "hit")]
          pure (Right peers)
        Just (Left err) -> do
          recordCounter tel "airdash.discovery.lookups" 1 [("outcome", "negative_hit")]
          pure (Left err)
        Nothing -> do
          resolvers <-
            if null (ddcResolvers cfg)
              then loadSystemResolvers
              else pure (map parseResolverAddr (ddcResolvers cfg))
          res <- performLookup resolvers (ddcDnsTimeoutMs cfg) realm svcs
          now2 <- getMonotonicTimeNSec
          let ttlSec =
                case res of
                  Right peers ->
                    let minRecTtl = minimum (map dpTtlSeconds peers)
                     in max (ddcMinTtlSeconds cfg) (min (ddcMaxTtlSeconds cfg) minRecTtl)
                  Left _ -> max 0 (ddcNegativeTtlSeconds cfg)
              expNs = now2 + fromIntegral ttlSec * 1_000_000_000
          when (ttlSec > 0) $
            atomically $ do
              m0 <- readTVar (dpmCache dm)
              let m1 = Map.filter (\ce -> ceExpiresNs ce > now2) m0
                  m2 =
                    if Map.size m1 >= max 1 (ddcMaxCachedRealms cfg)
                      then
                        let oldestK = fst (minimumBy (comparing (ceExpiresNs . snd)) (Map.toList m1))
                         in Map.delete oldestK m1
                      else m1
              writeTVar (dpmCache dm) (Map.insert cacheKey (CacheEntry res expNs) m2)
          case res of
            Right peers -> do
              recordCounter tel "airdash.discovery.lookups" 1 [("outcome", "miss")]
              pure (Right peers)
            Left err -> do
              recordCounter tel "airdash.discovery.lookups" 1 [("outcome", "error")]
              pure (Left err)
  where
    when True act = act
    when False _ = pure ()

    performLookup resolvers timeoutMs realm svcs = do
      eNaptrWire <- sendDnsUdpQuery resolvers timeoutMs realm dnsTypeNaptr
      case eNaptrWire of
        Left err -> pure (Left err)
        Right (txId, wire) ->
          case decodeDnsNaptrResponse txId wire of
            Left err -> pure (Left err)
            Right naptrs ->
              let selected = selectNaptrRecords svcs naptrs
               in if null selected
                    then pure (Left ("No matching RFC 7585 NAPTR records found for realm '" <> realm <> "'"))
                    else resolveNaptrs resolvers timeoutMs realm selected

    resolveNaptrs _ _ realm [] =
      pure (Left ("No valid RFC 7585 SRV targets found for realm '" <> realm <> "'"))
    resolveNaptrs resolvers timeoutMs realm (n : ns) = do
      eSrvWire <- sendDnsUdpQuery resolvers timeoutMs (nrReplacement n) dnsTypeSrv
      case eSrvWire of
        Right (txId, wire) ->
          case decodeDnsSrvResponse txId wire of
            Right srvs ->
              let ordered = orderSrvRecords srvs
                  peers =
                    [ DiscoveredPeer
                        { dpRealm = realm
                        , dpHost = srTarget s
                        , dpPort = srPort s
                        , dpService = nrService n
                        , dpTtlSeconds = fromIntegral (min (nrTtl n) (srTtl s))
                        , dpPriority = fromIntegral (srPriority s)
                        , dpWeight = fromIntegral (srWeight s)
                        }
                    | s <- ordered
                    ]
               in if null peers
                    then resolveNaptrs resolvers timeoutMs realm ns
                    else pure (Right peers)
            Left _ -> resolveNaptrs resolvers timeoutMs realm ns
        Left _ -> resolveNaptrs resolvers timeoutMs realm ns

getOrCreateDynamicPool :: DynamicPeerManager -> DiscoveredPeer -> IO (Either Text (TargetId, UpstreamPoolManager))
getOrCreateDynamicPool dm peer = do
  let cfg = dpmConfig dm
      sec = dpmSecurity dm
      tel = dpmTelemetry dm
      peerKey = (T.toLower (dpHost peer), dpPort peer)
  nowNs <- getMonotonicTimeNSec
  -- Evict idle peers first
  let idleLimitNs = fromIntegral (max 1 (ddcPeerIdleTimeoutSec cfg)) * 1_000_000_000
  idleEvicted <- atomically $ do
    m <- readTVar (dpmPeers dm)
    let (expired, alive) = Map.partition (\e -> nowNs >= dpeLastUsedNs e && (nowNs - dpeLastUsedNs e) >= idleLimitNs) m
    writeTVar (dpmPeers dm) alive
    pure (Map.elems expired)
  mapM_ (\e -> closeUpstreamPoolManager (dpePoolMgr e) `catchSync` (\_ -> pure ())) idleEvicted
  when (not (null idleEvicted)) $
    recordCounter tel "airdash.discovery.peers_evicted" (fromIntegral (length idleEvicted)) [("reason", "idle")]

  mExisting <- atomically $ do
    m <- readTVar (dpmPeers dm)
    case Map.lookup peerKey m of
      Just e -> do
        writeTVar (dpmPeers dm) (Map.insert peerKey (e {dpeLastUsedNs = nowNs}) m)
        pure (Just (dpeTargetId e, dpePoolMgr e))
      Nothing -> pure Nothing
  case mExisting of
    Just hit -> pure (Right hit)
    Nothing ->
      case ddcTls cfg of
        Nothing -> pure (Left "RFC 7585 dynamic_discovery requires tls configuration with ca_file")
        Just baseTls -> do
          -- Enforce RFC 7585 §3.4.3 / RFC 6125: verify server cert chain against CA
          -- and match discovered SRV target hostname against certificate SANs.
          let strictTls =
                baseTls
                  { tlsInsecureSkipVerify = False
                  , tlsServerName = Just (T.unpack (dpHost peer))
                  }
              tid = TargetId ("dyn:" <> dpHost peer <> ":" <> T.pack (show (dpPort peer)))
              ud =
                UpstreamDef
                  { udId = tid
                  , udHost = T.unpack (dpHost peer)
                  , udPort = dpPort peer
                  , udTransport = TransportRadSec
                  , udSecret = Just (SharedSecret "radsec")
                  , udTimeoutMs = ddcRequestTimeoutMs cfg
                  , udRetries = 0
                  , udMinPoolSize = 1
                  , udMaxPoolSize = 2
                  , udTls = Just strictTls
                  , udStatusServerProbe = defaultHealthCheckConfig
                  , udRetransmit = Nothing
                  , udMaxPacketLength = Nothing
                  , udReverseCoa = False
                  , udAttrFilter = Nothing
                  }
          pm <-
            newUpstreamPoolManagerWithConfig
              sec
              (\_ reason -> recordCounter tel "airdash.discovery.packets_dropped" 1 [("reason", reason)])
              [ud]
          -- Insert into bounded table, evicting LRU if at capacity
          evicted <- atomically $ do
            m <- readTVar (dpmPeers dm)
            case Map.lookup peerKey m of
              Just existing ->
                -- Another thread raced and inserted first; keep theirs, close ours
                pure (Left (existing, pm))
              Nothing -> do
                let (mBase, mCapEvict) =
                      if Map.size m >= max 1 (ddcMaxDynamicPeers cfg)
                        then
                          let (oldK, oldV) = minimumBy (comparing (dpeLastUsedNs . snd)) (Map.toList m)
                           in (Map.delete oldK m, Just oldV)
                        else (m, Nothing)
                    entry = DynamicPeerEntry tid pm nowNs
                writeTVar (dpmPeers dm) (Map.insert peerKey entry mBase)
                pure (Right (tid, pm, mCapEvict))
          case evicted of
            Left (existing, dupPm) -> do
              closeUpstreamPoolManager dupPm `catchSync` (\_ -> pure ())
              pure (Right (dpeTargetId existing, dpePoolMgr existing))
            Right (newTid, newPm, mCapEvict) -> do
              case mCapEvict of
                Nothing -> pure ()
                Just oldEntry -> do
                  closeUpstreamPoolManager (dpePoolMgr oldEntry) `catchSync` (\_ -> pure ())
                  recordCounter tel "airdash.discovery.peers_evicted" 1 [("reason", "capacity")]
              pure (Right (newTid, newPm))
  where
    when True act = act
    when False _ = pure ()

-- | Discover RadSec peers for a realm and forward the RADIUS packet over mTLS
-- RadSec with strict CA + SAN hostname verification.
discoverAndSendRadSec ::
  DynamicPeerManager ->
  Dictionary ->
  Text ->
  [Text] ->
  RequestContext ->
  Packet ->
  IO (Either Text Packet)
discoverAndSendRadSec dm dict realm svcs ctx reqPkt = do
  ePeers <- discoverRealmPeers dm realm svcs
  case ePeers of
    Left err -> pure (Left err)
    Right peers -> tryPeers peers
  where
    cfg = dpmConfig dm
    secCfg = dpmSecurity dm
    inVer = rcProtocolVersion ctx
    clientSec = cdSecret (rcClient ctx)
    clientReqAuth = pktAuthenticator reqPkt
    upSec = SharedSecret "radsec"

    tryPeers [] = pure (Left ("All dynamically discovered RadSec peers failed for realm '" <> realm <> "'"))
    tryPeers (p : ps) = do
      ePool <- getOrCreateDynamicPool dm p
      case ePool of
        Left err ->
          if null ps then pure (Left err) else tryPeers ps
        Right (tid, pm) -> do
          eRes <- forwardViaPool tid pm
          case eRes of
            Right resp -> pure (Right resp)
            Left err ->
              if null ps then pure (Left err) else tryPeers ps

    forwardViaPool tid pm = do
      upReqAuth <- generateRequestAuthenticator
      sentAuthVar <- newTVarIO upReqAuth
      let retx = singleShotPolicy (max 250 (ddcRequestTimeoutMs cfg))
      eResp <-
        sendToUpstreamWithRetransmitVersioned pm tid retx (\_ _ -> pure ()) (\outVer pid mTok _ -> do
          let pktForAttempt = reqPkt {pktId = pid}
          case (inVer, outVer) of
            (Radius11, Radius11) -> do
              let upTok = fromMaybe upReqAuth mTok
                  finalReq = (stripMessageAuthenticator dict pktForAttempt) {pktId = 0, pktAuthenticator = upTok}
              atomically (writeTVar sentAuthVar upTok)
              pure finalReq
            (Radius10, Radius11) -> do
              let upTok = fromMaybe upReqAuth mTok
              case bridgeRequestTo11 dict clientSec clientReqAuth upTok pktForAttempt of
                Left err -> ioError (userError ("Re-key 1.0->1.1 failed: " <> show err))
                Right finalReq -> atomically (writeTVar sentAuthVar upTok) >> pure finalReq
            (Radius11, Radius10) -> do
              eBridged <- bridgeRequestTo10 dict upSec pid upReqAuth True pktForAttempt
              case eBridged of
                Left err -> ioError (userError ("Re-key 1.1->1.0 failed: " <> show err))
                Right finalReq -> atomically (writeTVar sentAuthVar (pktAuthenticator finalReq)) >> pure finalReq
            (Radius10, Radius10) -> do
              eRekeyed <- rekeyRequest dict clientSec clientReqAuth upSec upReqAuth pktForAttempt
              case eRekeyed of
                Left err -> ioError (userError ("Re-key request failed: " <> show err))
                Right rekeyed -> do
                  let finalReq =
                        if hasMessageAuthenticator dict rekeyed
                          then rekeyed
                          else finaliseRequest dict upSec True rekeyed
                  atomically (writeTVar sentAuthVar (pktAuthenticator finalReq))
                  pure finalReq
        )
          `catchSync` (\ex -> pure (Left (T.pack (show ex))))
      case eResp of
        Left err -> pure (Left err)
        Right (outVer, upResp, _) -> do
          actualUpAuth <- readTVarIO sentAuthVar
          let authOk =
                case outVer of
                  Radius11 -> pktAuthenticator upResp == actualUpAuth
                  Radius10 -> verifyResponseAuth upSec actualUpAuth upResp
              maOk =
                case outVer of
                  Radius11 -> True
                  Radius10 ->
                    case validateStrictMessageAuthenticator dict upSec actualUpAuth (secRequireMessageAuthenticator secCfg) (secRequireMessageAuthenticatorAll secCfg) False upResp of
                      Right () -> True
                      Left _ -> False
          if not authOk || not maOk
            then pure (Left "Dynamic RadSec peer returned invalid authenticator or Message-Authenticator")
            else case (outVer, inVer) of
              (Radius11, Radius11) -> pure (Right (finaliseRadius11Response dict clientReqAuth upResp))
              (Radius11, Radius10) ->
                either (Left . T.pack . show) Right <$> bridgeResponseTo10 dict clientSec (pktId reqPkt) clientReqAuth True upResp
              (Radius10, Radius11) ->
                pure (either (Left . T.pack . show) Right (bridgeResponseTo11 dict upSec actualUpAuth clientReqAuth upResp))
              (Radius10, Radius10) ->
                either (Left . T.pack . show) Right <$> rekeyResponse dict upSec actualUpAuth clientSec clientReqAuth (upResp {pktId = pktId reqPkt})

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex
