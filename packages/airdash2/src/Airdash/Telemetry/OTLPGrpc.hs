{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Telemetry.OTLPGrpc
-- Description : Pure proto3 OTLP/gRPC encoders and RFC 9113 HTTP/2 gRPC exporter
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Serializes OpenTelemetry spans, metrics, and logs directly into official
-- @opentelemetry-proto@ v1 binary protobuf payloads
-- (@ExportTraceServiceRequest@, @ExportMetricsServiceRequest@,
-- @ExportLogsServiceRequest@), applies 5-byte gRPC length-prefixed framing,
-- and exports batches over HTTP/2 (@h2c@ prior-knowledge or TLS ALPN @h2@)
-- with zero additional Hackage dependencies.
module Airdash.Telemetry.OTLPGrpc
  ( otlpTracesGrpcPath
  , otlpMetricsGrpcPath
  , otlpLogsGrpcPath
  , h2MaxFrameSize
  , encodeOtlpTracesProto
  , encodeOtlpMetricsProto
  , encodeOtlpLogsProto
  , frameGrpcMessage
  , unframeGrpcMessage
  , encodeH2DataFrames
  , formatGrpcAuthority
  , decodeHpackHeaders
  , parseGrpcEndpoint
  , postOtlpGrpc
  , postOtlpGrpcWithTls
  ) where

import Control.Exception (SomeAsyncException, SomeException, bracket, catch, finally, fromException, onException, throwIO, try)
import Control.Exception qualified as Exc
import Control.Monad (unless)
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.IORef (atomicModifyIORef', newIORef)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Builder qualified as BB
import Data.ByteString.Char8 qualified as BS8
import Data.ByteString.Lazy qualified as BL
import Data.Char (digitToInt, isHexDigit)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word32, Word64, Word8)
import Network.Socket qualified as Sock
import Network.TLS qualified as TLS
import System.Timeout (timeout)
import Text.Read (readMaybe)
import Airdash.Telemetry.Prometheus (defaultPrometheusBuckets)
import Airdash.Telemetry.Types
import Airdash.Transport.Dial (dialTcpHappyEyeballs)
import Airdash.Transport.RadSec (buildClientTlsParams)
import Airdash.Transport.Stream (ByteStream (..), mkBufferedByteStream, socketToByteStream)
import Airdash.Types (LogLevel (..), TlsConfig)

-- | Standard OTLP/gRPC HTTP/2 @:path@ for @TraceService/Export@.
otlpTracesGrpcPath :: Text
otlpTracesGrpcPath = "/opentelemetry.proto.collector.trace.v1.TraceService/Export"

-- | Standard OTLP/gRPC HTTP/2 @:path@ for @MetricsService/Export@.
otlpMetricsGrpcPath :: Text
otlpMetricsGrpcPath = "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export"

-- | Standard OTLP/gRPC HTTP/2 @:path@ for @LogsService/Export@.
otlpLogsGrpcPath :: Text
otlpLogsGrpcPath = "/opentelemetry.proto.collector.logs.v1.LogsService/Export"

-- Pure Proto3 Wire Encoding Primitives

toStrict :: BB.Builder -> ByteString
toStrict = BL.toStrict . BB.toLazyByteString

encodeVarint :: Word64 -> BB.Builder
encodeVarint n
  | n < 0x80 = BB.word8 (fromIntegral n)
  | otherwise =
      BB.word8 (fromIntegral ((n .&. 0x7f) .|. 0x80))
        <> encodeVarint (n `shiftR` 7)

fieldTag :: Word32 -> Word8 -> BB.Builder
fieldTag fNum wType =
  encodeVarint (fromIntegral ((fNum `shiftL` 3) .|. fromIntegral wType))

fieldVarint :: Word32 -> Word64 -> BB.Builder
fieldVarint _ 0 = mempty
fieldVarint fNum v = fieldTag fNum 0 <> encodeVarint v

fieldFixed64 :: Word32 -> Word64 -> BB.Builder
fieldFixed64 _ 0 = mempty
fieldFixed64 fNum v = fieldTag fNum 1 <> BB.word64LE v

fieldDouble :: Word32 -> Double -> BB.Builder
fieldDouble fNum v = fieldTag fNum 1 <> BB.doubleLE v

fieldBytes :: Word32 -> ByteString -> BB.Builder
fieldBytes fNum bs
  | BS.null bs = mempty
  | otherwise = fieldTag fNum 2 <> encodeVarint (fromIntegral (BS.length bs)) <> BB.byteString bs

fieldText :: Word32 -> Text -> BB.Builder
fieldText fNum t = fieldBytes fNum (TE.encodeUtf8 t)

fieldMsg :: Word32 -> BB.Builder -> BB.Builder
fieldMsg fNum sub =
  let bs = toStrict sub
   in fieldTag fNum 2 <> encodeVarint (fromIntegral (BS.length bs)) <> BB.byteString bs

hexToBytes :: Text -> ByteString
hexToBytes txt =
  let clean = filter isHexDigit (T.unpack txt)
   in BS.pack (go clean)
  where
    go (a : b : rest) = fromIntegral (digitToInt a * 16 + digitToInt b) : go rest
    go _ = []

-- OTLP Proto3 Shared Resource / Scope / Attribute Encoders

encodeAnyString :: Text -> BB.Builder
encodeAnyString = fieldText 1

encodeKeyValue :: (Text, Text) -> BB.Builder
encodeKeyValue (k, v) = fieldText 1 k <> fieldMsg 2 (encodeAnyString v)

encodeResource :: Text -> BB.Builder
encodeResource serviceName =
  foldMap
    (fieldMsg 1 . encodeKeyValue)
    [ ("service.name", serviceName)
    , ("telemetry.sdk.name", "airdash2-otlp-grpc")
    , ("telemetry.sdk.language", "haskell")
    ]

encodeScope :: BB.Builder
encodeScope = fieldText 1 "airdash2" <> fieldText 2 "0.1.0.0"

-- | Encode a batch of spans into binary proto3 @ExportTraceServiceRequest@.
encodeOtlpTracesProto :: Text -> [Span] -> ByteString
encodeOtlpTracesProto serviceName spans =
  toStrict $
    fieldMsg 1 $
      fieldMsg 1 (encodeResource serviceName)
        <> fieldMsg
          2
          ( fieldMsg 1 encodeScope
              <> foldMap (fieldMsg 2 . encodeSpan) spans
          )
  where
    encodeSpan s =
      fieldBytes 1 (hexToBytes (unTraceId (spanTraceId s)))
        <> fieldBytes 2 (hexToBytes (unSpanId (spanSpanId s)))
        <> maybe mempty (fieldBytes 4 . hexToBytes . unSpanId) (spanParentSpanId s)
        <> fieldText 5 (spanName s)
        <> fieldVarint 6 (spanKindCode (spanKind s))
        <> fieldFixed64 7 (spanStartNanos s)
        <> fieldFixed64 8 (spanEndNanos s)
        <> foldMap (fieldMsg 9 . encodeKeyValue) (spanAttributes s)
        <> fieldMsg 15 (encodeStatus (spanStatus s))

    spanKindCode :: SpanKind -> Word64
    spanKindCode SpanKindInternal = 1
    spanKindCode SpanKindServer = 2
    spanKindCode SpanKindClient = 3

    encodeStatus SpanStatusUnset = mempty
    encodeStatus SpanStatusOk = fieldVarint 3 1
    encodeStatus (SpanStatusError msg) = fieldText 2 msg <> fieldVarint 3 2

-- | Encode a batch of metrics into binary proto3 @ExportMetricsServiceRequest@.
encodeOtlpMetricsProto :: Text -> [MetricPoint] -> ByteString
encodeOtlpMetricsProto serviceName pts =
  toStrict $
    fieldMsg 1 $
      fieldMsg 1 (encodeResource serviceName)
        <> fieldMsg
          2
          ( fieldMsg 1 encodeScope
              <> foldMap (fieldMsg 2 . encodeMetric) pts
          )
  where
    encodeMetric m =
      fieldText 1 (mpName m)
        <> case mpKind m of
          MetricGauge ->
            fieldMsg 5 (fieldMsg 1 (encodeNumberDp m))
          MetricCounter ->
            fieldMsg 7 (fieldMsg 1 (encodeNumberDp m) <> fieldVarint 2 1 <> fieldVarint 3 1)
          MetricUpDownCounter ->
            fieldMsg 7 (fieldMsg 1 (encodeNumberDp m) <> fieldVarint 2 1)
          MetricHistogram ->
            fieldMsg 9 (fieldMsg 1 (encodeHistDp m) <> fieldVarint 2 1)

    encodeNumberDp m =
      foldMap (fieldMsg 7 . encodeKeyValue) (mpAttributes m)
        <> fieldFixed64 3 (mpTimestampNanos m)
        <> fieldDouble 4 (mpValue m)

    encodeHistDp m =
      let counts = computeBucketCounts defaultPrometheusBuckets (mpValue m)
          packedCounts = toStrict (foldMap BB.word64LE counts)
          packedBounds = toStrict (foldMap BB.doubleLE defaultPrometheusBuckets)
       in foldMap (fieldMsg 9 . encodeKeyValue) (mpAttributes m)
            <> fieldFixed64 3 (mpTimestampNanos m)
            <> fieldFixed64 4 1
            <> fieldDouble 5 (mpValue m)
            <> fieldBytes 6 packedCounts
            <> fieldBytes 7 packedBounds

    computeBucketCounts :: [Double] -> Double -> [Word64]
    computeBucketCounts bounds v = go False bounds
      where
        go placed [] = [if placed then 0 else 1]
        go placed (b : bs)
          | not placed && v <= b = 1 : go True bs
          | otherwise = 0 : go placed bs

-- | Encode a batch of trace-correlated logs into binary proto3 @ExportLogsServiceRequest@.
encodeOtlpLogsProto :: Text -> [LogRecord] -> ByteString
encodeOtlpLogsProto serviceName recs =
  toStrict $
    fieldMsg 1 $
      fieldMsg 1 (encodeResource serviceName)
        <> fieldMsg
          2
          ( fieldMsg 1 encodeScope
              <> foldMap (fieldMsg 2 . encodeLog) recs
          )
  where
    encodeLog r =
      fieldFixed64 1 (lrTimestampNanos r)
        <> fieldVarint 2 (severityNum (lrLevel r))
        <> fieldText 3 (severityTxt (lrLevel r))
        <> fieldMsg 5 (encodeAnyString (lrBody r))
        <> foldMap (fieldMsg 6 . encodeKeyValue) (lrAttributes r)
        <> maybe mempty (fieldBytes 9 . hexToBytes . unTraceId) (lrTraceId r)
        <> maybe mempty (fieldBytes 10 . hexToBytes . unSpanId) (lrSpanId r)

    severityNum :: LogLevel -> Word64
    severityNum LogDebug = 5
    severityNum LogInfo = 9
    severityNum LogWarn = 13
    severityNum LogError = 17

    severityTxt :: LogLevel -> Text
    severityTxt LogDebug = "DEBUG"
    severityTxt LogInfo = "INFO"
    severityTxt LogWarn = "WARN"
    severityTxt LogError = "ERROR"

-- gRPC 5-Byte Length-Prefixed Message Framing

-- | Apply 5-byte uncompressed gRPC message framing (@[0x00, Word32BE len]@) to a protobuf payload.
frameGrpcMessage :: ByteString -> ByteString
frameGrpcMessage payload =
  toStrict $
    BB.word8 0x00
      <> BB.word32BE (fromIntegral (BS.length payload))
      <> BB.byteString payload

-- | Strip and validate 5-byte uncompressed gRPC framing, returning the inner protobuf payload.
unframeGrpcMessage :: ByteString -> Either Text ByteString
unframeGrpcMessage bs
  | BS.length bs < 5 = Left "Truncated gRPC message frame (<5 bytes)"
  | BS.index bs 0 /= 0 = Left "Compressed gRPC frames are not supported"
  | otherwise =
      let b1 = fromIntegral (BS.index bs 1) :: Word32
          b2 = fromIntegral (BS.index bs 2) :: Word32
          b3 = fromIntegral (BS.index bs 3) :: Word32
          b4 = fromIntegral (BS.index bs 4) :: Word32
          expectedLen = fromIntegral ((b1 `shiftL` 24) .|. (b2 `shiftL` 16) .|. (b3 `shiftL` 8) .|. b4)
          body = BS.drop 5 bs
       in if BS.length body < expectedLen
            then Left "Incomplete gRPC frame body"
            else Right (BS.take expectedLen body)

-- | Parse an OTLP/gRPC collector endpoint URL (e.g. @http://127.0.0.1:4317@,
-- @https://otel.example:4317@, or @127.0.0.1:4317@) into @(useTls, host, port)@.
parseGrpcEndpoint :: Text -> Either Text (Bool, String, Int)
parseGrpcEndpoint raw =
  let trimmed = T.dropWhileEnd (== '/') (T.strip raw)
      (useTls, rest) =
        case T.stripPrefix "https://" trimmed of
          Just r -> (True, r)
          Nothing ->
            case T.stripPrefix "http://" trimmed of
              Just r -> (False, r)
              Nothing -> (False, trimmed)
      hostPortPart = T.takeWhile (/= '/') rest
   in if T.null hostPortPart
        then Left ("Empty host in OTLP/gRPC endpoint: " <> raw)
        else case T.stripPrefix "[" hostPortPart of
          Just v6Rest ->
            case T.breakOn "]" v6Rest of
              (hPart, afterBracket)
                | T.null afterBracket -> Left ("Malformed IPv6 OTLP/gRPC endpoint: " <> raw)
                | afterBracket == "]" -> Right (useTls, T.unpack hPart, 4317)
                | Just portTxt <- T.stripPrefix "]:" afterBracket -> parsePort useTls (T.unpack hPart) portTxt
                | otherwise -> Left ("Malformed IPv6 OTLP/gRPC endpoint: " <> raw)
          Nothing ->
            case T.breakOnEnd ":" hostPortPart of
              ("", _) -> Right (useTls, T.unpack hostPortPart, 4317)
              (hWithColon, portTxt) -> parsePort useTls (T.unpack (T.dropEnd 1 hWithColon)) portTxt
  where
    parsePort tls h portTxt =
      case readMaybe (T.unpack portTxt) of
        Just p | p > 0 && p <= 65535 -> Right (tls, h, p)
        _ -> Left ("Invalid port in OTLP/gRPC endpoint: " <> raw)

-- RFC 9113 HTTP/2 Client Framing for Unary gRPC Export

-- | RFC 9113 §6.5.2 mandatory default HTTP/2 @SETTINGS_MAX_FRAME_SIZE@ (16,384 octets).
h2MaxFrameSize :: Int
h2MaxFrameSize = 16384

h2ClientPreface :: ByteString
h2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

encodeH2Frame :: Word8 -> Word8 -> Word32 -> ByteString -> ByteString
encodeH2Frame fType flags streamId payload =
  let len = BS.length payload
   in toStrict $
        BB.word8 (fromIntegral ((len `shiftR` 16) .&. 0xff))
          <> BB.word8 (fromIntegral ((len `shiftR` 8) .&. 0xff))
          <> BB.word8 (fromIntegral (len .&. 0xff))
          <> BB.word8 fType
          <> BB.word8 flags
          <> BB.word32BE (streamId .&. 0x7fffffff)
          <> BB.byteString payload

-- | Fragment a gRPC message payload into one or more HTTP/2 @DATA@ frames, each
-- strictly respecting the RFC 9113 16,384-byte default @SETTINGS_MAX_FRAME_SIZE@,
-- setting @END_STREAM@ (@0x01@) only on the final frame.
encodeH2DataFrames :: Word32 -> ByteString -> [ByteString]
encodeH2DataFrames streamId payload
  | BS.null payload = [encodeH2Frame 0x00 0x01 streamId BS.empty]
  | otherwise = go payload
  where
    go bs
      | BS.length bs <= h2MaxFrameSize = [encodeH2Frame 0x00 0x01 streamId bs]
      | otherwise =
          let (chunk, rest) = BS.splitAt h2MaxFrameSize bs
           in encodeH2Frame 0x00 0x00 streamId chunk : go rest

-- | Format the HTTP/2 @:authority@ pseudo-header for a gRPC target, bracketing
-- literal IPv6 addresses per RFC 3986 §3.2.2 (e.g., @[::1]:4317@).
formatGrpcAuthority :: String -> Int -> ByteString
formatGrpcAuthority host port =
  let formattedHost =
        if ':' `elem` host && not ("[" `isPrefixOfStr` host)
          then "[" <> host <> "]"
          else host
   in BS8.pack (formattedHost <> ":" <> show port)
  where
    isPrefixOfStr [] _ = True
    isPrefixOfStr (x : xs) (y : ys) = x == y && isPrefixOfStr xs ys
    isPrefixOfStr _ [] = False

encodeHpackInt7 :: Int -> BB.Builder
encodeHpackInt7 n
  | n < 127 = BB.word8 (fromIntegral n)
  | otherwise = BB.word8 0x7f <> encodeVarint (fromIntegral (n - 127))

encodeHpackString :: ByteString -> BB.Builder
encodeHpackString bs = encodeHpackInt7 (BS.length bs) <> BB.byteString bs

encodeHpackLiteralHeader :: ByteString -> ByteString -> BB.Builder
encodeHpackLiteralHeader name val =
  BB.word8 0x00 <> encodeHpackString name <> encodeHpackString val

encodeGrpcRequestHeaders :: Bool -> String -> Int -> Text -> Map Text Text -> ByteString
encodeGrpcRequestHeaders useTls host port path extraHeaders =
  let authority = formatGrpcAuthority host port
      schemeByte = if useTls then 0x87 else 0x86 -- Static HPACK index 7 (https) / 6 (http)
   in toStrict $
        BB.word8 0x83 -- :method POST (static index 3)
          <> BB.word8 schemeByte
          <> BB.word8 0x04 <> encodeHpackString (TE.encodeUtf8 path) -- :path (name index 4)
          <> BB.word8 0x01 <> encodeHpackString authority -- :authority (name index 1)
          <> encodeHpackLiteralHeader "content-type" "application/grpc"
          <> encodeHpackLiteralHeader "te" "trailers"
          <> encodeHpackLiteralHeader "user-agent" "airdash2-otlp/0.1.0.0"
          <> foldMap
            (\(k, v) -> encodeHpackLiteralHeader (TE.encodeUtf8 (T.toLower k)) (TE.encodeUtf8 v))
            (Map.toList extraHeaders)

-- RFC 7541 HPACK Response Header / Trailer Decoder

hpackStaticTable :: [(ByteString, ByteString)]
hpackStaticTable =
  [ (":authority", "")
  , (":method", "GET")
  , (":method", "POST")
  , (":path", "/")
  , (":path", "/index.html")
  , (":scheme", "http")
  , (":scheme", "https")
  , (":status", "200")
  , (":status", "204")
  , (":status", "206")
  , (":status", "304")
  , (":status", "400")
  , (":status", "404")
  , (":status", "500")
  , ("accept-charset", "")
  , ("accept-encoding", "gzip, deflate")
  , ("accept-language", "")
  , ("accept-ranges", "")
  , ("accept", "")
  , ("access-control-allow-origin", "")
  , ("age", "")
  , ("allow", "")
  , ("authorization", "")
  , ("cache-control", "")
  , ("content-disposition", "")
  , ("content-encoding", "")
  , ("content-language", "")
  , ("content-length", "")
  , ("content-location", "")
  , ("content-range", "")
  , ("content-type", "")
  , ("cookie", "")
  , ("date", "")
  , ("etag", "")
  , ("expect", "")
  , ("expires", "")
  , ("from", "")
  , ("host", "")
  , ("if-match", "")
  , ("if-modified-since", "")
  , ("if-none-match", "")
  , ("if-range", "")
  , ("if-unmodified-since", "")
  , ("last-modified", "")
  , ("link", "")
  , ("location", "")
  , ("max-forwards", "")
  , ("proxy-authenticate", "")
  , ("proxy-authorization", "")
  , ("range", "")
  , ("referer", "")
  , ("refresh", "")
  , ("retry-after", "")
  , ("server", "")
  , ("set-cookie", "")
  , ("strict-transport-security", "")
  , ("transfer-encoding", "")
  , ("user-agent", "")
  , ("vary", "")
  , ("via", "")
  , ("www-authenticate", "")
  ]

-- | Decode an RFC 7541 HPACK header block fragment given the current dynamic table,
-- returning the updated dynamic table and decoded @(name, value)@ pairs.
decodeHpackHeaders ::
  [(ByteString, ByteString)] ->
  ByteString ->
  Either Text ([(ByteString, ByteString)], [(ByteString, ByteString)])
decodeHpackHeaders initDyn bs = go initDyn [] 0
  where
    total = BS.length bs

    lookupTable dyn idx
      | idx <= 0 = Left "HPACK index 0 out of range"
      | idx <= length hpackStaticTable = Right (hpackStaticTable !! (idx - 1))
      | otherwise =
          let dynIdx = idx - length hpackStaticTable - 1
           in if dynIdx < length dyn
                then Right (dyn !! dynIdx)
                else Left ("HPACK dynamic table index out of range: " <> T.pack (show idx))

    decodeInt prefixBits off
      | off >= total = Left "Truncated HPACK integer"
      | otherwise =
          let mask = (1 `shiftL` prefixBits) - 1
              b0 = fromIntegral (BS.index bs off) :: Int
              val0 = b0 .&. mask
           in if val0 < mask
                then Right (val0, off + 1)
                else decodeMore val0 0 (off + 1)
      where
        decodeMore acc shiftAmt i
          | i >= total = Left "Truncated HPACK varint"
          | shiftAmt > 28 = Left "HPACK integer overflow"
          | otherwise =
              let b = fromIntegral (BS.index bs i) :: Int
                  acc' = acc + ((b .&. 0x7f) `shiftL` shiftAmt)
               in if b .&. 0x80 /= 0
                    then decodeMore acc' (shiftAmt + 7) (i + 1)
                    else Right (acc', i + 1)

    decodeStr off
      | off >= total = Left "Truncated HPACK string"
      | otherwise = do
          let huffman = (BS.index bs off .&. 0x80) /= 0
          (strLen, off1) <- decodeInt 7 off
          if off1 + strLen > total
            then Left "Truncated HPACK string bytes"
            else do
              let raw = BS.take strLen (BS.drop off1 bs)
              if not huffman
                then Right (raw, off1 + strLen)
                else case decodeHpackHuffmanAscii raw of
                  Just txt -> Right (txt, off1 + strLen)
                  Nothing -> Left "Unsupported HPACK Huffman symbol in response header"

    go dyn acc off
      | off == total = Right (dyn, reverse acc)
      | otherwise =
          let b = BS.index bs off
           in if b .&. 0x80 /= 0
                then do
                  -- Indexed Header Field (1xxxxxxx)
                  (idx, off1) <- decodeInt 7 off
                  hdr <- lookupTable dyn idx
                  go dyn (hdr : acc) off1
                else
                  if b .&. 0x40 /= 0
                    then do
                      -- Literal Header Field with Incremental Indexing (01xxxxxx)
                      (nameIdx, off1) <- decodeInt 6 off
                      (hdr, off2) <- decodeLiteral dyn nameIdx off1
                      let dyn' = take 128 (hdr : dyn)
                      go dyn' (hdr : acc) off2
                    else
                      if b .&. 0x20 /= 0
                        then do
                          -- Dynamic Table Size Update (001xxxxx)
                          (_newMax, off1) <- decodeInt 5 off
                          go dyn acc off1
                        else do
                          -- Literal Header Field without Indexing (0000xxxx) or Never Indexed (0001xxxx)
                          (nameIdx, off1) <- decodeInt 4 off
                          (hdr, off2) <- decodeLiteral dyn nameIdx off1
                          go dyn (hdr : acc) off2

    decodeLiteral dyn nameIdx off1 = do
      (name, off2) <-
        if nameIdx == 0
          then decodeStr off1
          else do
            (n, _) <- lookupTable dyn nameIdx
            Right (n, off1)
      (val, off3) <- decodeStr off2
      Right ((name, val), off3)

-- | Minimal RFC 7541 Appendix B Huffman decoder covering the common ASCII header
-- alphabet (digits, lowercase/uppercase letters, punctuation) used by gRPC/HTTP2
-- status and error headers.
decodeHpackHuffmanAscii :: ByteString -> Maybe ByteString
decodeHpackHuffmanAscii bs = BS.pack <$> go 0 (0 :: Int) 0
  where
    totalBits = BS.length bs * 8

    bitAt pos =
      let byteIdx = pos `shiftR` 3
          bitIdx = 7 - (pos .&. 7)
       in (fromIntegral (BS.index bs byteIdx) `shiftR` bitIdx) .&. 1

    go pos curCode curLen
      | pos == totalBits =
          if curLen == 0
            then Just []
            else
              -- RFC 7541 §5.2: trailing padding must be <= 7 bits of all 1s
              let allOnes = (1 `shiftL` curLen) - 1
               in if curLen <= 7 && curCode == allOnes then Just [] else Nothing
      | curLen > 8 = Nothing
      | otherwise =
          let nextCode = (curCode `shiftL` 1) .|. bitAt pos
              nextLen = curLen + 1
           in case Map.lookup (nextLen, nextCode) hpackHuffmanTable of
                Just sym -> (sym :) <$> go (pos + 1) 0 0
                Nothing -> go (pos + 1) nextCode nextLen

hpackHuffmanTable :: Map (Int, Int) Word8
hpackHuffmanTable =
  Map.fromList
    [ -- RFC 7541 Appendix B 5-bit codes
      ((5, 0x00), 48) -- '0'
    , ((5, 0x01), 49) -- '1'
    , ((5, 0x02), 50) -- '2'
    , ((5, 0x03), 97) -- 'a'
    , ((5, 0x04), 99) -- 'c'
    , ((5, 0x05), 101) -- 'e'
    , ((5, 0x06), 105) -- 'i'
    , ((5, 0x07), 111) -- 'o'
    , ((5, 0x08), 115) -- 's'
    , ((5, 0x09), 116) -- 't'
    -- RFC 7541 Appendix B 6-bit codes
    , ((6, 0x14), 32) -- ' '
    , ((6, 0x15), 37) -- '%'
    , ((6, 0x16), 45) -- '-'
    , ((6, 0x17), 46) -- '.'
    , ((6, 0x18), 47) -- '/'
    , ((6, 0x19), 51) -- '3'
    , ((6, 0x1a), 52) -- '4'
    , ((6, 0x1b), 53) -- '5'
    , ((6, 0x1c), 54) -- '6'
    , ((6, 0x1d), 55) -- '7'
    , ((6, 0x1e), 56) -- '8'
    , ((6, 0x1f), 57) -- '9'
    , ((6, 0x20), 61) -- '='
    , ((6, 0x21), 65) -- 'A'
    , ((6, 0x22), 95) -- '_'
    , ((6, 0x23), 98) -- 'b'
    , ((6, 0x24), 100) -- 'd'
    , ((6, 0x25), 102) -- 'f'
    , ((6, 0x26), 103) -- 'g'
    , ((6, 0x27), 104) -- 'h'
    , ((6, 0x28), 108) -- 'l'
    , ((6, 0x29), 109) -- 'm'
    , ((6, 0x2a), 110) -- 'n'
    , ((6, 0x2b), 112) -- 'p'
    , ((6, 0x2c), 114) -- 'r'
    , ((6, 0x2d), 117) -- 'u'
    -- RFC 7541 Appendix B 7-bit codes
    , ((7, 0x5c), 58) -- ':'
    , ((7, 0x5d), 66) -- 'B'
    , ((7, 0x5e), 67) -- 'C'
    , ((7, 0x5f), 68) -- 'D'
    , ((7, 0x60), 69) -- 'E'
    , ((7, 0x61), 70) -- 'F'
    , ((7, 0x62), 71) -- 'G'
    , ((7, 0x63), 72) -- 'H'
    , ((7, 0x64), 73) -- 'I'
    , ((7, 0x65), 74) -- 'J'
    , ((7, 0x66), 75) -- 'K'
    , ((7, 0x67), 76) -- 'L'
    , ((7, 0x68), 77) -- 'M'
    , ((7, 0x69), 78) -- 'N'
    , ((7, 0x6a), 79) -- 'O'
    , ((7, 0x6b), 80) -- 'P'
    , ((7, 0x6c), 81) -- 'Q'
    , ((7, 0x6d), 82) -- 'R'
    , ((7, 0x6e), 83) -- 'S'
    , ((7, 0x6f), 84) -- 'T'
    , ((7, 0x70), 85) -- 'U'
    , ((7, 0x71), 86) -- 'V'
    , ((7, 0x72), 87) -- 'W'
    , ((7, 0x73), 89) -- 'Y'
    , ((7, 0x74), 106) -- 'j'
    , ((7, 0x75), 107) -- 'k'
    , ((7, 0x76), 113) -- 'q'
    , ((7, 0x77), 118) -- 'v'
    , ((7, 0x78), 119) -- 'w'
    , ((7, 0x79), 120) -- 'x'
    , ((7, 0x7a), 121) -- 'y'
    , ((7, 0x7b), 122) -- 'z'
    -- RFC 7541 Appendix B 8-bit codes
    , ((8, 0xf8), 38) -- '&'
    , ((8, 0xf9), 42) -- '*'
    , ((8, 0xfa), 44) -- ','
    , ((8, 0xfb), 59) -- ';'
    , ((8, 0xfc), 88) -- 'X'
    , ((8, 0xfd), 90) -- 'Z'
    ]

trySync :: IO a -> IO (Either SomeException a)
trySync act = do
  eRes <- try act
  case eRes of
    Left ex ->
      case fromException @SomeAsyncException ex of
        Just _ -> throwIO ex
        Nothing -> pure (Left ex)
    Right x -> pure (Right x)

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

openGrpcStream :: Maybe TlsConfig -> Bool -> String -> Int -> IO (Either Text ByteStream)
openGrpcStream mTls useTls host port = Exc.mask $ \restore -> do
  eDial <- restore (dialTcpHappyEyeballs 3000 host port)
  case eDial of
    Left err -> pure (Left ("OTLP/gRPC " <> err))
    Right (sock, _) -> do
      let closeQuietly s = Sock.close s `catchSync` (\_ -> pure ())
      eBs <- trySync $
        ( if not useTls
            then socketToByteStream sock (T.pack host <> ":" <> T.pack (show port))
            else do
              eParams <- restore (buildClientTlsParams host port mTls)
              baseParams <- either (ioError . userError . T.unpack) pure eParams
              let hooks =
                    (TLS.clientHooks baseParams)
                      { TLS.onSuggestALPN = pure (Just ["h2"])
                      }
                  params = baseParams {TLS.clientHooks = hooks}
              ctx <- TLS.contextNew sock params
              restore (TLS.handshake ctx)
                `onException` (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
              closedRef <- newIORef False
              let closeStream = do
                    alreadyClosed <- atomicModifyIORef' closedRef (\c -> (True, c))
                    unless alreadyClosed $
                      ( do
                          _ <- timeout 250_000 (TLS.bye ctx `catchSync` (\_ -> pure ()))
                          pure ()
                      )
                        `finally` ( (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
                                      `finally` closeQuietly sock
                                  )
              mkBufferedByteStream
                (TLS.recvData ctx)
                (\bs -> TLS.sendData ctx (BL.fromStrict bs))
                closeStream
                (T.pack host <> ":" <> T.pack (show port))
        )
          `onException` closeQuietly sock
      case eBs of
        Left ex -> pure (Left ("OTLP/gRPC connect failed: " <> T.pack (show ex)))
        Right bs -> pure (Right bs)

readH2Frame :: ByteStream -> IO (Either Text (Word8, Word8, Word32, ByteString))
readH2Frame bs = do
  eHdr <- bsReadExact bs 9
  case eHdr of
    Left err -> pure (Left err)
    Right hdr -> do
      let b0 = fromIntegral (BS.index hdr 0) :: Int
          b1 = fromIntegral (BS.index hdr 1) :: Int
          b2 = fromIntegral (BS.index hdr 2) :: Int
          fLen = (b0 `shiftL` 16) .|. (b1 `shiftL` 8) .|. b2
          fType = BS.index hdr 3
          fFlags = BS.index hdr 4
          s0 = fromIntegral (BS.index hdr 5 .&. 0x7f) :: Word32
          s1 = fromIntegral (BS.index hdr 6) :: Word32
          s2 = fromIntegral (BS.index hdr 7) :: Word32
          s3 = fromIntegral (BS.index hdr 8) :: Word32
          streamId = (s0 `shiftL` 24) .|. (s1 `shiftL` 16) .|. (s2 `shiftL` 8) .|. s3
      if fLen > 1048576
        then pure (Left "OTLP/gRPC HTTP/2 response frame exceeded 1 MiB limit")
        else do
          ePayload <- bsReadExact bs fLen
          case ePayload of
            Left err -> pure (Left err)
            Right payload -> pure (Right (fType, fFlags, streamId, payload))

stripHeadersFrameOverhead :: Word8 -> ByteString -> Either Text ByteString
stripHeadersFrameOverhead flags payload = do
  (padLen, rest1) <-
    if flags .&. 0x08 /= 0
      then case BS.uncons payload of
        Nothing -> Left "Truncated padded HTTP/2 HEADERS frame"
        Just (p, r) -> Right (fromIntegral p, r)
      else Right (0 :: Int, payload)
  rest2 <-
    if flags .&. 0x20 /= 0
      then
        if BS.length rest1 < 5
          then Left "Truncated PRIORITY field in HTTP/2 HEADERS frame"
          else Right (BS.drop 5 rest1)
      else Right rest1
  if padLen > BS.length rest2
    then Left "Invalid HTTP/2 HEADERS padding length"
    else Right (BS.take (BS.length rest2 - padLen) rest2)

-- | Send a binary proto3 OTLP payload via unary HTTP/2 gRPC POST to the given
-- collector endpoint (@http://host:4317@ for @h2c@ or @https://host:4317@ for TLS ALPN @h2@),
-- using system CA verification for @https://@.
postOtlpGrpc :: Text -> Text -> Map Text Text -> ByteString -> IO (Either Text Int)
postOtlpGrpc = postOtlpGrpcWithTls Nothing

-- | Like 'postOtlpGrpc', using optional custom CA / mTLS 't:TlsConfig' for @https://@ endpoints.
-- Fragments @DATA@ frames to <= 16,384 octets per RFC 9113 and validates both HTTP @:status == 200@
-- and @grpc-status == 0@ from response headers/trailers.
postOtlpGrpcWithTls :: Maybe TlsConfig -> Text -> Text -> Map Text Text -> ByteString -> IO (Either Text Int)
postOtlpGrpcWithTls mTls endpoint grpcPath extraHeaders protoPayload =
  case parseGrpcEndpoint endpoint of
    Left err -> pure (Left err)
    Right (useTls, host, port) -> do
      mRes <- timeout 3_000_000 $
        bracket
          (openGrpcStream mTls useTls host port)
          (either (const (pure ())) (\s -> bsClose s `catchSync` (\_ -> pure ())))
          $ \eStream ->
            case eStream of
              Left err -> pure (Left err)
              Right stream -> do
                eSend <- trySync $ do
                  let settingsFrame = encodeH2Frame 0x04 0x00 0 BS.empty
                      hdrBlock = encodeGrpcRequestHeaders useTls host port grpcPath extraHeaders
                      headersFrame = encodeH2Frame 0x01 0x04 1 hdrBlock -- END_HEADERS
                      dataFrames = encodeH2DataFrames 1 (frameGrpcMessage protoPayload)
                  bsWriteAll stream (BS.concat ([h2ClientPreface, settingsFrame, headersFrame] <> dataFrames))
                case eSend of
                  Left ex -> pure (Left ("OTLP/gRPC write failed: " <> T.pack (show ex)))
                  Right () -> waitStream1End stream [] [] Nothing False
      case mRes of
        Nothing -> pure (Left ("OTLP/gRPC request timed out for " <> endpoint))
        Just res -> pure res
  where
    validateGrpcStatus :: [(ByteString, ByteString)] -> Either Text Int
    validateGrpcStatus hdrs =
      let mHttpStatus = lookup ":status" (reverse hdrs)
          mGrpcStatus = lookup "grpc-status" (reverse hdrs)
          mGrpcMsg = lookup "grpc-message" (reverse hdrs)
       in case mHttpStatus of
            Nothing -> Left "OTLP/gRPC response missing :status header"
            Just st | st /= "200" -> Left ("OTLP/gRPC HTTP status " <> TE.decodeUtf8Lenient st)
            Just _ ->
              case mGrpcStatus of
                Nothing -> Left "OTLP/gRPC response missing grpc-status trailer"
                Just "0" -> Right 0
                Just gs ->
                  let msgSuffix = maybe "" (\m -> " (" <> TE.decodeUtf8Lenient m <> ")") mGrpcMsg
                   in Left ("OTLP/gRPC error grpc-status=" <> TE.decodeUtf8Lenient gs <> msgSuffix)

    waitStream1End ::
      ByteStream ->
      [(ByteString, ByteString)] ->
      [(ByteString, ByteString)] ->
      Maybe ByteString ->
      Bool ->
      IO (Either Text Int)
    waitStream1End stream dynTable seenHdrs mPendingHdrBlock sawEndStream = do
      eTryFrame <- trySync (readH2Frame stream)
      case eTryFrame of
        Left ex -> pure (Left ("OTLP/gRPC read error: " <> T.pack (show ex)))
        Right (Left err) -> pure (Left ("OTLP/gRPC read failed: " <> err))
        Right (Right (fType, fFlags, streamId, payload)) ->
          case fType of
            -- SETTINGS: acknowledge server settings when ACK flag is clear
            0x04 -> do
              if fFlags .&. 0x01 == 0
                then bsWriteAll stream (encodeH2Frame 0x04 0x01 0 BS.empty) `catchSync` (\_ -> pure ())
                else pure ()
              waitStream1End stream dynTable seenHdrs mPendingHdrBlock sawEndStream
            -- PING: reply with PING ACK
            0x06 -> do
              if fFlags .&. 0x01 == 0 && BS.length payload == 8
                then bsWriteAll stream (encodeH2Frame 0x06 0x01 0 payload) `catchSync` (\_ -> pure ())
                else pure ()
              waitStream1End stream dynTable seenHdrs mPendingHdrBlock sawEndStream
            -- RST_STREAM on stream 1
            0x03 | streamId == 1 ->
              pure (Left "OTLP/gRPC server sent RST_STREAM")
            -- GOAWAY
            0x07 ->
              pure (Left "OTLP/gRPC server sent GOAWAY")
            -- HEADERS on stream 1
            0x01 | streamId == 1 ->
              case stripHeadersFrameOverhead fFlags payload of
                Left err -> pure (Left err)
                Right frag ->
                  let endHdrs = fFlags .&. 0x04 /= 0
                      endStream = sawEndStream || (fFlags .&. 0x01 /= 0)
                   in if endHdrs
                        then case decodeHpackHeaders dynTable frag of
                          Left err -> pure (Left ("OTLP/gRPC HPACK decode failed: " <> err))
                          Right (dyn', decoded) ->
                            let allHdrs = seenHdrs <> decoded
                             in if endStream
                                  then pure (validateGrpcStatus allHdrs)
                                  else waitStream1End stream dyn' allHdrs Nothing False
                        else waitStream1End stream dynTable seenHdrs (Just frag) endStream
            -- CONTINUATION on stream 1
            0x09 | streamId == 1 ->
              case mPendingHdrBlock of
                Nothing -> pure (Left "Unexpected HTTP/2 CONTINUATION frame")
                Just accFrag ->
                  let fullFrag = accFrag <> payload
                      endHdrs = fFlags .&. 0x04 /= 0
                   in if endHdrs
                        then case decodeHpackHeaders dynTable fullFrag of
                          Left err -> pure (Left ("OTLP/gRPC HPACK decode failed: " <> err))
                          Right (dyn', decoded) ->
                            let allHdrs = seenHdrs <> decoded
                             in if sawEndStream
                                  then pure (validateGrpcStatus allHdrs)
                                  else waitStream1End stream dyn' allHdrs Nothing False
                        else waitStream1End stream dynTable seenHdrs (Just fullFrag) sawEndStream
            -- DATA on stream 1 with END_STREAM
            0x00 | streamId == 1 && (fFlags .&. 0x01 /= 0) ->
              pure (validateGrpcStatus seenHdrs)
            _ -> waitStream1End stream dynTable seenHdrs mPendingHdrBlock sawEndStream
