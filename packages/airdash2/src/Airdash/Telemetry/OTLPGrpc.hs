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
  , encodeOtlpTracesProto
  , encodeOtlpMetricsProto
  , encodeOtlpLogsProto
  , frameGrpcMessage
  , unframeGrpcMessage
  , parseGrpcEndpoint
  , postOtlpGrpc
  , postOtlpGrpcWithTls
  ) where

import Control.Exception (SomeException, bracket, bracketOnError, catch, try)
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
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
import Network.Socket (AddrInfo (..), SocketType (..))
import Network.Socket qualified as Sock
import Network.TLS qualified as TLS
import System.Timeout (timeout)
import Text.Read (readMaybe)
import Airdash.Telemetry.Prometheus (defaultPrometheusBuckets)
import Airdash.Telemetry.Types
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
  let authority = BS8.pack (host <> ":" <> show port)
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

openGrpcStream :: Maybe TlsConfig -> Bool -> String -> Int -> IO (Either Text ByteStream)
openGrpcStream mTls useTls host port = do
  let hints = Sock.defaultHints {addrSocketType = Stream}
  eAddrs <- try (Sock.getAddrInfo (Just hints) (Just host) (Just (show port)))
  case eAddrs of
    Left (ex :: SomeException) -> pure (Left ("OTLP/gRPC resolve failed: " <> T.pack (show ex)))
    Right [] -> pure (Left ("OTLP/gRPC no address for " <> T.pack host))
    Right (ai : _) -> do
      eBs <- try $
        bracketOnError (Sock.openSocket ai) (\s -> Sock.close s `catch` (\(_ :: SomeException) -> pure ())) $ \sock -> do
          Sock.setSocketOption sock Sock.NoDelay 1
          Sock.connect sock (addrAddress ai)
          if not useTls
            then socketToByteStream sock (T.pack host <> ":" <> T.pack (show port))
            else do
              eParams <- buildClientTlsParams host port mTls
              baseParams <- either (ioError . userError . T.unpack) pure eParams
              let hooks =
                    (TLS.clientHooks baseParams)
                      { TLS.onSuggestALPN = pure (Just ["h2"])
                      }
                  params = baseParams {TLS.clientHooks = hooks}
              ctx <- TLS.contextNew sock params
              TLS.handshake ctx
              mkBufferedByteStream
                (TLS.recvData ctx)
                (\bs -> TLS.sendData ctx (BL.fromStrict bs))
                ( do
                    _ <- timeout 250_000 (TLS.bye ctx `catch` (\(_ :: SomeException) -> pure ()))
                    TLS.contextClose ctx `catch` (\(_ :: SomeException) -> pure ())
                    Sock.close sock `catch` (\(_ :: SomeException) -> pure ())
                )
                (T.pack host <> ":" <> T.pack (show port))
      case eBs of
        Left (ex :: SomeException) -> pure (Left ("OTLP/gRPC connect failed: " <> T.pack (show ex)))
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

-- | Send a binary proto3 OTLP payload via unary HTTP/2 gRPC POST to the given
-- collector endpoint (@http://host:4317@ for @h2c@ or @https://host:4317@ for TLS ALPN @h2@),
-- using system CA verification for @https://@.
postOtlpGrpc :: Text -> Text -> Map Text Text -> ByteString -> IO (Either Text Int)
postOtlpGrpc = postOtlpGrpcWithTls Nothing

-- | Like 'postOtlpGrpc', using optional custom CA / mTLS 't:TlsConfig' for @https://@ endpoints.
-- Returns @Right 0@ on gRPC @OK@ status, or @Left err@ on transport/protocol error.
postOtlpGrpcWithTls :: Maybe TlsConfig -> Text -> Text -> Map Text Text -> ByteString -> IO (Either Text Int)
postOtlpGrpcWithTls mTls endpoint grpcPath extraHeaders protoPayload =
  case parseGrpcEndpoint endpoint of
    Left err -> pure (Left err)
    Right (useTls, host, port) -> do
      mRes <- timeout 3_000_000 $ do
        eStream <- openGrpcStream mTls useTls host port
        case eStream of
          Left err -> pure (Left err)
          Right bs ->
            bracket (pure bs) bsClose $ \stream -> do
              eSend <- try $ do
                let settingsFrame = encodeH2Frame 0x04 0x00 0 BS.empty
                    hdrBlock = encodeGrpcRequestHeaders useTls host port grpcPath extraHeaders
                    headersFrame = encodeH2Frame 0x01 0x04 1 hdrBlock -- END_HEADERS
                    dataFrame = encodeH2Frame 0x00 0x01 1 (frameGrpcMessage protoPayload) -- END_STREAM
                bsWriteAll stream (h2ClientPreface <> settingsFrame <> headersFrame <> dataFrame)
              case eSend of
                Left (ex :: SomeException) -> pure (Left ("OTLP/gRPC write failed: " <> T.pack (show ex)))
                Right () -> waitStream1End stream
      case mRes of
        Nothing -> pure (Left ("OTLP/gRPC request timed out for " <> endpoint))
        Just res -> pure res
  where
    waitStream1End :: ByteStream -> IO (Either Text Int)
    waitStream1End stream = do
      eTryFrame <- try (readH2Frame stream)
      case eTryFrame of
        Left (ex :: SomeException) -> pure (Left ("OTLP/gRPC read error: " <> T.pack (show ex)))
        Right (Left err) -> pure (Left ("OTLP/gRPC read failed: " <> err))
        Right (Right (fType, fFlags, streamId, payload)) ->
          case fType of
            -- SETTINGS: acknowledge server settings when ACK flag is clear
            0x04 -> do
              if fFlags .&. 0x01 == 0
                then bsWriteAll stream (encodeH2Frame 0x04 0x01 0 BS.empty) `catch` (\(_ :: SomeException) -> pure ())
                else pure ()
              waitStream1End stream
            -- PING: reply with PING ACK
            0x06 -> do
              if fFlags .&. 0x01 == 0 && BS.length payload == 8
                then bsWriteAll stream (encodeH2Frame 0x06 0x01 0 payload) `catch` (\(_ :: SomeException) -> pure ())
                else pure ()
              waitStream1End stream
            -- RST_STREAM on stream 1
            0x03 | streamId == 1 ->
              pure (Left "OTLP/gRPC server sent RST_STREAM")
            -- GOAWAY
            0x07 ->
              pure (Left "OTLP/gRPC server sent GOAWAY")
            -- HEADERS or DATA on stream 1 with END_STREAM
            _ | streamId == 1 && (fFlags .&. 0x01 /= 0) ->
              pure (Right 0)
            _ -> waitStream1End stream
