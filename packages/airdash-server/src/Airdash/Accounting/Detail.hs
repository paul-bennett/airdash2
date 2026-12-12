{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Accounting.Detail
-- Description : RFC 2866 durable CRC32-framed rotating accounting WAL and store-and-forward queue
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Provides a zero-dependency, crash-safe disk-backed accounting write-ahead log
-- (WAL) and background store-and-forward replay worker:
--
--   * __Binary framing:__ @[magic:\"ADW1\"][len:4B BE][crc32:4B BE][payload]@
--     storing target upstream ID, original UTC receipt timestamp, and lossless
--     raw RADIUS wire bytes.
--   * __Rotation & disk cap:__ rotates segments (@detail-NNNNNNNNNN.wal@) when
--     exceeding 'dwcMaxSegmentBytes' and refuses writes above 'dwcMaxDiskBytes'.
--   * __Atomic checkpoints:__ persists @(segmentId, byteOffset)@ via
--     write-temp-and-rename (@checkpoint.dat@) and garbage-collects fully
--     replayed segments.
--   * __RFC 2866 §4.1 replay:__ background worker recomputes @Acct-Delay-Time@
--     from the original receipt timestamp, allocates a fresh @PacketId@, and
--     re-signs the Request Authenticator before delivering to the target
--     upstream.
module Airdash.Accounting.Detail
  ( -- * Configuration & Record Types
    DetailWalConfig (..)
  , defaultDetailWalConfig
  , WalRecord (..)
  , WalStats (..)
  , DetailWal

    -- * Pure Binary Framing & CRC32 Helpers
  , crc32Ieee
  , encodeWalFrame
  , decodeWalFrame

    -- * Lifecycle, Appending & Replay
  , openDetailWal
  , closeDetailWal
  , appendDetailWal
  , appendDetailWalAt
  , getDetailWalStats
  , replayNextWalRecord
  , startDetailWalReplayer
  ) where

import Control.Concurrent (MVar, modifyMVar, modifyMVar_, newMVar, withMVar)
import Control.Concurrent.Async (Async, async, uninterruptibleCancel)
import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, catch, fromException, throwIO)
import Control.Monad (forM_, forever, when)
import Data.Aeson (FromJSON (..), withObject, (.!=), (.:?))
import Data.Bits (shiftL, shiftR, xor, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Builder qualified as B
import Data.ByteString.Lazy qualified as BL
import Data.Int (Int64)
import Data.List (sort)
import Data.Maybe (mapMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word16, Word32, Word64, Word8)
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Types (Packet (..), PacketCode (..))
import Network.Radius'.Wire (decodePacket, encodePacket)
import System.Directory
  ( createDirectoryIfMissing
  , doesFileExist
  , getFileSize
  , listDirectory
  , removeFile
  , renameFile
  )
import System.FilePath ((</>))
import System.IO
  ( Handle
  , IOMode (..)
  , SeekMode (..)
  , hClose
  , hFlush
  , hSeek
  , openBinaryFile
  )
import System.Timeout (timeout)
import Text.Printf (printf)
import Text.Read (readMaybe)
import Airdash.Retransmit (applyAcctDelayTime)
import Airdash.Telemetry (TelemetryHandle, recordCounter, recordGauge, recordHistogram)
import Airdash.Types (TargetId (..))

-- | Configuration for the durable disk-backed accounting WAL ('t:DetailWal').
data DetailWalConfig = DetailWalConfig
  { dwcEnabled :: !Bool
  -- ^ Enable the durable accounting WAL and background replay worker (default @False@).
  , dwcDir :: !FilePath
  -- ^ Directory holding rotating @detail-*.wal@ segments and @checkpoint.dat@.
  , dwcMaxSegmentBytes :: !Int
  -- ^ Maximum bytes per WAL segment before rotating to the next segment (default 16 MiB).
  , dwcMaxDiskBytes :: !Int
  -- ^ Maximum total bytes across all WAL segments before rejecting appends (default 256 MiB).
  , dwcReplayIntervalMs :: !Int
  -- ^ Polling / backoff interval in milliseconds for the background replay worker (default 500 ms).
  }
  deriving stock (Eq, Show)

-- | Default 't:DetailWalConfig' (disabled, 16 MiB segments, 256 MiB disk cap, 500 ms replay interval).
defaultDetailWalConfig :: DetailWalConfig
defaultDetailWalConfig =
  DetailWalConfig
    { dwcEnabled = False
    , dwcDir = ""
    , dwcMaxSegmentBytes = 16 * 1024 * 1024
    , dwcMaxDiskBytes = 256 * 1024 * 1024
    , dwcReplayIntervalMs = 500
    }

instance FromJSON DetailWalConfig where
  parseJSON = withObject "DetailWalConfig" $ \o ->
    DetailWalConfig
      <$> o .:? "enabled" .!= dwcEnabled defaultDetailWalConfig
      <*> o .:? "dir" .!= dwcDir defaultDetailWalConfig
      <*> o .:? "max_segment_bytes" .!= dwcMaxSegmentBytes defaultDetailWalConfig
      <*> o .:? "max_disk_bytes" .!= dwcMaxDiskBytes defaultDetailWalConfig
      <*> o .:? "replay_interval_ms" .!= dwcReplayIntervalMs defaultDetailWalConfig

-- | A single durable accounting record persisted in the WAL.
data WalRecord = WalRecord
  { wrTarget :: !TargetId
  -- ^ Target upstream RADIUS accounting server.
  , wrReceivedUnixSec :: !Int64
  -- ^ Original UTC POSIX receipt timestamp in whole seconds (for RFC 2866 §4.1 @Acct-Delay-Time@).
  , wrRawPacket :: !ByteString
  -- ^ Lossless raw wire-encoded @Accounting-Request@ bytes.
  }
  deriving stock (Eq, Show)

-- | Live operational counters for a 't:DetailWal' instance.
data WalStats = WalStats
  { wsQueueDepth :: !Int
  -- ^ Number of unacknowledged records waiting for replay.
  , wsSpooledBytes :: !Int64
  -- ^ Total bytes currently occupied by WAL segment files on disk.
  , wsWriteSegId :: !Word64
  -- ^ Active write segment sequence number.
  , wsReadSegId :: !Word64
  -- ^ Current replay checkpoint segment sequence number.
  , wsReadOffset :: !Word64
  -- ^ Current replay checkpoint byte offset within 'wsReadSegId'.
  }
  deriving stock (Eq, Show)

data WalState = WalState
  { stWriteSegId :: !Word64
  , stWriteOffset :: !Word64
  , stWriteHandle :: !Handle
  , stReadSegId :: !Word64
  , stReadOffset :: !Word64
  , stQueueDepth :: !Int
  , stSpooledBytes :: !Int64
  , stNextPacketId :: !Int
  , stClosed :: !Bool
  }

-- | Opaque thread-safe handle to an open durable accounting WAL.
data DetailWal = DetailWal
  { dwConfig :: !DetailWalConfig
  , dwTelemetry :: !TelemetryHandle
  , dwLock :: !(MVar WalState)
  , dwNotify :: !(TVar Word64)
  , dwWorker :: !(TVar (Maybe (Async ())))
  }

walMagic :: ByteString
walMagic = "ADW1"

-- | Compute standard IEEE 802.3 CRC-32 checksum (polynomial @0xEDB88320@).
crc32Ieee :: ByteString -> Word32
crc32Ieee bs = BS.foldl' step 0xFFFFFFFF bs `xor` 0xFFFFFFFF
  where
    step :: Word32 -> Word8 -> Word32
    step crc b = go 8 (crc `xor` fromIntegral b)
    go :: Int -> Word32 -> Word32
    go 0 c = c
    go n c =
      let c' = if (c .&. 1) /= 0 then (c `shiftR` 1) `xor` 0xEDB88320 else c `shiftR` 1
       in go (n - 1) c'

-- | Encode a 't:WalRecord' into a length-prefixed, CRC32-protected binary frame.
encodeWalFrame :: WalRecord -> ByteString
encodeWalFrame rec =
  let tidBs = TE.encodeUtf8 (unTargetId (wrTarget rec))
      rawPkt = wrRawPacket rec
      payload =
        BL.toStrict $
          B.toLazyByteString $
            B.word16BE (fromIntegral (BS.length tidBs))
              <> B.byteString tidBs
              <> B.int64BE (wrReceivedUnixSec rec)
              <> B.word32BE (fromIntegral (BS.length rawPkt))
              <> B.byteString rawPkt
      crc = crc32Ieee payload
   in BL.toStrict $
        B.toLazyByteString $
          B.byteString walMagic
            <> B.word32BE (fromIntegral (BS.length payload))
            <> B.word32BE crc
            <> B.byteString payload

-- | Decode a single 't:WalRecord' frame from the front of a 'ByteString',
-- returning @(record, consumedBytes)@ or an error message if truncated/corrupt.
decodeWalFrame :: ByteString -> Either Text (WalRecord, Int)
decodeWalFrame bs
  | BS.length bs < 12 = Left "Truncated WAL frame header"
  | BS.take 4 bs /= walMagic = Left "Invalid WAL frame magic"
  | otherwise =
      let payloadLen = fromIntegral (getW32 bs 4) :: Int
          expectedCrc = getW32 bs 8
          totalLen = 12 + payloadLen
       in if BS.length bs < totalLen
            then Left "Truncated WAL frame payload"
            else
              let payload = BS.take payloadLen (BS.drop 12 bs)
                  actualCrc = crc32Ieee payload
               in if actualCrc /= expectedCrc
                    then Left "WAL frame CRC32 mismatch"
                    else decodePayload payload >>= \r -> Right (r, totalLen)
  where
    decodePayload p
      | BS.length p < 2 = Left "Truncated WAL target length"
      | otherwise =
          let tidLen = fromIntegral (getW16 p 0) :: Int
              afterTid = BS.drop (2 + tidLen) p
           in if BS.length p < 2 + tidLen + 8 + 4
                then Left "Truncated WAL record fields"
                else
                  let tidTxt = TE.decodeUtf8Lenient (BS.take tidLen (BS.drop 2 p))
                      tsSec = fromIntegral (getW64 afterTid 0) :: Int64
                      pktLen = fromIntegral (getW32 afterTid 8) :: Int
                      pktBytes = BS.drop 12 afterTid
                   in if BS.length pktBytes < pktLen
                        then Left "Truncated WAL raw packet bytes"
                        else Right (WalRecord (TargetId tidTxt) tsSec (BS.take pktLen pktBytes))

-- | Open (or recover) a 't:DetailWal' in 'dwcDir'.
-- Creates the directory if absent, loads any persisted @checkpoint.dat@,
-- prunes fully replayed segments, and counts pending records.
openDetailWal :: DetailWalConfig -> TelemetryHandle -> IO (Either Text DetailWal)
openDetailWal cfg tel
  | null (dwcDir cfg) = pure (Left "detail_wal.dir must not be empty")
  | dwcMaxSegmentBytes cfg <= 0 = pure (Left "detail_wal.max_segment_bytes must be > 0")
  | dwcMaxDiskBytes cfg <= 0 = pure (Left "detail_wal.max_disk_bytes must be > 0")
  | otherwise =
      ( do
          createDirectoryIfMissing True (dwcDir cfg)
          (ckptSeg, ckptOff) <- readCheckpoint (dwcDir cfg)
          segs0 <- listWalSegments (dwcDir cfg)
          -- Remove any segments strictly older than the checkpoint segment
          forM_ segs0 $ \sid ->
            when (sid < ckptSeg) $
              removeFile (segmentPath (dwcDir cfg) sid) `catchSync` (\_ -> pure ())
          segs <- listWalSegments (dwcDir cfg)
          (wSeg, rSeg, rOff) <-
            case segs of
              [] -> do
                let firstSeg = max 1 ckptSeg
                pure (firstSeg, firstSeg, 0)
              (firstSeg : _) ->
                let lastSeg = last segs
                 in if ckptSeg < firstSeg
                      then pure (lastSeg, firstSeg, 0)
                      else pure (max lastSeg ckptSeg, ckptSeg, ckptOff)
          (qDepth, totalBytes) <- scanPendingStats (dwcDir cfg) rSeg rOff
          let wPath = segmentPath (dwcDir cfg) wSeg
          wHandle <- openBinaryFile wPath ReadWriteMode
          hSeek wHandle SeekFromEnd 0
          wOff <- fromIntegral <$> getFileSize wPath
          let st =
                WalState
                  { stWriteSegId = wSeg
                  , stWriteOffset = wOff
                  , stWriteHandle = wHandle
                  , stReadSegId = rSeg
                  , stReadOffset = rOff
                  , stQueueDepth = qDepth
                  , stSpooledBytes = totalBytes
                  , stNextPacketId = 1
                  , stClosed = False
                  }
          lock <- newMVar st
          notifyVar <- newTVarIO 0
          workerVar <- newTVarIO Nothing
          recordGauge tel "airdash.acct.wal.queue_depth" (fromIntegral qDepth) []
          recordGauge tel "airdash.acct.wal.spooled_bytes" (fromIntegral totalBytes) []
          pure (Right (DetailWal cfg tel lock notifyVar workerVar))
      )
        `catchSync` (\ex -> pure (Left ("Failed to open accounting WAL: " <> T.pack (show ex))))

-- | Stop any background replay worker and close the active WAL segment handle.
closeDetailWal :: DetailWal -> IO ()
closeDetailWal dw = do
  mW <- atomically (swapTVar (dwWorker dw) Nothing)
  maybe (pure ()) uninterruptibleCancel mW
  modifyMVar_ (dwLock dw) $ \st -> do
    when (not (stClosed st)) $ do
      hFlush (stWriteHandle st) `catchSync` (\_ -> pure ())
      hClose (stWriteHandle st) `catchSync` (\_ -> pure ())
    pure st {stClosed = True}

-- | Durably append an @Accounting-Request@ to the WAL using the current UTC time.
appendDetailWal :: DetailWal -> TargetId -> Packet -> IO (Either Text ())
appendDetailWal dw tid pkt = do
  nowSec <- floor <$> getPOSIXTime
  appendDetailWalAt dw tid nowSec pkt

-- | Like 'appendDetailWal', with an explicit UTC POSIX receipt timestamp in
-- whole seconds (useful for deterministic @Acct-Delay-Time@ testing).
appendDetailWalAt :: DetailWal -> TargetId -> Int64 -> Packet -> IO (Either Text ())
appendDetailWalAt dw tid rxUnixSec pkt = do
  let frame = encodeWalFrame (WalRecord tid rxUnixSec (encodePacket pkt))
      frameLen = fromIntegral (BS.length frame) :: Int64
  res <-
    modifyMVar (dwLock dw) $ \st -> do
      if stClosed st
        then pure (st, Left "Accounting WAL is closed")
        else
          if stSpooledBytes st + frameLen > fromIntegral (dwcMaxDiskBytes (dwConfig dw))
            then do
              recordCounter (dwTelemetry dw) "airdash.acct.wal.write_errors" 1 [("reason", "disk_cap")]
              pure (st, Left "Accounting WAL disk cap exceeded")
            else
              ( do
                  -- Rotate segment if appending would exceed max_segment_bytes (and segment is non-empty)
                  (segId', off', h') <-
                    if stWriteOffset st > 0
                      && stWriteOffset st + fromIntegral frameLen > fromIntegral (dwcMaxSegmentBytes (dwConfig dw))
                      then do
                        hFlush (stWriteHandle st)
                        hClose (stWriteHandle st)
                        let nextSeg = stWriteSegId st + 1
                        nh <- openBinaryFile (segmentPath (dwcDir (dwConfig dw)) nextSeg) ReadWriteMode
                        hSeek nh SeekFromEnd 0
                        pure (nextSeg, 0, nh)
                      else pure (stWriteSegId st, stWriteOffset st, stWriteHandle st)
                  BS.hPut h' frame
                  hFlush h'
                  let qDepth' = stQueueDepth st + 1
                      bytes' = stSpooledBytes st + frameLen
                      st' =
                        st
                          { stWriteSegId = segId'
                          , stWriteOffset = off' + fromIntegral frameLen
                          , stWriteHandle = h'
                          , stQueueDepth = qDepth'
                          , stSpooledBytes = bytes'
                          }
                  recordCounter (dwTelemetry dw) "airdash.acct.wal.appended" 1 [("target", unTargetId tid)]
                  recordGauge (dwTelemetry dw) "airdash.acct.wal.queue_depth" (fromIntegral qDepth') []
                  recordGauge (dwTelemetry dw) "airdash.acct.wal.spooled_bytes" (fromIntegral bytes') []
                  pure (st', Right ())
              )
                `catchSync` ( \ex -> do
                                recordCounter (dwTelemetry dw) "airdash.acct.wal.write_errors" 1 [("reason", "io_error")]
                                pure (st, Left ("WAL write failed: " <> T.pack (show ex)))
                            )
  case res of
    Right () -> atomically (modifyTVar' (dwNotify dw) (+ 1)) >> pure (Right ())
    Left err -> pure (Left err)

-- | Return a snapshot of current WAL queue depth, spooled bytes, and offsets.
getDetailWalStats :: DetailWal -> IO WalStats
getDetailWalStats dw =
  withMVar (dwLock dw) $ \st ->
    pure
      WalStats
        { wsQueueDepth = stQueueDepth st
        , wsSpooledBytes = stSpooledBytes st
        , wsWriteSegId = stWriteSegId st
        , wsReadSegId = stReadSegId st
        , wsReadOffset = stReadOffset st
        }

-- | Attempt to read and replay the single next pending WAL record using the
-- supplied delivery callback. Automatically updates RFC 2866 §4.1
-- @Acct-Delay-Time@ based on elapsed seconds since original receipt.
--
-- Returns:
--
--   * @Right True@ — one record was replayed and checkpointed.
--   * @Right False@ — WAL queue is currently empty.
--   * @Left err@ — delivery failed (checkpoint left unchanged for retry).
replayNextWalRecord ::
  DetailWal ->
  Dictionary ->
  (TargetId -> Packet -> IO (Either Text Packet)) ->
  IO (Either Text Bool)
replayNextWalRecord dw dict deliver = do
  mNext <- peekNextRecord dw
  case mNext of
    Nothing -> pure (Right False)
    Just (rec, segId, nextOff, pktIdVal) ->
      case decodePacket (wrRawPacket rec) of
        Left err -> do
          -- Permanently corrupt RADIUS payload inside a valid CRC frame: skip and advance checkpoint
          recordCounter (dwTelemetry dw) "airdash.acct.wal.replay_errors" 1 [("reason", "corrupt_packet")]
          advanceCheckpoint dw segId nextOff
          pure (Left ("Skipped corrupt WAL packet: " <> T.pack (show err)))
        Right pkt0 -> do
          nowSec <- floor <$> getPOSIXTime
          let elapsedSec = max 0 (nowSec - wrReceivedUnixSec rec)
              pktReplayed =
                if pktCode pkt0 == AccountingRequest
                  then applyAcctDelayTime dict (fromIntegral elapsedSec) (pkt0 {pktId = fromIntegral (pktIdVal `mod` 256)})
                  else pkt0
          eResp <- deliver (wrTarget rec) pktReplayed
          case eResp of
            Left err -> do
              recordCounter (dwTelemetry dw) "airdash.acct.wal.replay_errors" 1 [("target", unTargetId (wrTarget rec))]
              pure (Left err)
            Right _ -> do
              advanceCheckpoint dw segId nextOff
              recordCounter (dwTelemetry dw) "airdash.acct.wal.replayed" 1 [("target", unTargetId (wrTarget rec))]
              recordHistogram (dwTelemetry dw) "airdash.acct.wal.replay_latency_ms" (fromIntegral elapsedSec * 1000.0) [("target", unTargetId (wrTarget rec))]
              pure (Right True)

-- | Start the background store-and-forward replay loop for a 't:DetailWal'.
-- Wakes immediately on new appends or every 'dwcReplayIntervalMs' on backoff.
startDetailWalReplayer ::
  DetailWal ->
  IO Dictionary ->
  (TargetId -> Packet -> IO (Either Text Packet)) ->
  IO ()
startDetailWalReplayer dw getDict deliver = do
  let intervalUs = max 20_000 (dwcReplayIntervalMs (dwConfig dw) * 1000)
  w <- async $ forever $ do
    dict <- getDict
    res <- replayNextWalRecord dw dict deliver `catchSync` (\ex -> pure (Left (T.pack (show ex))))
    case res of
      Right True -> pure () -- Immediately drain next pending record
      Right False -> do
        seq0 <- readTVarIO (dwNotify dw)
        _ <- timeout intervalUs $ atomically $ do
          seq1 <- readTVar (dwNotify dw)
          when (seq1 == seq0) retry
        pure ()
      Left _ -> do
        -- Upstream unavailable / error: wait replay_interval_ms before retrying
        seq0 <- readTVarIO (dwNotify dw)
        _ <- timeout intervalUs $ atomically $ do
          seq1 <- readTVar (dwNotify dw)
          when (seq1 == seq0) retry
        pure ()
  prev <- atomically (swapTVar (dwWorker dw) (Just w))
  maybe (pure ()) uninterruptibleCancel prev

-- ============================================================================
-- Internal WAL storage & checkpoint helpers
-- ============================================================================

peekNextRecord :: DetailWal -> IO (Maybe (WalRecord, Word64, Word64, Int))
peekNextRecord dw =
  withMVar (dwLock dw) $ \st -> do
    let dir = dwcDir (dwConfig dw)
    go dir (stWriteHandle st) (stReadSegId st) (stReadOffset st) (stWriteSegId st) (stWriteOffset st) (stNextPacketId st)
  where
    go dir wHandle segId off wSeg wOff pid =
      if segId == wSeg
        then
          if off >= wOff
            then pure Nothing
            else do
              let remLen = fromIntegral (wOff - off) :: Int
              hSeek wHandle AbsoluteSeek (fromIntegral off)
              slice <- BS.hGet wHandle remLen
              hSeek wHandle SeekFromEnd 0
              case decodeWalFrame slice of
                Right (rec, consumed) ->
                  pure (Just (rec, segId, off + fromIntegral consumed, pid))
                Left _ -> pure Nothing
        else do
          let path = segmentPath dir segId
          exists <- doesFileExist path
          if not exists
            then
              if segId < wSeg
                then go dir wHandle (segId + 1) 0 wSeg wOff pid
                else pure Nothing
            else do
              bytes <- BS.readFile path
              let slice = BS.drop (fromIntegral off) bytes
              if BS.null slice
                then
                  if segId < wSeg
                    then go dir wHandle (segId + 1) 0 wSeg wOff pid
                    else pure Nothing
                else case decodeWalFrame slice of
                  Right (rec, consumed) ->
                    pure (Just (rec, segId, off + fromIntegral consumed, pid))
                  Left _ ->
                    -- Truncated/corrupt tail at end of an older segment: advance to next segment if any
                    if segId < wSeg
                      then go dir wHandle (segId + 1) 0 wSeg wOff pid
                      else pure Nothing

advanceCheckpoint :: DetailWal -> Word64 -> Word64 -> IO ()
advanceCheckpoint dw segId nextOff =
  modifyMVar_ (dwLock dw) $ \st -> do
    let dir = dwcDir (dwConfig dw)
    writeCheckpoint dir segId nextOff
    -- Garbage-collect any segments strictly older than segId
    segs <- listWalSegments dir
    reclaimed <-
      foldlM'
        ( \acc sid ->
            if sid < segId
              then do
                let p = segmentPath dir sid
                sz <- fromIntegral <$> (getFileSize p `catchSync` (\_ -> pure 0))
                removeFile p `catchSync` (\_ -> pure ())
                pure (acc + sz)
              else pure acc
        )
        (0 :: Int64)
        segs
    let qDepth' = max 0 (stQueueDepth st - 1)
        bytes' = max 0 (stSpooledBytes st - reclaimed)
        st' =
          st
            { stReadSegId = segId
            , stReadOffset = nextOff
            , stQueueDepth = qDepth'
            , stSpooledBytes = bytes'
            , stNextPacketId = (stNextPacketId st + 1) `mod` 256
            }
    recordGauge (dwTelemetry dw) "airdash.acct.wal.queue_depth" (fromIntegral qDepth') []
    recordGauge (dwTelemetry dw) "airdash.acct.wal.spooled_bytes" (fromIntegral bytes') []
    pure st'

segmentPath :: FilePath -> Word64 -> FilePath
segmentPath dir sid = dir </> printf "detail-%010d.wal" sid

checkpointPath :: FilePath -> FilePath
checkpointPath dir = dir </> "checkpoint.dat"

writeCheckpoint :: FilePath -> Word64 -> Word64 -> IO ()
writeCheckpoint dir segId off = do
  let tmp = checkpointPath dir <> ".tmp"
      body = BL.toStrict (B.toLazyByteString (B.word64BE segId <> B.word64BE off))
  BS.writeFile tmp body
  renameFile tmp (checkpointPath dir)

readCheckpoint :: FilePath -> IO (Word64, Word64)
readCheckpoint dir = do
  exists <- doesFileExist (checkpointPath dir)
  if not exists
    then pure (1, 0)
    else do
      bs <- BS.readFile (checkpointPath dir) `catchSync` (\_ -> pure BS.empty)
      if BS.length bs == 16
        then pure (getW64 bs 0, getW64 bs 8)
        else pure (1, 0)

listWalSegments :: FilePath -> IO [Word64]
listWalSegments dir = do
  entries <- listDirectory dir `catchSync` (\_ -> pure [])
  pure (sort (mapMaybe parseSegName entries))
  where
    parseSegName name =
      case T.stripPrefix "detail-" (T.pack name) >>= T.stripSuffix ".wal" of
        Just digits -> readMaybe (T.unpack digits)
        Nothing -> Nothing

scanPendingStats :: FilePath -> Word64 -> Word64 -> IO (Int, Int64)
scanPendingStats dir ckptSeg ckptOff = do
  segs <- listWalSegments dir
  foldlM' step (0, 0) segs
  where
    step (cnt, bytesAcc) sid = do
      let path = segmentPath dir sid
      sz <- fromIntegral <$> (getFileSize path `catchSync` (\_ -> pure 0))
      if sid < ckptSeg
        then pure (cnt, bytesAcc + sz)
        else do
          raw <- BS.readFile path `catchSync` (\_ -> pure BS.empty)
          let startOff = if sid == ckptSeg then fromIntegral ckptOff else 0
              nRecs = countFrames (BS.drop startOff raw)
          pure (cnt + nRecs, bytesAcc + sz)

    countFrames bs
      | BS.null bs = 0
      | otherwise =
          case decodeWalFrame bs of
            Right (_, consumed) -> 1 + countFrames (BS.drop consumed bs)
            Left _ -> 0

foldlM' :: (Monad m) => (b -> a -> m b) -> b -> [a] -> m b
foldlM' _ !acc [] = pure acc
foldlM' f !acc (x : xs) = f acc x >>= \acc' -> foldlM' f acc' xs

getW16 :: ByteString -> Int -> Word16
getW16 bs i =
  (fromIntegral (BS.index bs i) `shiftL` 8) .|. fromIntegral (BS.index bs (i + 1))

getW32 :: ByteString -> Int -> Word32
getW32 bs i =
  (fromIntegral (BS.index bs i) `shiftL` 24)
    .|. (fromIntegral (BS.index bs (i + 1)) `shiftL` 16)
    .|. (fromIntegral (BS.index bs (i + 2)) `shiftL` 8)
    .|. fromIntegral (BS.index bs (i + 3))

getW64 :: ByteString -> Int -> Word64
getW64 bs i =
  (fromIntegral (getW32 bs i) `shiftL` 32) .|. fromIntegral (getW32 bs (i + 4))

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex
