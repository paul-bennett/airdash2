{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Cluster.Redis
-- Description : Pure-Haskell RESP2 Redis/Valkey wire codec and circuit-broken client (#169)
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Zero-C-FFI pure-Haskell Redis\/Valkey client built on "Airdash.Common.Dial"
-- and "Airdash.Common.Tls" with:
--
--   * Pure RESP2 command encoder ('encodeRespCommand') and streaming response
--     parser ('decodeRespValue').
--   * Bounded TCP\/TLS connection reuse with optional @AUTH@ and @SELECT@.
--   * Strict per-operation timeouts and an atomic fail-open circuit breaker
--     so a Redis\/Valkey outage never stalls RADIUS packet processing.
module Airdash.Cluster.Redis
  ( -- * Pure RESP2 Wire Codec
    RespValue (..)
  , encodeRespCommand
  , decodeRespValue

    -- * Circuit-Broken Redis\/Valkey Client Pool
  , RedisConfig (..)
  , defaultRedisConfig
  , CircuitState (..)
  , RedisPool
  , newRedisPool
  , closeRedisPool
  , redisCircuitState
  , redisIsHealthy

    -- * Operations
  , redisCommand
  , redisPing
  , redisGet
  , redisSetEx
  , redisSetNxEx
  , redisDel
  , redisIncrEx
  ) where

import Airdash.Common.Dial (dialTcpHappyEyeballs)
import Airdash.Common.Tls (buildBasicClientTlsParams)
import Airdash.Common.Types (TlsConfig)
import Control.Concurrent (MVar, modifyMVar, newMVar, withMVar)
import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, catch, fromException, throwIO, try)
import Control.Monad (unless)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.ByteString.Builder qualified as B
import Data.ByteString.Char8 qualified as BS8
import Data.ByteString.Lazy qualified as BL
import Data.IORef (IORef, newIORef, readIORef, writeIORef)
import Data.Int (Int64)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word64)
import GHC.Clock (getMonotonicTimeNSec)
import Network.Socket (Socket)
import Network.Socket qualified as Sock
import Network.Socket.ByteString qualified as SB
import Network.TLS qualified as TLS
import System.Timeout (timeout)
import Text.Read (readMaybe)

-- | RESP2 protocol value.
data RespValue
  = RespSimple !ByteString
  | RespError !ByteString
  | RespInt !Int64
  | RespBulk !(Maybe ByteString)
  | RespArray !(Maybe [RespValue])
  deriving stock (Eq, Show)

-- | Encode a Redis command (array of bulk strings) in RESP2 wire format.
encodeRespCommand :: [ByteString] -> ByteString
encodeRespCommand args =
  BL.toStrict $
    B.toLazyByteString $
      B.char7 '*'
        <> B.intDec (length args)
        <> crlf
        <> mconcat (map encodeBulk args)
  where
    crlf = B.byteString "\r\n"
    encodeBulk bs =
      B.char7 '$'
        <> B.intDec (BS.length bs)
        <> crlf
        <> B.byteString bs
        <> crlf

-- | Decode one RESP2 value from a strict 'ByteString'.
--
-- Returns:
--   * @Right Nothing@ if more bytes are needed from the socket.
--   * @Right (Just (val, leftover))@ on a complete RESP2 value.
--   * @Left err@ on malformed protocol syntax.
decodeRespValue :: ByteString -> Either Text (Maybe (RespValue, ByteString))
decodeRespValue bs
  | BS.null bs = Right Nothing
  | otherwise =
      let prefix = BS.index bs 0
          rest = BS.drop 1 bs
       in case prefix of
            43 -> -- '+'
              case breakCrlf rest of
                Nothing -> Right Nothing
                Just (line, remBs) -> Right (Just (RespSimple line, remBs))
            45 -> -- '-'
              case breakCrlf rest of
                Nothing -> Right Nothing
                Just (line, remBs) -> Right (Just (RespError line, remBs))
            58 -> -- ':'
              case breakCrlf rest of
                Nothing -> Right Nothing
                Just (line, remBs) ->
                  case readMaybe (BS8.unpack line) :: Maybe Int64 of
                    Nothing -> Left ("Invalid RESP integer: " <> TE.decodeUtf8With (\_ _ -> Just '?') line)
                    Just n -> Right (Just (RespInt n, remBs))
            36 -> -- '$'
              case breakCrlf rest of
                Nothing -> Right Nothing
                Just (lenLine, afterLen) ->
                  case readMaybe (BS8.unpack lenLine) :: Maybe Int of
                    Nothing -> Left ("Invalid RESP bulk length: " <> TE.decodeUtf8With (\_ _ -> Just '?') lenLine)
                    Just (-1) -> Right (Just (RespBulk Nothing, afterLen))
                    Just n
                      | n < 0 -> Left ("Negative RESP bulk length: " <> T.pack (show n))
                      | BS.length afterLen < n + 2 -> Right Nothing
                      | BS.take 2 (BS.drop n afterLen) /= "\r\n" -> Left "Missing CRLF after RESP bulk string"
                      | otherwise -> Right (Just (RespBulk (Just (BS.take n afterLen)), BS.drop (n + 2) afterLen))
            42 -> -- '*'
              case breakCrlf rest of
                Nothing -> Right Nothing
                Just (cntLine, afterCnt) ->
                  case readMaybe (BS8.unpack cntLine) :: Maybe Int of
                    Nothing -> Left ("Invalid RESP array length: " <> TE.decodeUtf8With (\_ _ -> Just '?') cntLine)
                    Just (-1) -> Right (Just (RespArray Nothing, afterCnt))
                    Just n
                      | n < 0 -> Left ("Negative RESP array length: " <> T.pack (show n))
                      | otherwise -> decodeMany n afterCnt []
            other ->
              Left ("Unknown RESP2 type prefix byte: " <> T.pack (show other))
  where
    breakCrlf input =
      let (line, tailBs) = BS.breakSubstring "\r\n" input
       in if BS.null tailBs then Nothing else Just (line, BS.drop 2 tailBs)

    decodeMany 0 remBs acc = Right (Just (RespArray (Just (reverse acc)), remBs))
    decodeMany k remBs acc =
      case decodeRespValue remBs of
        Left err -> Left err
        Right Nothing -> Right Nothing
        Right (Just (v, nextBs)) -> decodeMany (k - 1) nextBs (v : acc)

-- | Connection, timeout, and circuit-breaker configuration for 't:RedisPool'.
data RedisConfig = RedisConfig
  { rcHost :: !String
  , rcPort :: !Int
  , rcUsername :: !(Maybe Text)
  , rcPassword :: !(Maybe Text)
  , rcDb :: !Int
  , rcTimeoutMs :: !Int
  -- ^ Strict per-operation socket timeout in milliseconds (default @25@).
  , rcCircuitCooldownMs :: !Int
  -- ^ Cooldown before probing again after a failure trips the circuit breaker (default @5000@).
  , rcTls :: !(Maybe TlsConfig)
  }
  deriving stock (Eq)

instance Show RedisConfig where
  show rc =
    "RedisConfig {rcHost = "
      <> show (rcHost rc)
      <> ", rcPort = "
      <> show (rcPort rc)
      <> ", rcUsername = "
      <> show (rcUsername rc)
      <> ", rcPassword = "
      <> maybe "Nothing" (const "Just \"<redacted>\"") (rcPassword rc)
      <> ", rcDb = "
      <> show (rcDb rc)
      <> ", rcTimeoutMs = "
      <> show (rcTimeoutMs rc)
      <> ", rcCircuitCooldownMs = "
      <> show (rcCircuitCooldownMs rc)
      <> ", rcTls = "
      <> show (rcTls rc)
      <> "}"

-- | Default 't:RedisConfig' targeting @127.0.0.1:6379@ with 25 ms timeout and 5 s circuit cooldown.
defaultRedisConfig :: RedisConfig
defaultRedisConfig =
  RedisConfig
    { rcHost = "127.0.0.1"
    , rcPort = 6379
    , rcUsername = Nothing
    , rcPassword = Nothing
    , rcDb = 0
    , rcTimeoutMs = 25
    , rcCircuitCooldownMs = 5000
    , rcTls = Nothing
    }

-- | Circuit breaker state protecting the RADIUS hot path from Redis outages.
data CircuitState
  = CircuitClosed
  | CircuitOpen !Word64
  -- ^ Open until monotonic timestamp (nanoseconds).
  deriving stock (Eq, Show)

data RedisConn = RedisConn
  { rconnSend :: ByteString -> IO ()
  , rconnRecv :: IO ByteString
  , rconnClose :: IO ()
  , rconnBuf :: !(IORef ByteString)
  }

-- | Thread-safe circuit-broken Redis\/Valkey connection handle.
data RedisPool = RedisPool
  { rpConfig :: !RedisConfig
  , rpConnLock :: !(MVar (Maybe RedisConn))
  , rpCircuit :: !(TVar CircuitState)
  }

-- | Create a new lazy 't:RedisPool' (connects on first command).
newRedisPool :: RedisConfig -> IO RedisPool
newRedisPool cfg =
  RedisPool cfg
    <$> newMVar Nothing
    <*> newTVarIO CircuitClosed

-- | Close any open socket held by the 't:RedisPool'.
closeRedisPool :: RedisPool -> IO ()
closeRedisPool pool =
  withMVar (rpConnLock pool) $ \mConn ->
    maybe (pure ()) (\c -> rconnClose c `catchSync` (\_ -> pure ())) mConn

-- | Inspect current 't:CircuitState'.
redisCircuitState :: RedisPool -> IO CircuitState
redisCircuitState pool = readTVarIO (rpCircuit pool)

-- | Return @True@ when the circuit breaker is closed or ready to probe.
redisIsHealthy :: RedisPool -> IO Bool
redisIsHealthy pool = do
  st <- readTVarIO (rpCircuit pool)
  case st of
    CircuitClosed -> pure True
    CircuitOpen untilNs -> do
      now <- getMonotonicTimeNSec
      pure (now >= untilNs)

catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

trySync :: IO a -> IO (Either SomeException a)
trySync act = do
  eRes <- try act
  case eRes of
    Left ex ->
      case fromException @SomeAsyncException ex of
        Just _ -> throwIO ex
        Nothing -> pure (Left ex)
    Right v -> pure (Right v)

openRedisConn :: RedisConfig -> IO (Either Text RedisConn)
openRedisConn cfg = do
  let timeoutUs = max 5000 (rcTimeoutMs cfg * 1000)
  eSock <- dialTcpHappyEyeballs timeoutUs (rcHost cfg) (rcPort cfg)
  case eSock of
    Left err -> pure (Left err)
    Right (sock, _) ->
      case rcTls cfg of
        Nothing -> do
          conn <- mkPlainConn sock
          initAuthAndDb cfg timeoutUs conn
        Just tlsCfg -> do
          eParams <- buildBasicClientTlsParams (rcHost cfg) (rcPort cfg) (Just tlsCfg)
          case eParams of
            Left err -> do
              Sock.close sock `catchSync` (\_ -> pure ())
              pure (Left err)
            Right (params, _, _) -> do
              eTls <- trySync $ do
                ctx <- TLS.contextNew sock params
                mHs <- timeout timeoutUs (TLS.handshake ctx)
                case mHs of
                  Nothing -> ioError (userError "Redis TLS handshake timed out")
                  Just () -> mkTlsConn sock ctx
              case eTls of
                Left ex -> do
                  Sock.close sock `catchSync` (\_ -> pure ())
                  pure (Left ("Redis TLS connection failed: " <> T.pack (show ex)))
                Right conn -> initAuthAndDb cfg timeoutUs conn
  where
    mkPlainConn :: Socket -> IO RedisConn
    mkPlainConn sock = do
      buf <- newIORef BS.empty
      pure
        RedisConn
          { rconnSend = SB.sendAll sock
          , rconnRecv = SB.recv sock 4096
          , rconnClose = Sock.close sock `catchSync` (\_ -> pure ())
          , rconnBuf = buf
          }

    mkTlsConn :: Socket -> TLS.Context -> IO RedisConn
    mkTlsConn sock ctx = do
      buf <- newIORef BS.empty
      pure
        RedisConn
          { rconnSend = TLS.sendData ctx . BL.fromStrict
          , rconnRecv = TLS.recvData ctx
          , rconnClose =
              (TLS.bye ctx `catchSync` (\_ -> pure ()))
                >> (TLS.contextClose ctx `catchSync` (\_ -> pure ()))
                >> (Sock.close sock `catchSync` (\_ -> pure ()))
          , rconnBuf = buf
          }

    initAuthAndDb :: RedisConfig -> Int -> RedisConn -> IO (Either Text RedisConn)
    initAuthAndDb c toUs conn = do
      eAuth <-
        case rcPassword c of
          Nothing -> pure (Right ())
          Just pw -> do
            let cmd =
                  case rcUsername c of
                    Nothing -> ["AUTH", TE.encodeUtf8 pw]
                    Just u -> ["AUTH", TE.encodeUtf8 u, TE.encodeUtf8 pw]
            eR <- sendAndRecvConn toUs conn cmd
            pure $ case eR of
              Left err -> Left err
              Right (RespError e) -> Left ("Redis AUTH error: " <> TE.decodeUtf8With (\_ _ -> Just '?') e)
              Right _ -> Right ()
      case eAuth of
        Left err -> do
          rconnClose conn
          pure (Left err)
        Right () ->
          if rcDb c == 0
            then pure (Right conn)
            else do
              eSel <- sendAndRecvConn toUs conn ["SELECT", BS8.pack (show (rcDb c))]
              case eSel of
                Left err -> do
                  rconnClose conn
                  pure (Left err)
                Right (RespError e) -> do
                  rconnClose conn
                  pure (Left ("Redis SELECT error: " <> TE.decodeUtf8With (\_ _ -> Just '?') e))
                Right _ -> pure (Right conn)

sendAndRecvConn :: Int -> RedisConn -> [ByteString] -> IO (Either Text RespValue)
sendAndRecvConn timeoutUs conn args = do
  mRes <- timeout timeoutUs $ trySync $ do
    rconnSend conn (encodeRespCommand args)
    readLoop
  case mRes of
    Nothing -> pure (Left "Redis operation timed out")
    Just (Left ex) -> pure (Left ("Redis I/O error: " <> T.pack (show ex)))
    Just (Right r) -> pure r
  where
    readLoop = do
      acc <- readIORef (rconnBuf conn)
      case decodeRespValue acc of
        Left err -> pure (Left err)
        Right (Just (val, rest)) -> do
          writeIORef (rconnBuf conn) rest
          pure (Right val)
        Right Nothing -> do
          chunk <- rconnRecv conn
          if BS.null chunk
            then pure (Left "Redis connection closed unexpectedly")
            else do
              writeIORef (rconnBuf conn) (acc <> chunk)
              readLoop

-- | Execute a single Redis command with connection reuse, strict timeout, and
-- fail-open circuit breaking.
redisCommand :: RedisPool -> [ByteString] -> IO (Either Text RespValue)
redisCommand pool args = do
  now <- getMonotonicTimeNSec
  st <- readTVarIO (rpCircuit pool)
  case st of
    CircuitOpen untilNs | now < untilNs ->
      pure (Left "Redis circuit breaker open")
    _ -> do
      let cfg = rpConfig pool
          timeoutUs = max 5000 (rcTimeoutMs cfg * 1000)
          tripCircuit = do
            tNow <- getMonotonicTimeNSec
            let cooldownNs = fromIntegral (max 100 (rcCircuitCooldownMs cfg)) * 1_000_000
            atomically (writeTVar (rpCircuit pool) (CircuitOpen (tNow + cooldownNs)))
      modifyMVar (rpConnLock pool) $ \mExisting -> do
        eConn <-
          case mExisting of
            Just c -> pure (Right c)
            Nothing -> openRedisConn cfg
        case eConn of
          Left err -> do
            tripCircuit
            pure (Nothing, Left err)
          Right conn -> do
            eResp <- sendAndRecvConn timeoutUs conn args
            case eResp of
              Right val -> do
                atomically (writeTVar (rpCircuit pool) CircuitClosed)
                pure (Just conn, Right val)
              Left err -> do
                rconnClose conn
                tripCircuit
                pure (Nothing, Left err)

-- | Send @PING@ and return @Right True@ on @PONG@.
redisPing :: RedisPool -> IO (Either Text Bool)
redisPing pool = do
  e <- redisCommand pool ["PING"]
  pure $ case e of
    Left err -> Left err
    Right (RespSimple "PONG") -> Right True
    Right (RespBulk (Just "PONG")) -> Right True
    Right (RespError err) -> Left (TE.decodeUtf8With (\_ _ -> Just '?') err)
    Right _ -> Right False

-- | Send @GET key@.
redisGet :: RedisPool -> ByteString -> IO (Either Text (Maybe ByteString))
redisGet pool k = do
  e <- redisCommand pool ["GET", k]
  pure $ case e of
    Left err -> Left err
    Right (RespBulk mVal) -> Right mVal
    Right (RespError err) -> Left (TE.decodeUtf8With (\_ _ -> Just '?') err)
    Right other -> Left ("Unexpected Redis GET response: " <> T.pack (show other))

-- | Send @SET key val EX ttlSec@.
redisSetEx :: RedisPool -> ByteString -> ByteString -> Int -> IO (Either Text ())
redisSetEx pool k v ttlSec = do
  e <- redisCommand pool ["SET", k, v, "EX", BS8.pack (show (max 1 ttlSec))]
  pure $ case e of
    Left err -> Left err
    Right (RespError err) -> Left (TE.decodeUtf8With (\_ _ -> Just '?') err)
    Right _ -> Right ()

-- | Send @SET key val EX ttlSec NX@. Returns @Right True@ if the key was newly set.
redisSetNxEx :: RedisPool -> ByteString -> ByteString -> Int -> IO (Either Text Bool)
redisSetNxEx pool k v ttlSec = do
  e <- redisCommand pool ["SET", k, v, "EX", BS8.pack (show (max 1 ttlSec)), "NX"]
  pure $ case e of
    Left err -> Left err
    Right (RespSimple "OK") -> Right True
    Right (RespBulk Nothing) -> Right False
    Right (RespError err) -> Left (TE.decodeUtf8With (\_ _ -> Just '?') err)
    Right _ -> Right False

-- | Send @DEL key@.
redisDel :: RedisPool -> ByteString -> IO (Either Text Int)
redisDel pool k = do
  e <- redisCommand pool ["DEL", k]
  pure $ case e of
    Left err -> Left err
    Right (RespInt n) -> Right (fromIntegral n)
    Right (RespError err) -> Left (TE.decodeUtf8With (\_ _ -> Just '?') err)
    Right _ -> Right 0

-- | Atomically increment a rate-limit counter (@INCR key@) and set @EXPIRE key ttlSec@
-- when the counter transitions to 1.
redisIncrEx :: RedisPool -> ByteString -> Int -> IO (Either Text Int)
redisIncrEx pool k ttlSec = do
  e <- redisCommand pool ["INCR", k]
  case e of
    Left err -> pure (Left err)
    Right (RespError err) -> pure (Left (TE.decodeUtf8With (\_ _ -> Just '?') err))
    Right (RespInt n) -> do
      unless (n /= 1) $
        voidExp (redisCommand pool ["EXPIRE", k, BS8.pack (show (max 1 ttlSec))])
      pure (Right (fromIntegral n))
    Right other -> pure (Left ("Unexpected Redis INCR response: " <> T.pack (show other)))
  where
    voidExp act = act >> pure ()
