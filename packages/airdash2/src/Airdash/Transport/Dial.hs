{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Transport.Dial
-- Description : RFC 8305 Happy Eyeballs dual-stack IPv6/IPv4 dialing and address fallback
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Implements RFC 8305 Happy Eyeballs Version 2 address-family interleaving
-- (§4) and staggered concurrent TCP connection racing (§5), together with
-- multi-address UDP fallback and address rotation, shared across TCP, RadSec,
-- UDP, HTTPS, OTLP/gRPC, and @airdash2-client@ outbound dialers.
module Airdash.Transport.Dial
  ( -- * RFC 8305 Address-Family Interleaving
    defaultConnectionAttemptDelayMs
  , interleaveAddrInfos
  , interleaveAddrInfosWithPreference

    -- * RFC 8305 Happy Eyeballs Stream Dialing
  , dialTcpHappyEyeballs
  , dialTcpHappyEyeballsWithDelay
  , dialTcpAddrsHappyEyeballs

    -- * Multi-Address UDP Fallback & Rotation
  , dialUdpHappyEyeballs
  , dialUdpAddrsFallback
  ) where

import Control.Concurrent.Async (Async, async, uninterruptibleCancel)
import Control.Concurrent.STM
import Control.Exception (SomeAsyncException, SomeException, bracketOnError, catch, fromException, mask, mask_, onException, throwIO, try)
import Data.Text (Text)
import Data.Text qualified as T
import Network.Socket (AddrInfo (..), Family (..), Socket, SocketType (..))
import Network.Socket qualified as Sock
import System.Timeout (timeout)

-- | Default RFC 8305 §5 Connection Attempt Delay in milliseconds (@250@ ms).
defaultConnectionAttemptDelayMs :: Int
defaultConnectionAttemptDelayMs = 250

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

data TcpRaceState
  = RaceOpen
  | RaceWon !(Socket, AddrInfo)
  | RaceClosed

-- | Interleave resolved 't:AddrInfo' entries by address family per RFC 8305 §4,
-- preferring IPv6 first (@AF_INET6@, @AF_INET@, @AF_INET6@, ...), preserving
-- relative order within each family and appending any other families at the end.
interleaveAddrInfos :: [AddrInfo] -> [AddrInfo]
interleaveAddrInfos = interleaveAddrInfosWithPreference True

-- | Like 'interleaveAddrInfos', with configurable first-address-family
-- preference (@True@ = IPv6 first per RFC 8305, @False@ = IPv4 first).
interleaveAddrInfosWithPreference :: Bool -> [AddrInfo] -> [AddrInfo]
interleaveAddrInfosWithPreference preferIpv6 addrs =
  let v6 = [a | a <- addrs, addrFamily a == AF_INET6]
      v4 = [a | a <- addrs, addrFamily a == AF_INET]
      other = [a | a <- addrs, addrFamily a /= AF_INET6 && addrFamily a /= AF_INET]
      (firstFam, secondFam) = if preferIpv6 then (v6, v4) else (v4, v6)
   in interleave firstFam secondFam <> other
  where
    interleave [] ys = ys
    interleave xs [] = xs
    interleave (x : xs) (y : ys) = x : y : interleave xs ys

-- | Resolve a TCP host/port and connect using RFC 8305 Happy Eyeballs with
-- 'defaultConnectionAttemptDelayMs' (250 ms) and the given total timeout in
-- milliseconds (@<= 0@ disables the total timeout). Returns the winning
-- connected 'Socket' (with @TCP_NODELAY@ enabled) and its 't:AddrInfo'.
dialTcpHappyEyeballs :: Int -> String -> Int -> IO (Either Text (Socket, AddrInfo))
dialTcpHappyEyeballs totalTimeoutMs =
  dialTcpHappyEyeballsWithDelay totalTimeoutMs defaultConnectionAttemptDelayMs

-- | Like 'dialTcpHappyEyeballs', with an explicit RFC 8305 Connection Attempt
-- Delay in milliseconds.
dialTcpHappyEyeballsWithDelay :: Int -> Int -> String -> Int -> IO (Either Text (Socket, AddrInfo))
dialTcpHappyEyeballsWithDelay totalTimeoutMs attemptDelayMs host port = do
  let hints = Sock.defaultHints {addrSocketType = Stream}
  eAddrs <- trySync (Sock.getAddrInfo (Just hints) (Just host) (Just (show port)))
  case eAddrs of
    Left ex ->
      pure (Left ("Failed to resolve " <> T.pack host <> ": " <> T.pack (show ex)))
    Right [] ->
      pure (Left ("No address resolved for " <> T.pack host))
    Right addrs ->
      dialTcpAddrsHappyEyeballs totalTimeoutMs attemptDelayMs (interleaveAddrInfos addrs)

-- | Race TCP connections across an already-ordered list of 't:AddrInfo' targets
-- per RFC 8305 §5: starts the first attempt immediately, advances to the next
-- target after @attemptDelayMs@ or immediately upon fast connection failure,
-- returns the first connected 'Socket' (with @TCP_NODELAY@ set), and cancels
-- and closes all losing attempts without leaking sockets or threads.
dialTcpAddrsHappyEyeballs :: Int -> Int -> [AddrInfo] -> IO (Either Text (Socket, AddrInfo))
dialTcpAddrsHappyEyeballs _ _ [] = pure (Left "No target addresses to dial")
dialTcpAddrsHappyEyeballs totalTimeoutMs _ [ai] = do
  eRes <- trySync $
    bracketOnError (Sock.openSocket ai) closeQuietly $ \sock -> do
      Sock.setSocketOption sock Sock.NoDelay 1 `catchSync` (\_ -> pure ())
      if totalTimeoutMs <= 0
        then Sock.connect sock (addrAddress ai)
        else do
          mDone <- timeout (totalTimeoutMs * 1000) (Sock.connect sock (addrAddress ai))
          case mDone of
            Just () -> pure ()
            Nothing -> ioError (userError "TCP connect timed out")
      pure (sock, ai)
  pure $ case eRes of
    Left ex -> Left ("TCP connect failed: " <> T.pack (show ex))
    Right ok -> Right ok
dialTcpAddrsHappyEyeballs totalTimeoutMs attemptDelayMs addrs = do
  raceStateVar <- newTVarIO RaceOpen
  failedCountVar <- newTVarIO (0 :: Int)
  lastErrVar <- newTVarIO (Nothing :: Maybe Text)
  workersVar <- newTVarIO ([] :: [Async ()])
  let totalCount = length addrs
      delayUs = max 1 attemptDelayMs * 1000

      runRace = do
        launchAll raceStateVar failedCountVar lastErrVar workersVar delayUs addrs
        atomically $ do
          st <- readTVar raceStateVar
          failed <- readTVar failedCountVar
          case st of
            RaceWon _ -> pure ()
            RaceClosed -> pure ()
            RaceOpen ->
              if failed >= totalCount
                then pure ()
                else retry

      closeAndCancelAll = do
        (ws, mLeftover) <- atomically $ do
          ws0 <- swapTVar workersVar []
          st <- swapTVar raceStateVar RaceClosed
          pure (ws0, case st of RaceWon pair -> Just pair; _ -> Nothing)
        mapM_ uninterruptibleCancel ws
        case mLeftover of
          Just (s, _) -> closeQuietly s
          Nothing -> pure ()

      finishAndClaimWinner = do
        (ws, mWin) <- atomically $ do
          ws0 <- swapTVar workersVar []
          st <- swapTVar raceStateVar RaceClosed
          pure (ws0, case st of RaceWon pair -> Just pair; _ -> Nothing)
        mapM_ uninterruptibleCancel ws
        pure mWin

  mask $ \restore -> do
    timedOut <-
      ( if totalTimeoutMs <= 0
          then restore runRace >> pure False
          else do
            mDone <- restore (timeout (totalTimeoutMs * 1000) runRace)
            pure (maybe True (const False) mDone)
        )
        `onException` closeAndCancelAll
    mWin <- finishAndClaimWinner
    case mWin of
      Just pair -> pure (Right pair)
      Nothing -> do
        mErr <- readTVarIO lastErrVar
        pure $
          Left $
            if timedOut
              then maybe "TCP connect timed out" (\e -> "TCP connect timed out (" <> e <> ")") mErr
              else maybe "All TCP connection attempts failed" id mErr
  where
    launchAll _ _ _ _ _ [] = pure ()
    launchAll raceStateVar failedCountVar lastErrVar workersVar delayUs (ai : rest) = do
      st0 <- readTVarIO raceStateVar
      case st0 of
        RaceWon _ -> pure ()
        RaceClosed -> pure ()
        RaceOpen -> do
          attemptFailedVar <- newTVarIO False
          mask_ $ do
            w <- async (tryOne ai raceStateVar failedCountVar lastErrVar attemptFailedVar)
            atomically (modifyTVar' workersVar (w :))
          case rest of
            [] -> pure ()
            _ -> do
              _ <-
                timeout delayUs $
                  atomically $ do
                    st <- readTVar raceStateVar
                    failed <- readTVar attemptFailedVar
                    case st of
                      RaceWon _ -> pure ()
                      RaceClosed -> pure ()
                      RaceOpen -> if failed then pure () else retry
              launchAll raceStateVar failedCountVar lastErrVar workersVar delayUs rest

    tryOne ai raceStateVar failedCountVar lastErrVar attemptFailedVar = mask $ \restore -> do
      eConn <- trySync $
        bracketOnError (Sock.openSocket ai) closeQuietly $ \sock -> do
          Sock.setSocketOption sock Sock.NoDelay 1 `catchSync` (\_ -> pure ())
          restore (Sock.connect sock (addrAddress ai))
          pure sock
      case eConn of
        Left ex ->
          atomically $ do
            writeTVar lastErrVar (Just ("TCP connect failed: " <> T.pack (show ex)))
            modifyTVar' failedCountVar (+ 1)
            writeTVar attemptFailedVar True
        Right sock -> do
          claimed <- atomically $ do
            st <- readTVar raceStateVar
            case st of
              RaceOpen -> do
                writeTVar raceStateVar (RaceWon (sock, ai))
                pure True
              _ -> pure False
          if claimed
            then pure ()
            else closeQuietly sock

-- | Resolve a UDP host/port, interleave resolved addresses per RFC 8305 §4,
-- rotate by @rotationOffset@ (allowing retries/re-opens to cycle across
-- multiple VIPs), and return the first successfully opened and connected UDP
-- 'Socket' and its 't:AddrInfo'.
dialUdpHappyEyeballs :: String -> Int -> Int -> IO (Either Text (Socket, AddrInfo))
dialUdpHappyEyeballs host port rotOffset = do
  let hints = Sock.defaultHints {addrSocketType = Datagram}
  eAddrs <- trySync (Sock.getAddrInfo (Just hints) (Just host) (Just (show port)))
  case eAddrs of
    Left ex ->
      pure (Left ("UDP resolve failed for " <> T.pack host <> ": " <> T.pack (show ex)))
    Right [] ->
      pure (Left ("No address resolved for " <> T.pack host))
    Right addrs ->
      dialUdpAddrsFallback rotOffset (interleaveAddrInfos addrs)

-- | Rotate an ordered list of UDP 't:AddrInfo' targets by @rotationOffset@ and
-- return the first 'Socket' that opens and connects cleanly, closing any failed
-- socket attempts without leaking descriptors.
dialUdpAddrsFallback :: Int -> [AddrInfo] -> IO (Either Text (Socket, AddrInfo))
dialUdpAddrsFallback _ [] = pure (Left "No UDP target addresses to dial")
dialUdpAddrsFallback rotOffset addrs =
  let n = length addrs
      off = rotOffset `mod` n
      (hd, tl) = splitAt off addrs
      ordered = tl <> hd
   in go Nothing ordered
  where
    go mLastErr [] =
      pure (Left (maybe "All UDP dial attempts failed" id mLastErr))
    go _ (ai : rest) = do
      eSock <- trySync $
        bracketOnError (Sock.openSocket ai) closeQuietly $ \sock -> do
          Sock.connect sock (addrAddress ai)
          pure (sock, ai)
      case eSock of
        Right ok -> pure (Right ok)
        Left ex ->
          go (Just ("UDP connect failed: " <> T.pack (show ex))) rest

closeQuietly :: Socket -> IO ()
closeQuietly s = Sock.close s `catchSync` (\_ -> pure ())
