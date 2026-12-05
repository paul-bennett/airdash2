{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Common.Net
-- Description : Shared async-safe exception helpers, loopback detection, and secret-file reading
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Provides small, RADIUS-free operational helpers shared across @airdash2@,
-- @airdash2-client@, and @airdash2-ctl@.
module Airdash.Common.Net
  ( trySync
  , catchSync
  , isLoopbackHost
  , readTrimmedSecretFile
  ) where

import Control.Exception (IOException, SomeAsyncException, SomeException, catch, fromException, throwIO, try)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Text (Text)
import Data.Text qualified as T

-- | Like 'try', but immediately re-throws any 'SomeAsyncException' so thread
-- cancellation and timeouts are never swallowed.
trySync :: IO a -> IO (Either SomeException a)
trySync act = do
  eRes <- try act
  case eRes of
    Left ex ->
      case fromException @SomeAsyncException ex of
        Just _ -> throwIO ex
        Nothing -> pure (Left ex)
    Right x -> pure (Right x)

-- | Like 'catch', but immediately re-throws any 'SomeAsyncException' so thread
-- cancellation and timeouts are never swallowed.
catchSync :: IO a -> (SomeException -> IO a) -> IO a
catchSync act handler =
  act `catch` \ex ->
    case fromException @SomeAsyncException ex of
      Just _ -> throwIO ex
      Nothing -> handler ex

-- | Return @True@ if @host@ refers to a local loopback address
-- (@\"localhost\"@, @\"::1\"@, @\"[::1]\"@, or @127.x.y.z@).
isLoopbackHost :: Text -> Bool
isLoopbackHost raw =
  let h = T.toLower (T.strip raw)
      unbracketed =
        if "[" `T.isPrefixOf` h && "]" `T.isSuffixOf` h
          then T.drop 1 (T.dropEnd 1 h)
          else h
   in unbracketed == "localhost"
        || unbracketed == "::1"
        || "127." `T.isPrefixOf` unbracketed

-- | Read a secret or bearer-token file from disk, stripping trailing CR\/LF
-- line endings and rejecting unreadable or empty files.
readTrimmedSecretFile :: Text -> FilePath -> IO (Either Text ByteString)
readTrimmedSecretFile label fp = do
  eRaw <- try @IOException (BS.readFile fp)
  pure $ case eRaw of
    Left ex -> Left ("Failed to read " <> label <> " " <> T.pack fp <> ": " <> T.pack (show ex))
    Right bs ->
      let trimmed = fst (BS.spanEnd (\b -> b == 10 || b == 13) bs)
       in if BS.null trimmed
            then Left (label <> " is empty: " <> T.pack fp)
            else Right trimmed
