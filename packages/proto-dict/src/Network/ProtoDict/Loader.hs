{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.ProtoDict.Loader
-- Description : Recursive filesystem loader for FreeRADIUS-style dictionaries
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Loads FreeRADIUS-style dictionary file trees from disk (or from the bundled
-- RADIUS data files), resolving transitive @$INCLUDE@ and @$INCLUDE-@ directives
-- with include-cycle detection, canonical root-directory confinement, nesting
-- depth and file-load budgets, and strict UTF-8 decoding.
module Network.ProtoDict.Loader
  ( LoadOptions (..)
  , defaultLoadOptions
  , loadDictionary
  , loadDictionaryWithPaths
  , loadDictionaryWithOptions
  , loadBundledRadiusDictionary
  ) where

import Control.Exception (IOException, try)
import Data.ByteString qualified as BS
import Data.List (isPrefixOf)
import Data.Set qualified as Set
import Data.Text.Encoding qualified as TE
import Network.ProtoDict.Compile (compileTaggedDeclarations)
import Network.ProtoDict.Parser (parseDictionaryText)
import Network.ProtoDict.Types
import Paths_proto_dict (getDataFileName)
import System.Directory (canonicalizePath, doesDirectoryExist, doesFileExist)
import System.FilePath
  ( addTrailingPathSeparator
  , dropTrailingPathSeparator
  , isRelative
  , splitDirectories
  , takeDirectory
  , (</>)
  )

-- | Resource and path-confinement controls for 'loadDictionaryWithOptions'.
data LoadOptions = LoadOptions
  { loMaxIncludeDepth :: !Int
  -- ^ Maximum nested @$INCLUDE@ depth permitted (default @32@).
  , loMaxFiles :: !Int
  -- ^ Maximum total dictionary file reads permitted across a load tree, preventing diamond-include blowups (default @512@).
  , loAllowAbsoluteIncludes :: !Bool
  -- ^ Whether @$INCLUDE@ directives may target absolute paths outside allowed roots (default @False@).
  }
  deriving stock (Eq, Show)

-- | Safe default 't:LoadOptions' (max depth @32@, max @512@ file loads, absolute @$INCLUDE@ rejected).
defaultLoadOptions :: LoadOptions
defaultLoadOptions =
  LoadOptions
    { loMaxIncludeDepth = 32
    , loMaxFiles = 512
    , loAllowAbsoluteIncludes = False
    }

-- | Load and compile a dictionary starting from the given file path,
-- recursively following confined @$INCLUDE@ directives with cycle detection,
-- resource budgets, and recording all loaded source file paths in 'ldSourceFiles'.
loadDictionary :: FilePath -> IO (Either DictError LoadedDictionary)
loadDictionary = loadDictionaryWithPaths []

-- | Load and compile a dictionary with additional allowed search directories
-- using 'defaultLoadOptions'.
loadDictionaryWithPaths :: [FilePath] -> FilePath -> IO (Either DictError LoadedDictionary)
loadDictionaryWithPaths = loadDictionaryWithOptions defaultLoadOptions

-- | Load and compile a dictionary with explicit 't:LoadOptions' and allowed
-- search directories. All @$INCLUDE@ / @$INCLUDE-@ directives are confined to
-- the canonicalized directory of the entry file plus any existing @searchPaths@.
loadDictionaryWithOptions :: LoadOptions -> [FilePath] -> FilePath -> IO (Either DictError LoadedDictionary)
loadDictionaryWithOptions opts searchPaths entryPath = do
  res <- resolveEntryPath searchPaths entryPath
  case res of
    Left err -> pure (Left err)
    Right canonEntry -> do
      let entryRoot = takeDirectory canonEntry
      canonSearchDirs <- canonicalizeSearchDirs searchPaths
      let allowedRoots = dedupOrder (entryRoot : canonSearchDirs)
      loaded <- loadRec opts allowedRoots canonSearchDirs [canonEntry] 0 [] [] canonEntry
      case loaded of
        Left err -> pure (Left err)
        Right (_, filesRev, declsRev) ->
          case compileTaggedDeclarations (reverse declsRev) of
            Left err -> pure (Left err)
            Right dict ->
              pure $
                Right
                  LoadedDictionary
                    { ldDictionary = dict
                    , ldSourceFiles = dedupOrder (reverse filesRev)
                    }

-- | Load the bundled RADIUS master dictionary (covering RFCs 2865–8044 & Microsoft).
loadBundledRadiusDictionary :: IO (Either DictError LoadedDictionary)
loadBundledRadiusDictionary = do
  path <- getDataFileName "dictionaries/radius/dictionary"
  loadDictionary path

dedupOrder :: Ord a => [a] -> [a]
dedupOrder = go Set.empty
  where
    go _ [] = []
    go seen (x : xs)
      | Set.member x seen = go seen xs
      | otherwise = x : go (Set.insert x seen) xs

canonicalizeSearchDirs :: [FilePath] -> IO [FilePath]
canonicalizeSearchDirs [] = pure []
canonicalizeSearchDirs (d : ds) = do
  eExists <- try @IOException (doesDirectoryExist d)
  rest <- canonicalizeSearchDirs ds
  case eExists of
    Right True -> do
      eCanon <- try @IOException (canonicalizePath d)
      pure $ either (const rest) (: rest) eCanon
    _ -> pure rest

isWithinAnyRoot :: [FilePath] -> FilePath -> Bool
isWithinAnyRoot roots childCanon = any (`isWithinRoot` childCanon) roots
  where
    isWithinRoot rootDir p =
      let normRoot = addTrailingPathSeparator (dropTrailingPathSeparator rootDir)
       in normRoot `isPrefixOf` p

loadRec ::
  LoadOptions ->
  [FilePath] ->
  [FilePath] ->
  [FilePath] ->
  Int ->
  [FilePath] ->
  [(FilePath, DictDecl)] ->
  FilePath ->
  IO (Either DictError (Int, [FilePath], [(FilePath, DictDecl)]))
loadRec opts allowedRoots searchPaths includeStack filesLoaded filesRev declsRev canonFile
  | length includeStack > max 1 (loMaxIncludeDepth opts) =
      pure
        ( Left
            ( DictIncludeLimitExceeded
                canonFile
                ("Maximum $INCLUDE depth (" <> show (max 1 (loMaxIncludeDepth opts)) <> ") exceeded")
            )
        )
  | filesLoaded + 1 > max 1 (loMaxFiles opts) =
      pure
        ( Left
            ( DictIncludeLimitExceeded
                canonFile
                ("Maximum dictionary file-load budget (" <> show (max 1 (loMaxFiles opts)) <> ") exceeded")
            )
        )
  | otherwise = do
      eBytes <- try @IOException (BS.readFile canonFile)
      case eBytes of
        Left ioEx -> pure (Left (DictIoError canonFile (show ioEx)))
        Right rawBytes ->
          case TE.decodeUtf8' rawBytes of
            Left utfErr -> pure (Left (DictUtf8Error canonFile (show utfErr)))
            Right src ->
              case parseDictionaryText canonFile src of
                Left err -> pure (Left err)
                Right decls -> go (filesLoaded + 1) (canonFile : filesRev) declsRev decls
  where
    baseDir = takeDirectory canonFile

    go cnt fs ds [] = pure (Right (cnt, fs, ds))
    go cnt fs ds (d : rest) =
      case d of
        DeclInclude rel -> handleInclude False rel cnt fs ds rest
        DeclOptionalInclude rel -> handleInclude True rel cnt fs ds rest
        _ -> go cnt fs ((canonFile, d) : ds) rest

    handleInclude isOptional targetPath cnt fs ds rest = do
      eResolved <- resolveIncludePath opts allowedRoots (baseDir : searchPaths) canonFile targetPath
      case eResolved of
        Left (DictFileNotFound _ _)
          | isOptional -> go cnt fs ds rest
        Left err -> pure (Left err)
        Right childCanon ->
          if childCanon `elem` includeStack
            then pure (Left (DictIncludeCycle (reverse (childCanon : includeStack))))
            else do
              childRes <-
                loadRec opts allowedRoots searchPaths (childCanon : includeStack) cnt fs ds childCanon
              case childRes of
                Left err -> pure (Left err)
                Right (cnt', fs', ds') -> go cnt' fs' ds' rest

resolveIncludePath ::
  LoadOptions ->
  [FilePath] ->
  [FilePath] ->
  FilePath ->
  FilePath ->
  IO (Either DictError FilePath)
resolveIncludePath opts allowedRoots candidateDirs includer target
  | not (isRelative target) =
      if not (loAllowAbsoluteIncludes opts)
        then pure (Left (DictIncludeDisallowed includer target "Absolute $INCLUDE paths are disabled"))
        else do
          eExists <- try @IOException (doesFileExist target)
          case eExists of
            Right True -> do
              eCanon <- try @IOException (canonicalizePath target)
              case eCanon of
                Left ex -> pure (Left (DictIoError target (show ex)))
                Right cp -> pure (Right cp)
            _ -> pure (Left (DictFileNotFound target []))
  | otherwise = findFirst candidateDirs
  where
    hasParentTraversal = ".." `elem` splitDirectories target

    findFirst [] =
      if hasParentTraversal
        then
          case candidateDirs of
            (d : _) -> do
              eCanon <- try @IOException (canonicalizePath (d </> target))
              case eCanon of
                Right cp | not (isWithinAnyRoot allowedRoots cp) ->
                  pure (Left (DictIncludeDisallowed includer target "Relative $INCLUDE path escapes allowed dictionary root directory"))
                _ -> pure (Left (DictFileNotFound target candidateDirs))
            [] -> pure (Left (DictFileNotFound target candidateDirs))
        else pure (Left (DictFileNotFound target candidateDirs))
    findFirst (dir : dirs) = do
      let candidate = dir </> target
      eExists <- try @IOException (doesFileExist candidate)
      case eExists of
        Right True -> do
          eCanon <- try @IOException (canonicalizePath candidate)
          case eCanon of
            Left ex -> pure (Left (DictIoError candidate (show ex)))
            Right cp ->
              if isWithinAnyRoot allowedRoots cp
                then pure (Right cp)
                else
                  pure
                    ( Left
                        ( DictIncludeDisallowed
                            includer
                            target
                            "Resolved $INCLUDE path escapes allowed dictionary root directory"
                        )
                    )
        _ -> findFirst dirs

resolveEntryPath :: [FilePath] -> FilePath -> IO (Either DictError FilePath)
resolveEntryPath dirs target = do
  let attempts =
        if isRelative target
          then map (</> target) dirs <> [target]
          else [target]
  findFirst attempts
  where
    findFirst [] = pure (Left (DictFileNotFound target dirs))
    findFirst (p : ps) = do
      eExists <- try @IOException (doesFileExist p)
      case eExists of
        Right True -> do
          eCanon <- try @IOException (canonicalizePath p)
          case eCanon of
            Left ex -> pure (Left (DictIoError p (show ex)))
            Right cp -> pure (Right cp)
        _ -> findFirst ps
