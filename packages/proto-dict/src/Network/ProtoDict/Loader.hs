{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Network.ProtoDict.Loader
-- Description : Recursive filesystem loader for FreeRADIUS-style dictionaries
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Loads FreeRADIUS-style dictionary file trees from disk (or from the bundled
-- RADIUS data files), resolving transitive @$INCLUDE@ and @$INCLUDE?@ directives
-- with include-cycle detection.
module Network.ProtoDict.Loader
  ( loadDictionary
  , loadDictionaryWithPaths
  , loadBundledRadiusDictionary
  ) where

import Data.List (nub)
import Data.Text.IO qualified as TIO
import Network.ProtoDict.Compile (compileTaggedDeclarations)
import Network.ProtoDict.Parser (parseDictionaryText)
import Network.ProtoDict.Types
import Paths_proto_dict (getDataFileName)
import System.Directory (canonicalizePath, doesFileExist)
import System.FilePath (isRelative, takeDirectory, (</>))

-- | Load and compile a dictionary starting from the given file path,
-- recursively following @$INCLUDE@ directives with cycle detection and
-- recording all loaded source file paths in 'ldSourceFiles'.
loadDictionary :: FilePath -> IO (Either DictError LoadedDictionary)
loadDictionary = loadDictionaryWithPaths []

-- | Load and compile a dictionary with additional fallback search directories.
loadDictionaryWithPaths :: [FilePath] -> FilePath -> IO (Either DictError LoadedDictionary)
loadDictionaryWithPaths searchPaths entryPath = do
  res <- resolvePath searchPaths entryPath
  case res of
    Left err -> pure (Left err)
    Right canonEntry -> do
      loaded <- loadRec searchPaths [canonEntry] canonEntry
      case loaded of
        Left err -> pure (Left err)
        Right (files, taggedDecls) ->
          case compileTaggedDeclarations taggedDecls of
            Left err -> pure (Left err)
            Right dict ->
              pure $
                Right
                  LoadedDictionary
                    { ldDictionary = dict
                    , ldSourceFiles = nub files
                    }

-- | Load the bundled RADIUS master dictionary (covering RFCs 2865–8044 & Microsoft).
loadBundledRadiusDictionary :: IO (Either DictError LoadedDictionary)
loadBundledRadiusDictionary = do
  path <- getDataFileName "dictionaries/radius/dictionary"
  loadDictionary path

loadRec ::
  [FilePath] ->
  [FilePath] ->
  FilePath ->
  IO (Either DictError ([FilePath], [(FilePath, DictDecl)]))
loadRec searchPaths includeStack canonFile = do
  src <- TIO.readFile canonFile
  case parseDictionaryText canonFile src of
    Left err -> pure (Left err)
    Right decls -> go ([canonFile], []) decls
  where
    baseDir = takeDirectory canonFile

    go acc [] = pure (Right acc)
    go (filesAcc, declsAcc) (d : ds) =
      case d of
        DeclInclude rel -> handleInclude False rel (filesAcc, declsAcc) ds
        DeclOptionalInclude rel -> handleInclude True rel (filesAcc, declsAcc) ds
        _ -> go (filesAcc, declsAcc <> [(canonFile, d)]) ds

    handleInclude isOptional targetPath (filesAcc, declsAcc) rest = do
      let candidates =
            if isRelative targetPath
              then baseDir : searchPaths
              else []
      mResolved <- resolvePath candidates targetPath
      case mResolved of
        Left err
          | isOptional -> go (filesAcc, declsAcc) rest
          | otherwise -> pure (Left err)
        Right childCanon ->
          if childCanon `elem` includeStack
            then pure (Left (DictIncludeCycle (reverse (childCanon : includeStack))))
            else do
              childRes <- loadRec searchPaths (childCanon : includeStack) childCanon
              case childRes of
                Left err -> pure (Left err)
                Right (childFiles, childDecls) ->
                  go (filesAcc <> childFiles, declsAcc <> childDecls) rest

resolvePath :: [FilePath] -> FilePath -> IO (Either DictError FilePath)
resolvePath dirs target = do
  let attempts =
        if isRelative target
          then map (</> target) dirs <> [target]
          else [target]
  findFirst attempts
  where
    findFirst [] = pure (Left (DictFileNotFound target dirs))
    findFirst (p : ps) = do
      exists <- doesFileExist p
      if exists
        then Right <$> canonicalizePath p
        else findFirst ps
