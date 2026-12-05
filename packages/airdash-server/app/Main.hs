{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Control.Concurrent.MVar (newEmptyMVar, takeMVar, tryPutMVar)
import Control.Monad (unless, void, when)
import Data.IORef (atomicModifyIORef', newIORef, readIORef)
import Data.List (sortOn)
import Data.Map.Strict qualified as Map
import Data.Text qualified as T
import Data.Text.IO qualified as TIO
import Network.ProtoDict
import Options.Applicative
import System.Exit (exitFailure, exitSuccess)
import System.IO (stderr)
import System.Posix.Signals qualified as Sig
import Airdash.Config
import Airdash.Server

data SignalState = SignalState
  { ssShutdown :: !Bool
  , ssReload :: !Bool
  , ssTlsReload :: !Bool
  }

data CliOpts
  = OptServe !FilePath
  | OptCheckConfig !FilePath
  | OptDumpDict !FilePath
  | OptVersion

cliParser :: Parser CliOpts
cliParser =
  (OptCheckConfig <$> strOption (long "check-config" <> metavar "FILE" <> help "Validate a YAML configuration file and exit"))
    <|> (OptDumpDict <$> strOption (long "dump-dictionary" <> metavar "FILE" <> help "Load config dictionaries and dump compiled attributes"))
    <|> flag' OptVersion (long "version" <> short 'v' <> help "Print Airdash version")
    <|> (OptServe <$> strOption (long "config" <> short 'c' <> metavar "FILE" <> help "Run Airdash with the given YAML config file"))

main :: IO ()
main = do
  opts <-
    execParser
      ( info
          (cliParser <**> helper)
          (fullDesc <> progDesc "Airdash — High-Performance Multiplexing RADIUS Server (UDP, TCP, RadSec)")
      )
  case opts of
    OptVersion ->
      putStrLn "airdash-server 0.1.0.0"
    OptCheckConfig cfgPath -> do
      eCfg <- loadConfigFile cfgPath
      case eCfg of
        Left err -> do
          TIO.hPutStrLn stderr ("Invalid configuration: " <> err)
          exitFailure
        Right cfg -> do
          eDict <- loadConfiguredDictionaries cfg
          case eDict of
            Left err -> do
              TIO.hPutStrLn stderr ("Dictionary error: " <> err)
              exitFailure
            Right dict -> do
              putStrLn ("Configuration OK: " <> cfgPath)
              putStrLn ("  Listeners:   " <> show (length (cfgListeners cfg)))
              putStrLn ("  Clients:     " <> show (length (cfgClients cfg)))
              putStrLn ("  Upstreams:   " <> show (length (cfgUpstreams cfg)))
              putStrLn ("  Backends:    " <> show (length (cfgBackends cfg)))
              putStrLn ("  Routes:      " <> show (length (cfgRoutes cfg)))
              putStrLn ("  Attributes:  " <> show (length (allAttributes dict)))
              putStrLn ("  Encrypted:   " <> show (Map.size (dictEncryptedMap dict)))
              mapM_ (\w -> TIO.hPutStrLn stderr ("Warning: " <> w)) (auditConfigWarnings cfg)
    OptDumpDict cfgPath -> do
      eCfg <- loadConfigFile cfgPath
      cfg <- case eCfg of
        Left err -> TIO.hPutStrLn stderr ("Invalid configuration: " <> err) >> exitFailure
        Right c -> pure c
      eDict <- loadConfiguredDictionaries cfg
      dict <- case eDict of
        Left err -> TIO.hPutStrLn stderr ("Dictionary error: " <> err) >> exitFailure
        Right d -> pure d
      let attrs = sortOn (\a -> (adOid a, adName a)) (allAttributes dict)
      putStrLn ("# Compiled Dictionary (" <> show (length attrs) <> " attributes, " <> show (length (allVendors dict)) <> " vendors)")
      mapM_
        ( \a ->
            putStrLn
              ( T.unpack (adName a)
                  <> "\t"
                  <> show (adOid a)
                  <> "\t"
                  <> show (adType a)
                  <> (if flagEncrypt (adFlags a) /= EncryptNone then "\t" <> show (flagEncrypt (adFlags a)) else "")
              )
        )
        attrs
    OptServe cfgPath -> do
      eCfg <- loadConfigFile cfgPath
      cfg <- case eCfg of
        Left err -> TIO.hPutStrLn stderr ("Failed to load config: " <> err) >> exitFailure
        Right c -> pure c
      eSrv <- runServerFromConfig cfg
      srv <- case eSrv of
        Left err -> TIO.hPutStrLn stderr ("Failed to start Airdash: " <> err) >> exitFailure
        Right s -> pure s
      setServerConfigPath srv cfgPath
      sigRef <- newIORef (SignalState False False False)
      wakeVar <- newEmptyMVar
      let postSignal f = do
            atomicModifyIORef' sigRef (\s -> (f s, ()))
            void (tryPutMVar wakeVar ())
      -- Install signal handlers BEFORE advertising READY=1 so early SIGHUP/SIGUSR1/SIGTERM
      -- cannot hit default POSIX dispositions or race with shutdown.
      _ <- Sig.installHandler Sig.sigINT (Sig.Catch (postSignal (\s -> s {ssShutdown = True}))) Nothing
      _ <- Sig.installHandler Sig.sigTERM (Sig.Catch (postSignal (\s -> s {ssShutdown = True}))) Nothing
      _ <- Sig.installHandler Sig.sigHUP (Sig.Catch (postSignal (\s -> s {ssReload = True}))) Nothing
      _ <- Sig.installHandler Sig.sigUSR1 (Sig.Catch (postSignal (\s -> s {ssTlsReload = True}))) Nothing
      putStrLn ("Airdash started. Bound listeners: " <> show (Map.toList (serverBoundPorts srv)))
      sdNotify "READY=1"
      let eventLoop = do
            takeMVar wakeVar
            st <- atomicModifyIORef' sigRef (\s -> (SignalState (ssShutdown s) False False, s))
            if ssShutdown st
              then do
                putStrLn "Shutting down Airdash gracefully..."
                sdNotify "STOPPING=1"
                stopServer srv
                exitSuccess
              else do
                when (ssReload st) $ do
                  sdNotify "RELOADING=1"
                  res <- reloadServerFromFile srv cfgPath
                  case res of
                    Left err -> TIO.hPutStrLn stderr ("Hot-reload failed: " <> err)
                    Right gen -> putStrLn ("Hot-reloaded configuration & TLS certificates (generation " <> show gen <> ")")
                  shuttingDown <- ssShutdown <$> readIORef sigRef
                  unless shuttingDown (sdNotify "READY=1")
                when (ssTlsReload st && not (ssReload st)) $ do
                  res <- reloadTlsCertificates srv
                  case res of
                    Left err -> TIO.hPutStrLn stderr ("TLS certificate reload failed: " <> err)
                    Right cnt -> putStrLn ("Reloaded " <> show cnt <> " RadSec TLS context(s)")
                eventLoop
      eventLoop
