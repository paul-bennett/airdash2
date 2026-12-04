{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Control.Monad (forM, when)
import Data.ByteString.Char8 qualified as BS8
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.IO qualified as TIO
import Data.Word (Word8)
import Network.ProtoDict
import Network.Radius'
import Options.Applicative
import System.Environment (lookupEnv)
import System.Exit (ExitCode (..), exitWith)
import System.IO (hFlush, stderr)
import Text.Printf (printf)
import Airdash.Client
import Airdash.Retransmit
import Airdash.Types
  ( TlsConfig (..)
  , TlsMinVersion (..)
  , TransportKind (..)
  , defaultRadSecAlpn
  , defaultTlsConfig
  , isPositiveResponse
  )

data ClientOpts = ClientOpts
  { coHost :: !String
  , coPort :: !(Maybe Int)
  , coSecret :: !(Maybe String)
  , coSecretFile :: !(Maybe FilePath)
  , coTransport :: !TransportKind
  , coCode :: !Text
  , coAttrs :: ![Text]
  , coInputFile :: !(Maybe FilePath)
  , coPacketId :: !(Maybe Word8)
  , coForceMa :: !Bool
  , coDictionaries :: ![FilePath]
  , coTimeoutMs :: !Int
  , coMaxTimeoutMs :: !Int
  , coRetries :: !Int
  , coMaxDurationMs :: !Int
  , coBackoff :: !Double
  , coJitter :: !Double
  , coNoAcctDelayTime :: !Bool
  , coCaFile :: !(Maybe FilePath)
  , coCertFile :: !(Maybe FilePath)
  , coKeyFile :: !(Maybe FilePath)
  , coServerName :: !(Maybe String)
  , coAlpn :: ![Text]
  , coRequireAlpn :: !Bool
  , coTls13 :: !Bool
  , coInsecure :: !Bool
  , coJson :: !Bool
  , coVerbose :: !Bool
  }

parseTransport :: ReadM TransportKind
parseTransport = eitherReader $ \s ->
  case T.toLower (T.pack s) of
    "udp" -> Right TransportUDP
    "tcp" -> Right TransportTCP
    "radsec" -> Right TransportRadSec
    "tls" -> Right TransportRadSec
    other -> Left ("Unknown transport '" <> T.unpack other <> "' (expected udp, tcp, or radsec)")

clientOptsParser :: Parser ClientOpts
clientOptsParser =
  ClientOpts
    <$> strOption
      ( long "host"
          <> short 'H'
          <> metavar "HOST"
          <> help "RADIUS server IP address or hostname"
      )
    <*> optional
      ( option
          auto
          ( long "port"
              <> short 'P'
              <> metavar "PORT"
              <> help "RADIUS server port (defaults: 1812 auth/status, 1813 acct, 3799 coa/dm, 2083 radsec)"
          )
      )
    <*> optional
      ( strOption
          ( long "secret"
              <> short 's'
              <> metavar "SECRET"
              <> help "RADIUS shared secret (prefer --secret-file or AIRDASH_SECRET to avoid argv exposure; defaults to \"radsec\" for RadSec)"
          )
      )
    <*> optional
      ( strOption
          ( long "secret-file"
              <> metavar "FILE"
              <> help "Read RADIUS shared secret from FILE (trailing CR/LF trimmed)"
          )
      )
    <*> option
      parseTransport
      ( long "transport"
          <> short 'T'
          <> metavar "udp|tcp|radsec"
          <> value TransportUDP
          <> showDefaultWith (const "udp")
          <> help "Transport protocol (udp, tcp, or radsec)"
      )
    <*> strOption
      ( long "code"
          <> short 'c'
          <> metavar "CODE"
          <> value "access-request"
          <> showDefault
          <> help "Packet code (access-request/auth, accounting-request/acct, status-server/status, coa-request/coa, disconnect-request/dm, or 1..255)"
      )
    <*> many
      ( strOption
          ( long "attrs"
              <> short 'a'
              <> metavar "ATTRS"
              <> help "Comma- or newline-separated 'Attr = Value' pairs (repeatable; reads stdin when omitted)"
          )
      )
    <*> optional
      ( strOption
          ( long "file"
              <> short 'f'
              <> metavar "FILE"
              <> help "Read packet attribute/value pairs from FILE (or '-' for stdin)"
          )
      )
    <*> optional
      ( option
          auto
          ( long "id"
              <> short 'i'
              <> metavar "0..255"
              <> help "Explicit initial RADIUS Packet Identifier (random if omitted)"
          )
      )
    <*> switch
      ( long "message-authenticator"
          <> short 'm'
          <> help "Always include Message-Authenticator (auto-enabled for Status-Server and EAP-Message)"
      )
    <*> many
      ( strOption
          ( long "dictionary"
              <> short 'd'
              <> metavar "FILE"
              <> help "Extra FreeRADIUS-format dictionary file to layer over bundled dictionaries (repeatable)"
          )
      )
    <*> option
      auto
      ( long "timeout"
          <> short 't'
          <> metavar "MS"
          <> value (rpInitialTimeoutMs defaultClientRetransmitPolicy)
          <> showDefault
          <> help "Initial retransmission timeout IRT in milliseconds (RFC 5080)"
      )
    <*> option
      auto
      ( long "max-timeout"
          <> metavar "MS"
          <> value (rpMaxTimeoutMs defaultClientRetransmitPolicy)
          <> showDefault
          <> help "Maximum single retransmission timeout MRT in ms (0 = uncapped)"
      )
    <*> option
      auto
      ( long "retries"
          <> short 'r'
          <> metavar "N"
          <> value (rpMaxCount defaultClientRetransmitPolicy - 1)
          <> showDefault
          <> help "Number of retransmissions after initial send (total attempts = N + 1)"
      )
    <*> option
      auto
      ( long "max-duration"
          <> metavar "MS"
          <> value (rpMaxDurationMs defaultClientRetransmitPolicy)
          <> showDefault
          <> help "Maximum total duration MRD in ms across all retransmits (0 = uncapped)"
      )
    <*> option
      auto
      ( long "backoff"
          <> metavar "FACTOR"
          <> value (rpBackoffFactor defaultClientRetransmitPolicy)
          <> showDefault
          <> help "RFC 5080 exponential backoff multiplier (2.0 = double, 1.0 = fixed)"
      )
    <*> option
      auto
      ( long "jitter"
          <> metavar "FRAC"
          <> value (rpJitterFraction defaultClientRetransmitPolicy)
          <> showDefault
          <> help "RFC 5080 jitter fraction around each interval (0.1 = ±10%, 0.0 = exact)"
      )
    <*> switch
      ( long "no-acct-delay-time"
          <> help "Do not update Acct-Delay-Time / PacketId on Accounting-Request retransmissions"
      )
    <*> optional (strOption (long "ca-file" <> metavar "PEM" <> help "RadSec CA certificate bundle"))
    <*> optional (strOption (long "cert-file" <> metavar "PEM" <> help "RadSec client certificate"))
    <*> optional (strOption (long "key-file" <> metavar "PEM" <> help "RadSec client private key"))
    <*> optional (strOption (long "server-name" <> metavar "SNI" <> help "RadSec TLS SNI server name"))
    <*> many (strOption (long "alpn" <> metavar "PROTO" <> help "RadSec ALPN protocol to offer (repeatable, e.g. radius/1.1, radius/1.0)"))
    <*> switch (long "require-alpn" <> help "Require the RadSec server to negotiate one of the offered ALPN protocols")
    <*> switch (long "tls13" <> help "Require TLS 1.3 minimum version on RadSec (RFC 9765)")
    <*> switch (long "insecure" <> help "Disable RadSec server certificate verification (testing only)")
    <*> switch (long "json" <> help "Output responses as JSON")
    <*> switch (long "verbose" <> short 'v' <> help "Print send/retransmit progress and packet details to stderr")

main :: IO ()
main = do
  opts <-
    execParser
      ( info
          (clientOptsParser <**> helper)
          ( fullDesc
              <> progDesc "Craft and send RADIUS requests over UDP, TCP (RFC 6613), or RadSec (RFC 6614 / RFC 9765) with RFC 5080 retransmissions"
              <> header "airdash2-client — Interactive & Scriptable RADIUS Client"
          )
      )
  dict <- loadClientDictionaries (coDictionaries opts)
  defaultCode <-
    case parsePacketCode (coCode opts) of
      Left err -> dieWith 3 err
      Right c -> pure c
  mEnvSecret <- lookupEnv "AIRDASH_SECRET"
  eSecret <- resolveClientSecret (coSecret opts) (coSecretFile opts) mEnvSecret (coTransport opts)
  secret <- either (dieWith 3) pure eSecret

  batches <- loadPacketInputs opts
  let port = fromMaybe (defaultPortFor (coTransport opts) defaultCode) (coPort opts)
      alpnList = if null (coAlpn opts) then defaultRadSecAlpn else coAlpn opts
      tlsCfg =
        if coTransport opts == TransportRadSec
          then
            Just
              defaultTlsConfig
                { tlsCertFile = coCertFile opts
                , tlsKeyFile = coKeyFile opts
                , tlsCaFile = coCaFile opts
                , tlsRequireClientCert = False
                , tlsInsecureSkipVerify = coInsecure opts
                , tlsServerName = coServerName opts
                , tlsAlpnProtocols = alpnList
                , tlsRequireAlpn = coRequireAlpn opts
                , tlsMinVersion = if coTls13 opts then TlsMin13 else TlsMin12
                }
          else Nothing
      target =
        ClientTarget
          { ctHost = coHost opts
          , ctPort = port
          , ctSecret = secret
          , ctTransport = coTransport opts
          , ctTls = tlsCfg
          }
      retxPolicy =
        RetransmitPolicy
          { rpInitialTimeoutMs = max 10 (coTimeoutMs opts)
          , rpMaxTimeoutMs = max 0 (coMaxTimeoutMs opts)
          , rpMaxCount = max 1 (1 + max 0 (coRetries opts))
          , rpMaxDurationMs = max 0 (coMaxDurationMs opts)
          , rpBackoffFactor = max 1.0 (coBackoff opts)
          , rpJitterFraction = max 0.0 (coJitter opts)
          , rpUpdateAcctDelayTime = not (coNoAcctDelayTime opts)
          }

  exitCodes <-
    forM (zip ([0 :: Int ..]) batches) $ \(idx, pairs) -> do
      let mPid = fmap (\base -> base + fromIntegral (idx `mod` 256)) (coPacketId opts)
          onAttempt attempt waitMs =
            when (coVerbose opts) $ do
              let label :: String
                  label = if attempt == 1 then "Sending" else "Retransmitting"
              TIO.hPutStrLn
                stderr
                ( T.pack $
                    printf
                      "[%s] attempt %d -> %s:%d (%s), timeout=%dms"
                      label
                      attempt
                      (ctHost target)
                      (ctPort target)
                      (show (ctTransport target))
                      waitMs
                )
              hFlush stderr
      eRes <- sendClientRequest dict target retxPolicy mPid (coForceMa opts) defaultCode pairs onAttempt
      case eRes of
        Left err -> do
          TIO.hPutStrLn stderr ("Error: " <> err)
          pure 3
        Right res -> do
          let req = cerRequest res
              resp = cerResponse res
              hasEap =
                case getAttrByName dict "EAP-Message" req of
                  Right (Just _) -> True
                  _ -> False
              isR11 = ctTransport target == TransportRadSec && pktId req == 0 && not (hasMessageAuthenticator dict req)
              needMa = not isR11 && (coForceMa opts || pktCode req == StatusServer || hasEap)
              maOk =
                if needMa
                  then cerMessageAuthValid res == Just True
                  else cerMessageAuthValid res /= Just False
              sigOk = cerResponseAuthValid res && cerResponseCodeValid res && maOk
          if not sigOk
            then do
              TIO.hPutStrLn stderr "Error: server response failed cryptographic, Message-Authenticator, or response-code verification!"
              pure 3
            else do
              if coJson opts
                then BS8.putStrLn (formatResponseJson dict secret (pktAuthenticator req) res)
                else TIO.putStr (formatResponseText dict secret (pktAuthenticator req) res)
              pure $
                if isPositiveResponse (pktCode resp)
                  then 0
                  else case pktCode resp of
                    AccessChallenge -> 2
                    _ -> 1

  let finalCode = foldl' max 0 exitCodes
  exitWith (if finalCode == 0 then ExitSuccess else ExitFailure finalCode)

loadPacketInputs :: ClientOpts -> IO [[(Text, Text)]]
loadPacketInputs opts =
  case (coAttrs opts, coInputFile opts) of
    (attrStrs@(_ : _), Nothing) ->
      case parseAttrPairs (T.intercalate ", " attrStrs) of
        Left err -> dieWith 3 ("Failed to parse --attrs: " <> err)
        Right pairs -> pure [pairs]
    (attrStrs, Just path) -> do
      raw <- if path == "-" then TIO.getContents else TIO.readFile path
      case parsePacketBatch raw of
        Left err -> dieWith 3 ("Failed to parse input: " <> err)
        Right batches ->
          case parseAttrPairs (T.intercalate ", " attrStrs) of
            Left err -> dieWith 3 ("Failed to parse --attrs: " <> err)
            Right extra -> pure (map (extra <>) batches)
    ([], Nothing) -> do
      raw <- TIO.getContents
      case parsePacketBatch raw of
        Left err -> dieWith 3 ("Failed to parse stdin: " <> err)
        Right batches -> pure batches

loadClientDictionaries :: [FilePath] -> IO Dictionary
loadClientDictionaries extraPaths = do
  eBase <- loadBundledRadiusDictionary
  base <- case eBase of
    Left err -> dieWith 3 ("Failed to load bundled RADIUS dictionary: " <> T.pack (show err))
    Right ld -> pure (ldDictionary ld)
  go base extraPaths
  where
    go acc [] = pure acc
    go acc (p : ps) = do
      eExtra <- loadDictionary p
      case eExtra of
        Left err -> dieWith 3 ("Failed to load dictionary " <> T.pack p <> ": " <> T.pack (show err))
        Right ld -> go (mergeDictionaries acc (ldDictionary ld)) ps

dieWith :: Int -> Text -> IO a
dieWith code msg = do
  TIO.hPutStrLn stderr ("Error: " <> msg)
  exitWith (ExitFailure code)
