{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TemplateHaskell #-}
{-# OPTIONS_GHC -Wno-unused-top-binds #-}

-- | Example pure Haskell library usage of Airdash2:
-- Combines @Network.ProtoDict@, @Network.Radius'@, @Network.Radius'.TH@,
-- and the pure @RadiusM@ Policy Monad (@Packet -> RadiusM PacketDecision@)
-- with zero IO inside the policy logic.
module CustomMux
  ( customPolicy
  , main
  ) where

import Airdash.Config
import Airdash.Policy
import Airdash.Server (runServerWithPolicy)
import Airdash.Types
import Data.Text.IO qualified as TIO
import Network.Radius'
import Network.Radius'.TH

-- Generate strongly-typed RFC 2865 accessors & VALUE constants at compile time:
--   getUserName, setUserName, getNasIpAddress, valServiceTypeFramedUser, ...
$(generateDictionaryBindings "dictionaries/radius/dictionary.rfc2865")

-- | Pure multi-step multiplexing policy (zero IO, 100% testable with 'runPolicyPure'):
-- 1. Reads User-Name via TH-generated 'getUserName' and parses RFC 7542 NAI.
-- 2. Queries primary IdP first; if accepted, fans out to audit/policy upstreams
--    in the background and returns Access-Accept with a Framed-User Service-Type.
customPolicy :: Policy
customPolicy pkt = do
  ctx <- getRequestContext
  addSpanAttr "custom.client" (cdName (rcClient ctx))
  case getUserName pkt of
    Right (Just rawUser) ->
      case parseNai rawUser of
        Right nai | naiRoutingRealm (normalizeNai nai) == Just "corp.example" -> do
          logEvent LogInfo "Routing corp.example request to IdP" [("user", rawUser)]
          res <- forwardTo (TargetId "billing-udp") pkt
          case res of
            Right resp | pktCode resp == AccessAccept -> do
              incCounter "custom.corp.accepted" 1 []
              let enriched = either (const resp) id (setServiceType valServiceTypeFramedUser resp)
              pure (DecisionRespond enriched)
            Right resp ->
              pure (DecisionRespond resp)
            Left err -> do
              logEvent LogWarn ("Primary IdP failed: " <> err) []
              pure (DecisionDrop err)
        _ ->
          pure $
            DecisionMux
              MuxPlan
                { mpTargets = [TargetId "billing-udp", TargetId "analytics-tcp", TargetId "partner-radsec"]
                , mpResponsePolicy = FirstAccept
                , mpPostDecision = DrainInBackground 32
                , mpRequestPacket = pkt
                , mpStripDecoration = True
                , mpUseStatePinning = True
                , mpAddProxyState = True
                }
    _ -> pure (DecisionReject [])

main :: IO ()
main = do
  eCfg <- loadConfigFile "examples/airdash2.yaml"
  case eCfg of
    Left err -> TIO.putStrLn ("Config error: " <> err)
    Right cfg -> do
      eSrv <- runServerWithPolicy cfg customPolicy
      case eSrv of
        Left err -> TIO.putStrLn ("Server error: " <> err)
        Right _ -> TIO.putStrLn "Airdash2 CustomMux running."
