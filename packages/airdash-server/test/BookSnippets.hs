{-# LANGUAGE GADTs #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TemplateHaskell #-}
{-# OPTIONS_GHC -Wno-unused-top-binds #-}

-- |
-- Module      : BookSnippets
-- Description : Compile-time and runtime verification of Part VII Haskell examples in The Airdash Book (#216)
--
-- Keeps the Haskell code examples in Chapters 20 and 21 of The Airdash Book
-- type-checked under @-Wall -Werror@ and exercised in CI via @cabal test@.
module BookSnippets
  ( bookSnippetTests
  ) where

import Airdash.Auth.Backend
import Airdash.Client
import Airdash.Common.Types (TransportKind (..))
import Airdash.Policy
import Airdash.Retransmit (defaultClientRetransmitPolicy)
import Airdash.Types
import Data.ByteString qualified as BS
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Time (UTCTime (..), fromGregorian)
import Network.ProtoDict (Dictionary)
import Network.Radius'
import Network.Radius'.TH
import Test.Tasty
import Test.Tasty.HUnit

-- Chapter 20: Compile-time Template Haskell dictionary bindings
$(generateDictionaryBindings "../proto-dict/dictionaries/radius/dictionary.rfc2865")

-- Chapter 20: Embedding airdash-client as a library (compile-checked API shape)
_checkUserSnippet :: Dictionary -> IO (Either Text ClientExchangeResult)
_checkUserSnippet dict =
  let target =
        ClientTarget
          { ctHost = "127.0.0.1"
          , ctPort = 18120
          , ctSecret = SharedSecret "quickstart-shared-secret-16b"
          , ctTransport = TransportUDP
          , ctTls = Nothing
          }
   in sendClientRequest
        dict
        target
        defaultClientRetransmitPolicy
        Nothing
        True
        AccessRequest
        [("User-Name", "alice@example.com"), ("User-Password", "secret")]
        (\_ _ -> pure ())

-- Chapter 21: Open GADT PolicyExt domain effect
data RiskExt a where
  CheckDeviceRisk :: Text -> RiskExt Bool

checkDeviceRisk :: Text -> RadiusM RiskExt Bool
checkDeviceRisk mac = liftExt (CheckDeviceRisk mac)

riskAwarePolicy :: PolicyExt RiskExt
riskAwarePolicy pkt = do
  risky <- checkDeviceRisk "aa:bb:cc:dd:ee:ff"
  if risky
    then pure (DecisionReject [])
    else pure (DecisionRespond (pkt {pktCode = AccessAccept}))

-- Chapter 21: CustomMux pure policy (zero IO, testable with runPolicyPure)
customMuxBookPolicy :: Policy
customMuxBookPolicy pkt = do
  ctx <- getRequestContext
  addSpanAttr "custom.client" (cdName (rcClient ctx))
  case getUserName pkt of
    Right (Just rawUser) ->
      case parseNai rawUser of
        Right nai | naiRoutingRealm (normaliseNai nai) == Just "corp.example" -> do
          logEvent LogInfo "Routing corp.example request to IdP" [("user", rawUser)]
          res <- forwardTo (TargetId "billing-udp") pkt
          case res of
            Right resp | pktCode resp == AccessAccept -> do
              incCounter "custom.corp.accepted" 1 []
              let enriched = either (const resp) id (setServiceType valServiceTypeFramedUser resp)
              pure (DecisionRespond enriched)
            Right resp -> pure (DecisionRespond resp)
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

-- Chapter 21: Custom AuthBackendDriver interface
sampleCustomBackend :: AuthBackendDriver
sampleCustomBackend =
  AuthBackendDriver
    { abdLookupUser = \_ -> pure (Right Nothing)
    , abdVerifyExternal = \_ -> pure (Right (AuthRejected (Just "demo")))
    , abdQueryAttrs = \_ _ -> pure (Right Map.empty)
    , abdClose = pure ()
    }

-- Chapter 21: Health-aware failover worked example
thistleFailover :: Policy
thistleFailover pkt = do
  primary <- queryTargetHealth (TargetId "idp-primary")
  case primary of
    TargetDead -> do
      incCounter "thistle.failover.standby_used" 1 []
      logEvent LogWarn "idp-primary is dead; using idp-standby" []
      respondFrom (TargetId "idp-standby")
    _ -> respondFrom (TargetId "idp-primary")
  where
    respondFrom tid = do
      res <- forwardTo tid pkt
      pure $ case res of
        Right resp -> DecisionRespond resp
        Left err -> DecisionDrop err

bookSnippetTests :: Dictionary -> TestTree
bookSnippetTests dict =
  testGroup
    "Book Part VII Haskell Snippets (#216)"
    [ testCase "Chapter 20 TH bindings encode and decode User-Name & Service-Type" $ do
        let basePkt = Packet AccessRequest 1 (Authenticator (BS.replicate 16 0)) []
        Right p1 <- pure (setUserName "alice@corp.example" basePkt)
        Right p2 <- pure (setServiceType valServiceTypeFramedUser p1)
        getUserName p2 @?= Right (Just "alice@corp.example")
        getServiceType p2 @?= Right (Just valServiceTypeFramedUser)
    , testCase "Chapter 21 CustomMux policy executes deterministically via runPolicyPure" $ do
        let basePkt = Packet AccessRequest 7 (Authenticator (BS.replicate 16 1)) []
        Right reqPkt <- pure (setUserName "alice@corp.example" basePkt)
        let client = ClientDef (ClientId "test-nas") "Test NAS" "127.0.0.1" (SharedSecret "secret-16-octets!") Nothing False Nothing Nothing Nothing
            ctx = RequestContext client (PeerAddr "127.0.0.1" 18120) TransportUDP RoleAuth Radius10 False
            ts = UTCTime (fromGregorian 2026 12 29) 0
            mockAccept = Packet AccessAccept 7 (Authenticator (BS.replicate 16 1)) []
            env = (defaultPureEnv dict ctx ts) {peMockMux = \_ -> Right mockAccept}
            (dec, tr) = runPolicyPure env customMuxBookPolicy reqPkt
        case dec of
          DecisionRespond resp -> do
            pktCode resp @?= AccessAccept
            getServiceType resp @?= Right (Just valServiceTypeFramedUser)
          other -> assertFailure ("Expected DecisionRespond, got: " <> show other)
        assertBool "expected custom.corp.accepted counter" (any (\(n, _, _) -> n == "custom.corp.accepted") (ptCounters tr))
    , testCase "Chapter 21 PolicyExt RiskExt runs via runPolicyPureWith" $ do
        let basePkt = Packet AccessRequest 9 (Authenticator (BS.replicate 16 2)) []
            client = ClientDef (ClientId "test-nas") "Test NAS" "127.0.0.1" (SharedSecret "secret-16-octets!") Nothing False Nothing Nothing Nothing
            ctx = RequestContext client (PeerAddr "127.0.0.1" 18120) TransportUDP RoleAuth Radius10 False
            ts = UTCTime (fromGregorian 2026 12 29) 0
            env = defaultPureEnv dict ctx ts
            runRisk :: RiskExt x -> x
            runRisk (CheckDeviceRisk _) = True
            (dec, _) = runPolicyPureWith runRisk env riskAwarePolicy basePkt
        case dec of
          DecisionReject _ -> pure ()
          other -> assertFailure ("Expected DecisionReject for risky device, got: " <> show other)
    , testCase "Chapter 21 thistleFailover uses the standby only when the primary is dead" $ do
        let reqPkt = Packet AccessRequest 11 (Authenticator (BS.replicate 16 3)) []
            client = ClientDef (ClientId "test-nas") "Test NAS" "127.0.0.1" (SharedSecret "secret-16-octets!") Nothing False Nothing Nothing Nothing
            ctx = RequestContext client (PeerAddr "127.0.0.1" 18120) TransportUDP RoleAuth Radius10 False
            ts = UTCTime (fromGregorian 2026 12 29) 0
            envWith health =
              (defaultPureEnv dict ctx ts)
                { peTargetHealth = Map.fromList [(TargetId "idp-primary", health)]
                , peMockMux = \_ -> Right (reqPkt {pktCode = AccessAccept})
                }
            (decDead, trDead) = runPolicyPure (envWith TargetDead) thistleFailover reqPkt
            (decOk, trOk) = runPolicyPure (envWith TargetHealthy) thistleFailover reqPkt
        case decDead of
          DecisionRespond resp -> pktCode resp @?= AccessAccept
          other -> assertFailure ("Expected DecisionRespond, got: " <> show other)
        map mpTargets (ptMuxPlans trDead) @?= [[TargetId "idp-standby"]]
        assertBool "expected standby counter" (any (\(n, _, _) -> n == "thistle.failover.standby_used") (ptCounters trDead))
        case decOk of
          DecisionRespond _ -> pure ()
          other -> assertFailure ("Expected DecisionRespond, got: " <> show other)
        map mpTargets (ptMuxPlans trOk) @?= [[TargetId "idp-primary"]]
        assertBool "standby counter must be absent" (not (any (\(n, _, _) -> n == "thistle.failover.standby_used") (ptCounters trOk)))
    , testCase "Chapter 21 custom AuthBackendDriver registers cleanly in BackendRegistry" $ do
        reg <- newBackendRegistry
        registerBackend reg (BackendId "book-demo") sampleCustomBackend
        mRes <- withBackend reg (BackendId "book-demo") (\drv -> abdQueryAttrs drv "alice" [])
        mRes @?= Just (Right Map.empty)
        closeBackendRegistry reg
    ]
