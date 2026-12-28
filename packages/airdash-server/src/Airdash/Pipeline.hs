{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Pipeline
-- Description : Declarative RADIUS routing predicates, attribute transforms, and policy compilation
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Defines composable packet-matching predicates, dictionary-driven attribute
-- transformations, and declarative 't:Route' rules compiled into pure
-- 'PolicyExt' pipelines.
module Airdash.Pipeline
  ( Predicate (..)
  , AttrTransform (..)
  , LoadBalanceMode (..)
  , AcctSpoolMode (..)
  , RouteAction (..)
  , Route (..)
  , evalPredicate
  , applyTransform
  , applyTransforms
  , applyReplyTransforms
  , applyReplyTransformsFor
  , applyAttrFilterPolicy
  , compileRoutes
  , compileRoutesWithFilters
  , module Airdash.AttrFilter
  ) where

import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString qualified as BS
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word16, Word8)
import Network.ProtoDict.Compile (lookupByName, lookupValueNumber)
import Network.ProtoDict.Types (AttrDef (..), AttrFlags (..), Dictionary, EncryptMethod (..))
import Network.Radius'.Attribute
  ( addAttrByName
  , deleteAttrByName
  , formatAttrValue
  , getAttrByName
  , getAttrsByName
  , parseAttrValueText
  , setAttrByName
  )
import Network.Radius'.Crypto
  ( addEncryptedAttr
  , addRadius11PlainAttr
  , md5
  , setEncryptedAttr
  , setRadius11PlainAttr
  )
import Network.Radius'.NAI (formatNai, naiRoutingRealm, normalizeNai, parseNai, stripDecoration)
import Network.Radius'.Types
import Text.Read (readMaybe)
import Airdash.AttrFilter
import Airdash.EAP.Types (EapConfig)
import Airdash.Policy
import Airdash.Types

-- | Composable routing predicate supporting packet codes, client IDs,
-- RFC 7542 NAI / decorated-NAI realm matching, and dictionary-driven attributes.
data Predicate
  = PredAny
  | PredPacketCode ![PacketCode]
  | PredClientId ![ClientId]
  | PredRealmExact !Text
  | PredRealmSuffix !Text
  | PredAttrPresent !Text
  | PredAttrEquals !Text !Text
  | PredAnd !Predicate !Predicate
  | PredOr !Predicate !Predicate
  | PredNot !Predicate
  deriving stock (Eq, Show)

-- | Declarative attribute mutation applied to a RADIUS request or reply packet.
data AttrTransform
  = TransformSet !Text !Text
  | TransformAdd !Text !Text
  | TransformDelete !Text
  | TransformStripNaiDecoration
  deriving stock (Eq, Show)

-- | Declarative load-balancing pool specification for 'RouteLoadBalance'.
data LoadBalanceMode
  = LbConsistentHash ![TargetId]
  | LbWeighted ![WeightedTarget]
  deriving stock (Eq, Show)

-- | Delivery mode for 'RouteAcctSpool' durable accounting WAL routes.
data AcctSpoolMode
  = SpoolImmediate
  -- ^ Persist to the durable WAL and reply @Accounting-Response@ immediately; replay asynchronously.
  | SpoolFallback
  -- ^ Forward live to the upstream first; persist to the WAL and reply @Accounting-Response@ only on upstream failure.
  deriving stock (Eq, Show)

-- | Terminal action executed when a 't:Route' predicate matches an inbound packet.
data RouteAction
  = RouteAccept ![AttrTransform]
  | RouteReject ![AttrTransform]
  | RouteDrop !Text
  | RouteAuthenticate !BackendId !AuthMode ![AttrTransform]
  | RouteMux
      ![TargetId]
      !ResponsePolicy
      !PostDecisionMode
      !Bool -- ^ stripDecoration
      !Bool -- ^ useStatePinning
      !Bool -- ^ addProxyState
  | RouteLoadBalance
      !LoadBalanceMode -- ^ consistent-hash or weighted target pool
      ![Text] -- ^ hash attribute priority list (empty uses 'defaultHashAttrs')
      !Bool -- ^ healthAware
      !Bool -- ^ sequential failover on upstream error
      !Bool -- ^ stripDecoration
      !Bool -- ^ useStatePinning
      !Bool -- ^ addProxyState
  | RouteReverseCoa
      !(Maybe ClientId) -- ^ explicit target RadSec client ID (@Nothing@ = resolve via @Acct-Session-Id@ affinity)
      !Int -- ^ reverse CoA response timeout in milliseconds
  | RouteDynAuthProxy
      !(Map Text TargetId) -- ^ RFC 8559 §3 NAS routing key -> upstream target map
      !(Maybe TargetId) -- ^ optional fallback target when no NAS key matches
      !Bool -- ^ healthAware (return Error-Cause 506 when target is Dead/Drained)
      !Bool -- ^ addProxyState (default True per RFC 8559)
  | RouteAcctSpool
      !TargetId -- ^ target upstream RADIUS accounting server
      !AcctSpoolMode -- ^ immediate spool or fallback-on-outage
      !Bool -- ^ addProxyState on live fallback attempt
  | RouteDynamicDiscovery
      ![Text] -- ^ optional NAPTR service tags override (empty uses server defaults)
      !Bool -- ^ strip NAI decoration before forwarding
  | RouteEap !EapConfig
      -- ^ RFC 3748 \/ RFC 3579 local EAP termination (EAP-TLS, EAP-TTLS, PEAPv0, EAP-PWD)
  deriving stock (Show)

-- | Named declarative routing rule pairing a 'Predicate', pre-action
-- attribute transforms, and a terminal 'RouteAction'.
data Route = Route
  { routeName :: !Text
  , routePredicate :: !Predicate
  , routeTransforms :: ![AttrTransform]
  , routeAction :: !RouteAction
  , routeAttrFilter :: !(Maybe (Text, AttrFilterProfile))
  -- ^ Optional named 't:AttrFilterProfile' applied to requests matched by and replies produced by this route.
  }
  deriving stock (Show)

-- | Evaluate a routing 'Predicate' against a decoded RADIUS 't:Packet' and its 't:RequestContext'.
evalPredicate :: Dictionary -> RequestContext -> Packet -> Predicate -> Bool
evalPredicate dict ctx pkt = go
  where
    mRealm = extractRoutingRealm dict pkt

    go PredAny = True
    go (PredPacketCode codes) = pktCode pkt `elem` codes
    go (PredClientId cids) = cdId (rcClient ctx) `elem` cids
    go (PredRealmExact expected) = mRealm == Just (T.toLower expected)
    go (PredRealmSuffix suf) =
      let lowerSuf = T.toLower suf
          bare = maybe lowerSuf id (T.stripPrefix "." lowerSuf)
       in not (T.null bare)
            && maybe False (\r -> r == bare || ("." <> bare) `T.isSuffixOf` r) mRealm
    go (PredAttrPresent aName) =
      either (const False) (/= Nothing) (getAttrByName dict aName pkt)
    go (PredAttrEquals aName expected) =
      case getAttrsByName dict aName pkt of
        Right vals -> any (attrValueMatchesText dict aName expected) vals
        _ -> False
    go (PredAnd a b) = go a && go b
    go (PredOr a b) = go a || go b
    go (PredNot a) = not (go a)

extractRoutingRealm :: Dictionary -> Packet -> Maybe Text
extractRoutingRealm dict pkt =
  case getAttrByName dict "User-Name" pkt of
    Right (Just (ValText uname)) ->
      case parseNai uname of
        Right nai -> naiRoutingRealm (normalizeNai nai)
        Left _ -> Nothing
    _ -> Nothing

attrValueMatchesText :: Dictionary -> Text -> Text -> AttrValue -> Bool
attrValueMatchesText dict aName expected av =
  case av of
    ValText t -> t == expected
    ValOctets bs -> bs == TE.encodeUtf8 expected
    ValWord32 w ->
      T.pack (show w) == expected
        || lookupValueNumber aName expected dict == Just (fromIntegral w)
    ValIPv4 (IPv4 w) -> formatIPv4 w == expected
    ValIPv6 ip6 ->
      formatAttrValue dict aName av == expected
        || parseIPv6 expected == Just ip6
    ValTagged _ inner ->
      formatAttrValue dict aName av == expected
        || attrValueMatchesText dict aName expected inner
    _ -> formatAttrValue dict aName av == expected

-- | Apply a single 'AttrTransform' to a RADIUS 't:Packet'.
applyTransform :: Dictionary -> AttrTransform -> Packet -> Packet
applyTransform dict tr pkt =
  case tr of
    TransformDelete aName -> deleteAttrByName dict aName pkt
    TransformSet aName raw ->
      case parseAttrValueText dict aName raw of
        Just av -> either (const pkt) id (setAttrByName dict aName av pkt)
        Nothing -> pkt
    TransformAdd aName raw ->
      case parseAttrValueText dict aName raw of
        Just av -> either (const pkt) id (addAttrByName dict aName av pkt)
        Nothing -> pkt
    TransformStripNaiDecoration ->
      case getAttrByName dict "User-Name" pkt of
        Right (Just (ValText rawUser)) ->
          case parseNai rawUser of
            Right nai ->
              either (const pkt) id (setAttrByName dict "User-Name" (ValText (formatNai (stripDecoration nai))) pkt)
            Left _ -> pkt
        _ -> pkt

-- | Apply an ordered list of 'AttrTransform' mutations sequentially from left to right.
applyTransforms :: Dictionary -> [AttrTransform] -> Packet -> Packet
applyTransforms dict trs pkt = foldl (flip (applyTransform dict)) pkt trs

-- | Apply an ordered list of reply 'AttrTransform' mutations for RADIUS/1.0,
-- encrypting any attribute whose dictionary definition specifies @encrypt=1..3@
-- using the client 't:SharedSecret', inbound Request 't:Authenticator', and
-- strictly unique derived RFC 2868 salts.
applyReplyTransforms :: Dictionary -> SharedSecret -> Authenticator -> [AttrTransform] -> Packet -> Packet
applyReplyTransforms = applyReplyTransformsFor Radius10

-- | Protocol-version-aware variant of 'applyReplyTransforms': encrypts
-- @encrypt=1..3@ attributes on 'Radius10' and encodes them in MD5-free RFC 9765
-- plaintext format on 'Radius11'.
applyReplyTransformsFor ::
  RadiusProtocolVersion ->
  Dictionary ->
  SharedSecret ->
  Authenticator ->
  [AttrTransform] ->
  Packet ->
  Packet
applyReplyTransformsFor protoVer dict secret reqAuth trs pkt0 = snd (foldl step (0 :: Int, pkt0) trs)
  where
    saltSeed = md5 (unSharedSecret secret <> unAuthenticator reqAuth <> "airdash-route-reply-salt")
    baseSalt15 :: Word16
    baseSalt15 =
      ( (fromIntegral (BS.index saltSeed 0) `shiftL` 8)
          .|. fromIntegral (BS.index saltSeed 1)
      )
        .&. 0x7fff

    nextSalt2 idx =
      let s15 = (baseSalt15 + fromIntegral idx) .&. 0x7fff
       in BS.pack [0x80 .|. fromIntegral (s15 `shiftR` 8) :: Word8, fromIntegral (s15 .&. 0xff)]

    attrValToPlainBytes _ (ValText t) = TE.encodeUtf8 t
    attrValToPlainBytes _ (ValOctets bs) = bs
    attrValToPlainBytes rawTxt _ = TE.encodeUtf8 rawTxt

    splitTagPrefix def txt
      | not (flagHasTag (adFlags def)) = (Nothing, txt)
      | otherwise =
          case T.breakOn ":" txt of
            (tagPart, rest)
              | not (T.null rest) ->
                  case readMaybe (T.unpack tagPart) :: Maybe Int of
                    Just n | n >= 1 && n <= 31 -> (Just (fromIntegral n), T.drop 1 rest)
                    _ -> (Nothing, txt)
            _ -> (Nothing, txt)

    applyEncrypted encFn10 encFn11 idx p aName raw =
      case lookupByName aName dict of
        Just def | flagEncrypt (adFlags def) /= EncryptNone ->
          let (mTag, rawBodyTxt) = splitTagPrefix def raw
              plainBytes =
                case parseAttrValueText dict aName rawBodyTxt of
                  Just (ValTagged _ inner) -> attrValToPlainBytes rawBodyTxt inner
                  Just av -> attrValToPlainBytes rawBodyTxt av
                  Nothing -> TE.encodeUtf8 rawBodyTxt
           in case protoVer of
                Radius11 ->
                  Just (idx + 1, either (const p) id (encFn11 dict (adOid def) mTag plainBytes p))
                Radius10 ->
                  let salt2 = nextSalt2 idx
                   in Just (idx + 1, either (const p) id (encFn10 dict (adOid def) secret reqAuth salt2 mTag plainBytes p))
        _ -> Nothing

    step (idx, p) tr =
      case tr of
        TransformSet aName raw ->
          maybe (idx, applyTransform dict tr p) id (applyEncrypted setEncryptedAttr setRadius11PlainAttr idx p aName raw)
        TransformAdd aName raw ->
          maybe (idx, applyTransform dict tr p) id (applyEncrypted addEncryptedAttr addRadius11PlainAttr idx p aName raw)
        _ -> (idx, applyTransform dict tr p)

-- | Pure 'RadiusM' policy combinator wrapping an inner 'PolicyExt' with a named
-- 't:AttrFilterProfile' (request filtering before the inner policy, reply filtering
-- after, and @airdash.attr_filter.stripped@ counter telemetry).
applyAttrFilterPolicy :: Text -> Text -> AttrFilterProfile -> PolicyExt ext -> PolicyExt ext
applyAttrFilterPolicy scope profileName profile inner pkt = do
  dict <- getDictionary
  reqPkt <-
    case afpRequest profile of
      Nothing -> pure pkt
      Just rs -> do
        let (filteredReq, stripped) = applyAttrFilter dict rs pkt
        if null stripped
          then pure filteredReq
          else do
            incCounter
              "airdash.attr_filter.stripped"
              (fromIntegral (length stripped))
              [("profile", profileName), ("direction", "request"), ("scope", scope)]
            logEvent
              LogDebug
              "Stripped disallowed request attributes"
              [("profile", profileName), ("scope", scope), ("count", T.pack (show (length stripped)))]
            pure filteredReq
  dec <- inner reqPkt
  case afpReply profile of
    Nothing -> pure dec
    Just rs -> filterDecision dict rs reqPkt dec
  where
    recordReplyStripped stripped =
      if null stripped
        then pure ()
        else do
          incCounter
            "airdash.attr_filter.stripped"
            (fromIntegral (length stripped))
            [("profile", profileName), ("direction", "reply"), ("scope", scope)]
          logEvent
            LogDebug
            "Stripped disallowed reply attributes"
            [("profile", profileName), ("scope", scope), ("count", T.pack (show (length stripped)))]

    filterAvps dict rs reqPkt code avps = do
      let (filteredPkt, stripped) = applyAttrFilter dict rs (Packet code (pktId reqPkt) (pktAuthenticator reqPkt) avps)
      recordReplyStripped stripped
      pure (pktAvps filteredPkt)

    filterDecision dict rs reqPkt dec =
      case dec of
        DecisionDrop reason -> pure (DecisionDrop reason)
        DecisionAccept avps -> DecisionAccept <$> filterAvps dict rs reqPkt AccessAccept avps
        DecisionReject avps -> DecisionReject <$> filterAvps dict rs reqPkt AccessReject avps
        DecisionRespond respPkt -> do
          let (filteredResp, stripped) = applyAttrFilter dict rs respPkt
          recordReplyStripped stripped
          pure (DecisionRespond filteredResp)
        DecisionMux plan -> do
          eResp <- multiplexTo plan
          case eResp of
            Left err -> do
              logEvent LogWarn ("Multiplexing failed inside attribute filter: " <> err) [("profile", profileName), ("scope", scope)]
              pure (DecisionDrop err)
            Right respPkt -> do
              let (filteredResp, stripped) = applyAttrFilter dict rs respPkt
              recordReplyStripped stripped
              pure (DecisionRespond filteredResp)

-- | Compile an ordered list of declarative 't:Route's directly into a pure 'PolicyExt'.
compileRoutes :: [Route] -> PolicyExt ext
compileRoutes = compileRoutesWithFilters Map.empty

-- | Compile an ordered list of declarative 't:Route's with named client-level
-- 't:AttrFilterProfile' lookup into a pure 'PolicyExt'.
compileRoutesWithFilters :: Map Text AttrFilterProfile -> [Route] -> PolicyExt ext
compileRoutesWithFilters filterProfiles routes pkt0 = do
  ctx <- getRequestContext
  let runRoutes pkt = do
        dict <- getDictionary
        go dict ctx pkt routes
  case cdAttrFilter (rcClient ctx) >>= \pname -> fmap (pname,) (Map.lookup pname filterProfiles) of
    Just (pname, prof) -> applyAttrFilterPolicy "client" pname prof runRoutes pkt0
    Nothing -> runRoutes pkt0
  where
    go _ _ _ [] = do
      logEvent LogWarn "No matching route; dropping packet" []
      incCounter "airdash.policy.no_route" 1 []
      pure (DecisionDrop "no matching route")
    go dict ctx pkt (r : rs)
      | evalPredicate dict ctx pkt (routePredicate r) =
          let execMatched p = do
                addSpanAttr "airdash.route" (routeName r)
                incCounter "airdash.policy.route_matched" 1 [("route", routeName r)]
                let transformed = applyTransforms dict (routeTransforms r) p
                    clientSec = cdSecret (rcClient ctx)
                    reqAuth = pktAuthenticator p
                    ver = rcProtocolVersion ctx
                execRouteAction dict clientSec reqAuth ver p transformed (routeAction r)
           in case routeAttrFilter r of
                Just (pname, prof) -> applyAttrFilterPolicy "route" pname prof execMatched pkt
                Nothing -> execMatched pkt
      | otherwise = go dict ctx pkt rs

    execRouteAction dict clientSec reqAuth ver pkt transformed action =
      case action of
            RouteAccept replyTrs -> do
              let replyPkt = applyReplyTransformsFor ver dict clientSec reqAuth replyTrs (Packet AccessAccept (pktId pkt) reqAuth [])
              pure (DecisionAccept (pktAvps replyPkt))
            RouteReject replyTrs -> do
              let replyPkt = applyReplyTransformsFor ver dict clientSec reqAuth replyTrs (Packet AccessReject (pktId pkt) reqAuth [])
              pure (DecisionReject (pktAvps replyPkt))
            RouteDrop reason ->
              pure (DecisionDrop reason)
            RouteAuthenticate bid mode extraTrs -> do
              let extraPkt = applyReplyTransformsFor ver dict clientSec reqAuth extraTrs (Packet AccessAccept (pktId pkt) reqAuth [])
              authenticateLocally bid mode (pktAvps extraPkt) transformed
            RouteMux targets respPol postMode stripDec usePin addPS ->
              pure $
                DecisionMux
                  MuxPlan
                    { mpTargets = targets
                    , mpResponsePolicy = respPol
                    , mpPostDecision = postMode
                    , mpRequestPacket = transformed
                    , mpStripDecoration = stripDec
                    , mpUseStatePinning = usePin
                    , mpAddProxyState = addPS
                    }
            RouteLoadBalance mode hashAttrs healthAware failover stripDec usePin addPS -> do
              let (strategyName, pool) =
                    case mode of
                      LbConsistentHash ts -> ("consistent_hash" :: Text, ts)
                      LbWeighted wts -> ("weighted", map wtTarget (filter (\w -> wtWeight w > 0) wts))
              mPinned <-
                if usePin
                  then case getAttrByName dict "State" transformed of
                    Right (Just (ValOctets stBytes)) -> do
                      mp <- lookupChallengePin stBytes
                      pure $ case mp of
                        Just tid | tid `elem` pool -> Just tid
                        _ -> Nothing
                    _ -> pure Nothing
                  else pure Nothing
              ordered <-
                case mPinned of
                  Just pinnedTid -> pure [pinnedTid]
                  Nothing ->
                    case mode of
                      LbConsistentHash ts -> consistentHashTargets hashAttrs healthAware ts transformed
                      LbWeighted wts -> weightedTargets hashAttrs healthAware wts transformed
              case ordered of
                [] -> pure (DecisionDrop "no load-balanced upstream targets available")
                (primary : _) -> do
                  addSpanAttr "airdash.lb.strategy" strategyName
                  addSpanAttr "airdash.lb.target" (unTargetId primary)
                  if failover
                    then forwardFailover ordered stripDec usePin addPS transformed
                    else
                      pure $
                        DecisionMux
                          MuxPlan
                            { mpTargets = [primary]
                            , mpResponsePolicy = PrimaryOnly primary
                            , mpPostDecision = CancelRemaining
                            , mpRequestPacket = transformed
                            , mpStripDecoration = stripDec
                            , mpUseStatePinning = usePin
                            , mpAddProxyState = addPS
                            }
            RouteReverseCoa mCid timeoutMs ->
              if pktCode transformed /= CoARequest && pktCode transformed /= DisconnectRequest
                then do
                  logEvent LogWarn "reverse_coa route received non-CoA/Disconnect packet; dropping" []
                  pure (DecisionDrop "reverse_coa route only accepts CoA-Request or Disconnect-Request")
                else do
                  res <- forwardReverseCoa mCid timeoutMs transformed
                  case res of
                    Right respPkt -> pure (DecisionRespond respPkt)
                    Left reason -> do
                      logEvent LogWarn ("Reverse CoA unroutable: " <> reason) []
                      incCounter "airdash.reverse_coa.unroutable" 1 []
                      let nakCode = if pktCode transformed == DisconnectRequest then DisconnectNak else CoANak
                          nakBase =
                            either (const (Packet nakCode (pktId pkt) reqAuth [])) id $
                              setAttrByName dict "Error-Cause" (ValWord32 502) $
                                Packet nakCode (pktId pkt) reqAuth []
                      pure (DecisionReject (pktAvps nakBase))
            RouteDynAuthProxy nasTargets mDefaultTarget healthAware addPs -> do
              dec <- routeDynAuthByNas nasTargets mDefaultTarget healthAware addPs transformed
              case dec of
                DecisionMux plan -> do
                  eResp <- multiplexTo plan
                  case eResp of
                    Right respPkt -> pure (DecisionRespond respPkt)
                    Left err -> do
                      logEvent LogWarn ("RFC 8559 dynamic authorization proxy error: " <> err) []
                      incCounter "airdash.dyn_auth_proxy.errors" 1 []
                      pure (dynAuthNakDecision dict errorCauseProxyProcessingError)
                other -> pure other
            RouteAcctSpool tid mode addPs ->
              if pktCode transformed /= AccountingRequest
                then do
                  logEvent LogWarn "acct_spool route received non-Accounting-Request packet; dropping" []
                  pure (DecisionDrop "acct_spool route only accepts Accounting-Request")
                else case mode of
                  SpoolImmediate -> do
                    eSpool <- spoolAccounting tid transformed
                    case eSpool of
                      Right () -> pure (DecisionAccept [])
                      Left err -> do
                        logEvent LogError ("Accounting WAL spool failed: " <> err) [("target", unTargetId tid)]
                        pure (DecisionDrop err)
                  SpoolFallback -> do
                    let plan =
                          MuxPlan
                            { mpTargets = [tid]
                            , mpResponsePolicy = PrimaryOnly tid
                            , mpPostDecision = CancelRemaining
                            , mpRequestPacket = transformed
                            , mpStripDecoration = False
                            , mpUseStatePinning = False
                            , mpAddProxyState = addPs
                            }
                    eLive <- multiplexTo plan
                    case eLive of
                      Right respPkt -> pure (DecisionRespond respPkt)
                      Left _ -> do
                        eSpool <- spoolAccounting tid transformed
                        case eSpool of
                          Right () -> pure (DecisionAccept [])
                          Left err -> do
                            logEvent LogError ("Accounting WAL fallback spool failed: " <> err) [("target", unTargetId tid)]
                            pure (DecisionDrop err)
            RouteDynamicDiscovery services stripDec ->
              routeDynamicDiscovery services stripDec transformed
            RouteEap ecfg ->
              terminateEap ecfg transformed
