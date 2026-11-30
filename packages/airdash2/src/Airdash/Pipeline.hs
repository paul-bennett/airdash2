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
  , RouteAction (..)
  , Route (..)
  , evalPredicate
  , applyTransform
  , applyTransforms
  , compileRoutes
  ) where

import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Network.ProtoDict.Compile (lookupValueNumber)
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Attribute
  ( addAttrByName
  , deleteAttrByName
  , getAttrByName
  , parseAttrValueText
  , setAttrByName
  )
import Network.Radius'.NAI (formatNai, naiRoutingRealm, normalizeNai, parseNai, stripDecoration)
import Network.Radius'.Types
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
  deriving stock (Show)

-- | Named declarative routing rule pairing a 'Predicate', pre-action
-- attribute transforms, and a terminal 'RouteAction'.
data Route = Route
  { routeName :: !Text
  , routePredicate :: !Predicate
  , routeTransforms :: ![AttrTransform]
  , routeAction :: !RouteAction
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
      case getAttrByName dict aName pkt of
        Right (Just av) -> attrValueMatchesText dict aName expected av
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
    ValTagged _ inner -> attrValueMatchesText dict aName expected inner
    _ -> T.pack (show av) == expected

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

-- | Compile an ordered list of declarative 't:Route's directly into a pure 'PolicyExt'.
compileRoutes :: [Route] -> PolicyExt ext
compileRoutes routes pkt = do
  dict <- getDictionary
  ctx <- getRequestContext
  go dict ctx routes
  where
    go _ _ [] = do
      logEvent LogWarn "No matching route; dropping packet" []
      incCounter "airdash.policy.no_route" 1 []
      pure (DecisionDrop "no matching route")
    go dict ctx (r : rs)
      | evalPredicate dict ctx pkt (routePredicate r) = do
          addSpanAttr "airdash.route" (routeName r)
          incCounter "airdash.policy.route_matched" 1 [("route", routeName r)]
          let transformed = applyTransforms dict (routeTransforms r) pkt
          case routeAction r of
            RouteAccept replyTrs -> do
              let replyPkt = applyTransforms dict replyTrs (Packet AccessAccept (pktId pkt) (pktAuthenticator pkt) [])
              pure (DecisionAccept (pktAvps replyPkt))
            RouteReject replyTrs -> do
              let replyPkt = applyTransforms dict replyTrs (Packet AccessReject (pktId pkt) (pktAuthenticator pkt) [])
              pure (DecisionReject (pktAvps replyPkt))
            RouteDrop reason ->
              pure (DecisionDrop reason)
            RouteAuthenticate bid mode extraTrs -> do
              let extraPkt = applyTransforms dict extraTrs (Packet AccessAccept (pktId pkt) (pktAuthenticator pkt) [])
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
      | otherwise = go dict ctx rs
