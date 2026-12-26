{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Roaming
-- Description : WBA OpenRoaming / Passpoint and eduroam roaming federation policy profiles
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Pure, composable RADIUS roaming federation profiles for **eduroam** (RFC 7593)
-- and **WBA OpenRoaming / Passpoint (Hotspot 2.0)**. Combines RFC 4372
-- @Chargeable-User-Identity@ (CUI) request\/reply correlation and privacy-preserving
-- pseudonym generation, RFC 5580 @Operator-Name@ validation\/injection, RFC 7542
-- anonymous outer NAI privacy checks, and built-in 'Airdash.AttrFilter.AttrFilterProfile'
-- trust-boundary filters.
module Airdash.Roaming
  ( -- * Federation Profile Types
    RoamingFederation (..)
  , RoamingProfileConfig (..)
  , defaultEduroamProfile
  , defaultOpenRoamingProfile

    -- * RFC 4372 CUI & RFC 5580 Operator-Name Helpers
  , validateOperatorName
  , isAnonymousOuterNai
  , generateCuiPseudonym
  , isCuiRequestAvp

    -- * Built-In Trust-Boundary Attribute Filter Profiles
  , eduroamAttrFilterProfile
  , openRoamingAttrFilterProfile

    -- * Pure RadiusM Policy Combinators
  , applyRoamingProfile
  , eduroamPolicy
  , openRoamingPolicy
  ) where

import Crypto.Hash (SHA256 (..))
import Crypto.MAC.HMAC (HMAC (..), hmac)
import Data.ByteArray (convert)
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word8)
import Network.Radius'.Attribute (deleteAttrByName, getAttrByName, setAttrByName)
import Network.Radius'.NAI (NAI (..), naiRoutingRealm, parseNai)
import Network.Radius'.Types (AttrValue (..), Packet (..), PacketCode (..), RawAvp (..))
import Numeric (showHex)
import Airdash.AttrFilter
  ( AttrFilterProfile (..)
  , AttrFilterRuleSet (..)
  , AttrMatcher (..)
  , AttrSelector (..)
  , emptyAttrValueConstraint
  )
import Airdash.Pipeline (applyAttrFilterPolicy)
import Airdash.Policy (PolicyExt, getDictionary, incCounter, logEvent)
import Airdash.Transport.Discovery (isSafeRealmForDiscovery)
import Airdash.Types (LogLevel (..), PacketDecision (..))

-- | Supported RADIUS roaming federations.
data RoamingFederation
  = FederationEduroam
  -- ^ eduroam (RFC 7593, namespace @1@ FQDN @Operator-Name@, @x-eduroam:radius.tls@).
  | FederationOpenRoaming
  -- ^ WBA OpenRoaming \/ Passpoint (Hotspot 2.0, namespace @4@ WBAID @Operator-Name@, RFC 5580 location attrs).
  deriving stock (Eq, Show)

federationLabel :: RoamingFederation -> Text
federationLabel FederationEduroam = "eduroam"
federationLabel FederationOpenRoaming = "openroaming"

-- | Declarative configuration for a roaming federation policy wrapper.
data RoamingProfileConfig = RoamingProfileConfig
  { rpFederation :: !RoamingFederation
  , rpOperatorName :: !(Maybe Text)
  -- ^ Optional RFC 5580 @Operator-Name@ to inject on outbound requests (e.g., @\"1uni.example\"@ or @\"4wba-op.example\"@).
  , rpRequestCui :: !Bool
  -- ^ When @True@, inject RFC 4372 NUL @Chargeable-User-Identity@ (@\"\\0\"@) on outbound @Access-Request@ if absent.
  , rpCuiSalt :: !(Maybe ByteString)
  -- ^ Optional secret salt for generating deterministic HMAC-SHA256 RFC 4372 CUI pseudonyms on @Access-Accept@ when CUI was requested.
  , rpRequireAnonymousOuter :: !Bool
  -- ^ When @True@, require RFC 7542 anonymous outer identity (e.g., @\"@realm\"@ or @\"anonymous@realm\"@) on @Access-Request@.
  , rpRequireValidOperatorName :: !Bool
  -- ^ When @True@, reject inbound requests carrying a malformed RFC 5580 @Operator-Name@.
  , rpFilterAttributes :: !Bool
  -- ^ When @True@, apply the federation's built-in 'Airdash.AttrFilter.AttrFilterProfile' on request and reply boundaries.
  }
  deriving stock (Eq, Show)

-- | Default eduroam roaming profile (strict attribute filtering, RFC 5580 validation, CUI request enabled).
defaultEduroamProfile :: Maybe Text -> RoamingProfileConfig
defaultEduroamProfile mOpName =
  RoamingProfileConfig
    { rpFederation = FederationEduroam
    , rpOperatorName = mOpName
    , rpRequestCui = True
    , rpCuiSalt = Nothing
    , rpRequireAnonymousOuter = False
    , rpRequireValidOperatorName = True
    , rpFilterAttributes = True
    }

-- | Default WBA OpenRoaming \/ Passpoint profile (strict attribute filtering, RFC 5580 validation, CUI request enabled).
defaultOpenRoamingProfile :: Maybe Text -> RoamingProfileConfig
defaultOpenRoamingProfile mOpName =
  RoamingProfileConfig
    { rpFederation = FederationOpenRoaming
    , rpOperatorName = mOpName
    , rpRequestCui = True
    , rpCuiSalt = Nothing
    , rpRequireAnonymousOuter = False
    , rpRequireValidOperatorName = True
    , rpFilterAttributes = True
    }

-- | Validate an RFC 5580 @Operator-Name@ value against federation namespace rules:
--
--   * 'FederationEduroam': requires namespace @'1'@ (REALM FQDN, e.g. @\"1uni.ac.uk\"@).
--   * 'FederationOpenRoaming': permits namespace @'1'@ (REALM) or @'4'@ (WBAID, e.g. @\"4wba-venue.example\"@).
validateOperatorName :: RoamingFederation -> Text -> Either Text (Char, Text)
validateOperatorName fed raw =
  case T.uncons (T.strip raw) of
    Nothing -> Left "RFC 5580 Operator-Name cannot be empty"
    Just (ns, body) ->
      let allowedNs =
            case fed of
              FederationEduroam -> ['1']
              FederationOpenRoaming -> ['1', '4']
       in if ns `notElem` allowedNs
            then Left ("RFC 5580 Operator-Name namespace '" <> T.singleton ns <> "' is not permitted for " <> federationLabel fed)
            else
              if not (isSafeRealmForDiscovery [] body)
                then Left ("RFC 5580 Operator-Name body '" <> body <> "' must be a valid multi-label FQDN")
                else Right (ns, body)

-- | Return @True@ when a @User-Name@ NAI uses an RFC 7542 privacy-preserving
-- anonymous outer identity (e.g. @\"\@realm\"@, @\"anonymous\@realm\"@, @\"anon\@realm\"@).
isAnonymousOuterNai :: Text -> Bool
isAnonymousOuterNai raw =
  case parseNai raw of
    Left _ -> False
    Right nai ->
      case (naiUsername nai, naiRoutingRealm nai) of
        (Nothing, Just _) -> True
        (Just u, Just _) ->
          T.toLower u `elem` ["anonymous", "anon", "guest", "eduroam", "openroaming"]
        _ -> False

-- | Compute a deterministic, operator-scoped, privacy-preserving RFC 4372 CUI
-- pseudonym via HMAC-SHA256 encoded as 64 lower-case hex ASCII bytes.
-- Unlinkable across different visited @Operator-Name@ values.
generateCuiPseudonym :: ByteString -> Text -> Text -> ByteString
generateCuiPseudonym salt operatorName innerUser =
  let msg = "rfc4372-cui-v1\0" <> TE.encodeUtf8 (T.toLower (T.strip operatorName)) <> "\0" <> TE.encodeUtf8 innerUser
      digest :: ByteString
      digest = convert (hmacGetDigest (hmac salt msg :: HMAC SHA256))
      toHex2 :: Word8 -> String
      toHex2 w =
        let s = showHex w ""
         in if length s == 1 then '0' : s else s
   in TE.encodeUtf8 (T.pack (concatMap toHex2 (BS.unpack digest)))

-- | Return @True@ if the packet carries an RFC 4372 §2.2 NUL @Chargeable-User-Identity@
-- (Attr 89 = @\"\\0\"@) requesting CUI generation from the home server.
isCuiRequestAvp :: Packet -> Bool
isCuiRequestAvp pkt =
  any (\a -> avpType a == 89 && avpValue a == BS.singleton 0) (pktAvps pkt)

mkAllow :: Text -> AttrMatcher
mkAllow name = AttrMatcher (SelectByName name) emptyAttrValueConstraint

eduroamRequestAllow :: [AttrMatcher]
eduroamRequestAllow =
  map
    mkAllow
    [ "User-Name"
    , "EAP-Message"
    , "State"
    , "Calling-Station-Id"
    , "Called-Station-Id"
    , "NAS-IP-Address"
    , "NAS-IPv6-Address"
    , "NAS-Identifier"
    , "NAS-Port"
    , "NAS-Port-Type"
    , "NAS-Port-Id"
    , "Framed-MTU"
    , "Service-Type"
    , "Operator-Name"
    , "Chargeable-User-Identity"
    , "Connect-Info"
    , "Message-Authenticator"
    , "Proxy-State"
    ]

eduroamReplyAllow :: [AttrMatcher]
eduroamReplyAllow =
  map
    mkAllow
    [ "User-Name"
    , "EAP-Message"
    , "State"
    , "Class"
    , "Chargeable-User-Identity"
    , "Session-Timeout"
    , "Idle-Timeout"
    , "Termination-Action"
    , "Reply-Message"
    , "MS-MPPE-Send-Key"
    , "MS-MPPE-Recv-Key"
    , "Message-Authenticator"
    , "Proxy-State"
    ]

-- | Built-in eduroam (RFC 7593) trust-boundary 'Airdash.AttrFilter.AttrFilterProfile'.
eduroamAttrFilterProfile :: AttrFilterProfile
eduroamAttrFilterProfile =
  AttrFilterProfile
    { afpRequest = Just (AttrFilterRuleSet eduroamRequestAllow [])
    , afpReply = Just (AttrFilterRuleSet eduroamReplyAllow [])
    }

-- | Built-in WBA OpenRoaming \/ Passpoint trust-boundary 'Airdash.AttrFilter.AttrFilterProfile'
-- (permits RFC 5580 location attributes and @Acct-Interim-Interval@ in addition to eduroam basics).
openRoamingAttrFilterProfile :: AttrFilterProfile
openRoamingAttrFilterProfile =
  AttrFilterProfile
    { afpRequest =
        Just
          ( AttrFilterRuleSet
              ( eduroamRequestAllow
                  <> map mkAllow ["Location-Information", "Location-Data", "Basic-Location-Policy-Rules"]
              )
              []
          )
    , afpReply =
        Just
          ( AttrFilterRuleSet
              (eduroamReplyAllow <> [mkAllow "Acct-Interim-Interval"])
              []
          )
    }

-- | Wrap an inner 'PolicyExt' with a 't:RoamingProfileConfig' enforcing RFC 7542
-- anonymous outer identity checks, RFC 5580 @Operator-Name@ validation\/injection,
-- RFC 4372 CUI request\/reply correlation & pseudonym generation, and federation
-- trust-boundary attribute filtering.
applyRoamingProfile :: RoamingProfileConfig -> PolicyExt ext -> PolicyExt ext
applyRoamingProfile cfg inner pkt0 = do
  dict <- getDictionary
  let fedTag = federationLabel (rpFederation cfg)
      filterProf =
        case rpFederation cfg of
          FederationEduroam -> eduroamAttrFilterProfile
          FederationOpenRoaming -> openRoamingAttrFilterProfile
      runCore p =
        if rpFilterAttributes cfg
          then applyAttrFilterPolicy "roaming" fedTag filterProf inner p
          else inner p
  if pktCode pkt0 /= AccessRequest
    then runCore pkt0
    else do
      -- 1. Optional RFC 7542 anonymous outer identity check
      let outerUser =
            case getAttrByName dict "User-Name" pkt0 of
              Right (Just (ValText u)) -> u
              _ -> ""
      if rpRequireAnonymousOuter cfg && not (isAnonymousOuterNai outerUser)
        then do
          logEvent LogWarn "Rejected non-anonymous outer NAI on roaming request" [("federation", fedTag)]
          incCounter "airdash.roaming.rejected" 1 [("federation", fedTag), ("reason", "non_anonymous_outer")]
          pure (DecisionReject [])
        else do
          -- 2. Optional RFC 5580 Operator-Name validation on inbound request
          let mInboundOp =
                case getAttrByName dict "Operator-Name" pkt0 of
                  Right (Just (ValOctets bs)) -> either (const Nothing) Just (TE.decodeUtf8' bs)
                  Right (Just (ValText t)) -> Just t
                  _ -> Nothing
          case (rpRequireValidOperatorName cfg, mInboundOp) of
            (True, Just opTxt)
              | Left err <- validateOperatorName (rpFederation cfg) opTxt -> do
                  logEvent LogWarn ("Rejected invalid RFC 5580 Operator-Name: " <> err) [("federation", fedTag)]
                  incCounter "airdash.roaming.rejected" 1 [("federation", fedTag), ("reason", "invalid_operator_name")]
                  pure (DecisionReject [])
            _ -> do
              -- 3. Inject configured Operator-Name if absent
              let pktWithOp =
                    case (mInboundOp, rpOperatorName cfg) of
                      (Nothing, Just opName) ->
                        either (const pkt0) id (setAttrByName dict "Operator-Name" (ValText opName) pkt0)
                      _ -> pkt0
                  effectiveOpName = fromMaybe (fromMaybe "unknown" (rpOperatorName cfg)) mInboundOp
              -- 4. Inject RFC 4372 NUL CUI request if configured and absent
                  hasAnyCui = any (\a -> avpType a == 89) (pktAvps pktWithOp)
                  pktReady =
                    if rpRequestCui cfg && not hasAnyCui
                      then pktWithOp {pktAvps = pktAvps pktWithOp <> [RawAvp 89 (BS.singleton 0)]}
                      else pktWithOp
                  cuiRequested = isCuiRequestAvp pktReady
              -- 5. Execute inner policy (wrapped with federation AttrFilterProfile if enabled)
              dec <- runCore pktReady
              -- 6. RFC 4372 CUI reply correlation & optional pseudonym generation
              pure (correlateCuiReply dict cuiRequested effectiveOpName outerUser dec)
  where
    correlateCuiReply dict cuiRequested opName userName dec =
      case dec of
        DecisionRespond respPkt | pktCode respPkt == AccessAccept ->
          DecisionRespond (applyCuiToAccept dict cuiRequested opName userName respPkt)
        DecisionAccept avps ->
          let tmp = applyCuiToAccept dict cuiRequested opName userName (Packet AccessAccept (pktId pkt0) (pktAuthenticator pkt0) avps)
           in DecisionAccept (pktAvps tmp)
        other -> other

    applyCuiToAccept dict cuiRequested opName userName respPkt
      | not cuiRequested =
          -- RFC 4372 §2.2: strip unsolicited Chargeable-User-Identity when NAS did not request it
          deleteAttrByName dict "Chargeable-User-Identity" respPkt
      | otherwise =
          let hasNonNulCui = any (\a -> avpType a == 89 && avpValue a /= BS.singleton 0 && not (BS.null (avpValue a))) (pktAvps respPkt)
           in case (hasNonNulCui, rpCuiSalt cfg) of
                (False, Just salt) ->
                  let cuiBytes = generateCuiPseudonym salt opName userName
                   in either (const respPkt) id (setAttrByName dict "Chargeable-User-Identity" (ValOctets cuiBytes) respPkt)
                _ -> respPkt

-- | Convenience wrapper applying 'defaultEduroamProfile'.
eduroamPolicy :: Maybe Text -> PolicyExt ext -> PolicyExt ext
eduroamPolicy mOp = applyRoamingProfile (defaultEduroamProfile mOp)

-- | Convenience wrapper applying 'defaultOpenRoamingProfile'.
openRoamingPolicy :: Maybe Text -> PolicyExt ext -> PolicyExt ext
openRoamingPolicy mOp = applyRoamingProfile (defaultOpenRoamingProfile mOp)
