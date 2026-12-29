{-# LANGUAGE GADTs #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE RankNTypes #-}

-- |
-- Module      : Airdash.Policy
-- Description : Extensible pure operational RadiusM policy DSL and deterministic interpreter
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Defines the zero-IO operational 'RadiusM' monad for writing testable RADIUS
-- routing, multiplexing, and local authentication policies with optional
-- user-defined domain effect extensions, plus a pure deterministic interpreter
-- for unit and property testing.
module Airdash.Policy
  ( -- * Extensible Pure Operational RadiusM Monad
    NoExt
  , absurdExt
  , RadiusInstr (..)
  , RadiusM (..)
  , PolicyExt
  , Policy
  , liftInstr
  , liftExt
  , getDictionary
  , getRequestContext
  , getTimestamp
  , queryTargetHealth
  , lookupChallengePin
  , saveChallengePin
  , logEvent
  , incCounter
  , addSpanAttr
  , forwardTo
  , multiplexTo
  , forwardReverseCoa
  , spoolAccounting
  , discoverAndForward
  , routeDynamicDiscovery
  , terminateEap
  , compileReplyAttrMap
  , lookupUser
  , verifyExternal
  , queryAttrs

    -- * Weighted & Consistent-Hash Load-Balancing Combinators
  , WeightedTarget (..)
  , defaultHashAttrs
  , extractBalanceKey
  , consistentHashOrder
  , weightedHashOrder
  , healthAwareOrder
  , orderTargetsByHealth
  , consistentHashTargets
  , weightedTargets
  , forwardFailover
  , routeConsistentHash
  , routeWeighted

    -- * RFC 8559 Dynamic Authorization Proxying Combinators
  , DynAuthTargetKey (..)
  , dynAuthTargetKeyText
  , extractDynAuthTargetKeys
  , extractDynAuthTargetKey
  , errorCauseSessionNotFound
  , errorCauseResourcesUnavailable
  , errorCauseProxyProcessingError
  , dynAuthNakAvps
  , dynAuthNakDecision
  , routeDynAuthByNas

    -- * Built-In Pure End-Server Authentication Policy
  , authenticateLocally

    -- * Pure Deterministic Interpreters (Zero IO)
  , PureEnv (..)
  , defaultPureEnv
  , PureTrace (..)
  , emptyPureTrace
  , runPolicyPure
  , runPolicyPureWith
  ) where

import Control.Monad (ap)
import Data.Bits (bit, shiftL, shiftR, xor, (.&.), (.|.))
import Data.ByteString (ByteString)
import Data.ByteString qualified as BS
import Data.Int (Int64)
import Data.Kind (Type)
import Data.List (sortBy)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Maybe (catMaybes, listToMaybe)
import Data.Ord (Down (..), comparing)
import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Time (UTCTime)
import Data.Word (Word16, Word32, Word64, Word8)
import Network.ProtoDict.Compile (lookupByName)
import Network.ProtoDict.Types (AttrDef (..), AttrFlags (..), AttrOid (..), Dictionary, EncryptMethod (..))
import Network.Radius'.Attribute (formatAttrValue, getAttrByName, parseAttrValueText, setAttrByName)
import Network.Radius'.Auth
  ( extractPapPassword
  , extractPapPasswordRadius11
  , verifyChap
  , verifyChapStrict
  , verifyPap
  , verifyPapRadius11
  , verifyPasswordHash
  )
import Network.Radius'.Crypto (constTimeEq, md5, setEncryptedAttr, setRadius11PlainAttr)
import Network.Radius'.MSCHAP (MsChapOutcome (..), ntPasswordHash, parseNtHash, verifyMsChapPacket)
import Network.Radius'.NAI (formatNai, naiRoutingRealm, normaliseNai, parseNai, stripDecoration)
import Network.Radius'.Types
import Text.Printf (printf)
import Text.Read (readMaybe)
import Airdash.EAP.Types (EapConfig)
import Airdash.Types

-- | Uninhabited extension GADT for standard policies without custom effects.
data NoExt (a :: Type)

-- | Vacuous eliminator for the uninhabited 'NoExt' extension GADT.
absurdExt :: NoExt a -> b
absurdExt x = case x of {}

-- | Pure operational instruction GADT for RADIUS policies (zero IO).
-- Parameterised by a user-defined effect GADT @ext@ for open extensibility
-- while providing built-in auth/directory backend lookups out of the box.
data RadiusInstr (ext :: Type -> Type) a where
  GetDictionary :: RadiusInstr ext Dictionary
  GetRequestContext :: RadiusInstr ext RequestContext
  GetTimestamp :: RadiusInstr ext UTCTime
  GetTargetHealth :: !TargetId -> RadiusInstr ext TargetHealth
  LookupChallengePin :: !ByteString -> RadiusInstr ext (Maybe TargetId)
  SaveChallengePin :: !ByteString -> !TargetId -> RadiusInstr ext ()
  LogEvent :: !LogLevel -> !Text -> ![(Text, Text)] -> RadiusInstr ext ()
  IncCounter :: !Text -> !Int64 -> ![(Text, Text)] -> RadiusInstr ext ()
  AddSpanAttr :: !Text -> !Text -> RadiusInstr ext ()
  MultiplexTargets :: !MuxPlan -> RadiusInstr ext (Either Text Packet)
  -- | @draft-ietf-radext-reverse-coa-08@: forward a @CoA-Request@ or
  -- @Disconnect-Request@ backwards over an active RadSec TLS connection
  -- for an explicit 't:ClientId' (or resolved from @Acct-Session-Id@ when @Nothing@).
  ForwardReverseCoa :: !(Maybe ClientId) -> !Int -> !Packet -> RadiusInstr ext (Either Text Packet)
  -- | RFC 2866 durable accounting WAL: persist an @Accounting-Request@ for
  -- asynchronous store-and-forward delivery to the given upstream 't:TargetId'.
  SpoolAccounting :: !TargetId -> !Packet -> RadiusInstr ext (Either Text ())
  -- | RFC 7585 dynamic peer discovery: resolve RadSec peers for a realm via DNS
  -- NAPTR\/SRV and forward the request over mTLS RadSec.
  DiscoverForward :: !Text -> ![Text] -> !Packet -> RadiusInstr ext (Either Text Packet)
  -- | RFC 3748 \/ RFC 3579 local EAP termination (EAP-TLS, EAP-TTLS, PEAPv0, EAP-PWD).
  TerminateEap :: !EapConfig -> !Packet -> RadiusInstr ext PacketDecision
  -- Built-in pluggable directory/auth backend instructions (file, REST, SQL, LDAP):
  LookupUser :: !BackendId -> !Text -> RadiusInstr ext (Either Text (Maybe UserRecord))
  VerifyExternal :: !BackendId -> !ExternalAuthCheck -> RadiusInstr ext (Either Text AuthOutcome)
  QueryAttrs :: !BackendId -> !Text -> ![(Text, Text)] -> RadiusInstr ext (Either Text (Map Text Text))
  -- Open user-defined domain effect extension:
  LiftExt :: !(ext a) -> RadiusInstr ext a

-- | Free operational monad over 'RadiusInstr' for pure, deterministic RADIUS policies.
data RadiusM (ext :: Type -> Type) a where
  Pure :: a -> RadiusM ext a
  Bind :: RadiusInstr ext x -> (x -> RadiusM ext a) -> RadiusM ext a

instance Functor (RadiusM ext) where
  fmap f (Pure a) = Pure (f a)
  fmap f (Bind instr k) = Bind instr (fmap f . k)

instance Applicative (RadiusM ext) where
  pure = Pure
  (<*>) = ap

instance Monad (RadiusM ext) where
  Pure a >>= f = f a
  Bind instr k >>= f = Bind instr (\x -> k x >>= f)

-- | Extensible pure packet handling policy parameterised by custom domain effects @ext@.
type PolicyExt ext = Packet -> RadiusM ext PacketDecision

-- | Standard pure packet handling policy (no custom effects; @Policy = PolicyExt NoExt@).
type Policy = PolicyExt NoExt

-- | Lift a single 'RadiusInstr' into 'RadiusM'.
liftInstr :: RadiusInstr ext a -> RadiusM ext a
liftInstr instr = Bind instr Pure

-- | Lift a user-defined domain effect @ext a@ into 'RadiusM'.
liftExt :: ext a -> RadiusM ext a
liftExt = liftInstr . LiftExt

-- | Read the active compiled RADIUS 't:Dictionary'.
getDictionary :: RadiusM ext Dictionary
getDictionary = liftInstr GetDictionary

-- | Read the authenticated inbound 't:RequestContext'.
getRequestContext :: RadiusM ext RequestContext
getRequestContext = liftInstr GetRequestContext

-- | Read the current UTC timestamp.
getTimestamp :: RadiusM ext UTCTime
getTimestamp = liftInstr GetTimestamp

-- | Forward a @CoA-Request@ or @Disconnect-Request@ backwards over an active
-- peer-initiated RadSec TLS connection (@draft-ietf-radext-reverse-coa-08@).
forwardReverseCoa :: Maybe ClientId -> Int -> Packet -> RadiusM ext (Either Text Packet)
forwardReverseCoa mCid timeoutMs pkt = liftInstr (ForwardReverseCoa mCid timeoutMs pkt)

-- | Query the RFC 5997 health state ('TargetHealthy', 'TargetZombie', or 'TargetDead')
-- of an upstream 't:TargetId'.
queryTargetHealth :: TargetId -> RadiusM ext TargetHealth
queryTargetHealth = liftInstr . GetTargetHealth

-- | Look up a previously pinned upstream 't:TargetId' for a @State@ token.
lookupChallengePin :: ByteString -> RadiusM ext (Maybe TargetId)
lookupChallengePin = liftInstr . LookupChallengePin

-- | Pin a @State@ token to an upstream 't:TargetId' for subsequent challenge rounds.
saveChallengePin :: ByteString -> TargetId -> RadiusM ext ()
saveChallengePin st tid = liftInstr (SaveChallengePin st tid)

-- | Emit a structured telemetry log event correlated with the current request span.
logEvent :: LogLevel -> Text -> [(Text, Text)] -> RadiusM ext ()
logEvent lvl msg attrs = liftInstr (LogEvent lvl msg attrs)

-- | Increment a named telemetry counter with key/value attributes.
incCounter :: Text -> Int64 -> [(Text, Text)] -> RadiusM ext ()
incCounter name delta attrs = liftInstr (IncCounter name delta attrs)

-- | Attach a key/value attribute to the active request OpenTelemetry span.
addSpanAttr :: Text -> Text -> RadiusM ext ()
addSpanAttr k v = liftInstr (AddSpanAttr k v)

-- | Forward a packet to a single upstream 't:TargetId' with challenge pinning and Proxy-State enabled.
forwardTo :: TargetId -> Packet -> RadiusM ext (Either Text Packet)
forwardTo tid pkt =
  multiplexTo
    MuxPlan
      { mpTargets = [tid]
      , mpResponsePolicy = PrimaryOnly tid
      , mpPostDecision = CancelRemaining
      , mpRequestPacket = pkt
      , mpStripDecoration = False
      , mpUseStatePinning = True
      , mpAddProxyState = True
      }

-- | Execute a full multi-target 't:MuxPlan' and return the winning upstream response.
multiplexTo :: MuxPlan -> RadiusM ext (Either Text Packet)
multiplexTo = liftInstr . MultiplexTargets

-- | Persist an @Accounting-Request@ to the durable disk-backed WAL for
-- asynchronous store-and-forward delivery to the target upstream.
spoolAccounting :: TargetId -> Packet -> RadiusM ext (Either Text ())
spoolAccounting tid pkt = liftInstr (SpoolAccounting tid pkt)

-- | RFC 7585 dynamic peer discovery: discover RadSec peers for @realm@ using
-- the requested NAPTR service tags (empty uses server defaults) and forward @pkt@.
discoverAndForward :: Text -> [Text] -> Packet -> RadiusM ext (Either Text Packet)
discoverAndForward realm services pkt = liftInstr (DiscoverForward realm services pkt)

-- | Terminate EAP locally using the configured 't:EapConfig' (EAP-TLS, EAP-TTLS, PEAPv0, or EAP-PWD).
terminateEap :: EapConfig -> PolicyExt ext
terminateEap ecfg pkt = liftInstr (TerminateEap ecfg pkt)

-- | Pure RFC 7585 dynamic realm discovery policy combinator.
-- Extracts the NAI routing realm from @User-Name@, optionally strips multi-hop
-- NAI decoration, and forwards via 'discoverAndForward'.
routeDynamicDiscovery :: [Text] -> Bool -> PolicyExt ext
routeDynamicDiscovery services stripDec pkt = do
  dict <- getDictionary
  case getAttrByName dict "User-Name" pkt of
    Right (Just (ValText rawUser)) ->
      case parseNai rawUser of
        Right nai ->
          let norm = normaliseNai nai
           in case naiRoutingRealm norm of
                Nothing -> do
                  logEvent LogWarn "RFC 7585 dynamic discovery requires an NAI with a realm" []
                  incCounter "airdash.discovery.errors" 1 [("reason", "missing_realm")]
                  pure (DecisionDrop "dynamic discovery requires User-Name with realm")
                Just realm -> do
                  addSpanAttr "airdash.discovery.realm" realm
                  let fwdPkt =
                        if stripDec
                          then either (const pkt) id (setAttrByName dict "User-Name" (ValText (formatNai (stripDecoration norm))) pkt)
                          else pkt
                  eResp <- discoverAndForward realm services fwdPkt
                  case eResp of
                    Right resp -> pure (DecisionRespond resp)
                    Left err -> do
                      logEvent LogWarn ("RFC 7585 dynamic discovery failed: " <> err) [("realm", realm)]
                      incCounter "airdash.discovery.errors" 1 [("reason", "lookup_or_forward")]
                      pure (DecisionDrop err)
        Left _ -> do
          incCounter "airdash.discovery.errors" 1 [("reason", "invalid_nai")]
          pure (DecisionDrop "invalid NAI in User-Name")
    _ -> do
      incCounter "airdash.discovery.errors" 1 [("reason", "missing_username")]
      pure (DecisionDrop "dynamic discovery requires User-Name")

-- | Fetch a 't:UserRecord' from a registered backend (file, REST, SQL, LDAP, or pure test mock).
lookupUser :: BackendId -> Text -> RadiusM ext (Either Text (Maybe UserRecord))
lookupUser bid user = liftInstr (LookupUser bid user)

-- | Delegate credential verification to an external backend (e.g., LDAP bind or REST @/verify@).
verifyExternal :: BackendId -> ExternalAuthCheck -> RadiusM ext (Either Text AuthOutcome)
verifyExternal bid chk = liftInstr (VerifyExternal bid chk)

-- | Query dynamic authorization attributes from a backend.
queryAttrs :: BackendId -> Text -> [(Text, Text)] -> RadiusM ext (Either Text (Map Text Text))
queryAttrs bid key params = liftInstr (QueryAttrs bid key params)

-- Weighted & Consistent-Hash Load-Balancing Combinators

-- | Upstream 't:TargetId' paired with a positive integer load-balancing weight.
data WeightedTarget = WeightedTarget
  { wtTarget :: !TargetId
  , wtWeight :: !Int
  }
  deriving stock (Eq, Ord, Show)

-- | Default attribute lookup priority used to derive a sticky load-balancing key:
-- @User-Name@, then @Calling-Station-Id@, then @NAS-IP-Address@.
defaultHashAttrs :: [Text]
defaultHashAttrs = ["User-Name", "Calling-Station-Id", "NAS-IP-Address"]

-- | Extract a deterministic sticky load-balancing key from a RADIUS 't:Packet' by
-- inspecting the supplied attribute names in order. Falls back to the hex-encoded
-- 16-byte @Request Authenticator@ when none of the configured attributes are present.
extractBalanceKey :: Dictionary -> [Text] -> Packet -> Text
extractBalanceKey dict attrNames pkt = go attrNames
  where
    go [] = bytesToHex (unAuthenticator (pktAuthenticator pkt))
    go (aName : rest) =
      case getAttrByName dict aName pkt of
        Right (Just av) -> formatBalanceAttr av
        _ -> go rest

    formatBalanceAttr av =
      case av of
        ValText t -> t
        ValOctets bs -> bytesToHex bs
        ValIPv4 (IPv4 w) -> formatIPv4 w
        ValIPv6 (IPv6 bs) -> bytesToHex bs
        ValWord32 w -> T.pack (show w)
        ValWord16 w -> T.pack (show w)
        ValWord8 w -> T.pack (show w)
        ValWord64 w -> T.pack (show w)
        ValInt32 i -> T.pack (show i)
        ValTagged _ inner -> formatBalanceAttr inner
        other -> T.pack (show other)

    bytesToHex bs =
      T.pack (concatMap (\b -> printf "%02x" b :: String) (BS.unpack bs))

fnv1a64 :: Word64 -> ByteString -> Word64
fnv1a64 = BS.foldl' (\h b -> (h `xor` fromIntegral b) * 0x100000001b3)

mix64 :: Word64 -> Word64
mix64 z0 =
  let z1 = (z0 `xor` (z0 `shiftR` 30)) * 0xbf58476d1ce4e5b9
      z2 = (z1 `xor` (z1 `shiftR` 27)) * 0x94d049bb133111eb
   in z2 `xor` (z2 `shiftR` 31)

hrwHash64 :: Text -> TargetId -> Word64
hrwHash64 key (TargetId tid) =
  let h0 = 0xcbf29ce484222325 :: Word64
      h1 = fnv1a64 h0 (TE.encodeUtf8 key)
      h2 = (h1 `xor` 0xff) * 0x100000001b3
      h3 = fnv1a64 h2 (TE.encodeUtf8 tid)
   in mix64 h3

-- | Order upstream targets deterministically using Rendezvous (Highest Random Weight)
-- consistent hashing over the given sticky key.
--
-- Permutation-invariant with respect to input target order and minimally disruptive
-- when targets are added or removed (removing 1 of @k@ targets remaps ~@1/k@ of keys
-- without reshuffling unaffected keys).
consistentHashOrder :: Text -> [TargetId] -> [TargetId]
consistentHashOrder key =
  sortBy (comparing (\tid -> (Down (hrwHash64 key tid), tid)))

-- | Order weighted upstream targets deterministically using exact Weighted Rendezvous
-- Hashing (@-ln(u) / weight@).
--
-- Targets with non-positive weights (@<= 0@) are excluded when at least one
-- positive-weight target exists. For uniformly distributed keys, each target wins
-- first place with probability proportional to @wtWeight / sum weights@, while
-- preserving minimal-disruption consistency when pool membership changes.
weightedHashOrder :: Text -> [WeightedTarget] -> [TargetId]
weightedHashOrder key wtargets =
  let positives = filter (\wt -> wtWeight wt > 0) wtargets
      scored = [(weightedScore (hrwHash64 key (wtTarget wt)) (wtWeight wt) (wtTarget wt), wtTarget wt) | wt <- positives]
   in map snd (sortBy (comparing fst) scored)
  where
    -- Map a 64-bit hash to a strictly interior IEEE-754 double u in (0, 1) using
    -- 52 bits so (h52 + 0.5) / 2^52 is exact and never rounds to 0.0 or 1.0.
    weightedScore :: Word64 -> Int -> TargetId -> (Double, TargetId)
    weightedScore h w tid =
      let h52 = h `shiftR` 12
          denom = fromIntegral (bit 52 :: Word64) :: Double
          u = (fromIntegral h52 + 0.5) / denom
          score = negate (log u) / fromIntegral w
       in (score, tid)

-- | Reorder an already load-balanced target preference list according to RFC 5997
-- 'TargetHealth': 'TargetHealthy' targets first, followed by 'TargetZombie' targets,
-- omitting 'TargetDead' targets. Falls back to the full input list if every target
-- is 'TargetDead' so callers still retain last-resort reachability.
healthAwareOrder :: (TargetId -> TargetHealth) -> [TargetId] -> [TargetId]
healthAwareOrder getH targets =
  let healthy = [t | t <- targets, getH t == TargetHealthy]
      zombie = [t | t <- targets, isZombie (getH t)]
      alive = healthy <> zombie
   in if null alive then targets else alive
  where
    isZombie (TargetZombie _) = True
    isZombie _ = False

-- | Query 'queryTargetHealth' for each candidate target and apply 'healthAwareOrder'.
orderTargetsByHealth :: [TargetId] -> RadiusM ext [TargetId]
orderTargetsByHealth targets = do
  pairs <- mapM (\t -> (\h -> (t, h)) <$> queryTargetHealth t) targets
  let hMap = Map.fromList pairs
  pure (healthAwareOrder (\t -> Map.findWithDefault TargetHealthy t hMap) targets)

-- | Compute the consistent-hash target preference order for a RADIUS 't:Packet'
-- inside 'RadiusM', keyed on the first matching attribute from @hashAttrs@
-- (defaulting to 'defaultHashAttrs' when empty) and optionally applying
-- RFC 5997 health-aware ordering.
consistentHashTargets ::
  [Text] ->
  -- ^ Priority-ordered attribute names used to extract the sticky key.
  Bool ->
  -- ^ Enable RFC 5997 health-aware filtering and zombie deprioritisation.
  [TargetId] ->
  Packet ->
  RadiusM ext [TargetId]
consistentHashTargets hashAttrs healthAware targets pkt = do
  dict <- getDictionary
  let attrs = if null hashAttrs then defaultHashAttrs else hashAttrs
      key = extractBalanceKey dict attrs pkt
      ordered = consistentHashOrder key targets
  if healthAware
    then orderTargetsByHealth ordered
    else pure ordered

-- | Compute the weighted Rendezvous hash target preference order for a RADIUS
-- 't:Packet' inside 'RadiusM', optionally applying RFC 5997 health-aware ordering.
weightedTargets ::
  [Text] ->
  -- ^ Priority-ordered attribute names used to extract the sticky key.
  Bool ->
  -- ^ Enable RFC 5997 health-aware filtering and zombie deprioritisation.
  [WeightedTarget] ->
  Packet ->
  RadiusM ext [TargetId]
weightedTargets hashAttrs healthAware wtargets pkt = do
  dict <- getDictionary
  let attrs = if null hashAttrs then defaultHashAttrs else hashAttrs
      key = extractBalanceKey dict attrs pkt
      ordered = weightedHashOrder key wtargets
  if healthAware
    then orderTargetsByHealth ordered
    else pure ordered

-- | Sequentially attempt forwarding a packet across an ordered list of candidate
-- targets via 'multiplexTo', failing over to the next target on upstream error
-- and returning 'DecisionRespond' on the first valid response.
forwardFailover ::
  [TargetId] ->
  Bool ->
  -- ^ Strip RFC 7542 NAI decoration before forwarding.
  Bool ->
  -- ^ Honour and record @Access-Challenge@ @State@ pinning.
  Bool ->
  -- ^ Append an instance-scoped @Proxy-State@ loop-detection attribute.
  Packet ->
  RadiusM ext PacketDecision
forwardFailover targets stripDec usePin addPS pkt = go targets "no upstream targets available"
  where
    go [] lastErr = do
      logEvent LogWarn ("All load-balanced upstream targets failed: " <> lastErr) []
      pure (DecisionDrop ("load-balanced failover exhausted: " <> lastErr))
    go (tid : rest) _ = do
      res <-
        multiplexTo
          MuxPlan
            { mpTargets = [tid]
            , mpResponsePolicy = PrimaryOnly tid
            , mpPostDecision = CancelRemaining
            , mpRequestPacket = pkt
            , mpStripDecoration = stripDec
            , mpUseStatePinning = usePin
            , mpAddProxyState = addPS
            }
      case res of
        Right resp -> pure (DecisionRespond resp)
        Left err -> go rest err

resolvePinnedInPool :: Dictionary -> [TargetId] -> Packet -> RadiusM ext (Maybe TargetId)
resolvePinnedInPool dict pool pkt =
  case getAttrByName dict "State" pkt of
    Right (Just (ValOctets stBytes)) -> do
      mPin <- lookupChallengePin stBytes
      pure $ case mPin of
        Just tid | tid `elem` pool -> Just tid
        _ -> Nothing
    _ -> pure Nothing

-- | Pure sticky consistent-hash load-balancing 'PolicyExt'.
-- Honours existing @Access-Challenge@ @State@ pins within the candidate pool,
-- then selects the highest-ranked healthy target via 'consistentHashTargets'
-- and emits a single-target 'DecisionMux'.
routeConsistentHash ::
  [Text] ->
  -- ^ Priority-ordered attribute names for sticky hashing (defaults to 'defaultHashAttrs' if empty).
  Bool ->
  -- ^ Enable RFC 5997 health-aware failover.
  [TargetId] ->
  PolicyExt ext
routeConsistentHash hashAttrs healthAware targets pkt = do
  dict <- getDictionary
  mPinned <- resolvePinnedInPool dict targets pkt
  selected <-
    case mPinned of
      Just pinnedTid -> pure [pinnedTid]
      Nothing -> consistentHashTargets hashAttrs healthAware targets pkt
  case selected of
    [] -> pure (DecisionDrop "no load-balanced upstream targets available")
    (primary : _) -> do
      addSpanAttr "airdash.lb.strategy" "consistent_hash"
      addSpanAttr "airdash.lb.target" (unTargetId primary)
      pure $
        DecisionMux
          MuxPlan
            { mpTargets = [primary]
            , mpResponsePolicy = PrimaryOnly primary
            , mpPostDecision = CancelRemaining
            , mpRequestPacket = pkt
            , mpStripDecoration = False
            , mpUseStatePinning = True
            , mpAddProxyState = True
            }

-- | Pure sticky weighted load-balancing 'PolicyExt'.
-- Honours existing @Access-Challenge@ @State@ pins within the candidate pool,
-- then selects the highest-ranked healthy weighted target via 'weightedTargets'
-- and emits a single-target 'DecisionMux'.
routeWeighted ::
  [Text] ->
  -- ^ Priority-ordered attribute names for sticky hashing (defaults to 'defaultHashAttrs' if empty).
  Bool ->
  -- ^ Enable RFC 5997 health-aware failover.
  [WeightedTarget] ->
  PolicyExt ext
routeWeighted hashAttrs healthAware wtargets pkt = do
  dict <- getDictionary
  let pool = map wtTarget (filter (\wt -> wtWeight wt > 0) wtargets)
  mPinned <- resolvePinnedInPool dict pool pkt
  selected <-
    case mPinned of
      Just pinnedTid -> pure [pinnedTid]
      Nothing -> weightedTargets hashAttrs healthAware wtargets pkt
  case selected of
    [] -> pure (DecisionDrop "no load-balanced upstream targets available")
    (primary : _) -> do
      addSpanAttr "airdash.lb.strategy" "weighted"
      addSpanAttr "airdash.lb.target" (unTargetId primary)
      pure $
        DecisionMux
          MuxPlan
            { mpTargets = [primary]
            , mpResponsePolicy = PrimaryOnly primary
            , mpPostDecision = CancelRemaining
            , mpRequestPacket = pkt
            , mpStripDecoration = False
            , mpUseStatePinning = True
            , mpAddProxyState = True
            }

-- | Reusable pure end-server authentication policy supporting PAP and CHAP
-- against either a 'LookupUser' store or a 'VerifyExternal' verifier.
-- On RFC 9765 'Radius11' connections, uses MD5-free plaintext PAP extraction
-- and requires explicit @CHAP-Challenge@ (rejecting local CHAP-MD5 completely
-- when @security.fips_mode@ is enabled).
authenticateLocally :: BackendId -> AuthMode -> [RawAvp] -> PolicyExt ext
authenticateLocally bid mode extraAcceptAvps pkt = do
  dict <- getDictionary
  ctx <- getRequestContext
  let secret = cdSecret (rcClient ctx)
      ver = rcProtocolVersion ctx
      fips = rcFipsMode ctx
  case getAttrByName dict "User-Name" pkt of
    Right (Just (ValText uname)) -> do
      addSpanAttr "airdash.auth.backend" (unBackendId bid)
      addSpanAttr "airdash.auth.user" uname
      case mode of
        AuthModeLookup -> do
          eRec <- lookupUser bid uname
          case eRec of
            Left err -> do
              logEvent LogError ("Auth backend lookup failed: " <> err) [("backend", unBackendId bid)]
              incCounter "airdash.auth.backend_error" 1 [("backend", unBackendId bid)]
              pure (DecisionReject [RawAvp 18 "Authentication backend unavailable"])
            Right Nothing -> do
              incCounter "airdash.auth.rejected" 1 [("reason", "unknown_user")]
              pure (DecisionReject [RawAvp 18 "Authentication failed"])
            Right (Just urec)
              | not (urEnabled urec) -> do
                  incCounter "airdash.auth.rejected" 1 [("reason", "disabled")]
                  pure (DecisionReject [RawAvp 18 "Authentication failed"])
              | otherwise ->
                  case verifyUserRecordWithAvps dict ver fips secret uname pkt urec of
                    Right methodAvps -> do
                      incCounter "airdash.auth.accepted" 1 [("backend", unBackendId bid)]
                      let userAvps = compileReplyAttrMap dict ver secret (pktAuthenticator pkt) (urReplyAttrs urec)
                      pure (DecisionAccept (userAvps <> methodAvps <> extraAcceptAvps))
                    Left errAvps -> do
                      incCounter "airdash.auth.rejected" 1 [("reason", "bad_credentials")]
                      pure (DecisionReject (errAvps <> [RawAvp 18 "Authentication failed"]))
        AuthModeExternalVerify ->
          case buildExternalCheck dict ver fips secret uname pkt of
            Nothing -> do
              incCounter "airdash.auth.rejected" 1 [("reason", "missing_credentials")]
              pure (DecisionReject [RawAvp 18 "Missing PAP or CHAP credentials"])
            Just chk -> do
              eOut <- verifyExternal bid chk
              case eOut of
                Left err -> do
                  logEvent LogError ("External auth verify failed: " <> err) [("backend", unBackendId bid)]
                  incCounter "airdash.auth.backend_error" 1 [("backend", unBackendId bid)]
                  pure (DecisionReject [RawAvp 18 "Authentication backend unavailable"])
                Right (AuthAccepted replyMap) -> do
                  incCounter "airdash.auth.accepted" 1 [("backend", unBackendId bid)]
                  let userAvps = compileReplyAttrMap dict ver secret (pktAuthenticator pkt) replyMap
                  pure (DecisionAccept (userAvps <> extraAcceptAvps))
                Right (AuthRejected mReason) -> do
                  incCounter "airdash.auth.rejected" 1 [("reason", "external_reject")]
                  let msg = maybe "Authentication failed" id mReason
                  pure (DecisionReject [RawAvp 18 (TE.encodeUtf8 msg)])
    _ -> pure (DecisionReject [RawAvp 18 "Missing User-Name"])

userRecordNtHash :: UserRecord -> Maybe ByteString
userRecordNtHash urec =
  case urPasswordHash urec >>= parseNtHash of
    Just h -> Just h
    Nothing -> fmap ntPasswordHash (urPassword urec)

verifyUserRecordWithAvps ::
  Dictionary ->
  RadiusProtocolVersion ->
  Bool ->
  SharedSecret ->
  Text ->
  Packet ->
  UserRecord ->
  Either [RawAvp] [RawAvp]
verifyUserRecordWithAvps dict ver fips secret uname pkt urec =
  let msOutcome =
        if fips
          then MsChapNotPresent
          else case userRecordNtHash urec of
            Just ntH -> verifyMsChapPacket dict secret pkt uname ntH
            Nothing -> MsChapNotPresent
   in case msOutcome of
        MsChapAccepted _ avps -> Right avps
        MsChapRejected _ errAvps -> Left errAvps
        MsChapNotPresent ->
          if verifyUserRecord dict ver fips secret pkt urec
            then Right []
            else Left []

verifyUserRecord :: Dictionary -> RadiusProtocolVersion -> Bool -> SharedSecret -> Packet -> UserRecord -> Bool
verifyUserRecord dict ver fips secret pkt urec =
  let ePap =
        case ver of
          Radius11 -> extractPapPasswordRadius11 dict pkt
          Radius10 -> extractPapPassword dict secret pkt
   in case ePap of
        Right (Just papPlain) ->
          case (urPasswordHash urec, urPassword urec) of
            (Just hashSpec, _) ->
              case parseNtHash hashSpec of
                Just ntH ->
                  case TE.decodeUtf8' papPlain of
                    Right papTxt -> constTimeEq (ntPasswordHash papTxt) ntH
                    Left _ -> False
                Nothing -> verifyPasswordHash hashSpec papPlain
            (Nothing, Just plainPw) ->
              case ver of
                Radius11 -> either (const False) id (verifyPapRadius11 dict pkt (TE.encodeUtf8 plainPw))
                Radius10 -> either (const False) id (verifyPap dict secret pkt (TE.encodeUtf8 plainPw))
            (Nothing, Nothing) -> False
        _
          | fips -> False
          | otherwise ->
              case urPassword urec of
                Just plainPw ->
                  case ver of
                    Radius11 -> verifyChapStrict dict pkt (TE.encodeUtf8 plainPw)
                    Radius10 -> verifyChap dict pkt (TE.encodeUtf8 plainPw)
                Nothing -> False

buildExternalCheck :: Dictionary -> RadiusProtocolVersion -> Bool -> SharedSecret -> Text -> Packet -> Maybe ExternalAuthCheck
buildExternalCheck dict ver fips secret uname pkt
  | pktCode pkt /= AccessRequest = Nothing
  | otherwise =
      let ePap =
            case ver of
              Radius11 -> extractPapPasswordRadius11 dict pkt
              Radius10 -> extractPapPassword dict secret pkt
       in case ePap of
            Right (Just papPlain) -> Just (CheckPapPassword uname papPlain)
            Left _ -> Nothing
            Right Nothing
              | fips -> Nothing
              | otherwise ->
                  let chapPwCode =
                        case lookupByName "CHAP-Password" dict of
                          Just AttrDef {adOid = StandardAttr w} -> w
                          _ -> 3
                      chapChalCode =
                        case lookupByName "CHAP-Challenge" dict of
                          Just AttrDef {adOid = StandardAttr w} -> w
                          _ -> 60
                      chapPws = [avpValue a | a <- pktAvps pkt, avpType a == chapPwCode]
                      chapChals = [avpValue a | a <- pktAvps pkt, avpType a == chapChalCode]
                      mChal =
                        case chapChals of
                          []
                            | ver == Radius10 ->
                                let ra = unAuthenticator (pktAuthenticator pkt)
                                 in if BS.length ra == 16 then Just ra else Nothing
                            | otherwise -> Nothing
                          [c] | not (BS.null c) -> Just c
                          _ -> Nothing
                   in case (chapPws, mChal) of
                        ([raw], Just chal) | BS.length raw == 17 ->
                          Just (CheckChapChallenge uname (BS.index raw 0) (BS.drop 1 raw) chal)
                        _ -> Nothing

-- | Compile a backend reply attribute map into encoded (and encrypted where required) RADIUS AVPs.
compileReplyAttrMap :: Dictionary -> RadiusProtocolVersion -> SharedSecret -> Authenticator -> Map Text Text -> [RawAvp]
compileReplyAttrMap dict ver secret reqAuth m =
  let base = Packet AccessAccept 0 reqAuth []
      saltSeed = md5 (unSharedSecret secret <> unAuthenticator reqAuth <> "airdash-local-reply-salt")
      baseSalt15 :: Word16
      baseSalt15 =
        ( (fromIntegral (BS.index saltSeed 0) `shiftL` 8)
            .|. fromIntegral (BS.index saltSeed 1)
        )
          .&. 0x7fff
      step (idx, p) k v =
        case lookupByName k dict of
          Just def | flagEncrypt (adFlags def) /= EncryptNone ->
            let (mTag, rawBodyTxt) = splitTagPrefix def v
                plainBytes =
                  case parseAttrValueText dict k rawBodyTxt of
                    Just (ValTagged _ inner) -> attrValToPlainBytes rawBodyTxt inner
                    Just av -> attrValToPlainBytes rawBodyTxt av
                    Nothing -> TE.encodeUtf8 rawBodyTxt
                p' =
                  case ver of
                    Radius11 ->
                      either (const p) id (setRadius11PlainAttr dict (adOid def) mTag plainBytes p)
                    Radius10 ->
                      let s15 = (baseSalt15 + fromIntegral idx) .&. 0x7fff
                          salt2 = BS.pack [0x80 .|. fromIntegral (s15 `shiftR` 8) :: Word8, fromIntegral (s15 .&. 0xff)]
                       in either (const p) id (setEncryptedAttr dict (adOid def) secret reqAuth salt2 mTag plainBytes p)
             in (idx + 1, p')
          _ ->
            case parseAttrValueText dict k v of
              Just av -> (idx, either (const p) id (setAttrByName dict k av p))
              Nothing -> (idx, p)
      (_, filled) = Map.foldlWithKey' step (0 :: Int, base) m
   in pktAvps filled
  where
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
    attrValToPlainBytes _ (ValText t) = TE.encodeUtf8 t
    attrValToPlainBytes _ (ValOctets bs) = bs
    attrValToPlainBytes rawTxt _ = TE.encodeUtf8 rawTxt

-- Pure deterministic interpreters (Zero IO)

-- | Mock environment supplied to 'runPolicyPure' and 'runPolicyPureWith' for zero-IO policy tests.
data PureEnv = PureEnv
  { peDictionary :: !Dictionary
  , peRequestContext :: !RequestContext
  , peTimestamp :: !UTCTime
  , peChallengePins :: !(Map ByteString TargetId)
  , peTargetHealth :: !(Map TargetId TargetHealth)
  , peMockMux :: MuxPlan -> Either Text Packet
  , peReverseCoa :: Maybe ClientId -> Packet -> Either Text Packet
  , peSpoolAccounting :: TargetId -> Packet -> Either Text ()
  , peDiscoverForward :: Text -> [Text] -> Packet -> Either Text Packet
  , peLookupUser :: BackendId -> Text -> Either Text (Maybe UserRecord)
  , peVerifyExternal :: BackendId -> ExternalAuthCheck -> Either Text AuthOutcome
  , peQueryAttrs :: BackendId -> Text -> [(Text, Text)] -> Either Text (Map Text Text)
  }

-- | Construct a baseline 't:PureEnv' with empty pin/mock tables and rejecting default verifiers.
defaultPureEnv :: Dictionary -> RequestContext -> UTCTime -> PureEnv
defaultPureEnv dict ctx ts =
  PureEnv
    { peDictionary = dict
    , peRequestContext = ctx
    , peTimestamp = ts
    , peChallengePins = Map.empty
    , peTargetHealth = Map.empty
    , peMockMux = \_ -> Left "No mock mux configured"
    , peReverseCoa = \_ _ -> Left "No mock reverse CoA handler configured"
    , peSpoolAccounting = \_ _ -> Right ()
    , peDiscoverForward = \_ _ _ -> Left "No mock dynamic discovery configured"
    , peLookupUser = \_ _ -> Right Nothing
    , peVerifyExternal = \_ _ -> Right (AuthRejected (Just "No mock verifier configured"))
    , peQueryAttrs = \_ _ _ -> Right Map.empty
    }

-- | Recorded side-effect trace emitted by 'runPolicyPure' / 'runPolicyPureWith'.
data PureTrace = PureTrace
  { ptLogs :: ![(LogLevel, Text, [(Text, Text)])]
  , ptCounters :: ![(Text, Int64, [(Text, Text)])]
  , ptSpanAttrs :: ![(Text, Text)]
  , ptSavedPins :: ![(ByteString, TargetId)]
  , ptMuxPlans :: ![MuxPlan]
  , ptSpooled :: ![(TargetId, Packet)]
  , ptBackendLookups :: ![(BackendId, Text)]
  , ptExternalChecks :: ![(BackendId, ExternalAuthCheck)]
  }
  deriving stock (Show)

-- | Empty 't:PureTrace' with no recorded events.
emptyPureTrace :: PureTrace
emptyPureTrace = PureTrace [] [] [] [] [] [] [] []

-- | Pure deterministic interpreter for standard 'Policy' (zero IO).
runPolicyPure :: PureEnv -> Policy -> Packet -> (PacketDecision, PureTrace)
runPolicyPure = runPolicyPureWith absurdExt

-- | Pure deterministic interpreter for an extensible 'PolicyExt' with a pure handler for @ext@.
runPolicyPureWith ::
  (forall x. ext x -> x) ->
  PureEnv ->
  PolicyExt ext ->
  Packet ->
  (PacketDecision, PureTrace)
runPolicyPureWith runExt env policy pkt = go (peChallengePins env) emptyPureTrace (policy pkt)
  where
    go _ tr (Pure dec) =
      ( dec
      , tr
          { ptLogs = reverse (ptLogs tr)
          , ptCounters = reverse (ptCounters tr)
          , ptSpanAttrs = reverse (ptSpanAttrs tr)
          , ptSavedPins = reverse (ptSavedPins tr)
          , ptMuxPlans = reverse (ptMuxPlans tr)
          , ptSpooled = reverse (ptSpooled tr)
          , ptBackendLookups = reverse (ptBackendLookups tr)
          , ptExternalChecks = reverse (ptExternalChecks tr)
          }
      )
    go pins tr (Bind instr k) =
      case instr of
        GetDictionary -> go pins tr (k (peDictionary env))
        GetRequestContext -> go pins tr (k (peRequestContext env))
        GetTimestamp -> go pins tr (k (peTimestamp env))
        GetTargetHealth tid ->
          go pins tr (k (Map.findWithDefault TargetHealthy tid (peTargetHealth env)))
        LookupChallengePin st -> go pins tr (k (Map.lookup st pins))
        SaveChallengePin st tid ->
          go (Map.insert st tid pins) tr {ptSavedPins = (st, tid) : ptSavedPins tr} (k ())
        LogEvent lvl msg attrs ->
          go pins tr {ptLogs = (lvl, msg, attrs) : ptLogs tr} (k ())
        IncCounter name delta attrs ->
          go pins tr {ptCounters = (name, delta, attrs) : ptCounters tr} (k ())
        AddSpanAttr kA vA ->
          go pins tr {ptSpanAttrs = (kA, vA) : ptSpanAttrs tr} (k ())
        MultiplexTargets plan ->
          go pins tr {ptMuxPlans = plan : ptMuxPlans tr} (k (peMockMux env plan))
        ForwardReverseCoa mCid _ revPkt ->
          go pins tr (k (peReverseCoa env mCid revPkt))
        SpoolAccounting tid spPkt ->
          go pins tr {ptSpooled = (tid, spPkt) : ptSpooled tr} (k (peSpoolAccounting env tid spPkt))
        DiscoverForward realm svcs dpPkt ->
          go pins tr (k (peDiscoverForward env realm svcs dpPkt))
        TerminateEap _ _ ->
          go pins tr (k (DecisionReject [RawAvp 18 "Local EAP termination requires IO runtime"]))
        LookupUser bid u ->
          go pins tr {ptBackendLookups = (bid, u) : ptBackendLookups tr} (k (peLookupUser env bid u))
        VerifyExternal bid chk ->
          go pins tr {ptExternalChecks = (bid, chk) : ptExternalChecks tr} (k (peVerifyExternal env bid chk))
        QueryAttrs bid key params ->
          go pins tr {ptBackendLookups = (bid, key) : ptBackendLookups tr} (k (peQueryAttrs env bid key params))
        LiftExt e ->
          go pins tr (k (runExt e))

-- ============================================================================
-- RFC 8559 — Dynamic Authorization Proxying in RADIUS
-- ============================================================================

-- | Target routing key extracted from a @CoA-Request@ or @Disconnect-Request@
-- per RFC 8559 §3 precedence order.
data DynAuthTargetKey
  = DynAuthOperatorNasId !Text
  -- ^ @Operator-NAS-Identifier@ (Short Extended @241.8@, highest precedence).
  | DynAuthOperatorName !Text
  -- ^ @Operator-Name@ (Attr @126@).
  | DynAuthNasIdentifier !Text
  -- ^ @NAS-Identifier@ (Attr @32@).
  | DynAuthNasIpAddress !Text
  -- ^ @NAS-IP-Address@ (Attr @4@, formatted as dotted-quad IPv4 text).
  | DynAuthNasIpv6Address !Text
  -- ^ @NAS-IPv6-Address@ (Attr @95@, formatted as canonical IPv6 text).
  deriving stock (Eq, Ord, Show)

-- | Return the raw textual lookup key of a 't:DynAuthTargetKey'.
dynAuthTargetKeyText :: DynAuthTargetKey -> Text
dynAuthTargetKeyText (DynAuthOperatorNasId t) = t
dynAuthTargetKeyText (DynAuthOperatorName t) = t
dynAuthTargetKeyText (DynAuthNasIdentifier t) = t
dynAuthTargetKeyText (DynAuthNasIpAddress t) = t
dynAuthTargetKeyText (DynAuthNasIpv6Address t) = t

-- | Extract all present RFC 8559 §3 routing keys from a RADIUS packet in strict
-- precedence order:
--
--   1. @Operator-NAS-Identifier@ (@241.8@)
--   2. @Operator-Name@ (@126@)
--   3. @NAS-Identifier@ (@32@)
--   4. @NAS-IP-Address@ (@4@)
--   5. @NAS-IPv6-Address@ (@95@)
extractDynAuthTargetKeys :: Dictionary -> Packet -> [DynAuthTargetKey]
extractDynAuthTargetKeys dict pkt =
  catMaybes
    [ DynAuthOperatorNasId <$> getTextAttr "Operator-NAS-Identifier"
    , DynAuthOperatorName <$> getTextAttr "Operator-Name"
    , DynAuthNasIdentifier <$> getTextAttr "NAS-Identifier"
    , DynAuthNasIpAddress <$> getTextAttr "NAS-IP-Address"
    , DynAuthNasIpv6Address <$> getTextAttr "NAS-IPv6-Address"
    ]
  where
    getTextAttr name =
      case getAttrByName dict name pkt of
        Right (Just av) ->
          let txt = T.strip (formatAttrValue dict name av)
           in if T.null txt then Nothing else Just txt
        _ -> Nothing

-- | Extract the single highest-precedence RFC 8559 §3 routing key, if any.
extractDynAuthTargetKey :: Dictionary -> Packet -> Maybe DynAuthTargetKey
extractDynAuthTargetKey dict = listToMaybe . extractDynAuthTargetKeys dict

-- | RFC 5176 / RFC 8559 @Error-Cause@ value @503@ (@Session Context Not Found@).
errorCauseSessionNotFound :: Word32
errorCauseSessionNotFound = 503

-- | RFC 5176 / RFC 8559 @Error-Cause@ value @506@ (@Resources Unavailable@).
errorCauseResourcesUnavailable :: Word32
errorCauseResourcesUnavailable = 506

-- | RFC 8559 §4 @Error-Cause@ value @509@ (@Proxy Processing Error@).
errorCauseProxyProcessingError :: Word32
errorCauseProxyProcessingError = 509

-- | Build the raw AVP list containing RFC 5176 / RFC 8559 @Error-Cause@ (Attr 101).
dynAuthNakAvps :: Dictionary -> Word32 -> [RawAvp]
dynAuthNakAvps dict cause =
  let dummy = Packet CoANak 0 (Authenticator (BS.replicate 16 0)) []
   in case setAttrByName dict "Error-Cause" (ValWord32 cause) dummy of
        Right p -> pktAvps p
        Left _ ->
          [ RawAvp
              101
              ( BS.pack
                  [ fromIntegral (cause `shiftR` 24)
                  , fromIntegral (cause `shiftR` 16)
                  , fromIntegral (cause `shiftR` 8)
                  , fromIntegral cause
                  ]
              )
          ]

-- | Build a 'DecisionReject' carrying an RFC 8559 @Error-Cause@ attribute.
-- 'Airdash.Mux.realiseDecision' maps 'DecisionReject' to @CoA-NAK@ for
-- @CoA-Request@ and @Disconnect-NAK@ for @Disconnect-Request@ while echoing
-- inbound @Proxy-State@.
dynAuthNakDecision :: Dictionary -> Word32 -> PacketDecision
dynAuthNakDecision dict cause = DecisionReject (dynAuthNakAvps dict cause)

-- | Pure RFC 8559 Dynamic Authorization proxy routing combinator.
--
-- Evaluates candidate target keys in RFC 8559 §3 precedence order against
-- @nasTargets@ (falling back to @mDefaultTarget@):
--
--   * Non-@CoA-Request@ \/ non-@Disconnect-Request@ packets are dropped.
--   * If no target matches, returns 'dynAuthNakDecision' with @503@
--     (@Session Context Not Found@).
--   * If @healthAware@ is @True@ and the matched target is 'TargetDead'
--     (including administratively drained upstreams), returns 'dynAuthNakDecision'
--     with @506@ (@Resources Unavailable@).
--   * Otherwise emits a single-target 'DecisionMux' with 'mpAddProxyState'
--     controlled by @addProxyState@.
routeDynAuthByNas ::
  Map Text TargetId ->
  Maybe TargetId ->
  Bool ->
  Bool ->
  PolicyExt ext
routeDynAuthByNas nasTargets mDefaultTarget healthAware addProxyState pkt
  | pktCode pkt /= CoARequest && pktCode pkt /= DisconnectRequest =
      pure (DecisionDrop "dyn_auth_proxy only accepts CoA-Request or Disconnect-Request")
  | otherwise = do
      dict <- getDictionary
      let keys = extractDynAuthTargetKeys dict pkt
          matched =
            case [ (k, tid) | k <- keys, Just tid <- [Map.lookup (dynAuthTargetKeyText k) nasTargets] ] of
              ((k, tid) : _) -> Just (Just k, tid)
              [] -> fmap (Nothing,) mDefaultTarget
      case matched of
        Nothing -> do
          logEvent LogWarn "RFC 8559 dynamic authorization target not found" []
          incCounter "airdash.dyn_auth_proxy.unroutable" 1 []
          pure (dynAuthNakDecision dict errorCauseSessionNotFound)
        Just (mKey, tid) -> do
          maybe (pure ()) (\k -> addSpanAttr "airdash.dyn_auth.target_key" (dynAuthTargetKeyText k)) mKey
          addSpanAttr "airdash.dyn_auth.target" (unTargetId tid)
          health <- if healthAware then queryTargetHealth tid else pure TargetHealthy
          if health == TargetDead
            then do
              logEvent LogWarn ("RFC 8559 target unavailable/drained: " <> unTargetId tid) []
              incCounter "airdash.dyn_auth_proxy.unavailable" 1 [("target", unTargetId tid)]
              pure (dynAuthNakDecision dict errorCauseResourcesUnavailable)
            else
              pure $
                DecisionMux
                  MuxPlan
                    { mpTargets = [tid]
                    , mpResponsePolicy = PrimaryOnly tid
                    , mpPostDecision = CancelRemaining
                    , mpRequestPacket = pkt
                    , mpStripDecoration = False
                    , mpUseStatePinning = False
                    , mpAddProxyState = addProxyState
                    }
