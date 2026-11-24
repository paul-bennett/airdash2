{-# LANGUAGE GADTs #-}
{-# LANGUAGE OverloadedStrings #-}

module Airdash.Policy
  ( -- * Pure Operational RadiusM Monad
    RadiusInstr (..)
  , RadiusM (..)
  , Policy
  , liftInstr
  , getDictionary
  , getRequestContext
  , getTimestamp
  , lookupChallengePin
  , saveChallengePin
  , logEvent
  , incCounter
  , addSpanAttr
  , forwardTo
  , multiplexTo

    -- * Pure Deterministic Interpreter (Zero IO)
  , PureEnv (..)
  , PureTrace (..)
  , emptyPureTrace
  , runPolicyPure
  ) where

import Control.Monad (ap)
import Data.ByteString (ByteString)
import Data.Int (Int64)
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Time (UTCTime)
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Types (Packet)
import Airdash.Types

-- | Pure operational instruction GADT for RADIUS policies (zero IO).
data RadiusInstr a where
  GetDictionary :: RadiusInstr Dictionary
  GetRequestContext :: RadiusInstr RequestContext
  GetTimestamp :: RadiusInstr UTCTime
  LookupChallengePin :: !ByteString -> RadiusInstr (Maybe TargetId)
  SaveChallengePin :: !ByteString -> !TargetId -> RadiusInstr ()
  LogEvent :: !LogLevel -> !Text -> ![(Text, Text)] -> RadiusInstr ()
  IncCounter :: !Text -> !Int64 -> ![(Text, Text)] -> RadiusInstr ()
  AddSpanAttr :: !Text -> !Text -> RadiusInstr ()
  MultiplexTargets :: !MuxPlan -> RadiusInstr (Either Text Packet)

data RadiusM a where
  Pure :: a -> RadiusM a
  Bind :: RadiusInstr x -> (x -> RadiusM a) -> RadiusM a

instance Functor RadiusM where
  fmap f (Pure a) = Pure (f a)
  fmap f (Bind instr k) = Bind instr (fmap f . k)

instance Applicative RadiusM where
  pure = Pure
  (<*>) = ap

instance Monad RadiusM where
  Pure a >>= f = f a
  Bind instr k >>= f = Bind instr (\x -> k x >>= f)

-- | Pure packet handling policy function (zero IO).
type Policy = Packet -> RadiusM PacketDecision

liftInstr :: RadiusInstr a -> RadiusM a
liftInstr instr = Bind instr Pure

getDictionary :: RadiusM Dictionary
getDictionary = liftInstr GetDictionary

getRequestContext :: RadiusM RequestContext
getRequestContext = liftInstr GetRequestContext

getTimestamp :: RadiusM UTCTime
getTimestamp = liftInstr GetTimestamp

lookupChallengePin :: ByteString -> RadiusM (Maybe TargetId)
lookupChallengePin = liftInstr . LookupChallengePin

saveChallengePin :: ByteString -> TargetId -> RadiusM ()
saveChallengePin st tid = liftInstr (SaveChallengePin st tid)

logEvent :: LogLevel -> Text -> [(Text, Text)] -> RadiusM ()
logEvent lvl msg attrs = liftInstr (LogEvent lvl msg attrs)

incCounter :: Text -> Int64 -> [(Text, Text)] -> RadiusM ()
incCounter name delta attrs = liftInstr (IncCounter name delta attrs)

addSpanAttr :: Text -> Text -> RadiusM ()
addSpanAttr k v = liftInstr (AddSpanAttr k v)

-- | Query a single target synchronously inside a multi-step 'RadiusM' policy.
forwardTo :: TargetId -> Packet -> RadiusM (Either Text Packet)
forwardTo tid pkt =
  multiplexTo
    MuxPlan
      { mpTargets = [tid]
      , mpResponsePolicy = PrimaryOnly tid
      , mpPostDecision = CancelRemaining
      , mpRequestPacket = pkt
      , mpStripDecoration = False
      , mpUseStatePinning = True
      , mpAddProxyState = False
      }

-- | Execute a concurrent multiplexing fan-out inside a multi-step 'RadiusM' policy.
multiplexTo :: MuxPlan -> RadiusM (Either Text Packet)
multiplexTo = liftInstr . MultiplexTargets

-- Pure deterministic interpreter for 100% IO-free unit & property testing

data PureEnv = PureEnv
  { peDictionary :: !Dictionary
  , peRequestContext :: !RequestContext
  , peTimestamp :: !UTCTime
  , peChallengePins :: !(Map ByteString TargetId)
  , peMockMux :: MuxPlan -> Either Text Packet
  }

data PureTrace = PureTrace
  { ptLogs :: ![(LogLevel, Text, [(Text, Text)])]
  , ptCounters :: ![(Text, Int64, [(Text, Text)])]
  , ptSpanAttrs :: ![(Text, Text)]
  , ptSavedPins :: ![(ByteString, TargetId)]
  , ptMuxPlans :: ![MuxPlan]
  }
  deriving stock (Show)

emptyPureTrace :: PureTrace
emptyPureTrace = PureTrace [] [] [] [] []

runPolicyPure :: PureEnv -> Policy -> Packet -> (PacketDecision, PureTrace)
runPolicyPure env policy pkt = go (peChallengePins env) emptyPureTrace (policy pkt)
  where
    go _ tr (Pure dec) =
      ( dec
      , tr
          { ptLogs = reverse (ptLogs tr)
          , ptCounters = reverse (ptCounters tr)
          , ptSpanAttrs = reverse (ptSpanAttrs tr)
          , ptSavedPins = reverse (ptSavedPins tr)
          , ptMuxPlans = reverse (ptMuxPlans tr)
          }
      )
    go pins tr (Bind instr k) =
      case instr of
        GetDictionary -> go pins tr (k (peDictionary env))
        GetRequestContext -> go pins tr (k (peRequestContext env))
        GetTimestamp -> go pins tr (k (peTimestamp env))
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
