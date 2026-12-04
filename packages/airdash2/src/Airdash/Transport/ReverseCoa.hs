{-# LANGUAGE OverloadedStrings #-}

-- |
-- Module      : Airdash.Transport.ReverseCoa
-- Description : draft-ietf-radext-reverse-coa-08 connection registry and session-affinity router
-- Copyright   : (c) Paul Bennett
-- License     : Apache-2.0
--
-- Tracks live peer-initiated RadSec TLS connections for clients with
-- @reverse_coa: true@, maintains a bounded @Acct-Session-Id -> ClientId@
-- affinity table, and dispatches server-originated @CoA-Request@ and
-- @Disconnect-Request@ packets backwards over existing RadSec tunnels with
-- round-robin selection across multiple concurrent connections per client.
module Airdash.Transport.ReverseCoa
  ( ReverseCoaRegistry
  , newReverseCoaRegistry
  , registerReverseCoaConn
  , unregisterReverseCoaConn
  , recordSessionAffinity
  , lookupSessionClient
  , reverseCoaActiveConnCount
  , sendReverseCoaPacket
  , buildReverseCoaNak502
  ) where

import Control.Concurrent.STM
import Data.Map.Strict (Map)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Data.Word (Word64)
import GHC.Clock (getMonotonicTimeNSec)
import Network.ProtoDict.Types (Dictionary)
import Network.Radius'.Attribute (setAttrByName)
import Network.Radius'.Crypto
  ( finalizeRequest
  , finalizeResponse
  , hasMessageAuthenticator
  , verifyResponseAuth
  )
import Network.Radius'.Types
import Airdash.Transport.Stream (BidirectionalStreamHandle (..))
import Airdash.Types (ClientDef (..), ClientId (..))

-- | Registry of active reverse-CoA-capable RadSec connections keyed by 't:ClientId',
-- paired with a bounded @Acct-Session-Id -> ClientId@ affinity cache.
data ReverseCoaRegistry = ReverseCoaRegistry
  { rcrNextConnId :: !(TVar Int)
  , rcrConnections :: !(TVar (Map ClientId [(Int, BidirectionalStreamHandle)]))
  , rcrRoundRobin :: !(TVar (Map ClientId Int))
  , rcrSessionAffinity :: !(TVar (Map Text (ClientId, Word64)))
  }

maxSessionAffinityEntries :: Int
maxSessionAffinityEntries = 65536

-- | Create an empty 't:ReverseCoaRegistry'.
newReverseCoaRegistry :: IO ReverseCoaRegistry
newReverseCoaRegistry =
  ReverseCoaRegistry
    <$> newTVarIO 0
    <*> newTVarIO Map.empty
    <*> newTVarIO Map.empty
    <*> newTVarIO Map.empty

-- | Register an accepted reverse-CoA-enabled RadSec 't:BidirectionalStreamHandle'
-- under @cid@, returning its unique connection token for deregistration.
registerReverseCoaConn ::
  ReverseCoaRegistry ->
  ClientId ->
  BidirectionalStreamHandle ->
  IO Int
registerReverseCoaConn reg cid handle = atomically $ do
  connId <- readTVar (rcrNextConnId reg)
  writeTVar (rcrNextConnId reg) (connId + 1)
  modifyTVar' (rcrConnections reg) $
    Map.insertWith (\new old -> old <> new) cid [(connId, handle)]
  pure connId

-- | Deregister a previously registered RadSec connection handle on close.
unregisterReverseCoaConn :: ReverseCoaRegistry -> ClientId -> Int -> IO ()
unregisterReverseCoaConn reg cid connId = atomically $
  modifyTVar' (rcrConnections reg) $
    Map.update
      ( \xs ->
          let remaining = filter (\(i, _) -> i /= connId) xs
           in if null remaining then Nothing else Just remaining
      )
      cid

-- | Record @Acct-Session-Id -> ClientId@ affinity for reverse CoA routing when
-- a reverse-CoA-enabled RadSec client sends an Access or Accounting packet.
recordSessionAffinity :: ReverseCoaRegistry -> Text -> ClientId -> IO ()
recordSessionAffinity reg sessionId cid = do
  nowNs <- getMonotonicTimeNSec
  atomically $ do
    m <- readTVar (rcrSessionAffinity reg)
    let cleaned =
          if Map.size m >= maxSessionAffinityEntries
            then
              let cutoff = if nowNs > 3_600_000_000_000 then nowNs - 3_600_000_000_000 else 0
                  pruned = Map.filter (\(_, ts) -> ts >= cutoff) m
               in if Map.size pruned >= maxSessionAffinityEntries then Map.empty else pruned
            else m
    writeTVar (rcrSessionAffinity reg) (Map.insert sessionId (cid, nowNs) cleaned)

-- | Look up the 't:ClientId' associated with an @Acct-Session-Id@.
lookupSessionClient :: ReverseCoaRegistry -> Text -> IO (Maybe ClientId)
lookupSessionClient reg sessionId =
  fmap fst . Map.lookup sessionId <$> readTVarIO (rcrSessionAffinity reg)

-- | Return the number of currently registered active reverse-CoA RadSec
-- connections for @cid@.
reverseCoaActiveConnCount :: ReverseCoaRegistry -> ClientId -> IO Int
reverseCoaActiveConnCount reg cid = do
  entries <- Map.findWithDefault [] cid <$> readTVarIO (rcrConnections reg)
  aliveFlags <- mapM (bshIsAlive . snd) entries
  pure (length (filter id aliveFlags))

-- | Select an active reverse-CoA RadSec connection for @client@ (round-robin
-- across concurrent connections, lazily pruning dead handles), sign @reqPkt@
-- with @cdSecret client@, send it backwards down the TLS tunnel, and verify
-- the returned ACK/NAK packet.
sendReverseCoaPacket ::
  ReverseCoaRegistry ->
  Dictionary ->
  ClientDef ->
  Packet ->
  Int ->
  IO (Either Text Packet)
sendReverseCoaPacket reg dict client reqPkt timeoutMs
  | not (cdReverseCoa client) =
      pure (Left ("Client '" <> unClientId (cdId client) <> "' does not have reverse_coa enabled"))
  | pktCode reqPkt /= CoARequest && pktCode reqPkt /= DisconnectRequest =
      pure (Left ("Reverse CoA only supports CoA-Request and Disconnect-Request, got " <> T.pack (show (pktCode reqPkt))))
  | otherwise = do
      let cid = cdId client
      entries <- Map.findWithDefault [] cid <$> readTVarIO (rcrConnections reg)
      aliveEntries <- filterAliveEntries reg cid entries
      case aliveEntries of
        [] ->
          pure (Left ("No active reverse-CoA RadSec connection for client '" <> unClientId cid <> "'"))
        _ -> do
          idx <- atomically $ do
            m <- readTVar (rcrRoundRobin reg)
            let cur = Map.findWithDefault 0 cid m
            writeTVar (rcrRoundRobin reg) (Map.insert cid (cur + 1) m)
            pure cur
          let (_, handle) = aliveEntries !! (idx `mod` length aliveEntries)
              secret = cdSecret client
              needMa = hasMessageAuthenticator dict reqPkt
              buildOut pid =
                pure $
                  finalizeRequest
                    dict
                    secret
                    needMa
                    reqPkt
                      { pktId = pid
                      , pktAuthenticator = zeroAuthenticator
                      }
              validateResp outPkt respPkt =
                isExpectedCoaReply (pktCode outPkt) (pktCode respPkt)
                  && verifyResponseAuth secret (pktAuthenticator outPkt) respPkt
          bshSendRequest handle timeoutMs buildOut validateResp
  where
    isExpectedCoaReply DisconnectRequest c = c == DisconnectAck || c == DisconnectNak
    isExpectedCoaReply CoARequest c = c == CoAAck || c == CoANak
    isExpectedCoaReply _ _ = False

filterAliveEntries ::
  ReverseCoaRegistry ->
  ClientId ->
  [(Int, BidirectionalStreamHandle)] ->
  IO [(Int, BidirectionalStreamHandle)]
filterAliveEntries _ _ [] = pure []
filterAliveEntries reg cid entries = do
  checked <- mapM (\e@(_, h) -> (,e) <$> bshIsAlive h) entries
  let (alive, dead) = foldr (\(ok, e) (a, d) -> if ok then (e : a, d) else (a, e : d)) ([], []) checked
  mapM_ (\(deadId, _) -> unregisterReverseCoaConn reg cid deadId) dead
  pure alive

-- | Build an authenticated @CoA-NAK@ or @Disconnect-NAK@ containing RFC 5176 /
-- @draft-ietf-radext-reverse-coa-08@ §6.1 @Error-Cause = 502@ (@"Request Not Routable"@).
buildReverseCoaNak502 ::
  Dictionary ->
  SharedSecret ->
  Bool ->
  Packet ->
  [RawAvp] ->
  Packet
buildReverseCoaNak502 dict secret needMa reqPkt extraAvps =
  let nakCode = if pktCode reqPkt == DisconnectRequest then DisconnectNak else CoANak
      baseNak =
        either (const (Packet nakCode (pktId reqPkt) (pktAuthenticator reqPkt) extraAvps)) id $
          setAttrByName dict "Error-Cause" (ValWord32 502) $
            Packet nakCode (pktId reqPkt) (pktAuthenticator reqPkt) extraAvps
   in finalizeResponse dict secret (pktAuthenticator reqPkt) needMa baseNak
