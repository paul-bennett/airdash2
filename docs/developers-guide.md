# Airdash2 Developer's Guide: Writing RADIUS Policies

Airdash2 is built around a **pure functional core and imperative shell**. Every packet-handling policy — whether compiled from YAML or hand-written in Haskell — is a pure function returning a program in the operational monad `RadiusM ext PacketDecision`.

Because policies never perform raw `IO`, they can:

- Act as a **proxy**, a **concurrent fan-out multiplexer**, an **end authentication server** (`Access-Accept` / `Access-Reject` / `Access-Challenge`), or any hybrid combination on a per-packet basis.
- Query external databases and directories (files, REST APIs, SQL, LDAP, Redis) through declarative instructions interpreted at the runtime edge.
- Be tested **100% deterministically in pure code** — including property-based tests with Hedgehog — with zero sockets, zero mock servers, and zero flaky clocks.

This guide walks through **eight distinct approaches** to writing policies, ordered from least code to maximum expressive power, along with a comparison matrix and a complete testing guide.

---

## Table of Contents

1. [Choosing an Approach](#1-choosing-an-approach)
2. [Core Concepts: `RadiusM`, `Policy`, `PolicyExt`, and `PacketDecision`](#2-core-concepts-radiusm-policy-policyext-and-packetdecision)
3. [Approach 1: Declarative YAML Routes (Zero Haskell)](#3-approach-1-declarative-yaml-routes-zero-haskell)
4. [Approach 2: Composable Pipeline Combinators (`Airdash.Pipeline`)](#4-approach-2-composable-pipeline-combinators-airdashpipeline)
5. [Approach 3: Direct Pure `Policy` + Compile-Time TH Bindings](#5-approach-3-direct-pure-policy--compile-time-th-bindings)
6. [Approach 4: Multi-Step Orchestration & `Access-Challenge` Flows](#6-approach-4-multi-step-orchestration--access-challenge-flows)
7. [Approach 5: End-Server Authentication with Built-In `AuthBackend` Instructions](#7-approach-5-end-server-authentication-with-built-in-authbackend-instructions)
8. [Approach 6: Writing Custom `AuthBackendDriver` Implementations (SQL, LDAP, Redis)](#8-approach-6-writing-custom-authbackenddriver-implementations-sql-ldap-redis)
9. [Approach 7: Open Custom Domain Effects via `PolicyExt ext` (`liftExt`)](#9-approach-7-open-custom-domain-effects-via-policyext-ext-liftext)
10. [Approach 8: Custom Streaming Fan-Out Reducers & Attribute Mergers](#10-approach-8-custom-streaming-fan-out-reducers--attribute-mergers)
11. [Testing Policies Purely (Unit Tests & Hedgehog Properties)](#11-testing-policies-purely-unit-tests--hedgehog-properties)
12. [Embedding and Running Custom Policies in Production](#12-embedding-and-running-custom-policies-in-production)

---

## 1. Choosing an Approach

| Approach | Code Required | Hot-Reloadable (`SIGHUP`) | End-Server Auth | External DB / Directory | Custom Effect Types | Best For |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Declarative YAML** | YAML only | Yes | Yes (`file` / `rest`) | File & REST JSON | No | Operations teams, standard routing, fan-out, and file/REST auth |
| **2. `Airdash.Pipeline` Combinators** | Low Haskell | Via `setCustomPolicy` | Yes (`RouteAuthenticate`) | Registered backends | No | Programmatically generated route tables in Haskell |
| **3. Direct `Policy` + TH Bindings** | Medium Haskell | Via `setCustomPolicy` | Yes (`DecisionAccept`/`Reject`) | Registered backends | No | Type-safe attribute logic, custom business rules, NAI manipulation |
| **4. Multi-Step `RadiusM` Orchestration** | Medium Haskell | Via `setCustomPolicy` | Yes (`DecisionRespond`) | Registered backends | No | Fallback chains, call-out enrichment, custom `Access-Challenge` / 2FA |
| **5. Built-In `AuthBackend` Calls** | Medium Haskell | Via `setCustomPolicy` | Yes (`lookupUser` / `verifyExternal` / `queryAttrs`) | File, REST, or custom drivers | No | Hybrid proxy + local auth (e.g., local DB first, proxy fallback) |
| **6. Custom `AuthBackendDriver`** | Medium Haskell (`IO` edge) | Via `registerBackend` | Yes | SQL, LDAP, Redis, gRPC, HSM | No | Plugging enterprise identity stores into YAML or Haskell policies |
| **7. Open `PolicyExt ext` GADT** | Higher Haskell | Restart / custom wrapper | Yes | Anything (strongly typed) | **Yes** | Domain-specific queries (billing quotas, tenant VLANs, fraud scoring) |
| **8. Custom `ResponsePolicy` / `AttrMergePolicy`** | Medium Haskell | Via `setCustomPolicy` | Proxy / Mux | Upstream RADIUS peers | Optional | Weighted quorum, custom AVP conflict resolution, telemetry-driven cuts |

You can freely **mix approaches** in the same server — for example, calling `compileRoutes` as a fallback inside a custom `PolicyExt` function, or using `authenticateLocally` for one realm while proxying another.

---

## 2. Core Concepts: `RadiusM`, `Policy`, `PolicyExt`, and `PacketDecision`

In `Airdash.Policy`:

```haskell
-- Extensible pure policy parameterized by a custom effect GADT `ext`:
type PolicyExt ext = Packet -> RadiusM ext PacketDecision

-- Standard policy with no custom effects (`NoExt` is uninhabited):
type Policy = PolicyExt NoExt
```

Every policy takes an inbound `Packet` and returns a `RadiusM ext PacketDecision` program.

### Available `PacketDecision` Values

| Constructor | Wire Behavior |
| :--- | :--- |
| `DecisionAccept [RawAvp]` | Immediately sends `Access-Accept` (signed with the client's shared secret and `Message-Authenticator` if required). |
| `DecisionReject [RawAvp]` | Immediately sends `Access-Reject` with the supplied AVPs (e.g., `Reply-Message`). |
| `DecisionRespond Packet` | Sends an arbitrary RADIUS response packet (e.g., `Access-Challenge`, `Accounting-Response`, `CoA-ACK`, or a modified upstream reply). |
| `DecisionMux MuxPlan` | Dispatches the packet to one or more upstreams according to `MuxPlan` (`ResponsePolicy`, `PostDecisionMode`, re-keying, `State` pinning, `Proxy-State`). |
| `DecisionDrop Text` | Silently drops the packet and records the reason in OpenTelemetry logs/metrics. |

### Built-In `RadiusM` Instructions

| Smart Constructor | Type | Purpose |
| :--- | :--- | :--- |
| `getDictionary` | `RadiusM ext Dictionary` | Active compiled RADIUS dictionary |
| `getRequestContext` | `RadiusM ext RequestContext` | Client definition, shared secret, peer IP/port, transport, listener role |
| `getTimestamp` | `RadiusM ext UTCTime` | Current UTC time (injectable in pure tests) |
| `lookupChallengePin` | `ByteString -> RadiusM ext (Maybe TargetId)` | Check if a `State` token is pinned to an upstream |
| `saveChallengePin` | `ByteString -> TargetId -> RadiusM ext ()` | Pin a `State` token to an upstream |
| `logEvent` | `LogLevel -> Text -> [(Text, Text)] -> RadiusM ext ()` | Emit a trace-correlated OTel log record |
| `incCounter` | `Text -> Int64 -> [(Text, Text)] -> RadiusM ext ()` | Increment a custom OTel counter |
| `addSpanAttr` | `Text -> Text -> RadiusM ext ()` | Attach an attribute to the current request's OTel server span |
| `forwardTo` | `TargetId -> Packet -> RadiusM ext (Either Text Packet)` | Single-target call-out inside a multi-step policy |
| `multiplexTo` | `MuxPlan -> RadiusM ext (Either Text Packet)` | Multi-target fan-out inside a multi-step policy |
| `lookupUser` | `BackendId -> Text -> RadiusM ext (Either Text (Maybe UserRecord))` | Fetch a user record from a registered `AuthBackendDriver` |
| `verifyExternal` | `BackendId -> ExternalAuthCheck -> RadiusM ext (Either Text AuthOutcome)` | Delegate credential verification (e.g., LDAP bind, REST `/verify`) |
| `queryAttrs` | `BackendId -> Text -> [(Text, Text)] -> RadiusM ext (Either Text (Map Text Text))` | Query dynamic authorization attributes |
| `liftExt` | `ext a -> RadiusM ext a` | Invoke a user-defined custom effect constructor |

---

## 3. Approach 1: Declarative YAML Routes (Zero Haskell)

When you do not need custom Haskell logic, `Airdash.Config` compiles YAML `routes:` directly into a pure `Policy` via `compileRoutes`, and `SIGHUP` hot-reloads the configuration atomically.

A single YAML file can combine **local end-server authentication** (`type: authenticate`), **static accept/reject/drop rules**, and **multi-target proxying** (`type: forward` / `type: mux`).

```yaml
backends:
  # Local YAML/JSON user file (supports PAP plain/sha256/salted-sha256 and CHAP)
  - id: staff-file
    type: file
    path: /etc/airdash2/users.yaml

  # External REST JSON auth & authorization service
  - id: corp-idp
    type: rest
    base_url: http://127.0.0.1:8080/radius-auth
    timeout_ms: 1500
    headers:
      Authorization: "Bearer ${IDP_TOKEN}"

routes:
  # 1. Authenticate local staff directly without proxying
  - name: local-staff-auth
    match:
      packet_codes: [access-request]
      realm_exact: staff.example.com
    action:
      type: authenticate
      backend: staff-file
      mode: lookup                # Fetch UserRecord & verify PAP/CHAP in Haskell
      reply_attrs:
        - { op: add, attr: Session-Timeout, value: "3600" }

  # 2. Delegate password verification to an external REST/LDAP bridge
  - name: corp-external-auth
    match:
      packet_codes: [access-request]
      realm_exact: corp.example.com
    action:
      type: authenticate
      backend: corp-idp
      mode: external_verify       # POST /verify with PAP or CHAP payload

  # 3. Reject suspended guest realms locally
  - name: block-suspended
    match:
      packet_codes: [access-request]
      realm_suffix: suspended.example.com
    action:
      type: reject
      reply_attrs:
        - { op: set, attr: Reply-Message, value: "Realm suspended" }

  # 4. Proxy everything else with concurrent fan-out and shadow draining
  - name: default-roaming-proxy
    match:
      packet_codes: [access-request]
    transforms:
      - { op: add, attr: Operator-Name, value: "1isp.example.com" }
    action:
      type: forward
      targets: [primary-radsec, shadow-udp]
      response_policy: primary_only
      post_decision:
        mode: drain_in_background
        max_concurrent: 64
      strip_decoration: true
      state_pinning: true
      proxy_state: true
```

### User Store File Format (`users.yaml`)

```yaml
users:
  alice@staff.example.com:
    # Preferred for PAP: salted SHA-256 ("salted-sha256:<salt>:<hex>")
    password_hash: "salted-sha256:s1:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    # Optional cleartext secret (required only if verifying CHAP)
    password: "alice-chap-secret"
    enabled: true
    groups: [staff, wifi-vlan-20]
    reply_attrs:
      Reply-Message: "Welcome Alice"
      Session-Timeout: "7200"
```

### REST Backend JSON Contract

When `type: rest` is configured with `base_url: http://host:port/api`:

- **`mode: lookup` (`LookupUser`)**: `GET /api/users/<username>`
  - `200 OK` returns a JSON `UserRecord` (`username`, `password`, `password_hash`, `enabled`, `groups`, `reply_attrs`).
  - `404 Not Found` maps to `Right Nothing` (unknown user).
- **`mode: external_verify` (`VerifyExternal`)**: `POST /api/verify`
  - PAP request body: `{"method": "pap", "username": "...", "password": "..."}`
  - CHAP request body: `{"method": "chap", "username": "...", "chap_id": 7, "response": "<hex>", "challenge": "<hex>"}`
  - Response body: `{"accept": true, "reply_attrs": {"Reply-Message": "OK"}, "reason": null}`
- **`QueryAttrs`**: `POST /api/attrs`
  - Request body: `{"key": "<key>", "params": {"k": "v"}}`
  - Response body: JSON object mapping RADIUS attribute names to string values (`{"Filter-Id": "vlan200"}`).

---

## 4. Approach 2: Composable Pipeline Combinators (`Airdash.Pipeline`)

If you want to construct routing tables in Haskell (e.g., generated from a database, feature flags, or shared library modules) without writing raw monadic code, build `[Route]` values using `Airdash.Pipeline` and compile them with `compileRoutes :: [Route] -> PolicyExt ext`.

```haskell
{-# LANGUAGE OverloadedStrings #-}

module MyRoutes (myRoutesPolicy) where

import Airdash.Pipeline
import Airdash.Policy (Policy)
import Airdash.Types

myRoutesPolicy :: Policy
myRoutesPolicy =
  compileRoutes
    [ Route
        { routeName = "local-ops-auth"
        , routePredicate =
            PredAnd
              (PredPacketCode [AccessRequest])
              (PredRealmExact "ops.example.com")
        , routeTransforms = []
        , routeAction =
            RouteAuthenticate
              (BackendId "ops-users")
              AuthModeLookup
              [TransformSet "Session-Timeout" "1800"]
        }
    , Route
        { routeName = "enterprise-dual-quorum"
        , routePredicate =
            PredAnd
              (PredPacketCode [AccessRequest])
              ( PredOr
                  (PredRealmSuffix "corp.example.com")
                  (PredAttrEquals "NAS-Identifier" "hq-wifi-01")
              )
        , routeTransforms =
            [ TransformStripNaiDecoration
            , TransformAdd "Operator-Name" "1hq.example.com"
            ]
        , routeAction =
            RouteMux
              [TargetId "idp-a", TargetId "idp-b"]
              (AllAccept MergePreferOrder)
              CancelRemaining
              True  -- stripDecoration
              True  -- useStatePinning
              True  -- addProxyState
        }
    , Route
        { routeName = "default-reject"
        , routePredicate = PredAny
        , routeTransforms = []
        , routeAction =
            RouteReject [TransformSet "Reply-Message" "No matching route"]
        }
    ]
```

Notice that `compileRoutes` is polymorphic in `ext` (`[Route] -> PolicyExt ext`), so you can call `compileRoutes myRoutes pkt` directly as a fallback branch inside any custom `Policy` or `PolicyExt ext`!

---

## 5. Approach 3: Direct Pure `Policy` + Compile-Time TH Bindings

For maximum type safety and zero dictionary-lookup boilerplate, use `Network.Radius'.TH.generateDictionaryBindings` to turn any FreeRADIUS dictionary into compile-time Haskell typed accessors (`attr*`, `get*`, `get*s`, `set*`, `add*`, `delete*`, `val*`, `*Name`), then write a direct `Policy`.

```haskell
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TemplateHaskell #-}

module TypedPolicy (typedPolicy) where

import Data.Text qualified as T
import Network.Radius'
import Network.Radius'.TH
import Airdash.Policy
import Airdash.Types

-- Generates typed accessors at compile time from the RFC 2865 dictionary:
--   getUserName              :: Packet -> Either CodecError (Maybe Text)
--   setReplyMessage          :: Text -> Packet -> Either CodecError Packet
--   getServiceType           :: Packet -> Either CodecError (Maybe Word32)
--   valServiceTypeFramedUser :: Word32
$(generateDictionaryBindings "dictionaries/radius/dictionary.rfc2865")

typedPolicy :: Policy
typedPolicy pkt = do
  ctx <- getRequestContext
  addSpanAttr "policy.client" (unClientId (cdId (rcClient ctx)))
  case getUserName pkt of
    Right (Just uname) ->
      case parseNai uname of
        Left _ ->
          pure (DecisionReject [RawAvp 18 "Malformed RFC 7542 NAI"])
        Right nai ->
          case naiRoutingRealm (normalizeNai nai) of
            Just "maintenance.example.com" ->
              pure (DecisionReject [RawAvp 18 "Realm under maintenance"])
            Just realm | ".partner.example" `T.isSuffixOf` realm -> do
              logEvent LogInfo "Routing partner realm" [("realm", realm)]
              pure $
                DecisionMux
                  MuxPlan
                    { mpTargets = [TargetId "partner-radsec"]
                    , mpResponsePolicy = PrimaryOnly (TargetId "partner-radsec")
                    , mpPostDecision = CancelRemaining
                    , mpRequestPacket = pkt
                    , mpStripDecoration = True
                    , mpUseStatePinning = True
                    , mpAddProxyState = True
                    }
            _ ->
              pure (DecisionDrop "Unhandled realm")
    _ -> do
      incCounter "policy.missing_username" 1 []
      pure (DecisionReject [RawAvp 18 "User-Name is required"])
```

### Why TH Bindings Help
- Misspelled attribute names become **compile-time errors** instead of runtime lookup failures.
- Attribute value types (`Text`, `Word32`, `IPv4`, `ByteString`, vendor-specific attributes) are enforced by GHC's type checker.
- No runtime dictionary hash lookup is needed on the hot path for bound attributes.

---

## 6. Approach 4: Multi-Step Orchestration & `Access-Challenge` Flows

Because `RadiusM` is a monad, a policy isn't limited to a single routing decision. It can call `forwardTo` or `multiplexTo` **multiple times**, inspect intermediate responses, check timestamps, issue synthetic `Access-Challenge` packets with `DecisionRespond`, or fall back from one upstream to another.

### Example A: Sequential Failover (Primary → Secondary → Local Reject)

```haskell
failoverPolicy :: Policy
failoverPolicy pkt = do
  ePrimary <- forwardTo (TargetId "dc1-auth") pkt
  case ePrimary of
    Right resp -> do
      addSpanAttr "failover.used" "primary"
      pure (DecisionRespond resp)
    Left err -> do
      logEvent LogWarn ("Primary failed, trying DR: " <> err) []
      incCounter "policy.failover.dr" 1 []
      eBackup <- forwardTo (TargetId "dc2-auth") pkt
      case eBackup of
        Right resp -> do
          addSpanAttr "failover.used" "dr"
          pure (DecisionRespond resp)
        Left err2 -> do
          logEvent LogError ("All upstreams failed: " <> err2) []
          pure (DecisionReject [RawAvp 18 "Authentication temporarily unavailable"])
```

### Example B: Two-Step MFA (`Access-Challenge`) End-Server Policy

```haskell
mfaPolicy :: Policy
mfaPolicy pkt = do
  dict <- getDictionary
  ctx <- getRequestContext
  let secret = cdSecret (rcClient ctx)
  case getAttrByName dict "State" pkt of
    -- Step 2: Client answered our Access-Challenge with OTP in User-Password
    Right (Just (ValOctets "mfa-step-2")) ->
      case extractPapPassword dict secret pkt of
        Right (Just "123456") ->
          pure (DecisionAccept [RawAvp 18 "MFA verified"])
        _ ->
          pure (DecisionReject [RawAvp 18 "Invalid OTP code"])

    -- Step 1: Verify primary password locally, then challenge for OTP
    _ -> do
      firstStep <- authenticateLocally (BackendId "staff-file") AuthModeLookup [] pkt
      case firstStep of
        DecisionAccept _ ->
          pure $
            DecisionRespond
              Packet
                { pktCode = AccessChallenge
                , pktId = pktId pkt
                , pktAuthenticator = pktAuthenticator pkt
                , pktAvps =
                    [ RawAvp 18 "Enter 6-digit MFA code:"
                    , RawAvp 24 "mfa-step-2" -- State attribute (code 24)
                    ]
                }
        other -> pure other
```

> **Note:** When you return `DecisionRespond` (or `DecisionAccept` / `DecisionReject`), the Airdash2 server runtime automatically copies the request's `PacketId`, echoes any inbound `Proxy-State` attributes, computes the Response Authenticator, and signs `Message-Authenticator` if required.

---

## 7. Approach 5: End-Server Authentication with Built-In `AuthBackend` Instructions

Rather than delegating everything to `authenticateLocally`, you can call `lookupUser`, `verifyExternal`, and `queryAttrs` directly inside your own pure `Policy`, combining them with pure cryptographic helpers from `Network.Radius'.Auth` (`extractPapPassword`, `verifyPap`, `verifyChap`, `verifyPasswordHash`) and conditional proxying.

### Example: Hybrid Local-First Authentication with Upstream Proxy Fallback

```haskell
{-# LANGUAGE OverloadedStrings #-}

module HybridAuthPolicy (hybridAuthPolicy) where

import Data.Map.Strict qualified as Map
import Data.Text.Encoding qualified as TE
import Network.Radius'
import Airdash.Policy
import Airdash.Types

hybridAuthPolicy :: Policy
hybridAuthPolicy pkt = do
  dict <- getDictionary
  ctx <- getRequestContext
  let secret = cdSecret (rcClient ctx)
      localDb = BackendId "local-users"
      attrSvc = BackendId "policy-attrs"
  case getAttrByName dict "User-Name" pkt of
    Right (Just (ValText uname)) -> do
      eRec <- lookupUser localDb uname
      case eRec of
        -- Found locally: act as an end authentication server
        Right (Just urec)
          | not (urEnabled urec) ->
              pure (DecisionReject [RawAvp 18 "Account disabled"])
          | otherwise -> do
              let papOk =
                    case (extractPapPassword dict secret pkt, urPasswordHash urec, urPassword urec) of
                      (Right (Just pw), Just h, _) -> verifyPasswordHash h pw
                      (Right (Just _), Nothing, Just plain) ->
                        either (const False) id (verifyPap dict secret pkt (TE.encodeUtf8 plain))
                      _ -> False
                  chapOk =
                    maybe False (verifyChap dict pkt . TE.encodeUtf8) (urPassword urec)
              if papOk || chapOk
                then do
                  -- Enrich Access-Accept with dynamic attributes (e.g., VLAN / QoS)
                  eDyn <- queryAttrs attrSvc uname [("nas", cdName (rcClient ctx))]
                  let dynMap = either (const Map.empty) id eDyn
                      allAttrs = urReplyAttrs urec `Map.union` dynMap
                      avps =
                        [ RawAvp 18 (TE.encodeUtf8 msg)
                        | Just msg <- [Map.lookup "Reply-Message" allAttrs]
                        ]
                  incCounter "hybrid.local_accept" 1 []
                  pure (DecisionAccept avps)
                else pure (DecisionReject [RawAvp 18 "Invalid password"])

        -- Not in local DB: fall back to proxying upstream!
        Right Nothing -> do
          addSpanAttr "hybrid.fallback" "upstream"
          pure $
            DecisionMux
              MuxPlan
                { mpTargets = [TargetId "upstream-idp"]
                , mpResponsePolicy = PrimaryOnly (TargetId "upstream-idp")
                , mpPostDecision = CancelRemaining
                , mpRequestPacket = pkt
                , mpStripDecoration = False
                , mpUseStatePinning = True
                , mpAddProxyState = True
                }

        -- Backend error: fail closed with telemetry
        Left err -> do
          logEvent LogError ("Local backend error: " <> err) []
          pure (DecisionReject [RawAvp 18 "Directory temporarily unavailable"])
    _ ->
      pure (DecisionReject [RawAvp 18 "Missing User-Name"])
```

Every `lookupUser`, `verifyExternal`, and `queryAttrs` call executed in IO is automatically wrapped by `Airdash.Mux` in an **OpenTelemetry `SpanKindClient` child span** (`radius.backend.lookup_user`, `radius.backend.verify_external`, `radius.backend.query_attrs`) with latency histograms and error counters.

---

## 8. Approach 6: Writing Custom `AuthBackendDriver` Implementations (SQL, LDAP, Redis)

Airdash2 ships with three drivers in `Airdash.Auth.Backend`:

- `newInMemoryAuthBackend :: Map Text UserRecord -> AuthBackendDriver`
- `newFileAuthBackend :: FilePath -> IO (Either Text AuthBackendDriver)`
- `newRestAuthBackend :: RestBackendConfig -> IO AuthBackendDriver`

To integrate **PostgreSQL, MySQL, SQLite, LDAP/Active Directory, Redis, or gRPC**, implement a single 4-field record — `AuthBackendDriver` — and register it into the server's `BackendRegistry` via `registerBackend`. Your policies (and even YAML `type: authenticate` routes!) remain **100% pure and unchanged**.

```haskell
{-# LANGUAGE OverloadedStrings #-}

module MySqlBackend (newPostgresAuthBackend) where

import Control.Exception (SomeException, try)
import Data.Map.Strict qualified as Map
import Data.Text (Text)
import Data.Text qualified as T
import Airdash.Auth.Backend
import Airdash.Types

-- Sketch showing how any SQL/LDAP connection pool adapts to AuthBackendDriver:
newPostgresAuthBackend :: DbPool -> AuthBackendDriver
newPostgresAuthBackend pool =
  AuthBackendDriver
    { abdLookupUser = \username -> do
        eRow <- try (queryUserRow pool username)
        pure $ case eRow of
          Left (ex :: SomeException) -> Left ("Postgres error: " <> T.pack (show ex))
          Right Nothing -> Right Nothing
          Right (Just row) ->
            Right $
              Just
                UserRecord
                  { urUsername = username
                  , urPassword = rowCleartext row
                  , urPasswordHash = rowHash row
                  , urEnabled = rowEnabled row
                  , urGroups = rowGroups row
                  , urReplyAttrs = rowReplyAttrs row
                  }
    , abdVerifyExternal = \chk ->
        case chk of
          -- Example: delegate to LDAP simple bind or pgcrypto verify()
          CheckPapPassword u pw -> verifyViaLdapBind pool u pw
          _ -> pure (Right (AuthRejected (Just "Unsupported auth method")))
    , abdQueryAttrs = \key params ->
        queryDynamicAttrs pool key params
    , abdClose =
        destroyDbPool pool
    }
```

Register the driver when booting the server:

```haskell
eSrv <- runServerWithPolicy cfg myPolicy
case eSrv of
  Right srv ->
    registerBackend (serverBackendRegistry srv) (BackendId "corp-pg") (newPostgresAuthBackend pool)
  Left err -> ...
```

---

## 9. Approach 7: Open Custom Domain Effects via `PolicyExt ext` (`liftExt`)

Sometimes your domain logic needs richer, strongly typed queries that don't fit the generic `UserRecord` / `Map Text Text` shape of `AuthBackendDriver` — for example:

- Looking up a tenant's VLAN ID and QoS profile from a multi-table schema
- Checking a real-time fraud/rate-limit score in Redis
- Recording an audit decision into a Kafka topic

With **Option C's open effect parameter**, you define your own small GADT `ext`, lift its constructors into `RadiusM ext` with `liftExt`, test the policy purely with `runPolicyPureWith`, and run it in production with `runServerWithPolicyExt`.

### Step 1: Define Your Domain Effect GADT

```haskell
{-# LANGUAGE GADTs #-}
{-# LANGUAGE OverloadedStrings #-}

module TenantPolicy
  ( TenantEffect (..)
  , TenantQuota (..)
  , tenantPolicy
  ) where

import Data.Text (Text)
import Data.Text qualified as T
import Data.Text.Encoding qualified as TE
import Data.Word (Word32)
import Network.Radius'
import Airdash.Policy
import Airdash.Types

data TenantQuota = TenantQuota
  { tqVlanId :: !Word32
  , tqRemainingBytes :: !Word32
  }
  deriving stock (Eq, Show)

data TenantEffect a where
  FetchTenantQuota :: !Text -> TenantEffect (Maybe TenantQuota)
  IsDeviceBlocked  :: !Text -> TenantEffect Bool
```

### Step 2: Write the Pure `PolicyExt TenantEffect`

```haskell
tenantPolicy :: PolicyExt TenantEffect
tenantPolicy pkt = do
  dict <- getDictionary
  let mUser = case getAttrByName dict "User-Name" pkt of
        Right (Just (ValText u)) -> Just u
        _ -> Nothing
      mMac = case getAttrByName dict "Calling-Station-Id" pkt of
        Right (Just (ValText m)) -> Just m
        _ -> Nothing

  -- Check device blocklist via custom effect
  blocked <- maybe (pure False) (liftExt . IsDeviceBlocked) mMac
  if blocked
    then do
      incCounter "tenant.blocked_mac" 1 []
      pure (DecisionReject [RawAvp 18 "Device blocked"])
    else case mUser of
      Nothing -> pure (DecisionReject [RawAvp 18 "Missing User-Name"])
      Just uname -> do
        -- Authenticate via built-in backend, then enrich via custom domain effect!
        authDec <- authenticateLocally (BackendId "local-users") AuthModeLookup [] pkt
        case authDec of
          DecisionAccept baseAvps -> do
            mQuota <- liftExt (FetchTenantQuota uname)
            case mQuota of
              Nothing -> pure (DecisionReject [RawAvp 18 "No active subscription"])
              Just q
                | tqRemainingBytes q == 0 ->
                    pure (DecisionReject [RawAvp 18 "Data quota exhausted"])
                | otherwise ->
                    pure $
                      DecisionAccept
                        ( baseAvps
                            <> [ RawAvp 18 (TE.encodeUtf8 ("VLAN=" <> T.pack (show (tqVlanId q)))) ]
                        )
          other -> pure other
```

### Step 3: Interpret Purely in Tests & in `IO` in Production

```haskell
-- Pure test handler (zero IO!)
pureTenantHandler :: TenantEffect a -> a
pureTenantHandler (FetchTenantQuota "alice@isp.example") = Just (TenantQuota 200 500_000)
pureTenantHandler (FetchTenantQuota _) = Nothing
pureTenantHandler (IsDeviceBlocked "aa:bb:cc:dd:ee:ff") = True
pureTenantHandler (IsDeviceBlocked _) = False

-- Production IO handler
ioTenantHandler :: PgPool -> RedisConn -> TenantEffect a -> IO a
ioTenantHandler pg _ (FetchTenantQuota user) = queryQuotaFromPostgres pg user
ioTenantHandler _ redis (IsDeviceBlocked mac) = checkMacInRedis redis mac

-- Boot server with custom effect interpreter:
-- runServerWithPolicyExt cfg (ioTenantHandler pg redis) tenantPolicy
```

Notice how `tenantPolicy` freely combines **built-in instructions** (`getDictionary`, `incCounter`, `authenticateLocally` → `lookupUser`) **and** **custom domain effects** (`liftExt (IsDeviceBlocked ...)`, `liftExt (FetchTenantQuota ...)`) inside the exact same pure `do`-block!

---

## 10. Approach 8: Custom Streaming Fan-Out Reducers & Attribute Mergers

When multiplexing a request across multiple upstream RADIUS servers, `MuxPlan` supports built-in streaming policies (`PrimaryOnly`, `FirstResponse`, `FirstAccept`, `AllAccept`, `Quorum`, `AllAck`) as well as two pure Haskell escape hatches:

1. **`CustomPolicy (FanOutState -> Maybe Packet)`** — called incrementally **every time** an upstream leg returns a response or fails. Return `Nothing` to keep waiting; return `Just winner` as soon as a decision can be made (triggering `CancelRemaining` or `DrainInBackground`).
2. **`MergeCustom ([Packet] -> [RawAvp])`** — custom pure AVP reconciliation across multiple accepting upstream replies.

See [`examples/CustomMux.hs`](../examples/CustomMux.hs) for a complete runnable example, or write an inline weighted quorum reducer:

```haskell
-- Accept as soon as "primary-idp" accepts, OR if both "dr-1" and "dr-2" accept.
-- If all targets complete without meeting either condition, reject.
weightedQuorum :: FanOutState -> Maybe Packet
weightedQuorum st =
  let accepts = [(tid, p) | (tid, p) <- fosResponses st, pktCode p == AccessAccept]
      hasTarget t = any ((== t) . fst) accepts
   in case [p | (tid, p) <- accepts, tid == TargetId "primary-idp"] of
        (primaryPkt : _) -> Just primaryPkt
        []
          | hasTarget (TargetId "dr-1") && hasTarget (TargetId "dr-2") ->
              case accepts of
                ((_, p) : _) -> Just p
                [] -> Nothing
          | fosCompleted st ->
              Just (Packet AccessReject 0 zeroAuthenticator [RawAvp 18 "Quorum not met"])
          | otherwise -> Nothing
```

Use `weightedQuorum` directly in a `MuxPlan`:

```haskell
DecisionMux
  MuxPlan
    { mpTargets = [TargetId "primary-idp", TargetId "dr-1", TargetId "dr-2"]
    , mpResponsePolicy = CustomPolicy weightedQuorum
    , mpPostDecision = CancelRemaining
    , mpRequestPacket = pkt
    , mpStripDecoration = False
    , mpUseStatePinning = True
    , mpAddProxyState = True
    }
```

---

## 11. Testing Policies Purely (Unit Tests & Hedgehog Properties)

Every policy written with Approaches 2–8 can be tested **without starting a server, opening a socket, or touching disk/network**, using `runPolicyPure` (for `Policy`) or `runPolicyPureWith` (for `PolicyExt ext`).

### Setting Up `PureEnv`

Start from `defaultPureEnv dict ctx timestamp` and override only the fields your test needs:

```haskell
let env =
      (defaultPureEnv dict testCtx testTime)
        { peLookupUser = \_bid uname ->
            case uname of
              "alice@example.com" -> Right (Just aliceRecord)
              _ -> Right Nothing
        , peVerifyExternal = \_bid chk ->
            case chk of
              CheckPapPassword "bob@example.com" "s3cr3t" ->
                Right (AuthAccepted (Map.singleton "Reply-Message" "OK"))
              _ -> Right (AuthRejected (Just "Bad password"))
        , peMockMux = \plan ->
            Right (Packet AccessAccept 1 zeroAuthenticator [RawAvp 18 "Mock upstream"])
        }
```

### Inspecting Both the Decision and the `PureTrace`

`runPolicyPure` / `runPolicyPureWith` returns `(PacketDecision, PureTrace)`, letting you assert not only the RADIUS response decision, but also:

- `ptLogs` — emitted structured logs
- `ptCounters` — incremented telemetry counters
- `ptSpanAttrs` — attached OTel span attributes
- `ptSavedPins` — `Access-Challenge` `State` pins recorded
- `ptMuxPlans` — exact upstream `MuxPlan`s dispatched
- `ptBackendLookups` — every `(BackendId, Text)` queried via `lookupUser` / `queryAttrs`
- `ptExternalChecks` — every `(BackendId, ExternalAuthCheck)` sent to `verifyExternal`

```haskell
testPureAuth :: Dictionary -> TestTree
testPureAuth dict = testCase "local auth accepts valid PAP and records lookup trace" $ do
  let (decision, trace) = runPolicyPure env myPolicy validPapPacket
  case decision of
    DecisionAccept avps ->
      assertBool "contains Reply-Message" (RawAvp 18 "Welcome Alice" `elem` avps)
    other -> assertFailure ("Expected DecisionAccept, got " <> show other)
  ptBackendLookups trace @?= [(BackendId "local-users", "alice@example.com")]
```

### Property-Based Testing with Hedgehog

Because `runPolicyPure` and `stepResponsePolicy` are pure total functions, you can run hundreds of randomized Hedgehog cases in milliseconds — for example, proving that:

- A blocked MAC address **always** produces `DecisionReject` regardless of username, password, or backend state.
- A disabled user **never** receives `DecisionAccept`.
- Custom `ResponsePolicy` reducers **never** hang when `fosCompleted == True`.

```haskell
prop_disabledUsersNeverAccepted :: Dictionary -> Property
prop_disabledUsersNeverAccepted dict = property $ do
  uname <- forAll (Gen.text (Range.linear 1 32) Gen.alphaNum)
  pw    <- forAll (Gen.bytes (Range.linear 1 32))
  let sec = cdSecret (rcClient testCtx)
      ra  = Authenticator (BS.replicate 16 0x42)
      pkt =
        either (error . show) id $
          setEncryptedAttr dict (StandardAttr 2) sec ra (BS.pack [0x81, 0x01]) Nothing pw $
            either (error . show) id $
              setAttrByName dict "User-Name" (ValText uname) (Packet AccessRequest 1 ra [])
      disabledUser = UserRecord uname (Just (TE.decodeUtf8Lenient pw)) Nothing False [] Map.empty
      env = (defaultPureEnv dict testCtx testTime) {peLookupUser = \_ _ -> Right (Just disabledUser)}
      (dec, _) = runPolicyPure env (authenticateLocally (BackendId "db") AuthModeLookup []) pkt
  case dec of
    DecisionReject _ -> success
    other -> footnoteShow other >> failure
```

---

## 12. Embedding and Running Custom Policies in Production

Airdash2 provides three entry points in `Airdash.Server`:

1. **`runServerFromConfig :: AirdashConfig -> IO (Either Text AirdashServer)`**
   Runs routes declared in YAML (`SIGHUP` hot-reloads listeners' routing tables, clients, upstreams, and `file`/`rest` backends).
2. **`runServerWithPolicy :: AirdashConfig -> Policy -> IO (Either Text AirdashServer)`**
   Uses `AirdashConfig` for listeners, clients, upstreams, dictionaries, backends, and OpenTelemetry, while dispatching every packet through your custom Haskell `Policy`.
3. **`runServerWithPolicyExt :: AirdashConfig -> (forall x. ext x -> IO x) -> PolicyExt ext -> IO (Either Text AirdashServer)`**
   Same as `runServerWithPolicy`, plus your custom `IO` interpreter for your domain effect GADT `ext`.

### Minimal Custom Server `Main.hs`

```haskell
{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Data.Text.IO qualified as TIO
import System.Exit (exitFailure)
import System.IO (stderr)
import System.Posix.Signals qualified as Sig
import Airdash.Config (loadConfigFile)
import Airdash.Server (runServerWithPolicyExt, stopServer)
import TenantPolicy (ioTenantHandler, tenantPolicy)

main :: IO ()
main = do
  cfg <- loadConfigFile "airdash2.yaml" >>= either (\e -> TIO.hPutStrLn stderr e >> exitFailure) pure
  pgPool <- initPostgresPool
  redis  <- initRedisConn
  srv <-
    runServerWithPolicyExt cfg (ioTenantHandler pgPool redis) tenantPolicy
      >>= either (\e -> TIO.hPutStrLn stderr e >> exitFailure) pure
  done <- newEmptyMVar
  _ <- Sig.installHandler Sig.sigTERM (Sig.CatchOnce (putMVar done ())) Nothing
  _ <- Sig.installHandler Sig.sigINT  (Sig.CatchOnce (putMVar done ())) Nothing
  takeMVar done
  stopServer srv
```
