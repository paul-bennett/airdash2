# Chapter 21: Programmable Policies with `RadiusM` & `PolicyExt`

Declarative YAML handles 95% of RADIUS deployments, but complex enterprises and carriers occasionally need custom AAA logic — calling an internal fraud-scoring microservice, combining attributes from two identity tiers with bespoke business rules, or embedding Airdash inside a larger Haskell control plane.

Rather than bolting on an untyped scripting language, Airdash exposes **`RadiusM`**: a pure, operational monad (`Packet -> RadiusM ext PacketDecision`) with **zero `IO`** inside policy code. Every custom policy runs in production over real sockets via `runServerWithPolicy`, and runs in milliseconds inside deterministic unit and Hedgehog property tests via `runPolicyPure`.

> **Thistle University Capstone — Stage 7:** In this final stage, Thistle University loads `book/examples/06-production-ha.yaml` and passes a custom `RadiusM` / `PolicyExt` policy into `runServerWithPolicy`, verifying every branch deterministically via `runPolicyPure` in CI (`packages/airdash-server/test/BookSnippets.hs`).

## 1. The Pure Operational `RadiusM` Monad & Open `PolicyExt` GADT

![RadiusM free-monad dual interpreters for pure tests and IO production](../images/radiusm-dual-interpreters.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A branching architecture diagram showing a single pure Policy function (Packet -> RadiusM Decision using getRequestContext, forwardTo, incCounter, and logEvent with zero IO) interpreted along two paths. The top path uses runPolicyPure with stub upstreams and a fake clock for deterministic QuickCheck tests in microseconds, asserting AVPs, counters, and routing without network sockets. The bottom path uses runPolicyIO with the live MuxRuntime, sockets, and real OTLP telemetry to realise the PacketDecision into a signed wire response echoing Proxy-State and enforcing 4096-byte or 65535-byte MTU limits.

</details>

In `Airdash.Policy`, a policy is a pure function returning a `RadiusM` program:

```haskell
data RadiusM (ext :: Type -> Type) a where
  Pure :: a -> RadiusM ext a
  Bind :: RadiusInstr ext x -> (x -> RadiusM ext a) -> RadiusM ext a

type PolicyExt ext = Packet -> RadiusM ext PacketDecision
type Policy        = PolicyExt NoExt
```

Inside `RadiusM`, you have access to high-level RADIUS instructions (`getRequestContext`, `getDictionary`, `getTimestamp`, `queryTargetHealth`, `lookupChallengePin`, `saveChallengePin`, `forwardTo`, `multiplexTo`, `lookupUser`, `verifyExternal`, `queryAttrs`, `terminateEap`, `spoolAccounting`, `discoverAndForward`, `logEvent`, `incCounter`, `addSpanAttr`) — and **no arbitrary `IO`**.

### Extending with Custom Domain Effects (`PolicyExt`)

When your organisation needs domain-specific side effects (such as checking a billing quota or querying a threat-intelligence feed), define a small GADT and lift it with `liftExt`:

```haskell
{-# LANGUAGE GADTs #-}

data RiskExt a where
  CheckDeviceRisk :: Text -> RiskExt Bool

checkDeviceRisk :: Text -> RadiusM RiskExt Bool
checkDeviceRisk mac = liftExt (CheckDeviceRisk mac)
```

In production, you pass an `IO` interpreter for `RiskExt` to `runPolicyIOWith`; in tests, you pass a pure function `(forall x. RiskExt x -> x)` to `runPolicyPureWith`.

## 2. Writing Custom Multiplexing Logic (`examples/CustomMux.hs`)

`examples/CustomMux.hs` shows a complete, runnable custom Airdash server combining Template Haskell attribute bindings (`Network.Radius'.TH`), RFC 7542 NAI parsing, sequential upstream inspection, and concurrent fan-out:

```haskell
customPolicy :: Policy
customPolicy pkt = do
  ctx <- getRequestContext
  addSpanAttr "custom.client" (cdName (rcClient ctx))
  case getUserName pkt of
    Right (Just rawUser) ->
      case parseNai rawUser of
        Right nai | naiRoutingRealm (normaliseNai nai) == Just "corp.example.com" -> do
          logEvent LogInfo "Routing corp.example.com request to IdP" [("user", rawUser)]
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
```

Wire it into Airdash's full production runtime (listeners, RadSec, Admin API, Prometheus, OTLP) with two lines in `main`:

```haskell
Right cfg <- loadConfigFile "examples/airdash.yaml"
_ <- runServerWithPolicy cfg customPolicy
```

## 3. Deterministic Zero-IO Testing with `runPolicyPure`

Because `customPolicy` performs no `IO`, you can test every branch — upstream timeouts, malformed NAIs, failover paths, and attribute mutations — deterministically in microseconds with `runPolicyPure`:

```haskell
runPolicyPure     :: PureEnv -> Policy -> Packet -> (PacketDecision, PureTrace)
runPolicyPureWith :: (forall x. ext x -> x) -> PureEnv -> PolicyExt ext -> Packet -> (PacketDecision, PureTrace)
```

`PureEnv` supplies mock upstream responses, target health states, challenge pins, user records, and a fixed `UTCTime`; `PureTrace` returns every log event (`ptLogs`), counter increment (`ptCounters`), and span attribute emitted during execution. Pairing `runPolicyPure` with **Hedgehog** property tests lets you fuzz thousands of synthetic RADIUS packets against your custom policy on every CI commit without opening a single socket.

## 4. Implementing a Custom `AuthBackendDriver`

If you want to keep declarative YAML routes (`action: { type: authenticate, backend: my-store }`) while plugging in a custom identity store (such as gRPC, DynamoDB, or an in-house token service), implement `AuthBackendDriver` (`Airdash.Auth.Backend`):

```haskell
data AuthBackendDriver = AuthBackendDriver
  { abdLookupUser     :: Text -> IO (Either Text (Maybe UserRecord))
  , abdVerifyExternal :: ExternalAuthCheck -> IO (Either Text AuthOutcome)
  , abdQueryAttrs     :: Text -> [(Text, Text)] -> IO (Either Text (Map Text Text))
  , abdClose          :: IO ()
  }
```

Register your driver in a `BackendRegistry` via `registerBackend`: Airdash automatically reference-counts in-flight requests (`withBackend`) and invokes `abdClose` cleanly on shutdown or hot reload once active queries drain.

## 5. A Complete Worked Example: Health-Aware Failover for Thistle

Declarative `load_balance` already offers `failover: true`, but suppose Thistle's rule is stricter: *students must never be authenticated by the standby identity provider unless the primary is confirmed dead*, and every use of the standby must be counted so the security team hears about it. That is a small, pure policy:

```haskell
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
```

`queryTargetHealth` returns the same `Healthy` / `Zombie` / `Dead` state machine you met in Chapter 4, so the policy reacts to the live probe results without any `IO` of its own.

Testing it needs no sockets. Build a `PureEnv`, tell it the primary is dead, and assert on both the decision and the trace:

```haskell
failoverUsesStandby :: Dictionary -> RequestContext -> UTCTime -> Packet -> Bool
failoverUsesStandby dict ctx ts reqPkt =
  let env =
        (defaultPureEnv dict ctx ts)
          { peTargetHealth = Map.fromList [(TargetId "idp-primary", TargetDead)]
          , peMockMux = \_ -> Right (reqPkt {pktCode = AccessAccept})
          }
      (dec, tr) = runPolicyPure env thistleFailover reqPkt
   in case dec of
        DecisionRespond resp ->
          pktCode resp == AccessAccept
            && map mpTargets (ptMuxPlans tr) == [[TargetId "idp-standby"]]
            && any (\(n, _, _) -> n == "thistle.failover.standby_used") (ptCounters tr)
        _ -> False
```

A second test with `TargetHealthy` should assert the opposite: the plan targets `idp-primary` and the counter is absent. Both tests run in microseconds, so you can afford to write one for every branch.

## 6. Choosing the Right Extension Point

Airdash gives you three ways to go beyond YAML. Pick the lightest one that does the job:

| You need to… | Use | Why |
|---|---|---|
| Change routing, transforms or load balancing | **YAML** (`routes:`, `transforms:`, `attr_filters:`) | Reloadable at runtime, validated by `--check-config`, no compilation. |
| Add a new identity store but keep YAML routes | **`AuthBackendDriver`** | Routes keep using `action: { type: authenticate, backend: … }`; only the store is custom. |
| Express decisions that depend on several packets, health, or business rules | **`RadiusM` policy** | Full Haskell control, pure and testable, compiled into your own server binary. |
| Call out to a domain-specific service from policy code | **`PolicyExt` effect** | Keeps the policy itself pure; the interpreter performs the `IO`. |

## 7. Pitfalls Worth Knowing About

- **Purity is the point.** If you find yourself wanting `IO` inside a policy, model it as a `PolicyExt` effect instead. Tests will keep working, because they supply a pure interpreter.
- **A custom policy replaces the YAML `routes:` policy entirely.** Listeners, clients, upstreams and backends still come from YAML (and still hot-reload; your policy survives each reload), but routing decisions are now yours alone. Decide deliberately what the policy handles, and document it for the next engineer.
- **Test the failure branches.** A policy that only handles the happy path will mishandle the first timed-out upstream. Use `peMockMux` to return `Left` and assert on the `DecisionDrop` or `DecisionReject` you chose.
- **Ship it like any other server.** Your policy is compiled into your own executable, so you own its upgrades. Pin the `airdash-server` library version in `cabal.project` and run the same `cabal test all` that CI runs.

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Policy.hs` — `RadiusM`, `RadiusInstr`, `PolicyExt`, `PureEnv`, `runPolicyPure`, `runPolicyPureWith`
- `packages/airdash-server/src/Airdash/Mux.hs` — `runPolicyIO` and `runPolicyIOWith` production interpreters
- `packages/airdash-server/src/Airdash/Auth/Backend.hs` — `AuthBackendDriver` and `BackendRegistry`
- `examples/CustomMux.hs` — Complete runnable custom policy server

</details>

That concludes the main chapters of *The Airdash Book*. Keep **Appendices A–E** nearby as quick references for the YAML schema, RFC compliance matrix, packet-capture debugging commands, the GHC/Cabal toolchain, and the glossary.
