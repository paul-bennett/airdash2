# Airdash — Architecture & Design Notes

This document describes the internal design, invariants, concurrency model, and key engineering trade-offs of **Airdash** and its reusable library suite:

1. **`proto-dict`** (`Network.ProtoDict.*`) — Protocol-agnostic FreeRADIUS-style dictionary parser, loader, compiler, and Template Haskell `Lift` layer.
2. **`radius-prime`** (`Network.Radius'.*`) — Pure, dictionary-driven RADIUS wire codec, RFC 6929 extended/TLV framing, RFC 7542 NAI engine, cryptography, and Template Haskell accessor codegen.
3. **`airdash-server`** (`Airdash.*`, `airdash-server` CLI, `airdash-bench`) — Library-first multiplexing RADIUS server with a pure operational policy monad, UDP/TCP/RadSec transports, RFC 5997 `Status-Server` health probing, sharded caches, and native OpenTelemetry OTLP/HTTP instrumentation.

---

## 1. Architectural Philosophy

### Pure Functional Core, Thin Imperative Shell
All protocol logic and decision-making lives in pure, deterministic Haskell:
- Dictionary parsing, `$INCLUDE` AST compilation, and merging (`Network.ProtoDict.*`)
- Strict `ByteString` packet framing, RFC 6929 fragmentation/TLVs, RFC 7542 NAI parsing, RFC 8044 value codecs (`Network.Radius'.*`)
- Cryptographic digests, authenticators, attribute encryption (`encrypt=1..3`), and cross-secret re-keying (`rekeyRequestPure` / `rekeyResponsePure`)
- Packet routing policies (`Policy = Packet -> RadiusM PacketDecision`), declarative predicates/transforms (`Airdash.Pipeline`), and streaming fan-out reducers (`stepResponsePolicy`, `mergeReplyAttrs`)

The imperative shell (`Airdash.Server`, `Airdash.Transport.*`, `Airdash.Mux`, `Airdash.StatusServer`, `Airdash.Telemetry`) is strictly responsible for socket/TLS I/O, STM coordination, CSPRNG generation, monotonic clocks, and background batch export.

### No Hardcoded RADIUS Attribute Tables
Standard RFC 2865–8044 attributes, `VALUE` enumerations, `has_tag`, `concat`, `encrypt=1/2/3`, fixed lengths (`octets[16]`), and vendor-specific formats (`format=t,l[,c]`) are defined exclusively in FreeRADIUS-format dictionary files shipped under `packages/proto-dict/dictionaries/radius/`. Runtime code resolves attribute definitions from an immutable `Dictionary`, allowing operators to layer custom vendor dictionaries without modifying library code.

### System Overview

```mermaid
flowchart TD
    NAS["RADIUS Client / NAS (UDP, TCP RFC 6613, RadSec RFC 6614)"]
    OTel["OTLP Collector (/v1/traces, /v1/metrics, /v1/logs)"]

    subgraph Server["airdash (Airdash.*)"]
        Listeners["Listeners: UDP / TCP / RadSec"]
        SS["RFC 5997 Status-Server (Inbound + Health Prober)"]
        Auth["Client CIDR Match & RFC 2866/3579/5176 Auth Check"]
        Dedup["Sharded RFC 5080 Dedup Cache"]
        Policy["Pure RadiusM Policy Monad (YAML or Haskell)"]
        Mux["Concurrent Fan-Out Engine & Streaming Reducer"]
        Pin["Sharded Access-Challenge State Pinning"]
        Pools["Auto-Scaling Upstream Pools (>256 IDs per Target)"]
        Tel["TelemetryHandle (Non-Blocking OTLP/Console/InMemory)"]
    end

    subgraph Libs["Reusable Libraries"]
        RP["radius-prime (Wire, Extended, NAI, Attribute, Crypto, TH)"]
        PD["proto-dict (Parser, Loader, Compile, Bundled RFC Dicts)"]
    end

    NAS <--> Listeners --> Auth
    Auth -->|Status-Server| SS
    Auth --> Dedup --> Policy --> Mux
    Mux <--> Pin
    Mux <--> Pools
    SS <--> Pools
    Server --> Tel --> OTel
    Server --> RP --> PD
```

---

## 2. Package 1: `proto-dict` (`Network.ProtoDict.*`)

### Module Decomposition
- `Network.ProtoDict.Types`: Protocol-agnostic OIDs (`AttrOid`), canonical RFC 8044 data types (`DataType`), `AttrFlags`, `VendorFormat`, `AttrDef`, `VendorDef`, `Dictionary`, `LoadedDictionary`, `DictError`, and `Lift` instances.
- `Network.ProtoDict.Parser`: Pure `megaparsec` line-oriented parser.
- `Network.ProtoDict.Loader`: Recursive filesystem `$INCLUDE` / `$INCLUDE-` resolver with cycle detection.
- `Network.ProtoDict.Compile`: Pure stateful compiler (tracking nested `BEGIN-VENDOR`/`END-VENDOR` and `BEGIN-TLV`/`END-TLV` scopes) and O(log n) lookup API.
- `Network.ProtoDict`: Convenience re-export facade.

### Key Design Decisions

#### Unified Structured OIDs (`AttrOid`)
Rather than flattening every attribute into a raw `Word8`, `AttrOid` models the full RFC 6929 addressing hierarchy while remaining extensible to other attribute-based protocols (DIAMETER, TACACS+, DHCP):
- `StandardAttr !Word8` (1..255)
- `VsaAttr !VendorId !Word32` (RFC 2865 Type 26)
- `ExtendedAttr !Word8 !Word8` (RFC 6929 241..246)
- `EvsAttr !Word8 !VendorId !Word8` (RFC 6929 Extended-Vendor-Specific)
- `TlvChild !AttrOid !Word8` (arbitrary nested TLV paths)
- `CustomOid ![Word32]` (escape hatch for non-RADIUS protocols)

#### RFC 8044 vs. FreeRADIUS Data Type Mapping
RFC 8044 names UTF-8 strings `text` and binary octets `string`, whereas FreeRADIUS dictionaries use `string` for UTF-8 and `octets` for binary. `DataType` adopts canonical RFC 8044 semantics (`DtText`, `DtOctets`, `DtInteger`, `DtInteger64`, `DtEnum`, `DtTime`, `DtConcat`, `DtIfId`, `DtIPv4Addr`, `DtIPv6Addr`, `DtIPv4Prefix`, `DtIPv6Prefix`, `DtTlv`, `DtVsa`, `DtEvs`, plus `DtByte`, `DtShort`, `DtSigned`, `DtEther`, `DtComboIp`), while the parser translates FreeRADIUS tokens (including fixed-length `[N]` constraints such as `octets[16]` on `Message-Authenticator`).

#### Parser Termination & Include Cycle Safety
- `pLine` guards with `notFollowedBy eof` before matching optional whitespace/comments so `many pLine` can never spin infinitely on zero-width EOF matches.
- `loadDictionaryWithPaths` canonicalizes every included path (`System.Directory.canonicalizePath`) and maintains an active include stack; revisiting an ancestor immediately fails with `DictIncludeCycle` containing the exact include chain.
- All transitively loaded paths are preserved in `LoadedDictionary.ldSourceFiles` so Template Haskell splices register every file with `addDependentFile` for accurate GHC recompilation tracking.

#### Precomputed Hot-Path Sets & Compact TH `Lift`
- `Dictionary` precomputes `dictEncryptedOids :: Set AttrOid`, `dictEncryptedMap :: Map AttrOid EncryptMethod`, and `dictConcatOids :: Set AttrOid` at compile time.
- Lifting a 195-attribute `Dictionary` directly as nested `Map.fromList` / `T.pack` expressions causes GHC's `-O2` simplifier to inline constructors quadratically during TH compilation. Instead, `instance Lift Dictionary` emits a single call to `{-# NOINLINE mkLiftedDictionary #-}` with `{-# NOINLINE mkLiftedText #-}` string leaves, cutting compile-time memory from gigabytes to tens of megabytes and keeping compile times sub-second.

---

## 3. Package 2: `radius-prime` (`Network.Radius'.*`)

### Module Decomposition
- `Network.Radius'.Types`: `PacketCode` (RFC 2865, 2866, 5176, 5997), `Authenticator`, redacted `SharedSecret`, `RawAvp`, `Packet`, RFC 8044 typed values (`IPv4`, `IPv6`, `IPv4Prefix`, `IPv6Prefix`, `MacAddr`, `TlvEntry`, `AttrValue`, `DecodedAvp`), `CodecError`, and `CryptoError`.
- `Network.Radius'.Wire`: Zero-copy `ByteString` packet decode, `Builder`-based encode, `peekPacketLength`, VSA sub-AVP framing, and RFC 2869 `concat` splitting/reassembly.
- `Network.Radius'.Extended`: RFC 6929 Short Extended (241–244), Long Extended (245–246) with `M`-bit (`0x80`) fragmentation/reassembly, EVS, and recursive `NestedTlv` codecs.
- `Network.Radius'.NAI`: Pure RFC 7542 NAI parser, validator, normalizer, and decoration stripper.
- `Network.Radius'.Attribute`: Dictionary-driven `getAttr`/`setAttr`/`addAttr`/`deleteAttr`/`decodeAllAttrs`, RFC 8044 binary codecs, RFC 2868 `has_tag` encoding, and `VALUE` formatting/parsing.
- `Network.Radius'.Crypto`: Pure MD5/HMAC-MD5 via `crypton` + `ram` (`constEq`), authenticators, RFC 3579/5997 `Message-Authenticator`, `encrypt=1/2/3`, and cross-secret re-keying.
- `Network.Radius'.TH`: Compile-time binding generator (`generateDictionaryBindings`).

### Key Design Decisions

#### Lossless Wire Representation
`Packet` stores `[RawAvp]` in exact wire order rather than eagerly decoding into a map. Benefits:
1. Unknown vendor attributes and non-inspected AVPs pass through proxying byte-for-byte without decode/re-encode cost.
2. Duplicate AVPs (e.g., multiple `Filter-Id`, `Reply-Message`, or `Proxy-State` attributes) preserve exact ordering as mandated by RFC 2865 §5.
3. Redacted `Show` on `SharedSecret` (`"SharedSecret <redacted>"`) prevents shared secrets from accidentally leaking into logs or test failure output.

#### RFC 2868 Tag Handling & RFC 2869 Concatenation
- Tagged integers (`Tunnel-Type`, `Tunnel-Medium-Type`, `Tunnel-Preference`) pack a 1-byte tag (`0x00..0x1F`) followed by a 24-bit big-endian value.
- Tagged strings (`Tunnel-Private-Group-Id`, etc.) prepend the tag byte when in `0x01..0x1F`, or prepend `0x00` only if an untagged string begins with a byte `<= 0x1F` (RFC 2868 §3.3).
- `Tunnel-Password` (`has_tag,encrypt=2`, RFC 2868 §3.5) places the tag byte *before* the 2-byte salt, whereas `MS-MPPE-Send-Key`/`Recv-Key` (`encrypt=2` without `has_tag`, RFC 2548 §2.4.2) omits the tag byte. Both are driven transparently by `flagHasTag (adFlags def)`.
- Attributes marked `concat` (`EAP-Message`) automatically split across 253-byte chunks on write and reassemble across consecutive AVPs on read.

#### Dictionary-Driven Cross-Secret Re-Keying & RFC Signing Order
Proxying a packet from a client with `(clientSecret, clientReqAuth)` to an upstream with `(upSecret, upReqAuth)` requires:
1. Checking whether any AVP in the packet is encrypted (using `dictEncryptedOids`; an O(1)/linear-scan fast path skips all crypto work for packets like `Accounting-Request` that carry no encrypted AVPs).
2. Decrypting each encrypted standard, VSA, or extended attribute with `(oldSecret, oldReqAuth)` and re-encrypting with `(newSecret, newReqAuth)` and fresh derived per-attribute salts.
3. Enforcing exact RFC signing order:
   - **Requests (`finalizeRequest`)**: Compute `Message-Authenticator` first (using `16 * 0x00` for `Accounting-Request`/`CoA-Request`/`Disconnect-Request`, or `Request Authenticator` for `Access-Request`/`Status-Server`), then compute the outer Request Authenticator for zero-auth-hash request codes.
   - **Responses (`finalizeResponse`)**: Compute `Message-Authenticator` first using the *request's* Request Authenticator, then compute the Response Authenticator over the packet *including* the finalized `Message-Authenticator`.

#### Template Haskell Codegen (`Network.Radius'.TH`)
`generateDictionaryBindings` runs `loadDictionaryWithPaths` in `Q` via `runIO`, registers every file in `ldSourceFiles` via `addDependentFile`, lifts the `Dictionary` as a `{-# NOINLINE radiusDictionary #-}` top-level binding, and generates strongly typed bindings for every attribute (`attr*`, `get*`, `get*s`, `set*`, `add*`, `delete*`) plus `val<Attr><Val> :: Word32` constants and `<attr>Name :: Word32 -> Maybe Text` enum reverse-lookup functions. Identifiers are normalized cleanly (e.g., `NAS-IP-Address` → `getNasIpAddress :: Packet -> Either CodecError (Maybe IPv4)`).

---

## 4. Package 3: `airdash-server` (`Airdash.*`)

### Pure Operational Policy Monad, End-Server Auth & Open Effects (`Airdash.Policy`, `Airdash.Pipeline`, `Airdash.Auth.Backend`)
Packet routing and local end-server authentication are unified behind an extensible pure operational monad parameterized by an open custom effect GADT `ext`:
```haskell
type PolicyExt ext = Packet -> RadiusM ext PacketDecision
type Policy        = PolicyExt NoExt
```
`RadiusInstr ext a` carries zero `IO` (`GetDictionary`, `GetRequestContext`, `GetTimestamp`, `LookupChallengePin`, `SaveChallengePin`, `LogEvent`, `IncCounter`, `AddSpanAttr`, `MultiplexTargets`, plus built-in directory/auth lookups `LookupUser`, `VerifyExternal`, `QueryAttrs`, and the open extension escape hatch `LiftExt :: ext a -> RadiusInstr ext a`).
- **End-Server Authentication + Pluggable Backends**: A policy can return `DecisionAccept`, `DecisionReject`, or `DecisionRespond` (e.g., `Access-Challenge`) instead of proxying, or combine local database interrogation with conditional upstream proxying. Pure credential verification lives in `Network.Radius'.Auth` (PAP, RFC 2865 §5.3 CHAP, constant-time `plain:` / `sha256:` / `salted-sha256:` hash verification), while `Airdash.Auth.Backend` isolates `IO` behind `AuthBackendDriver` and a `TVar`-backed `BackendRegistry` (built-in in-memory, YAML/JSON file, and HTTP/REST JSON drivers; extensible for SQL, LDAP, or Redis). Every backend call executed in `runPolicyIOWith` is automatically wrapped in an OpenTelemetry `SpanKindClient` span (`radius.backend.*`) with latency histograms and error counters.
- **Open Domain Effects (`PolicyExt ext`)**: Applications needing strongly typed domain queries beyond `AuthBackendDriver` define a custom GADT `ext`, lift instructions with `liftExt`, test purely with `runPolicyPureWith`, and run in production with `runServerWithPolicyExt`.
- **Pure testing**: `runPolicyPure` and `runPolicyPureWith` interpret any policy (including multi-step conditional policies, `authenticateLocally`, and custom `ext` effects) deterministically without sockets, databases, or threads, capturing `ptBackendLookups`, `ptExternalChecks`, `ptMuxPlans`, logs, counters, and span attributes in `PureTrace`.
- **Declarative YAML & Combinators**: `Airdash.Config.compileConfigPolicy` compiles YAML `routes` (including `type: authenticate` backed by `backends:`) into `Airdash.Pipeline.Route` values (`Predicate`, `AttrTransform`, `RouteAction`) and then into `PolicyExt ext` via `compileRoutes`.
- **Atomic Hot-Reload**: `ConfigStore` wraps `RuntimeConfig` (dictionary, compiled `Policy`, upstream map, generation counter) in a `TVar`. `SIGHUP` or `reloadServer` validates and compiles the new configuration off-line, reloads configured `file`/`rest` backends into `BackendRegistry`, swaps the `TVar` atomically in STM, and synchronizes upstream transport pools (`syncUpstreamPools`) without dropping in-flight packets.

### Unified Stream Core & Multi-Transport Pools (`Airdash.Transport.*`)

RADIUS's 8-bit `PacketId` limits any single UDP socket or TCP/TLS connection to **256 concurrent in-flight requests**. At ≥1,000 pps with realistic upstream RTTs, a single socket saturates rapidly.

#### Shared Stream Core (`Airdash.Transport.Stream`)
Both RFC 6613 (RADIUS-over-TCP) and RFC 6614 (RadSec TLS/TCP) share:
- `ByteStream` constructed via `mkBufferedByteStream`, which maintains an internal `IORef ByteString` leftover buffer so arbitrary TCP segment or TLS record chunk sizes always yield exact byte slices for RADIUS's 2-byte big-endian `Length` header (`recvFramedRadius`).
- `runStreamServerLoop`: full-duplex server loop that spawns lightweight green threads per incoming frame and serializes all outbound replies through a bounded `TBQueue` (`1024`) so frames never interleave on the wire.
- `IdMask256`: a 4×`Word64` bitmask (bit `1` = free, bit `0` = in-use) providing O(1) lock-minimal ID allocation via `countTrailingZeros` and release via `setBit` inside STM.

#### Auto-Scaling Upstream Pools
- **UDP (`Airdash.Transport.UDP`)**: Tunes `SO_RCVBUF` / `SO_SNDBUF` (targeting 4 MiB) and maintains a `TVar [UdpSlot]`. When all alive sockets exhaust their 256 IDs, the pool transparently opens additional connected UDP sockets up to `udMaxPoolSize`.
- **TCP (`Airdash.Transport.TCP`) & RadSec (`Airdash.Transport.RadSec`)**: Built on `StreamClientPool` with `TCP_NODELAY`. RadSec supports TLS 1.2/1.3, custom CA stores, mutual TLS client certificates, and defaults the shared secret to `"radsec"` per RFC 6614 §3.4.3 when omitted.
- **Unified Manager (`Airdash.Transport`)**: `UpstreamPoolManager` hides UDP/TCP/RadSec differences behind `sendToUpstream`, enabling any fan-out `MuxPlan` to mix transports freely within a single incoming request (UDP ↔ TCP ↔ RadSec bridging).

### Concurrent Fan-Out Multiplexing Engine (`Airdash.Mux`)

```mermaid
sequenceDiagram
    participant NAS
    participant Server as Airdash.Server
    participant Mux as Airdash.Mux
    participant Up1 as Upstream 1 (UDP)
    participant Up2 as Upstream 2 (TCP)
    participant Up3 as Upstream 3 (RadSec)

    NAS->>Server: Access-Request (client secret)
    Server->>Mux: executeMux (AllAccept MergePreferOrder, DrainInBackground)
    par Concurrent Re-Keyed Fan-Out
        Mux->>Up1: Re-keyed Req (up1 secret, Proxy-State)
        Mux->>Up2: Re-keyed Req (up2 secret, Proxy-State)
        Mux->>Up3: Re-keyed Req (radsec secret, Proxy-State)
    end
    Up1-->>Mux: Access-Accept (Reply-Message: from-udp)
    Up2-->>Mux: Access-Accept (Reply-Message: from-tcp)
    Up3-->>Mux: Access-Accept (Reply-Message: from-radsec)
    Note over Mux: stepResponsePolicy decides + merges AVPs,<br/>strips duplicate Message-Authenticator,<br/>re-finalizes client Response Auth & MA
    Mux-->>Server: Synthesized Access-Accept
    Server-->>NAS: Access-Accept (client secret)
```

Key invariants enforced in `executeMux`:
1. **Challenge Pinning First**: If `mpUseStatePinning` is enabled and the request carries a `State` (Attr 24) present in `ChallengePinCache`, the target list narrows to the pinned upstream so multi-round EAP conversations never jump servers.
2. **Health Filtering**: Targets marked `TargetDead` by RFC 5997 probing are excluded (with automatic fallback to all configured targets if every target is dead).
3. **Per-Leg Re-Keying & Verification**: Each leg allocates its own `PacketId` and CSPRNG `Authenticator`, optionally appends an `AD2:`-prefixed `Proxy-State` tag, re-keys encrypted AVPs from client secret → upstream secret, verifies the upstream's `Response Authenticator` and `Message-Authenticator`, strips only our own `Proxy-State` tag, and re-keys back toward the client.
4. **Post-Merge Re-Finalization**: When `mergeReplyAttrs` (`MergePreferOrder`, `MergeConcatAll`, `MergeCustom`) combines AVPs from multiple upstream legs, `executeMux` strips any duplicate `Message-Authenticator` AVPs and re-runs `finalizeResponse` once over the final synthesized AVP list so the NAS receives a single cryptographically valid `Response Authenticator` and `Message-Authenticator`.
5. **Bounded `PostDecisionMode`**: Once `stepResponsePolicy` produces a decision:
   - `CancelRemaining` immediately cancels all unfinished `Async` workers.
   - `DrainInBackground maxDrainers` checks an STM concurrency counter (`mrActiveDrainers`); if below the cap, it lets shadow legs finish asynchronously (emitting latency histograms, spans, and up-down counter metrics) without delaying the NAS reply. If saturated, it falls back to cancellation and increments `airdash.mux.drain_saturated`.

### Resilience Primitives

#### Sharded RFC 5080 Dedup Cache (`Airdash.Mux.Dedup`) & Challenge Pinning (`Airdash.Mux.ChallengePin`)
- Both caches salt shard routing with a startup CSPRNG 64-bit key (`Crypto.Random.getRandomBytes`) to defeat algorithmic shard-collision DoS, and maintain a secondary `Set (Word64, Key)` expiry index per shard for `O(log N)` oldest-expiry eviction and `O(log N + k)` background sweeps (eliminating lexicographic eviction bias and `O(N)` full-shard filter scans).
- `DedupCache` is keyed by the full RFC 5080 §2.2.2 5-tuple `(clientAddr, clientPort, packetCode, packetId, requestAuthenticator)` across `N` independent shards (default 16) with `onException` cleanup for `DedupInFlight`.
- `ChallengePinCache` pins `Access-Challenge` `State` (Attr 24) octets → `(TargetId, expiryNs)` with bounded `max_entries_per_shard` (default 4096).

#### DoS, Resource Exhaustion & Zero-Downtime TLS Controls
- **Bounded Concurrency & Slow-Reader Protection**: Global `secMaxInFlightRequests` (default 2048), UDP worker cap (4096), per-connection TCP/RadSec handler back-pressure (256), and non-blocking slow-reader disconnect on outbound queue saturation.
- **TCP/RadSec Listener Hardening**: Pre-TLS client IP allowlist check on `accept`, `secMaxTcpConnections` cap (default 512), `secTlsHandshakeTimeoutMs` (default 10s), `secStreamReadTimeoutMs` Slowloris partial-frame timeout (default 30s), resilient `accept` `IOException` backoff, and `ConnRegistry` tracking so `stopServer` closes all active client sockets immediately.
- **Dynamic TLS Certificate Reload**: Each RadSec listener reads `TLS.ServerParams` dynamically from a `TVar` on every accepted connection (`startRadSecListenerDynamic`), and each RadSec upstream pool reads `TLS.ClientParams` dynamically from a `TVar` (`newRadSecClientPoolDynamic`). Both `reloadServer` (`SIGHUP`) and `reloadTlsCertificates` (`SIGUSR1`) eagerly validate all server certs, client certs, private keys, and CA trust stores before mutating any state (atomic fail-safe on corrupt PEMs), swap all `TVar`s atomically, gracefully retire existing RadSec upstream slots via `retireStreamPoolSlots` (draining in-flight requests up to 5s while new requests immediately dial with rotated credentials), and emit `airdash.tls.reloaded` / `airdash.tls.reload_failed` OTel counters.
- **Per-Client Rate Limiting & AVP/TLV Caps**: Per-client STM token-bucket rate limiter (`max_client_pps` / `client_burst`) enforced ahead of `Status-Server`, crypto, and policy execution; `max_avps_per_packet` (default 256); `decodeNestedTlv` recursion cap (depth 16); `O(n log n)` / `O(n)` AVP merging and decoding; RFC 3986 percent-encoding + 64 KiB streaming response cap on REST auth backends; canonical IPv6/IPv4-mapped `sockAddrToPeer`; and bounded-cardinality OTel metric labels.

#### RFC 5997 `Status-Server` & Health State Machine (`Airdash.StatusServer`)
- **Inbound**: Handled strictly hop-by-hop inside `Airdash.Server` before dedup or policy execution (never proxied). Rejects packets missing or failing `Message-Authenticator`. Replies `Access-Accept` on `RoleAuth`/`RoleRadSec`, `Accounting-Response` on `RoleAcct`, and silently discards on `RoleCoA`.
- **Outbound Prober**: Periodically dispatches signed `Status-Server` probes through `UpstreamPoolManager` (over UDP, TCP, or RadSec) and verifies both `Response Authenticator` and `Message-Authenticator`. Transitions targets across `TargetHealthy` → `TargetZombie n` → `TargetDead` (after `hcUnhealthyThreshold` failures) and revives `TargetDead` → `TargetHealthy` after `hcRevivalCount` consecutive successes, emitting `airdash.upstream.health` gauge metrics (`1.0` / `0.5` / `0.0`).

### Native OpenTelemetry Instrumentation (`Airdash.Telemetry.*`)
- **Zero-FFI OTLP/HTTP JSON, OTLP/gRPC Protobuf & Prometheus `/metrics`**: Supports three native exporters alongside Console and InMemory sinks — OTLP/HTTP JSON (`Airdash.Telemetry.OTLP`), binary proto3 OTLP/gRPC over HTTP/2 (`Airdash.Telemetry.OTLPGrpc`, supporting `h2c` and TLS ALPN `h2`), and an optional lightweight HTTP/1.1 Prometheus `/metrics` scrape listener (`Airdash.Telemetry.Prometheus`) with zero extra Hackage dependencies.
- **RFC 4668–4673 Operational Metrics Parity**: Exposes full inbound server, outbound upstream client, capacity, connection, cache, and lifecycle telemetry with strictly bounded label cardinality — see the complete [Metrics Reference](user-guide.md#6-metrics-reference-opentelemetry--rfc-46684673-parity) in the User Guide.
- **Backpressure Isolation**: All signals enqueue via non-blocking STM checks on bounded `TBQueue`s. If the collector stalls or goes offline, excess telemetry items are dropped and counted (`tsDroppedSpans`, `tsDroppedMetrics`, `tsDroppedLogs`) rather than blocking RADIUS packet threads.
- **Sampling & Backends**: Supports `SampleAlwaysOn`, `SampleAlwaysOff`, and `SampleTraceIdRatio` with always-sample-on-error inside `withSpan`, plus `Noop` (fast-path bypass), `Console` (JSON lines to stderr), `InMemory` (`TVar` capture for tests), and `OTLP` backends simultaneously.

---

## 5. Performance & Concurrency Profile

- Compiled with `-O2 -threaded -rtsopts "-with-rtsopts=-N -qb0"` (disabling parallel GC load-balancing churn on small heaps while keeping multi-core throughput high).
- Strict fields (`!`) across wire, dictionary, mux, and telemetry records prevent thunk accumulation under sustained load.
- Verified via `airdash-bench` (`--packets 5000 --concurrency 128 --fanout 2`) with full cross-secret `User-Password` re-keying, `Message-Authenticator` signing/verification, and RFC 5080 dedup:
  - **2,624.4 pps sustained client throughput** (**5,248.9 pps effective upstream fan-out**) on a 2-vCPU VM (`4992/4992` completed in `1.902s`, `p50=47.68ms`, `p95=63.56ms`, `p99=66.84ms`).

---

## 6. Testing & Verification Architecture

| Package | Test Suite Coverage | Verified Result |
|---|---|---|
| `proto-dict` | Bundled 18-file RFC/Microsoft load, TH `Lift`, `$INCLUDE` cycle & optional `$INCLUDE-`, custom `format=2,1`, fixed lengths `[N]`, EVS/TLV nesting, `mergeDictionaries`, Hedgehog round-trip & encrypted-OID invariants | **9/9 PASS** |
| `radius-prime` | RFC 2865 §7.1 vectors, RFC 2866/5176 authenticators, RFC 3579 EAP `concat` + MA, RFC 5997 MA, Blast-RADIUS (CVE-2024-3596) first-AVP MA & `validateBlastRadius`, RFC 4291 `parseIPv6`, RFC 2868/2548 `encrypt=2`, pure PAP/CHAP/salted-SHA256 verification (`Network.Radius'.Auth`), cross-secret `rekeyRequestPure`/`rekeyResponsePure`, RFC 6929 fragmentation/EVS/nested TLV (including 16-level recursion cap), RFC 7542 NAI, RFC 8044 codecs, bundled + custom vendor TH codegen, Hedgehog round-trips | **20/20 PASS** |
| `airdash-server` | Pure `RadiusM`/`runPolicyPure`/`runPolicyPureWith`, `authenticateLocally` + custom GADT `PolicyExt`, pure RFC 5080 `RetransmitPolicy` & `Airdash.Client` parser/crafter, pure & live RFC hardening (Blast-RADIUS, end-server `Proxy-State` echo, role/code validation, CoA `Event-Timestamp` replay NAK, proxy loop detection, `Access-Reject` delay, `Acct-Delay-Time` retries, IPv6 CIDR, 4096B outbound guard), all 10 security & DoS regression tests, zero-downtime dynamic RadSec server & upstream mTLS client certificate rotation (`reloadServer` & `reloadTlsCertificates` + atomic corrupt-PEM rejection), RadSec mTLS CA chain validation & live CA rotation (`#1`), all 7 `ResponsePolicy` modes, YAML config compilation & atomic `TVar` hot-reload, sharded RFC 5080 5-tuple Dedup (+ `onException` cleanup) & ChallengePin, Hedgehog properties, live UDP + TCP + RadSec mixed fan-out, CoA fan-out, live `Access-Challenge` pinning, live File & REST end-server auth + `runServerWithPolicyExt`, live server & client RFC 5080 UDP retransmission, 300-concurrent >256-ID pool auto-scaling, RFC 5997 health death/revival, Telemetry non-blocking drop queue & live mock OTLP collector | **33/33 PASS** |

---

## 7. Future Extension Points

- **Additional Protocols on `proto-dict`**: `AttrOid`'s `CustomOid` and protocol-agnostic `DataType`/`Dictionary` allow reusing `proto-dict` for DIAMETER AVPs, TACACS+, or DHCP options without modifying its core.
- **Weighted / Consistent-Hash Load Balancing**: Can be implemented as pure `Policy` combinators over `RadiusM` using deterministic hashing of `User-Name` or `Calling-Station-Id` without altering `Airdash.Mux`.
- **Additional Telemetry Exporters**: `TelemetryHandle` can be extended with OTLP/gRPC (protobuf) or a `/metrics` Prometheus scrape endpoint alongside the existing native OTLP/HTTP JSON exporter.
