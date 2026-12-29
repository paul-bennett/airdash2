# Airdash

A flexible, scalable (>= 1,000 pps), fully instrumented multiplexing RADIUS server and reusable library suite in Haskell.

## Architecture & Packages

Airdash is structured as a multi-package Cabal project (`cabal.project`) consisting of six cleanly separated packages:

### 1. `proto-dict` (`packages/proto-dict/`, `Network.ProtoDict.*`)
- Protocol-agnostic FreeRADIUS-style dictionary parser (`megaparsec`) supporting `VENDOR` (including `format=t,l[,c]`), `BEGIN-VENDOR` / `END-VENDOR` (including `parent=`), `BEGIN-TLV` / `END-TLV`, `ATTRIBUTE` (dotted OIDs, fixed length `[N]`, `has_tag`, `concat`, `encrypt=1..3`), `VALUE`, `DEFINE`, `$INCLUDE`, and optional `$INCLUDE-`.
- Recursive `$INCLUDE` loader (`Network.ProtoDict.Loader`) with canonical-path cycle detection and source-file tracking (`LoadedDictionary`).
- Pure compiler (`Network.ProtoDict.Compile`) producing an immutable `Dictionary` with O(log n) lookups by OID, name, vendor, and `VALUE`, plus precomputed `dictEncryptedOids` and `dictConcatOids`.
- Full Template Haskell `Lift` instances.
- Bundled RADIUS dictionaries under `dictionaries/radius/` covering RFCs 2865, 2866, 2867, 2868, 2869, 3162, 4372, 4675, 4818, 5176, 5580, 5997, 6911, 6929, 7268, 8044, and Microsoft (RFC 2548).

### 2. `radius-prime` (`packages/radius-prime/`, `Network.Radius'.*`)
- Pure strict `ByteString` wire framing & codecs (`Network.Radius'.Wire`, `Network.Radius'.Extended`) covering RFCs 2865, 2866, 2868, 2869, 3579, 5176, 5997, 6929 (Short/Long Extended fragmentation, EVS, recursive TLV), and 8044 with lossless raw AVP pass-through.
- Pure RFC 7542 NAI parser and normalizer (`Network.Radius'.NAI`), including bare usernames, privacy `@realm`, and multi-hop decorated NAIs (`homerealm!user@visitedrealm`).
- Dictionary-driven generic attribute, pure crypto & local authentication APIs (`Network.Radius'.Attribute`, `Network.Radius'.Crypto`, `Network.Radius'.Auth`): resolves types, `VALUE`s, `has_tag`, `concat`, and `encrypt=1/2/3` from `Dictionary`, enforces RFC 3579 `EAP-Message` + `Message-Authenticator`, provides O(1)-fast-path cross-secret `rekeyRequest` / `rekeyResponse`, and pure PAP, RFC 2865 §5.3 CHAP, and salted SHA-256 verification.
- Template Haskell codegen (`Network.Radius'.TH`, `generateDictionaryBindings`) that reads dictionary files at compile time with `addDependentFile` and generates typed `attr*`, `get*`, `get*s`, `set*`, `add*`, `delete*`, `val*`, and `*Name` bindings.

### 3. `airdash-common` (`packages/airdash-common/`, `Airdash.Common.*`)
- Lightweight, RADIUS-free shared foundation used by the server, client, and control CLI: common transport/TLS types (`Airdash.Common.Types`), loopback/secret-file helpers (`Airdash.Common.Net`), dual-stack TCP dialling with timeouts (`Airdash.Common.Dial`), and shared TLS/mTLS/ALPN client parameters (`Airdash.Common.Tls`).

### 4. `airdash-client` (`packages/airdash-client/`, `Airdash.Client`, `Airdash.Retransmit`, `airdash-client` CLI)
- Standalone interactive & scriptable RADIUS client with zero dependency on the `airdash` server package.
- Supports UDP, TCP (RFC 6613), RadSec (RFC 6614), and RADIUS/1.1 over TLS 1.3 (RFC 9765) with inline attributes (`-a`), `stdin`/file batch input (`-f`), `--secret-file` / `AIRDASH_SECRET`, automatic attribute encryption, RFC 5080 exponential-backoff retransmissions, response verification, and text/JSON output.

### 5. `airdash-ctl` (`packages/airdash-ctl/`, `Airdash.Ctl`, `airdash-ctl` CLI)
- Standalone remote HTTP/HTTPS(mTLS) + Bearer operator CLI for controlling and querying Airdash over its Admin API, with zero dependency on server config files or RADIUS wire libraries.
- Supports `health`, `ready`, `status [--watch N]`, `reload`, `reload-tls`, `upstream drain|undrain`, `session list|get`, `coa disconnect|change|authorize-only`, `metrics`, and `raw`, with non-loopback plaintext bearer guardrails, aligned table or `--json` output, and semantic exit codes (`0`/`1`/`2`).

### 6. `airdash-server` (`packages/airdash-server/`, `Airdash.*`, `airdash-server` CLI, `airdash-bench`)
- **Pure Functional Core & Extensible Effects** (`Airdash.Policy`, `Airdash.Pipeline`): Packet handling via the pure extensible `RadiusM ext` operational monad (`type PolicyExt ext = Packet -> RadiusM ext PacketDecision`, `type Policy = PolicyExt NoExt`, zero `IO`) with pure deterministic interpreters (`runPolicyPure`, `runPolicyPureWith`), plus declarative routing combinators & YAML config compiler (`Airdash.Config`) with atomic `TVar` hot-reload (`SIGHUP` / `SIGUSR1`) and `systemd` `sd_notify`.
- **End-Server Authentication & Pluggable Backends** (`Airdash.Auth.Backend`): Supports acting as an end authentication server (`Access-Accept`, `Access-Reject`, `Access-Challenge`) as well as a proxy via pure `lookupUser`, `verifyExternal`, `queryAttrs`, and `authenticateLocally` instructions. Ships with in-memory, YAML/JSON file, and HTTP/REST JSON drivers, an open `AuthBackendDriver` interface for SQL/LDAP/Redis, and open custom domain GADT effects (`liftExt` + `runServerWithPolicyExt`).
- **Concurrent Fan-Out Multiplexing & RFC 5080 Retransmission** (`Airdash.Mux`): Simultaneously fans out across multiple next-hop servers mixing UDP (`Airdash.Transport.UDP`), RADIUS-over-TCP RFC 6613 (`Airdash.Transport.TCP`), and RadSec TLS/TCP RFC 6614 / RFC 9765 (`Airdash.Transport.RadSec`) via a shared `Airdash.Transport.Stream` core, with configurable RFC 5080 §2.2.1 exponential backoff + jitter, streaming `ResponsePolicy`, `AttrMergePolicy`, `PostDecisionMode`, and `Proxy-State` tagging/stripping.
- **Admin Control Plane, Live Sessions & Dynamic Authorization** (`Airdash.Admin`, `Airdash.Session`, `Airdash.CoA`): Optional HTTP/HTTPS(mTLS) Admin API (`/healthz`, `/readyz`, `/v1/status`, `/v1/reload`, `/v1/reload-tls`, `/v1/upstreams/<id>/drain|undrain`, `/v1/sessions*`, `/v1/coa/*`), sharded live accounting session tracking, Reverse-CoA + UDP fallback CoA/Disconnect origination, and RFC 5176 `Authorize-Only` state enforcement.
- **RFC 5997 `Status-Server`** (`Airdash.StatusServer`): Hop-by-hop inbound handler enforcing mandatory `Message-Authenticator`, plus outbound periodic health & revival probing (`Healthy | Zombie | Dead`) across UDP, TCP, and RadSec.
- **Scale & Resilience** (`Airdash.Mux.Dedup`, `Airdash.Mux.ChallengePin`, `Airdash.Transport`): RFC 5080 sharded dedup cache, sharded `Access-Challenge` State pinning, and auto-scaling multi-socket/multi-connection upstream pools for >256 concurrent in-flight Packet IDs.
- **Full OpenTelemetry & Prometheus Instrumentation** (`Airdash.Telemetry.*`): Native Prometheus `/metrics` endpoint and OTLP/HTTP JSON exporter for `/v1/traces`, `/v1/metrics`, and trace-correlated `/v1/logs`, with bounded non-blocking queues and configurable sampling.

## Building, Testing & Benchmarking

### Requirements
- **GHC 9.10–9.12** (`base` `4.20`–`4.21`, `GHC2021` + `DerivingStrategies`) — recommended via [GHCup](https://www.haskell.org/ghcup/) (e.g. `ghcup install ghc 9.10 && ghcup set ghc 9.10`).
  - *Lower bound:* Although the `.cabal` files declare `base >= 4.17 && < 5`, the `airdash-server` package relies on `Prelude.foldl'` (added in `base-4.20` / GHC 9.10), so GHC 9.4–9.8 require explicit `Data.Foldable (foldl')` imports.
  - *Upper bound (why GHC 9.14 is off-limits for now):* Transitive dependencies `cborg-0.2.10.0` (`base < 4.22`, `containers < 0.8`) and `serialise-0.2.6.1` (`base < 4.22`, `containers < 0.8`, `time < 1.15`) — pulled in by `tls` — have not yet published GHC 9.14 (`base-4.22`) bounds to Hackage ([well-typed/cborg#373](https://github.com/well-typed/cborg/issues/373)), so `cabal build all` without `--allow-newer` is currently capped at GHC 9.12.
- **Cabal 3.10+** (`cabal-version: 3.0`).
- **System dependencies:** `openssl` CLI (used by RadSec integration tests and `demo/` cert generation) plus standard GHC/Cabal C libraries (`gmp`, `ffi`, `zlib`).

```bash
# Build all packages, server CLI, client CLI, control CLI, and benchmark
cabal build all

# Run all unit, RFC vector, Hedgehog property, TH, and live integration tests with HPC coverage
cabal test all --enable-coverage --test-show-details=direct

# Run one-command hardware benchmark suite (Docker on macOS/Linux, or --native)
./scripts/benchmark.sh

# Or run a single airdash-bench workload directly (>= 1,000 pps target)
cabal run airdash-bench -- --packets 5000 --concurrency 128 --fanout 2

# Validate a configuration, dump compiled dictionary, run the server, send test requests, or query the Admin API
cabal run exe:airdash-server -- --check-config examples/airdash.yaml
cabal run exe:airdash-server -- --dump-dictionary examples/airdash.yaml | head -n 40
cabal run exe:airdash-server -- --config examples/airdash.yaml
cabal run exe:airdash-client -- -H 127.0.0.1 -P 1812 -s testing123 -m -a 'User-Name = "alice@example.com", User-Password = "secret"'
cabal run exe:airdash-ctl -- -u http://127.0.0.1:9091 status
```

## Documentation

- [The Airdash Book](book/README.md) — Comprehensive `mdBook` guide covering modern RADIUS, multiplexing, RadSec/RADIUS 1.1, local 802.1X EAP, pure-Haskell LDAP/PostgreSQL, clustering, benchmarking, and Haskell extensibility (`mdbook serve book`).
- [Operations Guide](docs/operations-guide.md) — Production operation of `airdash-server` (`systemd`, signals, Admin API, sessions/CoA, Prometheus), `airdash-client`, and `airdash-ctl`, plus day-2 runbooks.
- [Migration Guide](docs/migration-guide.md) — Side-by-side FreeRADIUS and `radsecproxy` configuration mappings plus a zero-risk traffic-shadowing canary cutover recipe.
- [Local Full-Feature Demo](demo/README.md) — One-command macOS/Linux demo with UDP/TCP/RadSec fan-out, local auth, client walkthrough, and pre-built Grafana metrics/logs/traces dashboard.
- [User Guide](docs/user-guide.md) — CLI usage, YAML configuration reference (including `backends:` and `type: authenticate`), library usage, benchmarking, and troubleshooting.
- [Developer's Guide](docs/developers-guide.md) — Eight approaches to writing RADIUS policies (YAML, Pipeline combinators, TH bindings, multi-step `RadiusM`, built-in `AuthBackend` end-server auth, custom SQL/LDAP drivers, open `PolicyExt ext` GADTs, custom streaming reducers, and pure/Hedgehog testing).
- [Design Notes](docs/design-notes.md) — Detailed architecture, wire/crypto invariants, concurrency & auto-scaling pool model, and OpenTelemetry design.
- [Benchmarks & Performance Tuning](docs/benchmarks.md) — Reproducible `airdash-bench` throughput/tail-latency results (`udp-proxy`, `mux-fanout`, `local-auth`, `acct-ingest`), `SO_REUSEPORT` scaling, and GHC RTS / Linux sysctl tuning.
- [Development Roadmap](docs/roadmap.md) — Phased development plan mapping open GitHub issues across transport, security, carrier operations, roaming, and out-of-scope evaluations.
- [Market Analysis](docs/market-analysis.md) — Living comparison of Airdash against FreeRADIUS, Nokia AAA, Radiator, Cisco ISE, HPE Aruba ClearPass, Microsoft NPS, and radsecproxy.

