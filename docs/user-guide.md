# Airdash — User Guide

This guide covers installing, configuring, operating, benchmarking, and programming with **Airdash** and its Haskell packages (`proto-dict`, `radius-prime`, `airdash-common`, `airdash-client`, `airdash-ctl`, and `airdash-server`).

> **Looking for production operational reference?** See the dedicated [Operations Guide](operations-guide.md) for complete CLI flag references, `systemd` integration, Admin HTTP/HTTPS API endpoints, `airdash-client`, `airdash-ctl`, and day-2 operational runbooks.

---

## 1. Prerequisites & Building

### Toolchain
Airdash uses a multi-package Cabal project (`cabal.project`) targeting GHC 9.10–9.12 and Cabal 3.10+.

```bash
# Build all libraries, CLIs (airdash-server, airdash-client, airdash-ctl), benchmark, and test suites
cabal build all

# Run the full test suite (unit, RFC vectors, Hedgehog properties, TH, and live UDP/TCP/RadSec/OTLP tests)
cabal test all --test-show-details=direct

# Run tests with GHC HPC coverage reports
cabal test all --enable-coverage --test-show-details=direct
```

---

## 2. Running `airdash-server`, `airdash-client`, and `airdash-ctl`

Because the `airdash-server` package defines both the server (`exe:airdash-server`) and benchmark (`exe:airdash-bench`) executables, invoke the CLI via `cabal run exe:airdash-server -- ...` (or run the installed `airdash-server` binary directly). For full production details, `systemd` units, and runbooks, see the [Operations Guide](operations-guide.md).

### CLI Commands

| Flag | Description |
|---|---|
| `--config FILE` / `-c FILE` | Start Airdash using the specified YAML configuration file. |
| `--check-config FILE` | Validate YAML syntax, route/upstream references, and configured dictionaries, then print a summary and exit. |
| `--dump-dictionary FILE` | Load the bundled + configured dictionaries for `FILE` and print all compiled attributes, OIDs, data types, and encryption methods. |
| `--version` / `-v` | Print version information. |
| `--help` / `-h` | Show usage help. |

### Quick Start

```bash
# 1. Validate the example configuration
cabal run exe:airdash-server -- --check-config examples/airdash.yaml

# 2. Inspect compiled dictionary attributes
cabal run exe:airdash-server -- --dump-dictionary examples/airdash.yaml | head -n 40

# 3. Start the server
cabal run exe:airdash-server -- --config examples/airdash.yaml
```

### Hot-Reloading, Dynamic TLS Certificate Rotation & Graceful Shutdown
- **`SIGHUP`**: Atomically re-reads, validates, and compiles the YAML config file, eagerly loads and validates all RadSec listener `TLS.ServerParams` and outbound RadSec upstream `TLS.ClientParams`, swaps the active `Policy`, client table, TLS credentials, and upstream map via STM (`TVar`), and gracefully retires old RadSec upstream slots so new connections immediately use rotated certificates without dropping in-flight packets. If the modified YAML or any certificate/key/CA file is invalid, the error is logged to `stderr` (`airdash.tls.reload_failed`) and the previous valid configuration and TLS contexts remain active untouched.
- **`SIGUSR1`** (or programmatic `reloadTlsCertificates`): Re-reads PEM certificates, private keys, and CA trust stores from disk for the currently active configuration (ideal for in-place Certbot / Vault Agent / ACME renewals) and atomically swaps all inbound and outbound RadSec TLS contexts with zero downtime (`airdash.tls.reloaded`).
- **`SIGINT` / `SIGTERM`**: Stops listeners (closing all tracked client TCP/RadSec connections), cancels health probers, closes upstream pools, and flushes pending OpenTelemetry spans, metrics, and logs before exiting.

```bash
kill -HUP  <airdash-pid>   # Full config + TLS certificate hot-reload
kill -USR1 <airdash-pid>   # Zero-downtime TLS certificate-only reload
```

### Sending Test Requests with `airdash-client`
`airdash-client` is a standalone RADIUS client CLI (`packages/airdash-client`) supporting UDP, TCP (RFC 6613), RadSec (RFC 6614), and RADIUS/1.1 over TLS 1.3 (RFC 9765), automatic dictionary-driven attribute encryption (`User-Password`, `Tunnel-Password`, `MS-MPPE-*`), cleartext `CHAP-Password` convenience, RFC 5080 exponential-backoff retransmissions, and response verification.

```bash
# 1. Supply comma-separated attributes on the command line (-a)
cabal run exe:airdash-client -- \
  -H 127.0.0.1 -P 1812 -s testing123 -m -v \
  -a 'User-Name = "alice@corp.example", User-Password = "secret", Service-Type = Framed-User'

# 2. Pipe single or blank-line-separated multi-packet batches via stdin
printf 'User-Name = alice@corp.example\nUser-Password = secret\n\nPacket-Type = status-server\n' | \
  cabal run exe:airdash-client -- -H 127.0.0.1 -P 1812 -s testing123 --json

# 3. Customize RFC 5080 retransmission timers (IRT, MRT, retries, MRD, backoff, jitter)
cabal run exe:airdash-client -- \
  -H 127.0.0.1 -P 1812 -s testing123 -c status-server -a "" \
  --timeout 1000 --max-timeout 8000 --retries 4 --max-duration 20000 --backoff 2.0 --jitter 0.1 -v

# 4. Send over RadSec TLS/TCP (RFC 6614; defaults to port 2083 & secret "radsec")
cabal run exe:airdash-client -- \
  -H idp.partner.example -T radsec --ca-file /etc/airdash/ca.crt \
  -a 'User-Name = "alice@partner.example", User-Password = "secret"'
```

Exit codes: `0` on positive reply (`Access-Accept` / `Accounting-Response` / `CoA-ACK` / `Disconnect-ACK`), `1` on reject/NAK, `2` on `Access-Challenge`, `3` on timeout, error, or invalid response authenticator.

### Remote Administration with `airdash-ctl`
`airdash-ctl` is a standalone remote HTTP/HTTPS(mTLS) operator CLI (`packages/airdash-ctl`) that controls and queries a running Airdash instance over its Admin API without needing access to the server's YAML configuration:

```bash
# Check liveness, readiness, and runtime status
cabal run exe:airdash-ctl -- -u http://127.0.0.1:9091 health
cabal run exe:airdash-ctl -- -u http://127.0.0.1:9091 ready
cabal run exe:airdash-ctl -- -u http://127.0.0.1:9091 --token-file /etc/airdash/admin.token status --watch 2

# Trigger reloads, drain upstreams, inspect sessions, or originate CoA/Disconnect
cabal run exe:airdash-ctl -- -u https://airdash.internal:9091 --ca-file ca.crt --token-file admin.token reload-tls
cabal run exe:airdash-ctl -- -u https://airdash.internal:9091 --ca-file ca.crt --token-file admin.token upstream drain radius-core-01
cabal run exe:airdash-ctl -- -u https://airdash.internal:9091 --ca-file ca.crt --token-file admin.token session list --user alice@example.com
cabal run exe:airdash-ctl -- -u https://airdash.internal:9091 --ca-file ca.crt --token-file admin.token coa disconnect --user alice@example.com --dry-run
```

See the [Operations Guide](operations-guide.md) for the complete `airdash-ctl` flag reference, subcommands, security guardrails, and exit codes.

---

## 3. Configuration Reference (YAML)

See [examples/airdash.yaml](../examples/airdash.yaml) for a complete working example. Below is each top-level section.

### 3.1 `dictionaries` (Optional)
Airdash automatically loads its bundled RADIUS dictionary covering RFCs 2865–8044 and Microsoft (RFC 2548). You can layer additional FreeRADIUS-format vendor dictionaries on top (later files override earlier definitions on conflict):

```yaml
dictionaries:
  - /etc/airdash/dictionaries/dictionary.acme
  - /etc/airdash/dictionaries/dictionary.cisco
```

### 3.2 `listeners`
Configure any combination of UDP, RADIUS-over-TCP (RFC 6613), and RadSec TLS/TCP (RFC 6614) listeners:

```yaml
listeners:
  - name: auth-udp
    host: 0.0.0.0
    port: 1812
    transport: udp          # udp | tcp | radsec
    role: auth              # auth | acct | coa | radsec

  - name: acct-udp
    host: 0.0.0.0
    port: 1813
    transport: udp
    role: acct

  - name: coa-udp
    host: 0.0.0.0
    port: 3799
    transport: udp
    role: coa

  - name: auth-tcp
    host: 0.0.0.0
    port: 2082
    transport: tcp
    role: auth

  - name: radsec-tls
    host: 0.0.0.0
    port: 2083
    transport: radsec
    role: radsec
    tls:
      cert_file: /etc/airdash/server.crt
      key_file: /etc/airdash/server.key
      ca_file: /etc/airdash/ca.crt
      require_client_cert: true
```

> **Note on RFC 5997 `Status-Server`**: Inbound `Status-Server` (Code 12) packets are handled strictly hop-by-hop (never proxied) and require a valid `Message-Authenticator`. Auth/RadSec listeners reply `Access-Accept`, `acct` listeners reply `Accounting-Response`, and `coa` listeners silently discard `Status-Server` by default.

### 3.3 `clients`
Define authorized RADIUS clients / NAS devices using exact IPv4 addresses, CIDR blocks, or `*` wildcards:

```yaml
clients:
  - id: campus-edge
    name: Campus Edge NAS
    address: 10.0.0.0/8
    secret: shared-edge-secret

  - id: localhost
    name: Local Dev Client
    address: 127.0.0.1
    secret: testing123
```

### 3.4 `upstreams`
Define next-hop RADIUS servers. Each upstream can independently use UDP, TCP, or RadSec—even when combined inside a single fan-out route—and uses an RFC 5080 §2.2.1 retransmission policy (preserving `PacketId` & `Request Authenticator` across UDP retransmissions; automatically derived from `timeout_ms`/`retries` if `retransmit:` is omitted):

```yaml
upstreams:
  - id: billing-udp
    host: 10.10.1.10
    port: 1812
    transport: udp
    secret: billing-udp-secret
    timeout_ms: 3000
    retries: 1
    min_pool_size: 2
    max_pool_size: 16       # Auto-scales up to 16 * 256 = 4,096 concurrent in-flight IDs
    retransmit:             # Optional explicit RFC 5080 §2.2.1 policy
      initial_timeout_ms: 2000   # IRT
      max_timeout_ms: 16000      # MRT (0 = uncapped)
      max_count: 5               # MRC total attempts (0 = unlimited until MRD)
      max_duration_ms: 30000     # MRD total budget in ms (0 = uncapped)
      backoff_factor: 2.0
      jitter_fraction: 0.1       # ±10% RAND jitter
    status_server_probe:
      enabled: true
      interval_ms: 5000
      timeout_ms: 2000
      unhealthy_threshold: 3
      revival_count: 2

  - id: partner-radsec
    host: idp.partner.example
    port: 2083
    transport: radsec
    # secret omitted -> defaults to "radsec" per RFC 6614 §3.4.3
    timeout_ms: 3000
    retries: 1
    max_pool_size: 8
    tls:
      ca_file: /etc/airdash/ca.crt
      cert_file: /etc/airdash/client.crt
      key_file: /etc/airdash/client.key
      server_name: idp.partner.example
      insecure_skip_verify: false
    status_server_probe:
      enabled: true
      interval_ms: 5000
      timeout_ms: 2000
      unhealthy_threshold: 3
      revival_count: 2
```

### 3.5 `backends` (End-Server Authentication & Directory Lookups)
Airdash can act as an end authentication server (`Access-Accept` / `Access-Reject`) as well as a proxy. Define local or external backends under `backends:`:

```yaml
backends:
  # Local YAML/JSON user file (supports PAP plain/sha256/salted-sha256 and CHAP)
  - id: staff-file
    type: file
    path: /etc/airdash/users.yaml

  # External HTTP/REST JSON auth & attribute service
  - id: corp-rest
    type: rest
    base_url: http://127.0.0.1:8080
    timeout_ms: 2000
    headers:
      Authorization: "Bearer my-token"
```

### 3.6 `routes`
Routes are evaluated in order; the first matching route executes its `transforms` and `action`.

#### Match Criteria (`match`)
All specified criteria are AND-combined (omitted fields match anything):
- `packet_codes`: List of packet codes (e.g., `[access-request]`, `[accounting-request]`, `[coa-request, disconnect-request]`).
- `client_ids`: List of configured client IDs.
- `realm_exact`: Exact match on the normalized RFC 7542 routing realm extracted from `User-Name` (for decorated NAIs like `home.org!alice@visited.net`, the routing realm is `visited.net`).
- `realm_suffix`: Suffix match on the normalized RFC 7542 routing realm (e.g., `corp.example`).
- `attr_present`: List of dictionary attribute names that must be present.
- `attr_equals`: Map of `Attr-Name: expected-value` (supports dictionary `VALUE` names like `Service-Type: Framed-User`).

#### Attribute Transforms (`transforms`)
Applied to the outgoing request before dispatching:
- `op: set` — Replace all occurrences of `attr` with `value`.
- `op: add` — Append a new occurrence of `attr` with `value`.
- `op: delete` — Remove all occurrences of `attr`.
- `op: strip_decoration` — Strip one outer `!` routing decoration layer from `User-Name` (e.g., `home.org!alice@visited.net` → `alice@home.org`).

#### Actions (`action`)
- **`type: accept`** / **`type: reject`**: Terminate locally with optional `reply_attrs`.
- **`type: drop`**: Silently discard the packet with an optional `reason` for telemetry logs.
- **`type: authenticate`**: Authenticate locally against a configured `backend` (`mode: lookup` fetches a `UserRecord` and verifies PAP/CHAP purely in Haskell; `mode: external_verify` delegates verification to the backend, e.g., REST `POST /verify`). Supports optional extra `reply_attrs` appended on `Access-Accept`. See the [Developer's Guide](developers-guide.md) for custom SQL/LDAP drivers and programmatic hybrid policies.
- **`type: mux`** (or `type: forward`): Concurrently multiplex the request across `targets`:

```yaml
routes:
  - name: corp-auth-fanout
    match:
      packet_codes: [access-request]
      realm_suffix: corp.example
    transforms:
      - op: add
        attr: Operator-Name
        value: 1airdash.example
    action:
      type: mux
      targets: [billing-udp, partner-radsec]
      response_policy: first_accept     # See table below
      attr_merge: prefer_order          # from_primary | prefer_order | concat_all
      post_decision:
        mode: drain_in_background       # cancel_remaining | drain_in_background
        max_concurrent: 64
      strip_decoration: true
      state_pinning: true
      proxy_state: true
```

#### Response Policies (`response_policy`)

| Policy | YAML Syntax | Behavior |
|---|---|---|
| **Primary Only** | `primary_only` or `{ type: primary_only, primary: id }` | Reply as soon as the primary target responds; other targets run as shadow legs. |
| **First Response** | `first_response` | Reply immediately with whichever upstream responds first. |
| **First Accept** | `first_accept` | Reply immediately on the first positive response (`Access-Accept` / `Accounting-Response` / `CoA-ACK` / `Disconnect-ACK`); if all reject, return the fallback rejection. |
| **All Accept** | `all_accept` | Require every target to accept (short-circuiting immediately on any reject) and merge reply AVPs using `attr_merge`. |
| **All Ack** | `all_ack` | Wait until every target positively acknowledges (ideal for accounting / CoA fan-out). |
| **Quorum** | `{ type: quorum, quorum: 2 }` | Reply as soon as `k` targets respond positively, merging AVPs using `attr_merge`. |

#### Post-Decision Lifecycle (`post_decision`)
- `cancel_remaining`: Immediately cancel remaining in-flight upstream legs once `response_policy` decides.
- `{ mode: drain_in_background, max_concurrent: 64 }`: Reply to the NAS immediately while allowing up to `max_concurrent` shadow legs to finish in the background and emit latency histograms/spans.

### 3.7 `dedup`, `state_pinning`, `security`, and `telemetry`

```yaml
dedup:
  shards: 16                  # Sharded STM maps (RFC 5080 5-tuple)
  ttl_seconds: 30
  max_entries_per_shard: 4096

state_pinning:
  shards: 16                  # Pins Access-Challenge State (Attr 24) to its upstream
  ttl_seconds: 60
  max_entries_per_shard: 4096 # Caps ChallengePinCache memory per shard (O(log N) expiry eviction)

security:
  require_message_authenticator: false  # Set true for strict Blast-RADIUS (CVE-2024-3596) enforcement on all Access-* packets
  limit_proxy_state: true               # Reject Access-Requests with Proxy-State unless Message-Authenticator is valid
  coa_replay_window_seconds: 300        # RFC 5176 §2.3 Event-Timestamp replay window (0 = disabled)
  reject_delay_ms: 0                    # RFC 5080 §2.4 Access-Reject throttling delay in ms (e.g. 1000 in prod)
  max_proxy_hops: 16                    # Reject requests exceeding this many Proxy-State AVPs (0 = unlimited)
  max_inflight_requests: 2048           # Global cap on concurrent in-flight packet handlers across all listeners (0 = unlimited)
  max_tcp_connections: 512              # Max concurrent TCP / RadSec client connections per listener (0 = unlimited)
  stream_read_timeout_ms: 30000         # Slowloris / idle frame read timeout for TCP & RadSec connections in ms (0 = disabled)
  tls_handshake_timeout_ms: 10000       # Max time allowed for a RadSec TLS handshake in ms (0 = disabled)
  max_avps_per_packet: 256              # Reject crafted AVP-bomb packets exceeding this many AVPs (0 = unlimited)
  max_client_pps: 0                     # Per-client sustained packet rate limit in packets/sec (0 = unlimited)
  client_burst: 0                       # Per-client token-bucket burst size (0 = defaults to max_client_pps)

telemetry:
  service_name: airdash
  otlp_endpoint: http://127.0.0.1:4318        # OTLP/HTTP JSON (/v1/traces, /v1/metrics, /v1/logs)
  otlp_grpc_endpoint: http://127.0.0.1:4317   # Optional OTLP/gRPC protobuf over HTTP/2 (h2c / TLS ALPN h2)
  otlp_headers:
    Authorization: "Bearer my-token"
  sampling_ratio: 0.25                   # 0.0..1.0 (errors are always sampled)
  queue_capacity: 8192                   # Non-blocking bounded queues
  batch_size: 256
  flush_interval_ms: 1000
  enable_console: false
  enable_in_memory: false
  log_requests: true                     # Emit structured INFO access logs for normal handled packets
  prometheus_listen: 127.0.0.1:9464      # Optional Prometheus /metrics HTTP scrape listener
```

---

## 4. Using Airdash Libraries in Haskell

### 4.1 `proto-dict` (`Network.ProtoDict`)

Load the bundled RADIUS dictionary or merge custom vendor dictionaries:

```haskell
import Network.ProtoDict

loadDicts :: IO Dictionary
loadDicts = do
  Right base   <- loadBundledRadiusDictionary
  Right custom <- loadDictionary "/etc/airdash/dictionary.acme"
  let dict = mergeDictionaries (ldDictionary base) (ldDictionary custom)
  -- O(log n) lookups by name, OID, or VALUE:
  print (lookupByName "User-Name" dict)
  print (lookupValueName "Service-Type" 2 dict)  -- Just "Framed-User"
  print (isEncryptedOid (StandardAttr 2) dict)   -- True (User-Password)
  pure dict
```

### 4.2 `radius-prime` (`Network.Radius'` & `Network.Radius'.TH`)

#### Generic Runtime API (Works with Hot-Reloaded Dictionaries)

```haskell
import Network.ProtoDict
import Network.Radius'

inspectPacket :: Dictionary -> SharedSecret -> ByteString -> IO ()
inspectPacket dict secret wireBytes =
  case decodePacket wireBytes of
    Left err -> print err
    Right pkt -> do
      -- RFC 3579 / 5997 Message-Authenticator validation
      print (validateEapSecurity dict secret (pktAuthenticator pkt) pkt)
      -- Dictionary-driven typed lookup
      case getAttrByName dict "User-Name" pkt of
        Right (Just (ValText rawUser)) ->
          case parseNai rawUser of
            Right nai -> print (naiRoutingRealm (normalizeNai nai))
            Left err  -> print err
        _ -> pure ()
```

#### Compile-Time Template Haskell Codegen (`Network.Radius'.TH`)

Generate zero-boilerplate, strongly typed accessors and `VALUE` constants from any FreeRADIUS-style dictionary file:

```haskell
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TemplateHaskell #-}

module MyRadiusModule where

import Network.Radius'
import Network.Radius'.TH

$(generateDictionaryBindings "dictionaries/radius/dictionary.rfc2865")

tagFramedUser :: Packet -> Either CodecError Packet
tagFramedUser pkt = do
  mUser <- getUserName pkt                 -- Either CodecError (Maybe Text)
  mIp   <- getNasIpAddress pkt             -- Either CodecError (Maybe IPv4)
  setServiceType valServiceTypeFramedUser pkt
```

### 4.3 Pure Haskell Policies (`Airdash.Policy` & `runServerWithPolicy`)

Write complex multi-step routing logic in pure Haskell with zero `IO` inside `RadiusM`, test it deterministically with `runPolicyPure`, and deploy it with `runServerWithPolicy` (see [examples/CustomMux.hs](../examples/CustomMux.hs)):

```haskell
import Airdash.Policy
import Airdash.Server (runServerWithPolicy)
import Airdash.Types

myPolicy :: Policy
myPolicy pkt = do
  ctx <- getRequestContext
  addSpanAttr "nas.name" (cdName (rcClient ctx))
  res <- forwardTo (TargetId "primary-idp") pkt
  case res of
    Right resp | pktCode resp == AccessAccept -> do
      incCounter "auth.accepted" 1 []
      pure (DecisionRespond resp)
    Right resp -> pure (DecisionRespond resp)
    Left err   -> pure (DecisionDrop err)
```

Testing `myPolicy` purely without sockets or timers:

```haskell
let env = PureEnv dict testCtx timestamp Map.empty (\_ -> Right mockAccept)
    (decision, trace) = runPolicyPure env myPolicy samplePacket
```

---

## 5. Benchmarking Throughput & Latency

### One-Command Hardware Benchmark Script (macOS & Linux)

The fastest way to benchmark Airdash on your own hardware (with zero Haskell toolchain setup via Docker, or bare-metal via `--native`) is [`scripts/benchmark.sh`](../scripts/benchmark.sh):

```bash
# Docker mode (default — works on macOS and Linux with only Docker installed)
./scripts/benchmark.sh

# Fast 5,000-packet smoke run
./scripts/benchmark.sh --quick

# Bare-metal native build + copy-pasteable Markdown summary
./scripts/benchmark.sh --native --markdown
```

The script prints your hardware profile (including container-visible vs. host vCPUs on macOS Docker VMs), executes all four workloads (`acct-ingest`, `local-auth`, `udp-proxy`, `mux-fanout`) plus a concurrency sweep (`c=64, 128, 256`), and reports the **maximum packet rate attained**, full latency percentiles (`min`/`p50`/`p90`/`p95`/`p99`/`p99.9`/`max`), and 7-bucket ASCII latency distribution histograms. See [Benchmarks & Performance Tuning](benchmarks.md) for the complete flag reference, sample output, and production Linux sysctl / GHC RTS tuning guide.

### Running `airdash-bench` Directly

To run a single workload directly via Cabal or the compiled binary:

```bash
cabal run airdash-bench -- --workload mux-fanout --packets 5000 --concurrency 128 --fanout 2
```

Available flags:
- `-w, --workload W` (default `mux-fanout`): One of `acct-ingest`, `local-auth`, `udp-proxy`, or `mux-fanout`.
- `-n, --packets N` (default `5000`): Total requests to issue.
- `-c, --concurrency C` (default `128`): Number of concurrent client worker threads.
- `-f, --fanout F` (default `2`): Simultaneous mock UDP upstreams per request (`mux-fanout`).
- `--udp-workers K` (default `0`): `SO_REUSEPORT` UDP listener workers (`0` = auto-match GHC capabilities).
- `--min-pps P` (default `1000.0`): Pass/fail sustained throughput threshold in packets per second.
- `--json`: Emit machine-readable JSON output (throughput, percentiles, and 7-bucket latency histogram).

### Measuring Peak Throughput (pps)

To measure the maximum sustained packet rate on a machine directly, invoke the compiled binary with `proto_dict_datadir` set and GHC RTS nursery tuning (`+RTS -N -A32m -qb0 -RTS`), or simply run `./scripts/benchmark.sh --native`:

```bash
cabal build exe:airdash-bench
BENCH=$(cabal list-bin exe:airdash-bench)

for c in 64 128 256; do
  echo "=== concurrency=$c ==="
  proto_dict_datadir="$PWD/packages/proto-dict" "$BENCH" \
    -w acct-ingest -n 20000 -c "$c" --udp-workers 0 --min-pps 0 \
    +RTS -N -A32m -qb0 -RTS
done
```

Platform & methodology notes:
- **Apple Silicon (macOS):** Docker Desktop VMs typically expose fewer vCPUs than the Mac's real cores; use `./scripts/benchmark.sh --native` for bare-metal numbers. Pinning `-N` to the performance core count (`sysctl -n hw.perflevel0.physicalcpu`) via `--rts "-N8 -A32m -qb0"` often reduces GC synchronization latency.
- **Single-process loopback caveat:** `airdash-bench` runs the client workers, the `airdash` server, and any mock upstream(s) in the same process over loopback (`127.0.0.1`), so they share CPU and GC. Dedicated-host throughput is higher than co-located loopback numbers; for an isolated measurement, run `airdash-server` in its own process (`+RTS -N -A32m -qb0 -I0 -RTS`) and drive it from an external load generator.
- **Loopback UDP buffers:** Very high concurrency (`-c 512+`) can trigger UDP receive buffer drops on hosts with small default socket buffers (see Linux `net.core.rmem_max` / macOS `net.inet.udp.recvspace`).

---

## 6. Metrics Reference (OpenTelemetry & RFC 4668–4673 Parity)

Airdash exposes full operational telemetry equivalent to the RADIUS Server and Client MIBs (**RFC 4668–4673**) directly through OpenTelemetry metrics (`Airdash.Telemetry`), using **strictly bounded-cardinality label keys** (`client`, `target`, `code`, `role`, `transport`, `reason`, `error_cause`, `backend`, `op`, `cache`, `route`). Unbounded fields such as source IP addresses, `User-Name`, or `Calling-Station-Id` are never attached to metric labels.

### 6.1 Inbound RADIUS Server Metrics (RFC 4669 / 4671 / 4673)

| Metric Name | OTel Instrument | Labels | RFC 4669 / 4671 / 4673 Mapping & Description |
|---|---|---|---|
| `airdash.packets.received` | Counter | `client`, `code` | `radiusAuthServAccessRequests` / `radiusAccServRequests` / `radiusDynAuthServ*Requests` |
| `airdash.packets.sent` | Counter | `client`, `code` | `AccessAccepts`, `AccessRejects`, `AccessChallenges`, `Responses`, `CoAACKs`/`NAKs`, `DisconnectACKs`/`NAKs` |
| `airdash.packets.dropped` | Counter | `client`, `code`, `reason` | Unified silent-drop counter (`*PacketsDropped`); `reason` ∈ `overloaded`, `unknown_client`, `rate_limited`, `malformed`, `too_many_avps`, `invalid_code`, `auth_failed`, `proxy_loop`, `realm_rejected`, `dedup_inflight`, `policy_drop`, `mux_error`, `oversized_response` |
| `airdash.packets.unknown_client` | Counter | `transport`, `role` | `InvalidRequests` from unconfigured peer IP (omits spoofable source IP) |
| `airdash.packets.malformed` | Counter | `client` | `Malformed*Requests` (wire decode errors) |
| `airdash.packets.auth_failed` | Counter | `client` | `BadAuthenticators` and Blast-RADIUS / strict `Message-Authenticator` failures |
| `airdash.packets.invalid_code` | Counter | `code`, `role` | `UnknownTypes` (disallowed packet code for listener role) |
| `airdash.packets.rate_limited` | Counter | `client` | Per-client token-bucket rate-limit drops |
| `airdash.packets.too_many_avps` | Counter | `client` | AVP-bomb protection drops (`> max_avps_per_packet`) |
| `airdash.packets.proxy_loop` | Counter | `client` | Proxy-State loop or hop-limit (`max_proxy_hops`) detections |
| `airdash.packets.realm_rejected` | Counter | `client` | Strict realm syntax / `allowed_realms` rejections |
| `airdash.packets.overloaded` | Counter | *(none)* | Global `max_inflight_requests` overload shedding |
| `airdash.packets.oversized_response` | Counter | *(none)* | Outbound response exceeding RFC 2865 §3 4096-byte limit |
| `airdash.dedup.inflight_drop` | Counter | `client`, `code` | `Dup*Requests` dropped while original request is still in-flight |
| `airdash.dedup.cache_hit` | Counter | `client`, `code` | `Dup*Requests` answered from RFC 5080 reply cache |
| `airdash.decisions.drop` | Counter | `client`, `code` | Packets dropped by policy (`DecisionDrop`) |
| `airdash.acct.no_records` | Counter | `client` | RFC 4671 `radiusAccServNoRecord` (`Accounting-Request` producing no `Accounting-Response`) |
| `airdash.coa.nak` | Counter | `client`, `code`, `error_cause` | RFC 4673 `CoANAKs` / `DisconnectNAKs` with bounded RFC 5176 `Error-Cause` (`200`–`600`, `other`, `none`) |
| `airdash.coa.replay_rejected` | Counter | `client` | RFC 5176 §2.3 `Event-Timestamp` replay rejections |
| `airdash.status_server.ok` / `.rejected` | Counter | *(none)* | RFC 5997 inbound hop-by-hop `Status-Server` outcomes |
| `airdash.request.duration_ms` | Histogram | `client` | End-to-end inbound request processing latency (ms) |

### 6.2 Outbound Upstream Client Metrics (RFC 4668 / 4670 / 4672)

| Metric Name | OTel Instrument | Labels | RFC 4668 / 4670 / 4672 Mapping & Description |
|---|---|---|---|
| `airdash.upstream.requests` | Counter | `target`, `code` | `AccessRequests` / `Requests` / `CoARequests` / `DisconnectRequests` dispatched per attempt |
| `airdash.upstream.retransmits` | Counter | `target` | `*Retransmissions` (RFC 5080 retry attempts) |
| `airdash.upstream.responses` | Counter | `target`, `code` | Valid upstream replies (`AccessAccept`, `AccessReject`, `AccessChallenge`, `AccountingResponse`, `*Ack`, `*Nak`) |
| `airdash.upstream.pending` | UpDownCounter | `target` | `PendingRequests` (live in-flight requests per upstream target) |
| `airdash.upstream.errors` | Counter | `target`, `reason` | Categorized upstream failures (`Timeouts`, `BadAuthenticators`, `UnknownTypes`, etc.); `reason` ∈ `timeout`, `bad_authenticator`, `blast_radius`, `malformed`, `unknown_code`, `pool_exhausted`, `transport_error`, `rekey_error` |
| `airdash.upstream.packets_dropped` | Counter | `target`, `reason` | `*PacketsDropped` for unsolicited/late or corrupt upstream replies (`reason` ∈ `unmatched_id`, `malformed`) |
| `airdash.upstream.latency_ms` | Histogram | `target` | `RoundTripTime` per upstream target (ms) |
| `airdash.upstream.health` | Gauge | `target` | RFC 5997 probe health (`1.0` = Healthy, `0.5` = Zombie, `0.0` = Dead) |

### 6.3 Capacity, Connections, Caches, Policy & Lifecycle Metrics

| Metric Name | OTel Instrument | Labels | Description |
|---|---|---|---|
| `airdash.server.inflight_requests` | UpDownCounter | *(none)* | Live global in-flight requests vs `security.max_inflight_requests` |
| `airdash.server.uptime_seconds` | Gauge | *(none)* | Monotonic server uptime in seconds (RFC 4669/4671 `UpTime`) |
| `airdash.config.generation` | Gauge | *(none)* | Active hot-reload configuration generation (`1` at startup, incremented on each reload; RFC 4669/4671 `ConfigReset`) |
| `airdash.connections.active` | UpDownCounter | `transport` | Active TCP (`tcp`) or RadSec (`radsec`) client connections vs `max_tcp_connections` |
| `airdash.connections.rejected` | Counter | `transport`, `reason` | Rejected stream connections (`reason` ∈ `unauthorized`, `max_connections`) |
| `airdash.connections.unauthorized` | Counter | *(none)* | Pre-TLS unauthorized peer IP rejections |
| `airdash.cache.entries` | Gauge | `cache` | Current entry count in sharded caches (`cache` ∈ `dedup`, `challenge_pin`) |
| `airdash.tls.reloaded` / `.reload_failed` | Counter | *(none)* | Dynamic RadSec TLS certificate rotation successes and fail-safe rejections |
| `airdash.mux.errors` | Counter | *(none)* | Multiplexer fan-out failures |
| `airdash.mux.background_drainers` | UpDownCounter | *(none)* | Active `DrainInBackground` shadow legs |
| `airdash.mux.drain_saturated` | Counter | *(none)* | Shadow legs cancelled because `max_concurrent` drainers cap was reached |
| `airdash.policy.route_matched` | Counter | `route` | Declarative route match counts |
| `airdash.policy.no_route` | Counter | *(none)* | Packets dropped with no matching route |
| `airdash.auth.accepted` | Counter | `backend` | Local end-server authentications accepted |
| `airdash.auth.rejected` | Counter | `reason` | Local end-server authentications rejected |
| `airdash.auth.backend_error` | Counter | `backend` | Auth backend lookup/verify errors |
| `airdash.backend.latency_ms` | Histogram | `backend`, `op` | Auth/directory backend call latency (ms) |
| `airdash.backend.errors` | Counter | `backend`, `op` / `reason` | Auth/directory backend errors |

---

## 7. Operational Troubleshooting

- **Packets silently dropped from a NAS**:
  - Verify the NAS source IP matches a configured `clients` entry (`address` exact IP, CIDR, or `*`) and shared `secret`.
  - Check whether the packet contains `EAP-Message` (79) or is `Status-Server` (12) without a valid `Message-Authenticator` (80) — Airdash strictly enforces RFC 3579 §3.2 and RFC 5997 §3.2.
- **RadSec connection fails authentication**:
  - Per RFC 6614 §3.4.3, RadSec defaults the RADIUS shared secret to `"radsec"` when `secret` is omitted. Ensure both peer and server agree on `"radsec"` (or configure an explicit matching `secret`).
  - For self-signed test environments, set `tls.ca_file` to the signing CA certificate (or `tls.insecure_skip_verify: true` only in non-production tests).
- **Upstream pool saturation under high RTT / high pps**:
  - Increase `upstreams[].max_pool_size` (each slot holds up to 256 concurrent in-flight RADIUS Packet IDs; e.g., `max_pool_size: 16` supports 4,096 concurrent in-flight transactions per upstream).
- **OTLP collector unreachable**:
  - Airdash never blocks RADIUS packet handling if the OTLP collector slows down or drops offline; telemetry queues drop excess items safely and increment internal drop/export-error counters.
