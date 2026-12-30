# Chapter 4: Listeners, Clients & Upstreams

Before Airdash can match a route, filter an attribute, or fan out a request, it needs three foundational building blocks in your YAML configuration:

- **`listeners`** — the sockets Airdash binds to accept inbound RADIUS traffic (UDP, TCP, or RadSec TLS).
- **`clients`** — the NAS devices, proxies, and federation peers permitted to talk to those listeners, along with their shared secrets or X.509 certificate identities.
- **`upstreams`** — the remote RADIUS servers Airdash forwards or multiplexes requests to, complete with auto-scaling connection pools, Happy Eyeballs dialing, RFC 5997 health probes, and passive circuit breakers.

This chapter walks through each block in detail, showing how the wire-level mechanics work under the hood and how to tune them safely for production.

> **Thistle University Capstone — Stage 2:** Across Part II (Chapters 4–6), Thistle University grows from a local laptop test into a campus proxy (`book/examples/02-proxy-mux.yaml`) serving `thistle-wlc-01` (`10.20.0.0/16`) and `thistle-vpn-01` (`10.30.0.0/24`), load-balancing across `thistle-idp-1` and `thistle-idp-2`, and shadowing accounting to `thistle-analytics-tcp`.

## 1. Listeners: Roles, Transports & Dual-Stack IPv6

A listener binds a `(host, port, transport, role)` tuple. Every inbound packet is immediately checked against the listener's **role** so that authentication, accounting, and dynamic authorization traffic cannot accidentally cross-pollinate on the wrong port.

```yaml
listeners:
  - name: auth-udp-v4
    host: 0.0.0.0
    port: 1812
    transport: udp
    role: auth

  - name: auth-udp-v6
    host: "::"
    port: 1812
    transport: udp
    role: auth
    ipv6_only: true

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
    max_packet_length: 16384

  - name: radsec-tls
    host: "::"
    port: 2083
    transport: radsec
    role: radsec
    ipv6_only: false
    tls:
      cert_file: /etc/airdash/server.crt
      key_file: /etc/airdash/server.key
      ca_file: /etc/airdash/ca.crt
      require_client_cert: true
```

### Listener Roles

| `role` value | Aliases | Typical Port | Accepted Inbound Packet Types |
|---|---|---|---|
| `auth` *(default)* | — | 1812 (UDP), 2082 (TCP) | `Access-Request`, `Status-Server` (replies `Access-Accept`) |
| `acct` | `accounting` | 1813 (UDP) | `Accounting-Request`, `Status-Server` (replies `Accounting-Response`) |
| `coa` | `dyna` | 3799 (UDP) | `CoA-Request`, `Disconnect-Request` (`Status-Server` is silently discarded per RFC 5997) |
| `radsec` | — | 2083 (TCP/TLS) | All RADIUS packet types multiplexed over a single TLS connection (`Access-*`, `Accounting-*`, `CoA-*`, `Disconnect-*`, `Status-Server`) |

### Transports and Packet Length Limits (`max_packet_length`)

Airdash supports three listener transports (`transport`):

- **`udp`** *(default)* — Classic datagram RADIUS (RFC 2865 / 2866 / 5176). Maximum packet length is strictly locked at **4,096 octets** per RFC 2865 §3; `max_packet_length` cannot raise it on UDP.
- **`tcp`** — Stream-framed RADIUS over TCP (RFC 6613).
- **`radsec`** — RADIUS over TLS 1.2/1.3 (RFC 6614 and RFC 9765 RADIUS/1.1), requiring a `tls:` block.

On `tcp` and `radsec` listeners, **RFC 7930** allows larger packets (useful for large EAP certificate chains or SAML/VSA payloads). You can override the per-listener limit with `max_packet_length` (clamped to `4096..65535` octets); when omitted, it inherits `security.max_stream_packet_length`.

### IPv4, IPv6, and `ipv6_only`

Operating systems differ in how a `::` bind behaves: Linux defaults to dual-stack (accepting IPv4-mapped IPv6 addresses), while BSDs often default to IPv6-only. Airdash exposes the `IPV6_V6ONLY` socket option directly via `ipv6_only`:

- **Omitted (`null`)** — Uses the operating system's default behaviour.
- **`ipv6_only: true`** — Enforces `IPV6_V6ONLY` on an IPv6 bind (`::`), letting you run separate `0.0.0.0` and `::` listeners on the exact same port with distinct telemetry labels or policies.
- **`ipv6_only: false`** — Explicitly requests a single dual-stack socket on `::` that accepts both IPv6 and IPv4 clients.

> **Multi-core UDP scaling:** On Linux, Airdash automatically leverages `SO_REUSEPORT` multi-worker UDP listeners so incoming datagrams are distributed across CPU cores without a single-socket bottleneck (explored in detail in Chapter 18).

## 2. Clients: CIDR Matching, Secrets & Rate Limiting

Every inbound UDP or TCP packet must match a configured entry in `clients:` before Airdash decodes its attributes or evaluates routes. Packets from unknown source IPs are silently dropped (and counted in Prometheus as `airdash_packets_dropped{reason="unknown_client"}`).

```yaml
clients:
  - id: campus-edge
    name: Campus Edge Switches
    address: 10.20.0.0/16
    secret_env: CAMPUS_RADIUS_SECRET
    coa_port: 3799
    coa_secret_env: CAMPUS_COA_SECRET
    attr_filter: nas-ingress

  - id: ipv6-branch
    name: Branch Wi-Fi Controllers (IPv6)
    address: 2001:db8:100::/48
    secret_file: /run/secrets/branch-radius.key

  - id: eduroam-peer
    name: National Roaming Proxy
    address: "*"
    cert_san_dns:
      - proxy1.roaming.example.com
      - proxy2.roaming.example.com
    reverse_coa: true
```

### Address and CIDR Matching

The `address` field supports:

- **Single IPs:** `127.0.0.1`, `192.0.2.10`, `2001:db8::1`
- **Family-scoped CIDRs:** `10.0.0.0/8`, `0.0.0.0/0` (all IPv4), `2001:db8::/32`, `::/0` (all IPv6)
- **Dual-family wildcard:** `"*"` (matches both IPv4 and IPv6 — typically paired with RadSec X.509 certificate matching)

When multiple entries overlap (for example, a `/32` host entry and a broader `/16` subnet), Airdash resolves the most specific match first.

### Secret Sourcing (`secret`, `secret_file`, `secret_env`)

Airdash never forces you to bake production shared secrets into Git-tracked YAML. On both `clients` and `upstreams`, the three secret fields are mutually exclusive:

- `secret: "..."` — Inline string (convenient for local testing; supports `${VAR}`, `env:VAR`, or `file:/path` expansion).
- `secret_file: /path/to/secret` — Reads the secret from a file on disk (ideal for Kubernetes Secret mounts or systemd `LoadCredential`).
- `secret_env: ENV_VAR_NAME` — Reads the secret from an environment variable at startup and reload.

For **RadSec** clients that specify certificate matching (`cert_match` or flat `cert_cn`, `cert_san_dns`, `cert_san_uri`, `cert_san_ip`, `cert_sha256`), `secret` is optional and defaults to `"radsec"` per RFC 6614 §3.4.3, and `address` defaults to `"*"`. (X.509 certificate matching and CRL/OCSP revocation are covered in full in Chapter 8.)

### Per-Client Rate Limiting and Stream Protections

To stop a misbehaving NAS or credential-stuffing burst from starving other clients, Airdash enforces token-bucket rate limits and stream caps under `security:`:

```yaml
security:
  max_client_pps: 500          # Sustained per-peer-IP limit (packets/sec; 0 = unlimited)
  client_burst: 1000           # Token-bucket burst capacity (0 = defaults to max_client_pps)
  max_inflight_requests: 2048  # Global cap across all listeners
  max_tcp_connections: 512     # Max concurrent TCP/RadSec connections per listener
  max_tcp_connections_per_ip: 16
  stream_read_timeout_ms: 30000
  stream_write_timeout_ms: 10000
  tls_handshake_timeout_ms: 10000
```

Packets exceeding a peer's token bucket are dropped immediately before policy evaluation and recorded under `airdash.packets.rate_limited`.

## 3. Upstreams: Auto-Scaling Pools & Happy Eyeballs

An upstream entry defines a remote RADIUS server that routes can forward, load-balance, or multiplex traffic to:

```yaml
upstreams:
  - id: idp-primary
    host: idp-primary.corp.example.com
    port: 1812
    transport: udp
    secret_env: IDP_PRIMARY_SECRET
    timeout_ms: 3000
    retries: 2
    min_pool_size: 2
    max_pool_size: 16
    status_server_probe:
      enabled: true
      interval_ms: 5000
      timeout_ms: 2000
      unhealthy_threshold: 3
      revival_count: 2
      passive_failure_threshold: 5
      circuit_open_ms: 10000

  - id: partner-radsec
    host: radsec.partner.example.com
    port: 2083
    transport: radsec
    # secret omitted -> defaults to "radsec" per RFC 6614 §3.4.3
    timeout_ms: 3000
    retries: 1
    min_pool_size: 1
    max_pool_size: 8
    max_packet_length: 16384
    attr_filter: partner-egress
    tls:
      ca_file: /etc/airdash/ca.crt
      cert_file: /etc/airdash/client.crt
      key_file: /etc/airdash/client.key
```

### Breaking the 256-ID Ceiling: `IdMask256` Auto-Scaling Pools

Classic RADIUS/1.0 has a notorious concurrency ceiling: the `Packet Identifier` header field is a single byte (`0..255`). A single client socket (source IP + ephemeral source port) talking to one upstream can have at most **256 requests in flight simultaneously**. At 10,000 requests/second with 50 ms upstream latency, you have ~500 requests in flight — a single socket immediately stalls.

Airdash solves this in `Airdash.Transport.Stream` and `Airdash.Transport.UDP` using two mechanisms:

1. **O(1) Bitmask ID Allocation (`IdMask256`):** Each upstream socket or TCP/RadSec connection tracks its 256 free packet IDs in four unboxed 64-bit words (`IdMask256 !Word64 !Word64 !Word64 !Word64`). Allocating the next free packet ID is a single constant-time `countTrailingZeros` scan; freeing it on reply or timeout is a single `setBit`.
2. **Dynamic Pool Auto-Scaling (`min_pool_size` .. `max_pool_size`):** Each upstream maintains a pool of sockets (UDP) or persistent connections (TCP/RadSec):
   - At startup, the pool warms `min_pool_size` connections (default `1`).
   - When every active connection in the pool has exhausted its 256 in-flight IDs (or is saturated), Airdash automatically opens an additional socket/connection with a fresh ephemeral source port, up to `max_pool_size` (default `8`, supporting `8 × 256 = 2,048` concurrent in-flight requests — or `16 × 256 = 4,096` with `max_pool_size: 16`).
   - Note that on **RFC 9765 RADIUS/1.1** RadSec connections, the 8-bit packet ID limit disappears altogether, allowing even higher multiplexing density per TLS stream.

### Happy Eyeballs (RFC 8305) Dual-Stack Dialing

When an upstream `host` is a DNS hostname that resolves to both `AAAA` (IPv6) and `A` (IPv4) records, Airdash does not block sequentially on a broken IPv6 path. `Airdash.Common.Dial` implements **RFC 8305 Happy Eyeballs**:

- For **TCP and RadSec** (`dialTcpHappyEyeballs`), resolved addresses are interleaved (IPv6, IPv4, IPv6, IPv4, …) and dialed with staggered concurrent attempts; the first socket to complete the TCP handshake wins and losing attempts are cancelled immediately.
- For **UDP** (`dialUdpHappyEyeballs`), pool slots rotate across the interleaved address list so dual-stack upstreams spread naturally across resolved endpoints.

### Retransmissions (RFC 5080)

By default, setting `timeout_ms` (default `3000`) and `retries` (default `1`) derives an RFC 5080 exponential-backoff retransmission policy with jitter. For fine-grained control over `irt_ms` (initial retransmission time), `mrt_ms` (maximum retransmission time), `mrc` (maximum retransmission count), and `mrd_ms` (maximum retransmission duration), you can supply an explicit `retransmit:` block on the upstream. On accounting retransmissions, Airdash automatically recalculates `Acct-Delay-Time` (Attr 41) before re-signing the packet.

## 4. RFC 5997 Status-Server Probes & Passive Circuit Breakers

Routing traffic to a dead upstream wastes worker threads and forces NAS devices to wait through full timeout cycles. Airdash combines **active RFC 5997 health probing** with a **passive traffic circuit breaker** in `Airdash.StatusServer` (`HealthTracker`).

### Inbound `Status-Server` Handling

Airdash answers inbound RFC 5997 `Status-Server` (code 12) packets hop-by-hop (they are never proxied):

- On RADIUS/1.0, `Message-Authenticator` is **mandatory** (RFC 5997 §3.2); probes without a valid `Message-Authenticator` are silently discarded.
- On `auth`, `tcp`, and `radsec` listeners, Airdash responds with `Access-Accept`.
- On `acct` listeners, Airdash responds with `Accounting-Response`.
- On `coa` listeners, `Status-Server` is silently discarded per RFC 5997.

### Outbound Health State Machine (`Healthy` → `Zombie` → `Dead`)

When `status_server_probe.enabled: true` (also accepted under the alias `health_check:`) is set on an upstream, a dedicated background worker sends periodic `Status-Server` packets every `interval_ms` (default `5000`) with a per-probe `timeout_ms` (default `2000`):

![State machine diagram showing transitions between Healthy, Zombie, and Dead upstream states driven by RFC 5997 Status-Server probes](../images/upstream-health-fsm.svg)

<details>
<summary>Text description of the upstream health state machine diagram</summary>

Three states govern each upstream target:

1. **Healthy** (normal routing and fan-out): After `1..N-1` consecutive probe failures, transitions to **Zombie**.
2. **Zombie** (deprioritised by health-aware load balancing): A single successful probe transitions back to **Healthy**; reaching `unhealthy_threshold` consecutive failures transitions to **Dead**.
3. **Dead** (removed from active routing): Remains dead until `revival_count` consecutive probes succeed, which transitions diagonally back to **Healthy**.

</details>

- **`Healthy`:** Normal operation; target is eligible for routing, load balancing, and fan-out.
- **`Zombie`:** At least one probe has failed, but fewer than `unhealthy_threshold` (default `3`). Health-aware load balancers prefer `Healthy` targets over `Zombie` targets.
- **`Dead`:** `unhealthy_threshold` consecutive probes have failed. The target is removed from healthy routing until `revival_count` (default `2`) consecutive probes succeed.

### Passive Circuit Breaker

Even with a 5-second active probe interval, a sudden upstream crash can hit thousands of live requests before the next probe fires. Setting `passive_failure_threshold` (for example, `5`; default `0` = disabled) adds a **passive circuit breaker**:

- Each live request timeout or transport error increments a consecutive failure counter for that upstream; any successful reply resets it to zero.
- Once consecutive live failures reach `passive_failure_threshold`, the circuit trips open immediately for `circuit_open_ms` (default `10000` ms), marking the target unhealthy without waiting for active probes.
- After the cooldown expires, the circuit enters half-open recovery and restores the target as soon as a probe or live request succeeds.

### Administrative Drain & Live Reloads

Operators can also gracefully take an upstream out of service without editing YAML using the Admin API / `airdash-ctl` (`drainTarget` / `undrainTarget`, covered in Chapter 15). When you reload configuration (`SIGHUP` or Admin API), `syncHealthTracker` reconciles probe workers cleanly and **preserves administrative drain state** for surviving upstreams.

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Config.hs` — `ListenerConfig`, `effectiveListenerMaxPacketLen`, and config validation
- `packages/airdash-server/src/Airdash/Types.hs` — `ListenerRole`, `ClientDef`, `UpstreamDef`, `HealthCheckConfig`, `SecurityConfig`
- `packages/airdash-server/src/Airdash/Transport/Stream.hs` — `IdMask256` O(1) packet-ID bitmask allocator
- `packages/airdash-server/src/Airdash/Transport/UDP.hs` — UDP pool auto-scaling and `SO_REUSEPORT` listeners
- `packages/airdash-common/src/Airdash/Common/Dial.hs` — RFC 8305 Happy Eyeballs TCP/UDP dialer
- `packages/airdash-server/src/Airdash/StatusServer.hs` — Inbound RFC 5997 handler, `HealthTracker`, and passive circuit breaker
- `examples/airdash.yaml` — Complete multi-transport listener, client, and upstream example

</details>

With listeners, clients, and healthy upstream pools in place, the next step is deciding what happens to each packet once it arrives. Chapter 5 covers declarative route matching, attribute transforms, NAI normalisation, and trust-boundary filtering.
