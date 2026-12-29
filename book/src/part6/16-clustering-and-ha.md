# Chapter 16: Multi-Node Clustering & High Availability

A single Airdash node handles 50k+ packets/second, but carrier and enterprise AAA deployments require **active-active multi-node high availability** across availability zones so a host failure or rolling upgrade never interrupts authentication.

Running multiple stateless proxies behind an L4 load balancer (ECMP, Anycast, MetalLB, or F5/HAProxy) immediately introduces four shared-state problems: multi-round EAP `State` pinning, active accounting sessions, packet deduplication, and per-client rate limiting. Airdash solves all four with a **100% pure-Haskell Redis / Valkey RESP2+TLS clustering layer** (`Airdash.Cluster.Redis` and `Airdash.Cluster.State`) that degrades gracefully to local STM if the Redis/Valkey tier ever becomes unreachable.

---

## 1. Configuring `cluster:` with Redis / Valkey

Enable horizontal state sharing at the top level of `airdash.yaml`:

```yaml
cluster:
  enabled: true
  host: valkey.corp.example
  port: 6379
  username: airdash
  password: "${VALKEY_PASSWORD}"
  db: 0
  key_prefix: "airdash:prod:"
  timeout_ms: 500
  circuit_cooldown_ms: 5000
  tls:
    ca_file: /etc/airdash/corp-ca.crt
```

Because `Airdash.Cluster.Redis` speaks the Redis/Valkey RESP2 wire protocol over pure-Haskell TCP/TLS (with zero `libhiredis` C-FFI), it works identically with **Valkey**, **Redis**, AWS ElastiCache, and GCP Memorystore.

---

## 2. What State Is Shared Across Nodes

When `cluster.enabled: true`, `ClusterStateStore` wires fail-open hooks into four subsystems:

| Subsystem | Cluster Operation | Why It Matters in Active-Active HA |
|---|---|---|
| **EAP / MFA `State` Pinning** | `cssPutChallengePin` / `cssLookupChallengePin` | If round 1 of an EAP-TLS or PEAP handshake hits Node A and round 2 lands on Node B behind ECMP, Node B resolves `(ClientId, State)` from Valkey and pins it to the exact same upstream target. |
| **Live `SessionTable`** | `cssPutSession` / `cssLookupSession` / `cssDeleteSession` | An `Accounting-Start` ingested on Node A is immediately visible on Node B for `airdash-ctl session list` and RFC 5176 CoA/Disconnect origination. |
| **RFC 5080 Deduplication** | `cssClaimDedup` | Retransmitted UDP requests landing on a different node are recognized as duplicates instead of double-authenticating or double-billing. |
| **Distributed Rate Limits** | `cssIncrementRateLimit` | Coordinates per-peer burst and failure throttling across the fleet. |

---

## 3. Fail-Open Local STM Degradation & Circuit Breaker

An AAA cluster must **never** turn a Redis/Valkey hiccup into a network-wide Wi-Fi outage. Airdash enforces a strict **fail-open** design:

1. Every cluster lookup/write is bounded by `cluster.timeout_ms` (default `500` ms).
2. If Valkey times out or drops a connection, `Airdash.Cluster.State` trips an internal circuit breaker for `cluster.circuit_cooldown_ms` (default `5000` ms), logs a warning, and increments cluster error telemetry.
3. While the circuit is open, every node seamlessly serves traffic from its **local sharded STM caches** (`ChallengePinCache`, `SessionTable`, `DedupCache`) with zero added latency.
4. Once `circuit_cooldown_ms` elapses, Airdash probes Valkey again and resumes cross-node replication automatically.

---

## 4. Production Deployment Patterns (systemd & Kubernetes)

### systemd (`packaging/airdash-server.service`)

For bare-metal Linux or VM deployments, the repository ships a hardened systemd unit (`packaging/airdash-server.service`) running as a dedicated unprivileged `airdash` user with `CAP_NET_BIND_SERVICE`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ExecReload=/bin/kill -HUP $MAINPID`, and graceful shutdown aligned with `security.shutdown_drain_timeout_ms`.

### Kubernetes & Container Deployments

- Use the multi-stage `Dockerfile` (non-root UID `10001`, `/usr/share/airdash/dictionaries`, `proto_dict_datadir` preconfigured).
- Point `livenessProbe` at `GET /healthz` and `readinessProbe` at `GET /readyz` on `admin.listen`.
- Set `terminationGracePeriodSeconds` slightly higher than `security.shutdown_drain_timeout_ms` (e.g., `15s` vs. `5000 ms`) so in-flight RADIUS requests complete before pod teardown.
- Mount secrets (`secret_file`, `bearer_token_file`, TLS keys) via Kubernetes Secrets / CSI volumes and trigger `airdash-ctl reload-tls` on rotation.

---

## Key Source References

- `packages/airdash-server/src/Airdash/Cluster/Redis.hs` — Pure-Haskell RESP2 + TLS client
- `packages/airdash-server/src/Airdash/Cluster/State.hs` — `ClusterConfig`, `ClusterStateStore`, fail-open circuit breaker
- `packaging/airdash-server.service` — Hardened systemd unit file
- `examples/enterprise-ldap-postgres-cluster.yaml` — Multi-node Valkey clustering example
