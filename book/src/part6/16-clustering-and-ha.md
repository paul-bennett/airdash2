# Chapter 16: Multi-Node Clustering & High Availability

A single Airdash server can push over 50,000 packets per second, which is more than enough throughput for most campuses or regional ISPs. Even so, nobody wants a single host reboot or kernel patch to knock out Wi-Fi and VPN logins. Production AAA almost always runs as two or more active-active nodes behind an L4 load balancer (ECMP, Anycast, MetalLB, or a hardware ADC).

The moment you put two RADIUS servers behind a stateless load balancer, four subtle failure modes show up:

1. **Broken EAP handshakes:** Round 1 of an EAP-TLS or PEAP exchange hits Node A; round 2 lands on Node B, which has never seen that `State` token and forwards it to the wrong upstream.
2. **Split-brain session tables:** `Accounting-Start` lands on Node A, so when an operator runs `airdash-ctl coa disconnect` against Node B, Node B doesn't know the session exists.
3. **Duplicate retries:** A NAS retransmits a UDP packet that lands on a second node, bypassing Node A's local RFC 5080 deduplication cache.
4. **Uneven rate limiting:** A misbehaving NAS spreads traffic across three nodes and gets three times its intended `max_client_pps` allowance.

Airdash handles all four through a pure-Haskell Redis/Valkey clustering layer (`Airdash.Cluster.Redis` and `Airdash.Cluster.State`) that shares ephemeral state across nodes while refusing to make Redis a single point of failure.

![Diagram of an active-active Airdash cluster behind an L4 load balancer sharing Valkey/Redis state over TLS with a fail-open circuit breaker to local STM](../images/ha-cluster-failopen.svg)

<details>
<summary>Text description of the active-active HA cluster diagram</summary>

- An **L4 Load Balancer** (ECMP, Anycast, or MetalLB with source-IP affinity) distributes traffic diagonally to **Airdash Node A** and **Airdash Node B**.
- Each Airdash node maintains its own **Local Sharded STM** caches (challenge pins, sessions, deduplication).
- Both nodes connect to **Valkey / Redis (TLS)** via RESP2 with a shared `key_prefix` to replicate EAP `State` pins, sessions, deduplication claims, and distributed rate limits.
- A **Fail-Open Circuit Breaker** monitors `timeout_ms`; if Valkey becomes unreachable, the circuit opens for `circuit_cooldown_ms` and both nodes continue serving traffic from their local STM caches without interruption.

</details>

## Configuring `cluster:` with Redis or Valkey

Add the `cluster:` block to every node in the pool, pointing at the same Valkey or Redis endpoint and using the same `key_prefix`:

```yaml
cluster:
  enabled: true
  host: valkey.corp.example.com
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

Because `Airdash.Cluster.Redis` speaks RESP2 directly over pure-Haskell TCP/TLS without `libhiredis`, it works the same way against self-hosted **Valkey**, **Redis**, AWS ElastiCache, or GCP Memorystore. Always enable `tls:` and authentication when traffic crosses a shared VPC or availability-zone boundary.

## What Gets Replicated

With `cluster.enabled: true`, `ClusterStateStore` plugs fail-open hooks into four subsystems:

| Subsystem | Operations | Practical Effect |
|---|---|---|
| **EAP / MFA `State` Pinning** | `cssPutChallengePin`, `cssLookupChallengePin` | Multi-round EAP handshakes stay pinned to the same upstream even when consecutive UDP packets hit different Airdash nodes. |
| **Live `SessionTable`** | `cssPutSession`, `cssLookupSession`, `cssDeleteSession` | Active sessions ingested on one node are immediately queryable and disconnectable via CoA from any other node. |
| **RFC 5080 Deduplication** | `cssClaimDedup` | Retransmitted requests landing on a sibling node are deduplicated instead of double-authenticating or double-billing. |
| **Distributed Rate Limits** | `cssIncrementRateLimit` | Per-peer burst limits track traffic across the whole fleet rather than per host. |

## Why Fail-Open Matters (and How the Circuit Breaker Works)

There is one golden rule in AAA architecture: **a cache outage must never cause an authentication outage.** If your Valkey cluster fails over for 15 seconds, Airdash should keep authenticating users rather than timing out every login on the network.

Airdash enforces this with a tight timeout and a local circuit breaker:

1. Every Redis/Valkey call is bounded by `cluster.timeout_ms` (default `500` ms; in a low-latency LAN, `150`–`250` ms is often even better).
2. If a call times out or errors, `Airdash.Cluster.State` trips its circuit breaker for `cluster.circuit_cooldown_ms` (default `5000` ms), logs a warning, and increments the cluster fallback counter in Prometheus.
3. While the circuit is open, each node skips Redis entirely and serves from its **local sharded STM caches** (`ChallengePinCache`, `SessionTable`, `DedupCache`) at full local speed.
4. Once the cooldown expires, the next operation probes Valkey automatically and resumes replication as soon as it recovers.

> **Load-balancer tip:** Even with Valkey clustering enabled, configure your L4 load balancer for **source-IP (or 5-tuple) session affinity** whenever possible. Affinity keeps most multi-round EAP packets on the same Airdash node so local STM handles them in nanoseconds, while Valkey acts as your safety net during node drains, failovers, or ECMP route shifts.

## Running in Production: systemd and Kubernetes

### Bare-Metal Linux & VMs (`systemd`)

The repository includes a hardened unit file at `packaging/airdash-server.service`. It runs as an unprivileged `airdash` user, grants only `CAP_NET_BIND_SERVICE` so Airdash can bind ports 1812/1813/2083 without `root`, locks down the filesystem with `ProtectSystem=strict` and `NoNewPrivileges=true`, and wires `systemctl reload airdash-server` to `SIGHUP`.

### Kubernetes & Containers

When running the multi-stage `Dockerfile` image in Kubernetes:

- Set `livenessProbe` to `GET /healthz` and `readinessProbe` to `GET /readyz` on `admin.listen`.
- Give `terminationGracePeriodSeconds` a comfortable margin above `security.shutdown_drain_timeout_ms` (for example, `15s` vs. `5000 ms`) so in-flight requests finish before the pod is killed.
- Mount `secret_file`, `bearer_token_file`, and TLS certificates from Kubernetes Secrets or a CSI provider, and trigger `airdash-ctl reload-tls` on rotation.

> **Gotcha:** On a Kubernetes `LoadBalancer` Service (or MetalLB), always set `externalTrafficPolicy: Local` for UDP RADIUS listeners. Without it, kube-proxy SNATs inbound packets to the cluster node IP, breaking `clients[].address` CIDR matching and causing Airdash to drop NAS traffic as `unknown_client`.

## Thistle University's Two-Node Cluster

Stage 6 of the capstone, [`book/examples/06-production-ha.yaml`](https://github.com/paul-bennett/airdash/blob/main/book/examples/06-production-ha.yaml), runs two identical nodes behind the campus load balancer and points both at `valkey.thistle.example.com` with `key_prefix: "thistle:prod:"`. Two details are worth copying. First, `timeout_ms` is `250`: the Valkey servers sit in the same data centre as the Airdash nodes, so anything slower than a quarter of a second is already a failure. Second, every replicated entry is written with an expiry (`SETEX`, or `SET NX EX` for deduplication claims), so a node that dies mid-session cannot leave immortal state behind in Valkey.

## What Happens When Things Break

Clustering is easiest to trust once you have walked through each failure and know what you would see:

| Event | What Airdash does | What you will notice |
|---|---|---|
| **Valkey unreachable** | Calls time out after `timeout_ms`, the circuit opens for `circuit_cooldown_ms`, and each node serves from its local STM caches. | `airdash_cluster_fallback` climbs, labelled by `op`. Logins keep working. |
| **Valkey slow, not down** | Each call is cut off at `timeout_ms`, so the worst added latency per operation is bounded. | Fallback counter rises in bursts, and `airdash_cluster_ops` grows more slowly than request volume. |
| **One Airdash node dies** | The load balancer stops sending it traffic. EAP pins, sessions and dedup claims written by that node are still in Valkey. | Surviving node resumes in-flight EAP handshakes; `airdash-ctl session list` still shows its sessions. |
| **Node drained for patching** | `/readyz` returns `503` while it shuts down, and `shutdown_drain_timeout_ms` lets in-flight requests finish. | Load balancer withdraws the node cleanly; no retransmissions needed. |
| **ECMP re-hash** | Packets from one NAS suddenly land on the other node. | Deduplication and rate limits keep working because both nodes share claims through Valkey. |
| **Valkey returns after an outage** | The next call after the cooldown probes Valkey and replication resumes. | Fallback counter stops rising. State created during the outage stays local to the node that created it. |

The last row is the important caveat. Fail-open means *availability over consistency*: during a Valkey outage the two nodes diverge, and a session accounted on Node A is invisible to Node B until it is re-established. That is the right trade for AAA, but it is why the L4 affinity advice above still matters.

## Proving It Works Before You Need It

Run this short drill whenever you build or change a cluster, and again after major upgrades:

1. **Confirm both nodes are ready.** `airdash-ctl --url https://node-a.thistle.example.com:9443 ready`, then the same for Node B.
2. **Check replication.** Start an EAP login that you pin to Node A, then run `airdash-ctl session list` against Node B. The session should be visible.
3. **Pull the cache.** Block Node A's route to Valkey (a firewall rule is enough) and repeat a login. It should succeed, and `airdash_cluster_fallback` should start climbing.
4. **Remove the block.** Within `circuit_cooldown_ms` the counter should flatten.
5. **Drain a node.** Stop one node with `systemctl stop airdash-server` and confirm the load balancer stops sending it traffic before `shutdown_drain_timeout_ms` expires.

Chapter 17 explains the metrics used in steps 3 and 4 in detail.

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Cluster/Redis.hs` — Pure-Haskell RESP2 + TLS client
- `packages/airdash-server/src/Airdash/Cluster/State.hs` — `ClusterConfig`, `ClusterStateStore`, fail-open circuit breaker
- `packaging/airdash-server.service` — Hardened systemd unit file
- `examples/enterprise-ldap-postgres-cluster.yaml` — Multi-node Valkey clustering example

</details>

Running multiple nodes is only half the operational story: you also need to know what those nodes are doing at 3 a.m. In the next chapter, we wire up OpenTelemetry traces, structured logs, and Prometheus metrics so every packet leaves a clear trail.
