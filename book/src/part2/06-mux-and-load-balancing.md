# Chapter 6: Concurrent Fan-Out Multiplexing & Load Balancing

Most RADIUS proxies treat forwarding as a one-to-one pipe: one inbound packet goes to one upstream, and its reply comes back. Airdash treats **concurrent multi-target multiplexing** (`Airdash.Mux`) as a first-class primitive — whether you are migrating from FreeRADIUS to a new IdP with live shadow traffic, combining attributes from two identity backends, fanning out accounting to billing and analytics simultaneously, or load-balancing across a fleet of home servers.

## 1. How `Airdash.Mux` Fans Out Across Mixed Transports

In YAML, `type: mux` and `type: forward` compile to the same `ForwardActionConfig` — use `forward` when targeting a single upstream and `mux` when fanning out to multiple upstreams:

```yaml
routes:
  - name: corp-auth-fanout
    match:
      packet_codes: [access-request]
      realm_suffix: corp.example.com
    action:
      type: mux
      targets: [billing-udp, partner-radsec]
      response_policy: first_accept
      attr_merge: prefer_order
      post_decision:
        mode: drain_in_background
        max_concurrent: 64
      strip_decoration: true
      state_pinning: true
      proxy_state: true
```

When `executeMux` runs for a matched request:

![Diagram of Airdash.Mux fanning one NAS request concurrently across UDP, TCP, and RadSec upstreams, returning the primary reply immediately while draining shadow legs in the background](../images/mux-fanout-flow.svg)

<details>
<summary>Text description of the Airdash.Mux concurrent fan-out diagram</summary>

1. A NAS client sends 1 request to `Airdash.Mux`.
2. `Airdash.Mux` applies per-leg secrets and re-encryption, then fans out concurrently across three upstreams: `billing-udp` (Primary, UDP), `analytics-tcp` (Shadow, TCP RFC 6613), and `partner-radsec` (Shadow, RadSec TLS 1.3).
3. `billing-udp` replies in 2 ms; `stepResponsePolicy` (`primary_only`) immediately returns that winning reply to the NAS client.
4. Trailing shadow legs (`analytics-tcp` and `partner-radsec`) feed into a bounded `drain_in_background` semaphore (`max_concurrent: 64`) that logs and meters their responses without delaying the NAS.

</details>

1. **Per-Leg Independence:** Each target in `targets:` is dispatched concurrently on its own lightweight GHC green thread (`async`), using that upstream's own transport (**UDP**, **TCP**, or **RadSec TLS 1.2/1.3**), its own shared secret, its own RFC 5080 retransmission policy, and its own `attr_filter`.
2. **Per-Leg Cryptography & Hop Tracking:** Because each upstream has an independent shared secret, Airdash re-encrypts password/tunnel attributes (`User-Password`, `Tunnel-Password`, `MS-MPPE-*`) and computes a fresh `Request Authenticator` and `Message-Authenticator` per leg. When `proxy_state: true` *(default)*, Airdash appends a unique `Proxy-State` (Attr 33) tag per hop and strips its own tag before replying to the NAS (while preserving any inbound `Proxy-State` sent by the client).
3. **Health-Aware Filtering:** Before spawning legs, `Airdash.Mux` consults `HealthTracker` (Chapter 4) so `Dead` or administratively drained targets do not slow down healthy legs.
4. **Streaming Reduction:** As upstream replies arrive on an STM channel, Airdash evaluates the pure `stepResponsePolicy` reducer incrementally — it does **not** wait for the slowest leg if the policy has already reached a decision.

> **Gotcha:** `attr_merge` only merges attributes from replies that have *already arrived* when `response_policy` decides. Under `primary_only` or `first_accept`, Airdash returns immediately on the winning reply without waiting for slower targets; use `all_accept` or `quorum` when you need attributes combined from multiple upstreams.

## 2. The Six Streaming Response Policies

`response_policy` controls *when* `Airdash.Mux` decides a winner and *which* reply goes back to the client.

| Policy | YAML Syntax | Decides Immediately When… | Typical Use Case |
|---|---|---|---|
| **Primary Only** *(default)* | `primary_only` or `{ type: primary_only, primary: <id> }` | The designated primary target replies (defaults to the first target in `targets:`). If the primary fails/times out, falls back to the first reply received once all legs finish. | Live migrations and shadow testing: serve traffic from the proven primary while sending real production requests to a candidate server. |
| **First Response** | `first_response` | **Any** target replies (regardless of accept/reject code). | Active-active read-only lookups where lowest latency wins. |
| **First Accept** | `first_accept` | **Any** target returns a positive reply (`Access-Accept`, `Access-Challenge`, `Accounting-Response`, `CoA-ACK`, `Disconnect-ACK`). If none accept, returns the first negative reply once all legs finish. | Multi-directory fallback (e.g., check local users and a partner IdP in parallel; accept if either recognises the user). |
| **All Accept** | `all_accept` | **Short-circuits immediately** on any negative reply (e.g., `Access-Reject`); otherwise succeeds once **all** targets return positive replies (merging attributes via `attr_merge`). | Dual-factor or dual-policy authorization where both an identity provider and a compliance/device-posture RADIUS server must agree. |
| **All Ack** | `all_ack` | **All** targets return positive replies; if any fail, returns the first negative reply once all legs finish. | Synchronised accounting replication or `CoA-Request` / `Disconnect-Request` fan-out across multiple enforcement points. |
| **Quorum** | `{ type: quorum, quorum: 2 }` | At least *K* targets return positive replies (merging attributes from those *K* replies via `attr_merge`). If quorum cannot be reached, returns a negative reply once all legs finish. | High-assurance 2-of-3 consensus across independent AAA clusters. |

### Example: Accounting Shadow Multiplexing & CoA Fan-Out

```yaml
routes:
  - name: acct-shadow-multiplex
    match:
      packet_codes: [accounting-request]
    action:
      type: mux
      targets: [billing-udp, analytics-tcp, partner-radsec]
      response_policy:
        type: primary_only
        primary: billing-udp
      post_decision:
        mode: drain_in_background
        max_concurrent: 128

  - name: coa-fanout
    match:
      packet_codes: [coa-request, disconnect-request]
    action:
      type: mux
      targets: [edge-nas-a, edge-nas-b]
      response_policy: all_ack
      post_decision: cancel_remaining
```

## 3. Attribute Merging & Bounded Background Draining

### Deterministic Attribute Merging (`attr_merge`)

When a policy combines multiple positive replies (such as `all_accept`, `quorum`, or `all_ack`), `attr_merge` determines how reply AVPs are assembled:

| `attr_merge` value | Alias | Behaviour |
|---|---|---|
| `from_primary` *(default)* | `primary` | Uses reply AVPs exclusively from the primary (first listed) winning target. |
| `prefer_order` | `union` | Walks winning replies in `targets:` order, keeping the first occurrence of each attribute type and filling in non-overlapping attributes from later targets. |
| `concat_all` | `append` | Concatenates reply AVPs from all winning targets in `targets:` order (useful when each upstream contributes distinct multi-valued attributes such as `Class` or `Cisco-AVPair`). |

### Post-Decision Behaviour (`post_decision`)

Once `stepResponsePolicy` picks a winner (for example, `primary_only` receives `billing-udp`'s reply in 2 ms while `analytics-tcp` is still running), Airdash handles the remaining in-flight legs according to `post_decision`:

- **`cancel_remaining`** *(default)* — Immediately cancels the remaining async legs and returns the reply to the NAS. Best when secondary legs are pure fallbacks (e.g., `first_accept`) and you want to shed upstream load as soon as a winner is known.
- **`drain_in_background`** — Returns the reply to the NAS immediately, while letting the remaining legs finish in the background so their responses are logged and metered for shadow comparison. To prevent a slow shadow upstream from accumulating unbounded threads, draining is bounded by a semaphore (`max_concurrent`, default `64`):
  ```yaml
  post_decision:
    mode: drain_in_background
    max_concurrent: 128
  ```
  If all `max_concurrent` drain slots are busy, excess trailing legs are cancelled immediately rather than exhausting memory.

## 4. Load Balancing (`consistent_hash` & `weighted`)

When you want to distribute traffic across a pool of interchangeable upstreams — sending each request to **one** selected target rather than fanning out to all of them — use `type: load_balance`:

```yaml
routes:
  - name: idp-pool-sticky
    match:
      packet_codes: [access-request, accounting-request]
    action:
      type: load_balance
      strategy: consistent_hash
      targets: [idp-1, idp-2, idp-3]
      hash_attrs:
        - User-Name
        - Calling-Station-Id
        - NAS-IP-Address
      health_aware: true
      failover: true
      state_pinning: true
      proxy_state: true
```

### Strategies

1. **`consistent_hash`** *(default; alias `consistent-hash`)*:
   Hashes the first present attribute from `hash_attrs` (defaulting to `["User-Name", "Calling-Station-Id", "NAS-IP-Address"]`) to rank `targets:` deterministically. Every packet for the same user or device lands on the same upstream, maximising backend cache locality and keeping accounting sessions aligned with auth servers. When an upstream goes `Dead`, only the fraction of keys mapped to that target remaps to the next healthy target.
2. **`weighted`**:
   Distributes requests proportionally according to `weights:` (positive integers; targets omitted from `weights` default to weight `1`):
   ```yaml
   action:
     type: load_balance
     strategy: weighted
     targets: [idp-new, idp-legacy]
     weights:
       idp-new: 20
       idp-legacy: 80
     health_aware: true
     failover: true
   ```
   Weighted balancing is ideal for canary rollouts (e.g., shifting 20% → 50% → 100% of live traffic onto a new RADIUS cluster).

### Health Awareness and Failover

- **`health_aware: true`** *(default)* — Excludes `Dead` and administratively drained targets from selection, and ranks `Healthy` targets ahead of `Zombie` targets.
- **`failover: true`** *(default `false`)* — If the selected upstream times out or encounters a transport error, Airdash automatically fails over to the next ranked healthy target in the pool before giving up.

## 5. Multi-Round EAP & MFA Stickiness: `State` Pinning

![Multi-round EAP and MFA stickiness via State pinning](../images/state-pinning-eap.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A two-row sequence diagram showing multi-round EAP stickiness. In Round 1 (top row), a Campus WLC sends an Access-Request without a State attribute; the Mux Load Balancer selects Backend B, which replies with an Access-Challenge carrying State 0x9f3a. Airdash stores the pin mapping (client, State 0x9f3a) to Backend B in sharded STM and Valkey with a bounded TTL. In Round 2 (bottom row), the follow-up Access-Request carrying State 0x9f3a hits the pin cache, bypasses load balancing, and routes directly to Backend B, which holds the in-progress TLS context and completes authentication with Access-Accept and MPPE keys.

</details>

Multi-round authentication protocols — **802.1X EAP** (EAP-TLS, PEAP, EAP-TTLS, EAP-PWD) and challenge-response MFA — span 4 to 15 sequential `Access-Request` / `Access-Challenge` round trips. Each `Access-Challenge` from an upstream carries an opaque **`State` (Attr 24)** token that the NAS echoes back in the next `Access-Request`.

If round 2 of an EAP handshake were sent to a different upstream server (or fanned out to all targets again), the second server would reject the unknown `State` and break the handshake.

Airdash handles this automatically in `Airdash.Mux.ChallengePin` whenever `state_pinning: true` *(default on `forward`, `mux`, and `load_balance`)*:

1. When an upstream replies with `Access-Challenge` containing a `State` attribute, Airdash inserts `(ClientId, State) → TargetId` into a sharded, TTL- and capacity-bounded STM cache.
2. When the NAS sends the next `Access-Request` carrying that `State`, Airdash looks up `(ClientId, State)` **before** running fan-out or load-balancing selection and routes the packet directly to the pinned `TargetId`.
3. Scoping the key by `(ClientId, State)` prevents one NAS from colliding with or hijacking another NAS's challenge state.

You can tune the local pinning cache at the top level of your YAML (and share it across multiple Airdash nodes via fail-open Redis/Valkey clustering in Chapter 16):

```yaml
state_pinning:
  shards: 16
  ttl_seconds: 60
  max_entries_per_shard: 4096
```

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Mux.hs` — `stepResponsePolicy`, `mergeReplyAttrs`, `executeMux`
- `packages/airdash-server/src/Airdash/Mux/ChallengePin.hs` — `ChallengePinCache`, sharded `(ClientId, State)` pinning, and cluster hooks
- `packages/airdash-server/src/Airdash/Policy.hs` — `defaultHashAttrs`, `consistentHashOrder`, `consistentHashTargets`, weighted selection
- `packages/airdash-server/src/Airdash/Config.hs` — `ResponsePolicyConfig`, `AttrMergeConfig`, `PostDecisionConfig`, `ForwardActionConfig`, `LoadBalanceActionConfig`, `StatePinConfig`
- `examples/airdash.yaml` — Multi-transport fan-out, shadow accounting, and CoA multiplexing configuration

</details>

You now have the full proxying and multiplexing toolkit. In **Part III**, we harden that proxy for hostile networks: defending against Blast-RADIUS, deploying mutual-TLS RadSec and zero-MD5 RADIUS/1.1, and peering dynamically with global roaming federations.
