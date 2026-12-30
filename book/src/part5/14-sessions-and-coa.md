# Chapter 14: Sessions, CoA/Disconnect & Reverse CoA

Modern broadband gateways (BNGs), enterprise Wi-Fi controllers, and VPN concentrators do not just ask *"may this user connect?"* at login — they also respond to mid-session policy changes: disconnecting a compromised laptop, moving a quarantined device to a remediation VLAN, or triggering re-authentication.

Airdash provides the complete **Dynamic Authorization** stack:

1. A live, sharded **`SessionTable`** fed automatically by inbound `Accounting-Request` packets.
2. **RFC 5176** `CoA-Request`, `Disconnect-Request`, and `Authorize-Only` origination and enforcement.
3. **RFC 8559** multi-hop Dynamic Authorization proxying (`type: dyn_auth_proxy`).
4. **`draft-ietf-radext-reverse-coa-08`** Reverse CoA / Disconnect backwards over existing RadSec TLS tunnels (`type: reverse_coa`).

## 1. Live Sharded `SessionTable` Ingestion

Enable the in-memory session tracker under `sessions:` in your YAML configuration:

```yaml
sessions:
  enabled: true
  shards: 16
  ttl_seconds: 86400
  max_entries_per_shard: 4096
```

`Airdash.Accounting.Session` maintains active sessions in **CSPRNG-salted STM shards** with O(log N) TTL expiration, oldest-entry capacity eviction, and a per-shard secondary index by `User-Name` so multi-session lookups (`lookupSessionsByUser`) never scan the whole table.

When `sessions.enabled: true`, Airdash automatically ingests authenticated `Accounting-Request` packets:

- **`Acct-Status-Type = Start` (1) / `Interim-Update` (3):** Upserts a `SessionRecord` keyed by `Acct-Session-Id` (Attr 44), capturing `Acct-Multi-Session-Id`, `ClientId`, peer address, `User-Name`, `NAS-Identifier`, `NAS-IP-Address`, `NAS-IPv6-Address`, `Framed-IP-Address`, `Framed-IPv6-Prefix`, `started_at`, and `last_seen_at`.
- **`Acct-Status-Type = Stop` (2):** Removes the session from the active table.
- **Multi-node replication:** When Redis/Valkey clustering is enabled (Chapter 16), `SessionClusterHooks` replicates session state across all Airdash nodes with automatic local STM fallback.

Operators can inspect live sessions at any time via `airdash-ctl` (or `GET /v1/sessions` and `GET /v1/sessions/<acct-session-id>`):

```bash
airdash-ctl session list
airdash-ctl session list --user alice@corp.example.com --limit 20
airdash-ctl session get 81a0-4f9b-0012
```

Example `session list` output:

```text
SESSION_ID      USER                CLIENT       FRAMED_IP    NAS_ID     LAST_SEEN
81a0-4f9b-0012  alice@corp.example.com  campus-edge  10.20.4.18   wlc-01     2026-12-28T19:42:11Z
92c4-11de-0087  bob@corp.example.com    campus-edge  10.20.4.42   wlc-01     2026-12-28T19:43:05Z
```

## 2. RFC 5176 CoA, Disconnect & `Authorize-Only`

![RFC 5176 Authorize-Only re-authorisation and replay protection](../images/coa-authorize-only-flow.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A five-step loop diagram for RFC 5176 Authorize-Only. Step 1: airdash-ctl coa authorize-only mints a single-use State token. Step 2: Airdash sends a CoA-Request carrying Service-Type=Authorize-Only, State, and Event-Timestamp (protected by the replay window and CoA deduplication) to the NAS. Step 3: The NAS validates the HMAC and timestamp, replies CoA-ACK, and triggers a policy re-query without dropping Wi-Fi. Step 4: The NAS sends a fresh Access-Request with Service-Type=Authorize-Only, the echoed State, and Message-Authenticator. Step 5: Airdash atomically consumes the State token from AuthorizeOnlyStore (blocking replays) and replies Access-Accept with the updated VLAN, Filter-Id, or Session-Timeout.

</details>

### Originating CoA / Disconnect via Admin API & `airdash-ctl`

With `sessions.enabled: true`, Airdash already knows which NAS (`ClientId`, peer IP, `coa_port` defaulting to `3799`, and `coa_secret` falling back to `secret`) owns each active session. You can originate RFC 5176 packets directly from `airdash-ctl` (or `POST /v1/coa/disconnect`, `/v1/coa/change`, `/v1/coa/authorize-only`):

```bash
# Disconnect a single active session
airdash-ctl coa disconnect --session 81a0-4f9b-0012

# Disconnect all active sessions for a user (with --dry-run preview first)
airdash-ctl coa disconnect --user alice@corp.example.com --dry-run
airdash-ctl coa disconnect --user alice@corp.example.com

# Push a live CoA attribute change (e.g., move to a quarantine VLAN / filter)
airdash-ctl coa change --session 81a0-4f9b-0012 \
  -a "Filter-Id=quarantine-vlan" \
  -a "Session-Timeout=300"

# Trigger RFC 5176 Authorize-Only re-authorization
airdash-ctl coa authorize-only --session 81a0-4f9b-0012
```

### RFC 5176 `Authorize-Only` Enforcement & Replay Protection

When Airdash originates an `Authorize-Only` CoA (`Service-Type = Authorize-Only`), `AuthorizeOnlyStore` mints a cryptographically random, single-use `State` token with a bounded TTL (`issueAuthorizeOnlyState`). When the NAS responds with an `Access-Request` carrying `Service-Type = Authorize-Only` and that `State`, `validateAuthorizeOnlyRequest` verifies `Message-Authenticator` (on RADIUS/1.0) and consumes the `State` token atomically — preventing unauthorised `Authorize-Only` bypasses.

On inbound `CoA-Request` / `Disconnect-Request` listeners (`role: coa` or `radsec`), Airdash also enforces **RFC 5176 §2.3 `Event-Timestamp` replay windows** (`security.coa_replay_window_seconds`, default `300` seconds).

## 3. RFC 8559 Dynamic Authorization Proxying (`dyn_auth_proxy`)

In multi-tier AAA topologies, a central policy engine sends `CoA-Request` / `Disconnect-Request` packets to an edge proxy, which must route each packet to the correct downstream NAS. **RFC 8559** standardises this routing using NAS identification attributes.

Configure `action: { type: dyn_auth_proxy }`:

```yaml
routes:
  - name: rfc8559-coa-proxy
    match:
      packet_codes: [coa-request, disconnect-request]
    action:
      type: dyn_auth_proxy
      nas_targets:
        "1campus.example.com:wlc-01": nas-wlc-01
        "10.20.1.10": nas-wlc-01
        "2001:db8:10::10": nas-wlc-02
      default_target: nas-fallback
      health_aware: true
      proxy_state: true
```

### RFC 8559 §3 Routing Resolution

1. Airdash inspects the inbound CoA/Disconnect packet in RFC 8559 §3 priority order: `Operator-NAS-Identifier`, `Operator-Name`, `NAS-Identifier`, `NAS-IP-Address`, and `NAS-IPv6-Address`, matching against `nas_targets:` (or falling back to `default_target`).
2. When `health_aware: true` *(default)* and the resolved target is `Dead` or administratively drained, Airdash immediately returns a signed `CoA-NAK` / `Disconnect-NAK` with **RFC 8559 `Error-Cause = 506` (`Resources Unavailable`)** instead of hanging until timeout.
3. When `proxy_state: true` *(default)*, Airdash appends a `Proxy-State` hop tag and strips it cleanly on the return `CoA-ACK` / `Disconnect-ACK`.

## 4. Reverse CoA / Disconnect over RadSec (`reverse_coa`)

Classic RFC 5176 CoA requires opening a *separate* inbound UDP port (`3799`) back to every NAS — which fails whenever NAS devices sit behind NAT, strict enterprise firewalls, or roaming federation boundaries.

**`draft-ietf-radext-reverse-coa-08` (Reverse CoA)** solves this by sending `CoA-Request` and `Disconnect-Request` packets **backwards over the existing peer-initiated RadSec TLS connection**:

![Comparison diagram showing classic RFC 5176 UDP/3799 CoA blocked by a NAT firewall versus Reverse CoA travelling backwards through an existing RadSec TLS tunnel](../images/reverse-coa-vs-classic.svg)

<details>
<summary>Text description of the classic CoA vs. Reverse CoA diagram</summary>

The diagram compares two panels:

- **Top panel (Classic RFC 5176 CoA):** A Branch NAS behind NAT sends outbound Auth/Acct packets (ports 1812/1813) to the Airdash Server, but when Airdash attempts to send an unsolicited `CoA-Request` back to UDP port 3799, the NAT/Firewall blocks it.
- **Bottom panel (Reverse CoA over RadSec):** The Branch NAS initiates an outbound RadSec TLS connection (TCP port 2083) to Airdash. Auth and Acct packets flow NAS-to-Server, while Airdash's `ReverseCoaRegistry` (using `Acct-Session-Id` affinity) dispatches `CoA-Request` and `Disconnect-Request` frames backwards Server-to-NAS inside that same TLS tunnel.

</details>

### Enabling Reverse CoA on Clients, Upstreams & Routes

1. **On a RadSec `client:` (server-side):** Set `reverse_coa: true`. Airdash registers every accepted RadSec TLS connection for that client in `ReverseCoaRegistry` (`Airdash.Transport.ReverseCoa`), tracks a bounded `Acct-Session-Id → ClientId` affinity cache (up to 65,536 entries), and round-robins across concurrent TLS tunnels for that client.
2. **On a RadSec `upstream:` (proxy-side):** Set `reverse_coa: true` (validated to require `transport: radsec`) so Airdash accepts upstream-initiated Reverse CoA/Disconnect frames arriving backwards over its outbound RadSec pool.
3. **On a CoA `route:`:** Use `action: { type: reverse_coa }`:

```yaml
clients:
  - id: branch-radsec-nas
    name: NATted Branch Controller
    address: "*"
    cert_san_dns: ["wlc.branch.example.com"]
    reverse_coa: true

routes:
  - name: dispatch-reverse-coa
    match:
      packet_codes: [coa-request, disconnect-request]
    action:
      type: reverse_coa
      # client_id: branch-radsec-nas   # optional; omit to route by Acct-Session-Id affinity
      timeout_ms: 3000
```

If `client_id` is omitted, Airdash resolves the target client automatically from the packet's `Acct-Session-Id` affinity entry. If no live Reverse-CoA RadSec tunnel exists for the target client, Airdash returns a clean `CoA-NAK` / `Disconnect-NAK` with `Error-Cause = 502` (`Request Not Routable`).

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Accounting/Session.hs` — `SessionRecord`, sharded `SessionTable`, `ingestAccountingPacket`, `AuthorizeOnlyStore`
- `packages/airdash-server/src/Airdash/Transport/ReverseCoa.hs` — `ReverseCoaRegistry`, session affinity, round-robin tunnel dispatch, and `Error-Cause = 502` NAK builder
- `packages/airdash-server/src/Airdash/Config.hs` — `sessions:`, `DynAuthProxyActionConfig`, `ActionReverseCoa`
- `packages/airdash-ctl/src/Airdash/Ctl.hs` — `session list/get` and `coa disconnect/change/authorize-only` CLI commands

</details>

That completes the protocol and AAA feature stack. In **Part VI**, we shift focus to day-two production operations: the Dynamic Control Plane, multi-node Valkey clustering, observability, carrier-scale benchmarking, and migrating safely from FreeRADIUS and `radsecproxy`.
