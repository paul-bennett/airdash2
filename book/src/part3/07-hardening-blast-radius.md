# Chapter 7: Hardening & Blast-RADIUS Defence

Classic RADIUS over UDP was designed in the 1990s around MD5 response authenticators and optional packet signing. The **Blast-RADIUS** vulnerability (CVE-2024-3596) demonstrated that an on-path attacker can forge an `Access-Accept` in response to an `Access-Request` over UDP whenever `Message-Authenticator` is missing — using a chosen-prefix MD5 collision in minutes.

Airdash ships with Blast-RADIUS defences, DoS limits, and protocol hardening built directly into the `security:` block (`Airdash.Types.SecurityConfig`), validated at startup by `airdash-server --check-config`.

> **Thistle University Capstone — Stage 3:** In Part III (Chapters 7–9), Thistle University locks down its edge (`book/examples/03-hardened-radsec.yaml`) with `strict_profile: true`, TLS 1.3 RadSec (`radius/1.1` + `radius/1.0`), X.509 `cert_san_dns` matching for `*.wlc.thistle.example.com`, and RFC 7585 dynamic eduroam peering (`1thistle.example.com`).

## 1. Post-Blast-RADIUS Defaults & `security.strict_profile`

Even with an empty `security:` block, Airdash enables safe baseline protections out of the box:

- `limit_proxy_state: true` — rejects `Access-Request` packets carrying `Proxy-State` without a valid `Message-Authenticator`.
- `coa_replay_window_seconds: 300` — enforces RFC 5176 §2.3 `Event-Timestamp` replay windows on CoA/Disconnect.
- `max_proxy_hops: 16` — stops proxy loops before they amplify traffic.
- `max_inflight_requests: 2048`, `max_tcp_connections: 512`, `max_avps_per_packet: 256` — bounds memory and CPU under flood conditions.
- `stream_read_timeout_ms: 30000`, `stream_write_timeout_ms: 10000`, `tls_handshake_timeout_ms: 10000` — stops Slowloris and slow-reader stream attacks.

For new RadSec deployments or environments aligning with `draft-ietf-radext-deprecating-radius` and `draft-ietf-radext-radiusdtls-bis`, a single flag enables the **strict hardening profile**:

```yaml
security:
  strict_profile: true
```

Setting `strict_profile: true` switches the baseline defaults to:

| Setting | Default | With `strict_profile: true` | Effect |
|---|---|---|---|
| `require_message_authenticator` | `false` | **`true`** | Require valid `Message-Authenticator` on all `Access-*` packets. |
| `require_message_authenticator_all` | `false` | **`true`** | Require valid `Message-Authenticator` on **all** packet types (`Accounting-*`, `CoA-*`, `Disconnect-*` included). |
| `limit_proxy_state` | `true` | **`true`** | Reject `Access-Request` with `Proxy-State` lacking `Message-Authenticator`. |
| `disable_udp` | `false` | **`true`** | Reject any plaintext UDP listeners or UDP upstreams at config load time. |
| `min_udp_secret_bytes` | `0` (warn only) | **`16`** | Reject UDP/TCP shared secrets shorter than 16 octets during validation. |
| `forbid_plaintext_fallback` | `false` | **`true`** | Reject routes that mix RadSec with plaintext UDP/TCP upstreams (anti-downgrade). |
| `strict_radsec_ports` | `false` | **`true`** | Reject RadSec listeners bound to legacy plaintext ports `1812`, `1813`, or `3799`. |

You can override any individual field alongside `strict_profile: true` — for example, enabling `strict_profile: true` while temporarily setting `disable_udp: false` during a staged NAS migration to RadSec.

> **Gotcha:** `strict_profile: true` enforces `min_udp_secret_bytes: 16`. If you temporarily re-enable `disable_udp: false` for legacy switches that still use short shared secrets (like `"testing123"`), `--check-config` will reject them until you either lengthen the secret or explicitly lower `min_udp_secret_bytes`.

## 2. Enforcing `Message-Authenticator` & `limit_proxy_state`

![Blast-RADIUS CVE-2024-3596 forgery versus Airdash Message-Authenticator defence](../images/blast-radius-defence.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A two-lane comparison diagram. The top lane depicts the Blast-RADIUS (CVE-2024-3596) attack: an unsigned UDP Access-Reject protected only by the MD5 Response Authenticator is intercepted by an on-path attacker who appends padded Proxy-State attributes to construct a chosen-prefix MD5 collision, flipping the packet code to Access-Accept so a legacy NAS grants arbitrary privileges. The bottom lane shows Airdash's defence with security.strict_profile and require_message_authenticator_all: Message-Authenticator (Attr 80) is enforced as the first AVP using collision-resistant HMAC-MD5 alongside limit_proxy_state, rejecting forged packets—or eliminating MD5 entirely via RadSec and RADIUS/1.1.

</details>

To eliminate Blast-RADIUS (CVE-2024-3596) on UDP deployments that cannot move to RadSec immediately:

```yaml
security:
  require_message_authenticator: true
  limit_proxy_state: true
  min_udp_secret_bytes: 16
  max_proxy_hops: 16
```

### How Airdash Enforces Blast-RADIUS Controls

1. **First-AVP `Message-Authenticator` Placement:** When Airdash signs outbound `Access-*` requests and replies on RADIUS/1.0, it places `Message-Authenticator` (Attr 80, HMAC-MD5) as the **first AVP** in the packet, following the post-Blast-RADIUS remediation guidance so the MAC covers the header before any attacker-controlled `Proxy-State` or trailing attributes.
2. **Inbound Verification (`require_message_authenticator`):** Every inbound `Access-Request` (and every `Access-Accept` / `Access-Reject` / `Access-Challenge` from an upstream) must carry a valid `Message-Authenticator`. Unsigned or tampered packets are silently discarded and counted in Prometheus (`airdash_packets_dropped{reason="auth_failed"}`).
3. **Proxy-State Attack Block (`limit_proxy_state`):** Even when `require_message_authenticator` is left `false` for legacy single-hop NAS compatibility, `limit_proxy_state: true` *(default)* rejects any `Access-Request` that contains `Proxy-State` (Attr 33) without `Message-Authenticator` — blocking the classic Blast-RADIUS proxy-injection vector.
4. **All-Packet Signing (`require_message_authenticator_all`):** Extends mandatory `Message-Authenticator` checks to `Accounting-*`, `CoA-*`, and `Disconnect-*` packets as recommended by `draft-ietf-radext-deprecating-radius`.

## 3. DoS Defences: Rate Limits, Stream Timeouts, AVP Bombs & Realm Allowlists

RADIUS servers sit directly on network edges and often face misconfigured Wi-Fi controllers, credential-stuffing loops, or malformed packet floods. Airdash provides layered resource controls in `security:`:

```yaml
security:
  # Per-peer-IP token-bucket rate limiter
  max_client_pps: 500
  client_burst: 1000

  # Per-(client, user) authentication failure throttling (non-blocking)
  auth_fail_max_per_min: 10
  reject_delay_ms: 0

  # Global concurrency and packet-shape caps
  max_inflight_requests: 2048
  max_avps_per_packet: 256
  max_proxy_hops: 16

  # TCP / RadSec stream and Slowloris protections
  max_tcp_connections: 512
  max_tcp_connections_per_ip: 16
  stream_read_timeout_ms: 30000
  stream_write_timeout_ms: 10000
  tls_handshake_timeout_ms: 10000

  # Pre-routing realm allowlist (exact domain or ".suffix")
  allowed_realms:
    - "corp.example.com"
    - ".partner.example.com"

  # Graceful shutdown drain deadline
  shutdown_drain_timeout_ms: 5000
```

### What Each Defence Stops

- **Token-Bucket Rate Limiting (`max_client_pps` / `client_burst`):** Caps sustained packets per second per peer IP before policy evaluation or cryptography runs.
- **Credential-Stuffing Throttling (`auth_fail_max_per_min`):** Tracks failed authentications per `(client, user)` tuple without blocking worker threads, fast-throttling brute-force bursts. (`reject_delay_ms` optionally adds an RFC 5080 §2.4 delay to locally generated `Access-Reject` packets.)
- **AVP & TLV Recursion Bounds (`max_avps_per_packet`):** Rejects crafted packets containing hundreds of tiny AVPs designed to trigger O(N²) attribute processing; `proto-dict` also bounds nested TLV decoding depth.
- **Slowloris & Slow-Reader Protection:** `tls_handshake_timeout_ms`, `stream_read_timeout_ms`, and `stream_write_timeout_ms` tear down stalled TCP/RadSec peers before they exhaust file descriptors (`max_tcp_connections` and `max_tcp_connections_per_ip`).
- **Pre-Routing Realm Allowlist (`allowed_realms`):** Drops or rejects traffic for unauthorised realms before any DNS discovery, upstream lookup, or backend query occurs.

## 4. Zero-MD5 FIPS Mode & Anti-Downgrade Controls

Regulated environments (such as FIPS 140-3) prohibit MD5 entirely — including RADIUS/1.0's MD5 Response Authenticator, `User-Password` MD5 obfuscation, `Message-Authenticator` HMAC-MD5, and local CHAP-MD5.

**RFC 9765 (RADIUS/1.1)** eliminates MD5 completely by running over TLS 1.3 with ALPN `"radius/1.1"`. Enabling `fips_mode: true` instructs Airdash to enforce a zero-MD5 posture across the entire configuration:

```yaml
security:
  strict_profile: true
  fips_mode: true
```

When `fips_mode: true` is active, `airdash-server --check-config` and startup validation **reject** the configuration unless:

1. **No UDP or plaintext TCP** listeners or upstreams exist (RadSec only).
2. Every RadSec listener and upstream enforces **TLS 1.3** (`min_version: "1.3"`), **`require_alpn: true`**, and **`alpn_protocols: ["radius/1.1"]`**.
3. **No local CHAP-MD5** authentication is permitted at runtime (`rcFipsMode = True`).

### Anti-Downgrade & Port Separation

Even outside FIPS mode, `forbid_plaintext_fallback: true` and `strict_radsec_ports: true` (both enabled automatically by `strict_profile: true`) prevent silent security downgrades:

- **`forbid_plaintext_fallback: true`** — Fails config validation if any route mixes RadSec upstreams with plaintext UDP or TCP upstreams.
- **`strict_radsec_ports: true`** — Fails config validation if a RadSec listener is bound to legacy plaintext ports `1812`, `1813`, or `3799` instead of dedicated RadSec ports such as `2083`.

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Types.hs` — `SecurityConfig`, `defaultSecurityConfig`, `strictSecurityConfig`
- `packages/airdash-server/src/Airdash/Config.hs` — Startup and `--check-config` validation for `strict_profile`, `fips_mode`, `disable_udp`, `min_udp_secret_bytes`, `forbid_plaintext_fallback`, and `strict_radsec_ports`
- `packages/airdash-server/src/Airdash/Server.hs` — Rate limiting, in-flight caps, and Blast-RADIUS enforcement
- `docs/operations-guide.md` — Production hardening checklist

</details>

Hardening UDP buys you time, but moving traffic onto TLS solves the underlying transport problem for good. Chapter 8 walks through mutual-TLS RadSec, X.509 identity matching, certificate rotation, and zero-MD5 RADIUS/1.1.
