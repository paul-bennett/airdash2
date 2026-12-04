# Airdash2 Development Roadmap

This roadmap organizes the open GitHub issues for [`paul-bennett/airdash2`](https://github.com/paul-bennett/airdash2/issues) into delivery phases aligned with Airdash2's core identity as a high-performance, functional-core multiplexing RADIUS proxy, RadSec edge gateway, and extensible AAA platform. It also explicitly documents issues evaluated as out of scope / not worth pursuing.

```mermaid
flowchart LR
    P1["Phase 1: Production Proxy & Ops ✓ (#2, #3, #16, #17, #22)"]
    P2["Phase 2: Modern RadSec & RADIUS/1.1 (#7, #20, #8, #18, #19)"]
    P3["Phase 3: Carrier Ops, Scale & Control Plane (#14, #13, #21, #23, #168, #169, #170)"]
    P4["Phase 4: Roaming Federations (#6, #24, #5, #25)"]
    P5["Phase 5: Local EAP & Identity Backends - Optional (#9, #10, #140)"]

    P1 --> P2
    P2 --> P3
    P2 --> P4
    P2 -.-> P5
```

---

## Completed Baseline

Before Phase 2, Airdash2 already implements:
- **Core RADIUS & Security:** RFC 2865, 2866, 2867, 2868, 2869, 2548 (`encrypt=2` re-keying), 3162, 3579 (proxy/MA/`EAP-Message`), 4291, 4372, 4675, 4818, 5080 (retransmit policy & 5-tuple sharded dedup), 5176 (proxy/fan-out/`Event-Timestamp` replay), 5580, 5997 (`Status-Server` inbound & outbound health state machine), 6613 (TCP), 6614 (RadSec TLS/TCP with X.509 mTLS CA chain validation, IP SAN checks, & zero-downtime dynamic cert reload), 6911, 6929 (Extended/Long-Extended/EVS/nested TLV), 7268, 7542 (NAI), 8044, 8305 (Happy Eyeballs dual-stack IPv6/IPv4), and Blast-RADIUS (CVE-2024-3596).
- **Hardening & Operations:** Bounded global/per-connection concurrency, per-IP connection caps, passive circuit breakers, Slowloris/TLS handshake timeouts, per-client token-bucket rate limiting, salted `O(log N)` dedup & challenge-pinning caches, `ConnRegistry` graceful shutdown draining & `sd_notify`, configurable telemetry PII redaction, native OTLP/HTTP JSON + OTLP/gRPC + Prometheus `/metrics` with RFC 4668–4673 parity, and `airdash2-client`.

---

## [Phase 1 — Production Proxy & Observability](https://github.com/paul-bennett/airdash2/milestone/1) *(Completed)*

*Delivered; makes Airdash2 drop-in ready for production proxy and gateway deployments.*

| Issue | Scope | Rationale |
|---|---|---|
| [#2](https://github.com/paul-bennett/airdash2/issues/2) | Weighted & consistent-hash load-balancing `Policy` combinators | Core proxy primitive for sticky scale-out routing; pure `RadiusM` + YAML, low risk. |
| [#3](https://github.com/paul-bennett/airdash2/issues/3) | Prometheus `/metrics` scrape endpoint & OTLP/gRPC exporter | Prometheus `/metrics` is table-stakes for Kubernetes/Grafana ops alongside existing OTLP/HTTP. |
| [#16](https://github.com/paul-bennett/airdash2/issues/16) | RFC 4668–4673 Operational Metrics Parity via OpenTelemetry (sub-issues [#26](https://github.com/paul-bennett/airdash2/issues/26), [#27](https://github.com/paul-bennett/airdash2/issues/27), [#28](https://github.com/paul-bennett/airdash2/issues/28), [#29](https://github.com/paul-bennett/airdash2/issues/29)) | Exposes the full RFC 4668–4673 server & upstream client operational counter/gauge set via bounded-cardinality OTel (no SNMP needed). |
| [#17](https://github.com/paul-bennett/airdash2/issues/17) | Bundle additional standard RFC & vendor dictionaries (Cisco, Juniper, Aruba, 3GPP, Mikrotik, RFC 4849/5607/6519/6572/8045/8559/9445) | Zero runtime complexity; eliminates manual dictionary setup for common NAS hardware. |
| [#22](https://github.com/paul-bennett/airdash2/issues/22) | `draft-ietf-radext-deprecating-radius` strict post-Blast-RADIUS hardening profile | Small incremental addition to `SecurityConfig` (strict MA on Acct/CoA, weak-secret warnings in `--check-config`, UDP-disable switch). |

---

## [Phase 2 — Modern RadSec & Next-Gen Transport](https://github.com/paul-bennett/airdash2/milestone/2) *(Flagship Differentiator)*

*Positions Airdash2 ahead of legacy RADIUS servers on modern TLS, FIPS-140 compliance, and high-concurrency stream transport.*

| Issue | Scope | Rationale |
|---|---|---|
| [#7](https://github.com/paul-bennett/airdash2/issues/7) | RadSec/TLS extensions: CRL/OCSP revocation, cert-based client identity (CN/SAN/fingerprint), ALPN, and RFC 9813 TLS-PSK | Foundational TLS plumbing required by `#18`, `#20`, and `#6`. |
| [#20](https://github.com/paul-bennett/airdash2/issues/20) | `draft-ietf-radext-radiusdtls-bis` & RFC 9325 unified Standards-Track RadSec compliance | Standards-track RadSec readiness (RFC 5280 SAN checks, BCP 195 cipher audit, anti-downgrade). |
| [#8](https://github.com/paul-bennett/airdash2/issues/8) | RFC 7930: Larger TCP/RadSec packets (>4096B) & `Protocol-Error` (Code 52) | Removes the 4 KiB ceiling for large certs and authorization payloads on stream transports. |
| [#18](https://github.com/paul-bennett/airdash2/issues/18) | **RFC 9765 (RADIUS/1.1)** via ALPN `radius/1.1` over TLS 1.3 | Removes MD5 completely (FIPS-140 compliant) and upgrades 8-bit `PacketId` → 32-bit Token (up to $2^{32}$ in-flight per connection). |
| [#19](https://github.com/paul-bennett/airdash2/issues/19) | **`draft-ietf-radext-reverse-coa`**: Reverse CoA/Disconnect over existing RadSec TLS connections | Fits naturally onto full-duplex `runStreamServerLoop` and solves NAT/firewall CoA traversal. |

---

## [Phase 3 — Carrier / ISP Accounting, Dynamic Authorization & Scale-Out](https://github.com/paul-bennett/airdash2/milestone/3)

*Adds stateful carrier/BNG operational workflows, multi-tenant runtime control planes, active-active clustering, and 50k+ pps single-node density on top of the Phase 2 transport layer.*

| Issue | Scope | Rationale |
|---|---|---|
| [#14](https://github.com/paul-bennett/airdash2/issues/14) | RFC 2866 durable disk-backed accounting detail log & store-and-forward queue | Prevents billing record loss during prolonged upstream/DB outages with `Acct-Delay-Time` replay. |
| [#13](https://github.com/paul-bennett/airdash2/issues/13) | RFC 5176 accounting session tracking table & `Authorize-Only` CoA/Disconnect origination | Enables session-targeted CoA/Disconnect origination (pairing directly with `#19` Reverse CoA). |
| [#21](https://github.com/paul-bennett/airdash2/issues/21) | RFC 8559 Dynamic Authorization Proxying (`Operator-NAS-Identifier`, multi-hop CoA routing) | Standardizes multi-hop CoA routing and error NAKs across proxy chains. |
| [#23](https://github.com/paul-bennett/airdash2/issues/23) | RFC 9445 (DHCP-configured services) & RFC 8045 (CGNAT IP port reporting) | Typed codecs & helpers for ISP/BNG deployments (builds on `#17`). |
| [#168](https://github.com/paul-bennett/airdash2/issues/168) | Dynamic Control Plane: runtime NAS client & policy management API (`ClientStore`, dual-secret rotation overlap, admin API) | Eliminates YAML + `SIGHUP` friction for multi-tenant SaaS, Cloud RADIUS, and large carrier NAS fleets. |
| [#169](https://github.com/paul-bennett/airdash2/issues/169) | Distributed multi-node clustering & shared state (sessions, `Access-Challenge` pinning, dedup & rate limits via Redis/Valkey) | Enables active-active HA clusters behind ECMP/Anycast L4 load balancers with local-STM fail-open fallback. |
| [#170](https://github.com/paul-bennett/airdash2/issues/170) | Carrier-scale performance engineering & high-throughput benchmarking (50k+ pps target, `SO_REUSEPORT`, allocation profiling) | Closes the single-node throughput gap with FreeRADIUS v4 and Nokia AAA on multi-core carrier hardware. |

---

## [Phase 4 — Roaming Federations](https://github.com/paul-bennett/airdash2/milestone/4)

*Builds multi-organization roaming support (eduroam & WBA OpenRoaming) once Phase 2 RadSec hardening is complete.*

| Issue | Scope | Rationale |
|---|---|---|
| [#6](https://github.com/paul-bennett/airdash2/issues/6) | RFC 7585 Dynamic Peer Discovery (DNS NAPTR/SRV) | Depends on `#7`/`#20`/`#22` (SAN validation + realm filtering prior to DNS lookups). |
| [#24](https://github.com/paul-bennett/airdash2/issues/24) | WBA OpenRoaming / Passpoint & eduroam federation policy profiles (RFC 4372 CUI, RFC 5580 `Operator-Name`) | Reusable federation policies & example configs on top of `#6` and RadSec. |
| [#5](https://github.com/paul-bennett/airdash2/issues/5) | RFC 7360 RADIUS over DTLS | Needed for full `radiusdtls-bis` parity, though lower urgency than TLS/TCP + RADIUS/1.1 (requires evaluating Haskell DTLS library maturity). |
| [#25](https://github.com/paul-bennett/airdash2/issues/25) | RADEXT `Status-Realm` & standardized multi-hop loop prevention | Defer until the IETF RADEXT working group draft stabilizes into an RFC. |

---

## [Phase 5 — Local EAP Identity Server & Native Identity Backends (Optional)](https://github.com/paul-bennett/airdash2/milestone/5)

*High implementation and maintenance cost — only pursue if Airdash2 is intended to replace FreeRADIUS/ISE as a standalone 802.1X EAP IdP rather than focusing on proxying, RadSec gatewaying, and PAP/CHAP/REST end-server authentication.*

| Issue | Scope | Notes |
|---|---|---|
| [#9](https://github.com/paul-bennett/airdash2/issues/9) | Local EAP termination (RFC 9190 EAP-TLS 1.3, RFC 9930 TEAP v1, EAP-TTLS, PEAP) | Significant state-machine & TLS-tunneling complexity; prioritize EAP-TLS 1.3 & TEAP v1 if built. |
| [#10](https://github.com/paul-bennett/airdash2/issues/10) | Local MS-CHAPv2 authentication & MPPE key derivation | Only worthwhile as an inner method for `#9` (PEAP/TTLS). **Skip MS-CHAPv1** (cryptographically broken). |
| [#140](https://github.com/paul-bennett/airdash2/issues/140) | Native LDAP/LDAPS & SQL (`PostgreSQL`/`SQLite`) `AuthBackendDriver`s + Argon2id/scrypt/bcrypt KDFs | Eliminates custom Haskell glue for standard enterprise/ISP directory and SQL user stores while hardening offline password security. |

---

## [Backlog — Optional / Low-Priority](https://github.com/paul-bennett/airdash2/milestone/6)

*Retained open for optional future consideration, below Phases 1–5 in priority.*

| Issue | Notes |
|---|---|
| [#12](https://github.com/paul-bennett/airdash2/issues/12) — RFC 7499 (Multi-Packet UDP Fragmentation) | Low NAS adoption; prefer **RFC 7930 (`#8`)** over TCP/RadSec where possible. |

---

## Closed as Out of Scope (`wontfix`)

| Issue | Rationale |
|---|---|
| [#11](https://github.com/paul-bennett/airdash2/issues/11) — RFC 5090 (HTTP Digest Authentication over RADIUS) | Obsolete mid-2000s SIP/Kamailio spec with negligible modern usage; replaced by OAuth2/OIDC or direct SIP auth. |
| [#15](https://github.com/paul-bennett/airdash2/issues/15) — RFC 7055 (GSS-API / ABFAB / Moonshot) | Effectively abandoned academic federation experiment; superseded by OIDC/SAML and OpenRoaming. |
| [#4](https://github.com/paul-bennett/airdash2/issues/4) — Non-RADIUS protocols in `proto-dict` (DIAMETER, TACACS+, DHCP) | Scope creep for this repository. `proto-dict` is already cleanly decoupled if reused externally, and RADIUS-carried DHCP options are already handled by `#17`/`#23`. |
