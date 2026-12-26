# Airdash Development Roadmap

This roadmap organizes the GitHub issues for [`paul-bennett/airdash2`](https://github.com/paul-bennett/airdash2/issues) into delivery phases aligned with Airdash's core identity as a high-performance, functional-core multiplexing RADIUS proxy, RadSec / RADIUS/1.1 edge gateway, and extensible AAA platform. It also explicitly documents issues evaluated as out of scope / not worth pursuing.

> **Live GitHub Tracker:** Active progress and issue checkboxes are also tracked in [#183 — Airdash Development Plan & Progress Tracker](https://github.com/paul-bennett/airdash2/issues/183).

```mermaid
flowchart LR
    P1["Phase 1: Production Proxy & Ops ✓"]
    P2["Phase 2: Modern RadSec & RADIUS/1.1 ✓"]
    P3["Phase 3: Carrier Acct & Dynamic Auth ✓"]
    P4["Phase 4: Roaming, Hardening & v0.1.0 (#144, #178, #6, #24, #181, #180, #182, #179)"]
    P5["Phase 5: Enterprise Identity & Scale-Out (#168, #169, #170, #140)"]
    P6["Phase 6: Local EAP IdP - Optional (#9, #10)"]

    P1 --> P2 --> P3 --> P4
    P4 --> P5
    P4 -.-> P6
```

---

## Completed Phases (Phases 1–3)

### [Phase 1 — Production Proxy & Observability](https://github.com/paul-bennett/airdash2/milestone/1) *(Completed — 12/12 closed)*

*Delivered production proxy primitives, observability, bundled dictionaries, and post-Blast-RADIUS hardening.*

| Issue | Scope |
|---|---|
| [#2](https://github.com/paul-bennett/airdash2/issues/2) | Weighted & consistent-hash load-balancing `Policy` combinators |
| [#3](https://github.com/paul-bennett/airdash2/issues/3) | Prometheus `/metrics` scrape endpoint & OTLP/gRPC exporter |
| [#16](https://github.com/paul-bennett/airdash2/issues/16) | RFC 4668–4673 Operational Metrics Parity via OpenTelemetry ([#26](https://github.com/paul-bennett/airdash2/issues/26), [#27](https://github.com/paul-bennett/airdash2/issues/27), [#28](https://github.com/paul-bennett/airdash2/issues/28), [#29](https://github.com/paul-bennett/airdash2/issues/29)) |
| [#17](https://github.com/paul-bennett/airdash2/issues/17) | Bundled standard RFC & vendor dictionaries (Cisco, Juniper, Aruba, 3GPP, Mikrotik, RFC 4849/5607/6519/6572/8045/8559/9445) |
| [#22](https://github.com/paul-bennett/airdash2/issues/22) | `draft-ietf-radext-deprecating-radius` strict post-Blast-RADIUS hardening profile |

### [Phase 2 — Modern RadSec & Next-Gen Transport](https://github.com/paul-bennett/airdash2/milestone/2) *(Completed — 36/36 closed)*

*Delivered modern TLS/RadSec hardening, large stream packets, MD5-free FIPS-140 RADIUS/1.1, and Reverse CoA.*

| Issue | Scope |
|---|---|
| [#7](https://github.com/paul-bennett/airdash2/issues/7) | RadSec/TLS extensions: CRL/OCSP revocation, X.509 cert-based client identity (CN/SAN/SHA-256), and ALPN (`radius/1.0`) |
| [#20](https://github.com/paul-bennett/airdash2/issues/20) | `draft-ietf-radext-radiusdtls-bis` & RFC 9325 unified Standards-Track RadSec compliance |
| [#8](https://github.com/paul-bennett/airdash2/issues/8) | RFC 7930: Larger TCP/RadSec packets (>4096B) & `Protocol-Error` (Code 52) |
| [#18](https://github.com/paul-bennett/airdash2/issues/18) | **RFC 9765 (RADIUS/1.1)** via ALPN `radius/1.1` over TLS 1.3 (16-byte Token multiplexing, 1.0↔1.1 bridging, zero-MD5 FIPS mode) |
| [#19](https://github.com/paul-bennett/airdash2/issues/19) | **`draft-ietf-radext-reverse-coa`**: Reverse CoA/Disconnect over existing RadSec TLS connections |

### [Phase 3 — Carrier Accounting & Dynamic Authorization](https://github.com/paul-bennett/airdash2/milestone/3) *(Completed — 12/12 closed)*

*Delivered stateful carrier accounting durability, live session tracking, CoA origination & multi-hop proxying, remote Admin API & CLI, and the 6-package workspace split.*

| Issue | Scope |
|---|---|
| [#14](https://github.com/paul-bennett/airdash2/issues/14) | RFC 2866 durable disk-backed accounting detail WAL & store-and-forward replay queue |
| [#13](https://github.com/paul-bennett/airdash2/issues/13) | RFC 5176 sharded accounting `SessionTable`, live CoA/Disconnect origination, and `Authorize-Only` enforcement ([#114](https://github.com/paul-bennett/airdash2/issues/114), [#115](https://github.com/paul-bennett/airdash2/issues/115)) |
| [#21](https://github.com/paul-bennett/airdash2/issues/21) | RFC 8559 Dynamic Authorization Proxying (`Operator-NAS-Identifier`, multi-hop CoA routing) ([#110](https://github.com/paul-bennett/airdash2/issues/110), [#111](https://github.com/paul-bennett/airdash2/issues/111)) |
| [#23](https://github.com/paul-bennett/airdash2/issues/23) | RFC 9445 (DHCP-configured services) & RFC 8045 (CGNAT IP port reporting) typed codecs |
| [#141](https://github.com/paul-bennett/airdash2/issues/141) / [#174](https://github.com/paul-bennett/airdash2/issues/174) / [#175](https://github.com/paul-bennett/airdash2/issues/175) / [#176](https://github.com/paul-bennett/airdash2/issues/176) | Bounded HTTP/HTTPS(mTLS) Admin Control API, standalone `airdash-ctl` operator CLI, standalone `airdash-client` + `airdash-common` packages, and `airdash-server` rename |

---

## [Phase 4 — Roaming Federations, Hardening & Release](https://github.com/paul-bennett/airdash2/milestone/4) *(Active)*

*Completes the roaming proxy niche (eduroam & WBA OpenRoaming), hardens local auth & day-2 operations, verifies wire interoperability against FreeRADIUS and `radsecproxy`, and ships `v0.1.0`.*

| Issue | Scope | Rationale |
|---|---|---|
| [#144](https://github.com/paul-bennett/airdash2/issues/144) | Declarative inbound/outbound RADIUS attribute filtering (allowlist/denylist per client, upstream, and realm) | Core multi-tenant & roaming trust-boundary security primitive; prerequisite for `#24`. |
| [#178](https://github.com/paul-bennett/airdash2/issues/178) | Password KDF hardening (Argon2id/scrypt/bcrypt) & constant-time PAP length hiding *(split from `#140`)* | Hardens existing `File`/`InMemory` local auth without dragging in SQL/LDAP driver dependencies. |
| [#6](https://github.com/paul-bennett/airdash2/issues/6) | RFC 7585 Dynamic Peer Discovery (DNS NAPTR/SRV) for RadSec | Enables dynamic eduroam / OpenRoaming peering without static upstream lists. |
| [#24](https://github.com/paul-bennett/airdash2/issues/24) | WBA OpenRoaming / Passpoint & eduroam federation policy profiles (RFC 4372 CUI, RFC 5580 `Operator-Name`) | Reusable federation policies & example configs built on `#144`, `#6`, and RadSec. |
| [#181](https://github.com/paul-bennett/airdash2/issues/181) | Admin API & `airdash-ctl` observability and control endpoints for durable accounting WAL queue | Day-2 operational parity for the Phase 3 WAL store-and-forward queue. |
| [#180](https://github.com/paul-bennett/airdash2/issues/180) | Automated cross-implementation interop test suite against FreeRADIUS and `radsecproxy` | Verifies real-world wire compatibility (RadSec mTLS, CoA/DM, Blast-RADIUS MA, RFC 7930, `encrypt=2`) in CI. |
| [#182](https://github.com/paul-bennett/airdash2/issues/182) | Migration guide from FreeRADIUS and `radsecproxy` (including traffic-shadowing recipe) | Lowers adoption friction with side-by-side configs and zero-risk `drain_in_background` canarying. |
| [#179](https://github.com/paul-bennett/airdash2/issues/179) | Release `v0.1.0` & distribution packaging (`Dockerfile`/GHCR, Linux/macOS release binaries, `systemd` unit) | Makes Airdash deployable without compiling GHC 9.10–9.12 from source. |

---

## [Phase 5 — Enterprise Identity & Scale-Out](https://github.com/paul-bennett/airdash2/milestone/5)

*Independent scale-out and enterprise tracks—prioritize based on target deployment (Cloud/SaaS multi-tenant vs. Carrier density vs. Enterprise directory).*

| Issue | Scope | Rationale |
|---|---|---|
| [#168](https://github.com/paul-bennett/airdash2/issues/168) | Dynamic Control Plane: runtime NAS client & policy management API (`ClientStore`, dual-secret rotation overlap, admin API) | Eliminates YAML + `SIGHUP` friction for multi-tenant SaaS, Cloud RADIUS, and large carrier NAS fleets. |
| [#169](https://github.com/paul-bennett/airdash2/issues/169) | Distributed multi-node clustering & shared state (sessions, `Access-Challenge` pinning, dedup & rate limits via Redis/Valkey) | Enables active-active HA clusters behind ECMP/Anycast L4 load balancers with local-STM fail-open fallback. |
| [#170](https://github.com/paul-bennett/airdash2/issues/170) | Carrier-scale performance engineering & high-throughput benchmarking (50k+ pps target, `SO_REUSEPORT`, allocation profiling) | Closes the single-node throughput gap with FreeRADIUS v4 and Nokia AAA on multi-core carrier hardware. |
| [#140](https://github.com/paul-bennett/airdash2/issues/140) | Native LDAP/LDAPS & SQL (`PostgreSQL`/`SQLite`) `AuthBackendDriver`s | Eliminates custom Haskell glue for standard enterprise/ISP directory and SQL user stores. |

---

## [Phase 6 — Local EAP Identity Server (Optional)](https://github.com/paul-bennett/airdash2/milestone/7)

*High implementation and maintenance cost — only pursue if Airdash is intended to replace FreeRADIUS/ISE as a standalone 802.1X EAP IdP rather than focusing on proxying, RadSec gatewaying, and PAP/CHAP/REST end-server authentication.*

| Issue | Scope | Notes |
|---|---|---|
| [#9](https://github.com/paul-bennett/airdash2/issues/9) | Local EAP termination (RFC 9190 EAP-TLS 1.3, RFC 9930 TEAP v1, EAP-TTLS, PEAP) | Significant state-machine & TLS-tunneling complexity; prioritize EAP-TLS 1.3 & TEAP v1 if built. |
| [#10](https://github.com/paul-bennett/airdash2/issues/10) | Local MS-CHAPv2 authentication & MPPE key derivation | Only worthwhile as an inner method for `#9` (PEAP/TTLS). **Skip MS-CHAPv1** (cryptographically broken). |

---

## [Backlog — Optional / Low-Priority](https://github.com/paul-bennett/airdash2/milestone/6)

*Retained open for optional future consideration, below Phases 4–6 in priority.*

| Issue | Notes |
|---|---|
| [#5](https://github.com/paul-bennett/airdash2/issues/5) — RFC 7360 RADIUS over DTLS | Lower urgency than TLS/TCP + RADIUS/1.1; requires evaluating Haskell DTLS library maturity. |
| [#12](https://github.com/paul-bennett/airdash2/issues/12) — RFC 7499 (Multi-Packet UDP Fragmentation) | Low NAS adoption; prefer **RFC 7930 (`#8`)** over TCP/RadSec where possible. |
| [#25](https://github.com/paul-bennett/airdash2/issues/25) — RADEXT `Status-Realm` & standardized multi-hop loop prevention | Defer until the IETF RADEXT working group draft stabilizes into an RFC. |
| [#173](https://github.com/paul-bennett/airdash2/issues/173) — Optional RFC 4279 TLS-PSK support (RFC 6614 §2.3) | Legacy RadSec PSK mode; modern deployments use X.509 mTLS or TLS 1.3. |

---

## Closed as Out of Scope (`wontfix`)

| Issue | Rationale |
|---|---|
| [#11](https://github.com/paul-bennett/airdash2/issues/11) — RFC 5090 (HTTP Digest Authentication over RADIUS) | Obsolete mid-2000s SIP/Kamailio spec with negligible modern usage; replaced by OAuth2/OIDC or direct SIP auth. |
| [#15](https://github.com/paul-bennett/airdash2/issues/15) — RFC 7055 (GSS-API / ABFAB / Moonshot) | Effectively abandoned academic federation experiment; superseded by OIDC/SAML and OpenRoaming. |
| [#4](https://github.com/paul-bennett/airdash2/issues/4) — Non-RADIUS protocols in `proto-dict` (DIAMETER, TACACS+, DHCP) | Scope creep for this repository. `proto-dict` is already cleanly decoupled if reused externally, and RADIUS-carried DHCP options are already handled by `#17`/`#23`. |
