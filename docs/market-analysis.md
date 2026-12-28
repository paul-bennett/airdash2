# RADIUS Server Market Analysis: Airdash vs. FreeRADIUS, Nokia AAA & Major Vendors

> **Living Document:** This analysis tracks how **Airdash** compares against major open-source, carrier/telco, and enterprise RADIUS/AAA platforms (**FreeRADIUS 3.2 & 4.0**, **Nokia AAA**, **Radiator AAA**, **Cisco ISE**, **HPE Aruba ClearPass**, **Microsoft NPS**, and **radsecproxy**). Keep it updated as milestones on the [Development Roadmap](roadmap.md) ship.

---

## 1. Market Positioning & Architectural Archetypes

RADIUS software clusters into four distinct archetypes—understanding where **Airdash** sits is essential for a fair comparison:

```mermaid
flowchart TB
    subgraph Carrier["Carrier / Telco Converged AAA"]
        Nokia["Nokia AAA (CNF/8950)<br/>3GPP, 5G AUSF, Diameter, PolicyFlow"]
        Radiator["Radiator AAA<br/>Perl, RADIUS/Diameter/TACACS+, SIM/VoWiFi"]
    end

    subgraph EnterpriseNAC["Enterprise NAC & Policy Appliances"]
        ISE["Cisco ISE<br/>TrustSec, pxGrid, Posture, GUI"]
        ClearPass["HPE Aruba ClearPass<br/>Multi-vendor NAC, Profiling, Onboard"]
        NPS["Microsoft NPS<br/>Windows/AD-native Basic RADIUS"]
    end

    subgraph GeneralAAA["General-Purpose Modular AAA"]
        FreeRADIUS["FreeRADIUS 3.2 / 4.0<br/>C, Unlang, Full EAP, SQL/LDAP/DHCP"]
        PF["PacketFence<br/>Open-source NAC on FreeRADIUS"]
    end

    subgraph ProxyGateway["High-Concurrency Proxy, Mux & RadSec Gateways"]
        Airdash["Airdash<br/>Haskell, Pure RadiusM, Fan-Out Mux,<br/>UDP/TCP/RadSec, Native OTel"]
        Radsecproxy["radsecproxy<br/>C, Lightweight RadSec/DTLS Proxy"]
    end
```

- **Airdash's sweet spot** is **modern high-throughput RADIUS proxying, concurrent multi-upstream fan-out multiplexing, UDP ↔ TCP ↔ RadSec bridging, programmable policy pipelines, cloud-native observability, and pure-Haskell local 802.1X EAP / LDAP / PostgreSQL authentication**.
- It is **not** intended to be an enterprise campus NAC appliance (like Cisco ISE or ClearPass) or a 3GPP/5G/Diameter telco core (like Nokia AAA).

---

## 2. Master Feature & Architecture Comparison Matrix

| Dimension | **Airdash** | **FreeRADIUS (3.2 / 4.0)** | **Nokia AAA (CNF)** | **Radiator AAA** | **Cisco ISE / Aruba ClearPass** | **Microsoft NPS** | **radsecproxy** |
|---|---|---|---|---|---|---|---|
| **Primary Archetype** | High-Throughput Mux Proxy, RadSec Gateway & Pure-Haskell Local EAP/AAA Server | General-purpose modular AAA & EAP IdP | Carrier-grade converged Telco AAA | Extensible carrier/enterprise AAA ("Swiss Army knife") | Enterprise NAC & Policy Appliance | Basic Windows/AD RADIUS Server | Lightweight RadSec/RADIUS Proxy |
| **Language & Runtime** | Haskell (GHC 9.10–9.12), STM green threads, `SO_REUSEPORT`, memory-safe | C (v3 multithreaded; v4 async event-loop) | Commercial C++/Java, multithreaded CNF/VM | Perl (full source delivered to customers) | Proprietary Linux appliance / VM | Windows Server C/C++ service | C, lightweight daemon |
| **License & Cost** | **Apache-2.0** (Free, permissive) | **GPLv2** (Free; paid commercial support via InkBridge) | Commercial (carrier enterprise licensing) | Commercial (perpetual / transaction / flat-rate) | Commercial (high per-endpoint / tier subscription) | Bundled with Windows Server | **BSD-3-Clause** (Free) |
| **Protocols Supported** | RADIUS (Auth, Acct + durable WAL, CoA/DM + Reverse CoA + RFC 8559 Proxy, Status-Server, RFC 7585 NAPTR/SRV Discovery) | RADIUS; v4 adds TACACS+, DHCPv4/v6, BFD, ARP | RADIUS, Diameter, TACACS+, LDAP, 3GPP, 5G AUSF (HTTP/2) | RADIUS, Diameter (incl. GW), TACACS+, 3GPP/SIM | RADIUS, TACACS+, pxGrid/SXP (ISE), OnGuard/MDM | RADIUS (Auth, Acct, basic Proxy) | RADIUS proxy only |
| **Transports** | UDP (`SO_REUSEPORT`), TCP (RFC 6613), RadSec TLS 1.2/1.3 (RFC 6614, CRL/OCSP, cert-identity, RFC 7585 NAPTR/SRV), **RADIUS/1.1 over TLS 1.3 (RFC 9765, zero-MD5 FIPS)**, RFC 7930 >4096B, IPv4/IPv6 + Happy Eyeballs | UDP, TCP, RadSec TLS (DTLS in v4), IPv4/IPv6 | UDP, TCP, RadSec, SCTP (Diameter), HTTP/2 (5G), IPv4/IPv6 | UDP, TCP, RadSec (TLS 1.3), SCTP, IPv4/IPv6 | UDP, RadSec (TLS), IPv4/IPv6 | UDP only (no native RadSec) | UDP, TCP (exp.), RadSec TLS, DTLS, IPv4/IPv6 |
| **Local EAP Termination** | **Yes** (100% pure Haskell: EAP-TLS 1.2/1.3, EAP-TTLSv0, PEAPv0/EAP-MSCHAPv2, EAP-PWD P-256 + RFC 3079 MPPE keys; or transparent proxy with State pinning) | **Yes** (EAP-TLS, TTLS, PEAP, MSCHAPv2, AKA/SIM, PWD, FAST) | **Yes** (all major EAP + 3GPP EAP-AKA/AKA'/SIM) | **Yes** (60+ methods: EAP-TLS 1.3, TTLS, PEAP, SIM/AKA, MFA) | **Yes** (EAP-TLS, PEAP, TEAP, EAP-FAST, MAB) | **Yes** (PEAP, EAP-TLS, MS-CHAPv2) | **No** (proxy only) |
| **Local Non-EAP Auth** | PAP (Argon2id/scrypt/PBKDF2/bcrypt/SHA-256), CHAP, MS-CHAPv1/v2 (+ NT-hash & MPPE), REST/LDAP external verify | PAP, CHAP, MS-CHAPv1/v2, Digest, Kerberos, PAM, etc. | PAP, CHAP, MS-CHAP, SIM/AKA, custom PolicyFlow | PAP, CHAP, MS-CHAP, OTP/TOTP, Duo, RSA, YubiKey | PAP, CHAP, MS-CHAPv2, MAB, Cert/SAML/IdP | PAP, CHAP, MS-CHAPv2 (AD-backed) | **No** |
| **Concurrent Fan-Out Multiplexing** | **First-class**: mixed UDP/TCP/RadSec fan-out, 6 streaming policies (`first_accept`, `all_accept`, `quorum`, etc.), AVP merge, `drain_in_background` shadow traffic | Basic proxying / `replicate` (fire-and-forget); v4 improves programmatic proxying | Proxy, interworking & failover via PolicyFlow | `<AuthBy ROUNDROBIN>`, `<AuthBy RADSEC>`, `<AuthBy GROUP>` / hooks | Basic RADIUS proxy / policy sets (not a fan-out mux) | Basic Connection Request Policy forwarding | Single-target / failover / dynamic discovery |
| **Policy & Extensibility Model** | YAML declarative routes + **pure Haskell `RadiusM` monad** + open GADT effects (`PolicyExt`) + deterministic unit/property testing + declarative `attr_filters` | `unlang` DSL (significantly modernized in v4) + C/Python/Perl/Lua/REST modules | Proprietary **PolicyFlow** scripting engine | Config blocks (`<Handler>`, `<AuthBy>`) + inline **Perl hooks** & custom modules | Web GUI rule tables / Services / Enforcement Policies | Windows MMC GUI wizards (rigid) | Static config + attribute rewrite rules |
| **Built-in Backends** | In-memory, YAML/JSON file, HTTP/REST JSON, **pure-Haskell LDAPv3/LDAPS/StartTLS**, **pure-Haskell PostgreSQL v3 (TLS + SCRAM-SHA-256 + Extended Query)**, **Redis/Valkey clustering** (plus open `AuthBackendDriver`) | SQL (MySQL/PG/Oracle/SQLite), LDAP, AD, Redis, REST, Files | LDAP, SQL, 3GPP HSS/UDM/HLR, One-NDS, SOAP/XML, OSS/BSS | SQL, LDAP, AD, REST, Redis, DHCP, PMS/SIP2, Diameter | AD, LDAP, SQL, Entra ID/Okta, MDM, Endpoint DB | Active Directory only | None (proxy only) |
| **Dynamic Control Plane** | **Yes**: HTTPS/mTLS Admin API + `airdash-ctl` CLI for runtime NAS clients (with dual-secret rotation), live sessions, CoA/DM, WAL flush, and atomic reload | Partial (`radmin`, dynamic clients via SQL/files, HUP reload) | Yes (carrier OAM / CNF lifecycle) | Reload / signal-based / dynamic client hooks | Managed via GUI / API / SCEP | Certificate store refresh (no RadSec) | SIGHUP / restart |
| **Dynamic TLS Cert Reload** | **Yes** (`SIGHUP` / `SIGUSR1` / Admin API, atomic validation, graceful pool retirement) | Partial / requires careful HUP or restart depending on version/TLS context | Yes (carrier OAM / CNF lifecycle) | Reload / signal-based | Managed via GUI / API / SCEP | Certificate store refresh (no RadSec) | SIGHUP / restart |
| **Blast-RADIUS (CVE-2024-3596)** | Built-in (`require_message_authenticator`, `limit_proxy_state`, first-AVP MA, `strict_profile`) | Patched in 3.2.5+ & v4 (`require_message_authenticator`, `limit_proxy_state`) | Patched / carrier security advisories | Patched (4.29+) | Patched in current releases | Patched via Windows Updates | Patched (1.11+) |
| **Observability & Telemetry** | **Native OTel** (OTLP/HTTP, OTLP/gRPC, Prometheus `/metrics`, traces, trace-correlated logs, RFC 4668–4673 parity, PII redaction) | `radstatus` / Status-Server counters, syslog, `rlm_linelog` (SNMP/Prometheus via exporters) | Syslog, SNMP, Carrier OAM, Core Monitor | Syslog, JSON, SQL, Elasticsearch/Splunk, SNMP | Built-in Live Logs, Dashboards, Syslog, pxGrid | Windows Event Log, PerfMon | Syslog, basic stats |
| **Packet ID Scaling (>256 in-flight)** | **Auto-scaling multi-socket/multi-conn upstream pools** (`IdMask256` STM bitmask) | Mature multi-socket / `home_server` pool support | Carrier-scale multithreaded connection/socket pools | Multi-instance / farm (`FarmSize`) + async handling | Appliance-scaled pools | Limited (known bottleneck at scale) | Multi-connection / per-peer queues |
| **Web GUI & NAC Features** | None (CLI + YAML + `airdash-ctl` + Grafana demo dashboard) | None built-in (use daloRADIUS / PacketFence) | Centralized Carrier OAM GUI | None built-in (CLI/config/API) | **Full NAC**: Web GUI, Profiling, Posture, BYOD, Guest | Basic MMC GUI | None |

---

## 3. Deep-Dive Head-to-Head Comparisons

### Airdash vs. FreeRADIUS
**FreeRADIUS** is the industry baseline for open-source RADIUS, powering hundreds of millions of daily authentications across ISPs, enterprises, and eduroam.

- **Where FreeRADIUS wins:**
  - **Broader Legacy EAP & Enterprise Ecosystem:** Terminates niche/telecom EAP methods (EAP-SIM, EAP-AKA/AKA', EAP-FAST, TEAP) and integrates out of the box with Active Directory (`ntlm_auth`/`winbind`), MySQL, Oracle, and SQLite. Airdash covers the core enterprise 802.1X EAP suite (EAP-TLS 1.2/1.3, EAP-TTLSv0, PEAPv0/EAP-MSCHAPv2, EAP-PWD) plus pure-Haskell LDAPv3/LDAPS, PostgreSQL v3, Redis/Valkey, and REST.
  - **Multi-Protocol Reach (v4):** FreeRADIUS 4.0 expands into TACACS+, high-performance DHCPv4/v6, BFD, and ARP on a new async event-loop engine.
  - **Battle-Tested Ecosystem:** 25+ years of real-world NAS quirk workarounds, vast vendor dictionaries, and commercial support (InkBridge Networks).
- **Where Airdash wins:**
  - **First-Class Fan-Out Multiplexing:** FreeRADIUS v3's proxy model is geared toward single-target proxying and fire-and-forget `replicate`. Airdash is built around concurrent multi-upstream fan-out across mixed transports (UDP + TCP + RadSec in one request) with streaming reducers (`first_accept`, `all_accept`, `quorum`), deterministic attribute merging, and bounded `drain_in_background` shadow traffic—ideal for migrations, canarying, and multi-system authorization.
  - **Memory Safety, Pure Haskell Stack & Deterministic Testing:** Written in Haskell (`GHC2021`) with zero C-FFI database/LDAP/TLS/EAP drivers, Airdash eliminates C memory-corruption classes on untrusted wire bytes. Its pure [`RadiusM`](design-notes.md#pure-operational-policy-monad-end-server-auth--open-effects-airdashpolicy-airdashpipeline-airdashauthbackend) operational monad lets engineers unit-test and property-test (Hedgehog) complex policies deterministically without sockets or databases.
  - **Cloud-Native Observability & Dynamic Control Plane:** Native OTLP/HTTP, OTLP/gRPC, and Prometheus `/metrics` with distributed traces, trace-correlated structured logs, PII redaction, full RFC 4668–4673 metric parity, and a built-in HTTPS/mTLS Admin API + `airdash-ctl` CLI.
  - **Permissive Licensing:** Apache-2.0 (vs. FreeRADIUS's GPLv2), allowing [`proto-dict`](../packages/proto-dict/proto-dict.cabal) and [`radius-prime`](../packages/radius-prime/radius-prime.cabal) to be embedded cleanly inside commercial products.

---

### Airdash vs. Nokia AAA
**Nokia AAA** (evolving from the Alcatel-Lucent 8950 AAA into a Cloud-Native Function / CNF) is a carrier-grade telecom platform built for Tier-1 MNOs, ISPs, and converged fixed/mobile operators.

- **Where Nokia AAA wins:**
  - **Converged Telco & 5G Core:** Supports 3G/4G LTE/5G (including **5G AUSF** over HTTP/2), Wi-Fi offloading/VoWiFi, FTTx/DSL/GPON, and full **RADIUS ↔ Diameter** protocol interworking and translation.
  - **Carrier Subscriber & Session Ecosystem:** Native integration with 3GPP HSS/UDM/HLR, Nokia One-NDS, OSS/BSS billing pipelines, in-memory subscriber session stores, and geo-redundant CNF deployments on OpenShift/Kubernetes.
  - **Turnkey Carrier SLA & OAM:** Centralized OAM management, commercial carrier support, and PolicyFlow scripting without custom software development.
- **Where Airdash wins:**
  - **Cost, Footprint & Agility:** Zero licensing fees (Apache-2.0), compact single-binary deployment, YAML/GitOps configuration with atomic `SIGHUP`/`SIGUSR1` hot-reload, Redis/Valkey clustering, and `sd_notify` support.
  - **Modern Telemetry & Programmable Edge Logic:** Native OpenTelemetry traces/metrics/logs vs. traditional SNMP/Syslog/OAM. Airdash also complements Nokia AAA well as a lightweight RadSec edge proxy or traffic-shadowing migration gateway (`primary_only` + `drain_in_background`).

---

### Airdash vs. Radiator AAA & `radsecproxy`
These two are Airdash's closest conceptual neighbors:

- **Radiator AAA** (commercial, Perl, full source code):
  - **Radiator advantages:** 60+ authentication methods (including SIM/AKA, TOTP/Duo/YubiKey MFA), RADIUS/Diameter/TACACS+ in one product, extensive database/directory/billing/PMS connectors, and commercial engineering support.
  - **Airdash advantages:** Compiled native multi-core concurrency (GHC RTS + STM + `SO_REUSEPORT` reaching 50k–64k pps vs. Perl's single-threaded event loop requiring `FarmSize` multi-process workers), strong static typing (including compile-time Template Haskell dictionary bindings in `Network.Radius'.TH`), native concurrent fan-out multiplexing with streaming reducers, native OTel, and Apache-2.0 licensing.
- **`radsecproxy`** (open-source, C, BSD):
  - **`radsecproxy` advantages:** Tiny C footprint, battle-tested in eduroam, supports **DTLS (RFC 7360)** (currently in Airdash's Backlog [`#5`](https://github.com/paul-bennett/airdash2/issues/5)).
  - **Airdash advantages:** Full parity on **RFC 7585 Dynamic Peer Discovery (DNS NAPTR/SRV)** plus eduroam/OpenRoaming federation profiles, richer policy engine (declarative YAML + pure Haskell `RadiusM`), concurrent multi-target fan-out & AVP merging, local 802.1X EAP & LDAP/PostgreSQL/REST end-server auth, auto-scaling >256-ID pools, zero-downtime dynamic TLS cert rotation (`SIGUSR1`), runtime client mutations via Admin API/`airdash-ctl`, passive circuit breakers, per-client rate limiting, and full OpenTelemetry/Prometheus instrumentation.

---

### Airdash vs. Enterprise NAC (Cisco ISE, HPE Aruba ClearPass, Microsoft NPS)
- **Cisco ISE & HPE Aruba ClearPass** are full **Network Access Control (NAC)** suites providing web GUIs, endpoint profiling, posture assessment, guest/captive portals, BYOD certificate onboarding, TACACS+ device admin, and vendor segmentation (Cisco TrustSec/pxGrid; Aruba roles) at high commercial appliance/subscription cost.
- **Microsoft NPS** is bundled with Windows Server for basic Active Directory 802.1X/VPN auth, but lacks native RadSec, has rigid policy logic, limited observability, and scales poorly.
- **Airdash** does not replace ISE or ClearPass for campus NAC, but excels as a **front-end RadSec gateway, load-balancing/migration proxy, or standalone API/LDAP/PostgreSQL/802.1X EAP RADIUS server** bridging cloud/edge NAS fleets over RadSec to backend ISE/ClearPass/FreeRADIUS clusters or modern microservices.

---

## 4. Where Airdash Stands Out (Key Strengths)

1. **Purpose-Built Concurrent Fan-Out Multiplexing (`Airdash.Mux`):** Simultaneously fans out a single request across mixed UDP, TCP, and RadSec upstreams with per-leg cross-secret re-keying, 6 streaming `ResponsePolicy` modes (`primary_only`, `first_response`, `first_accept`, `all_accept`, `all_ack`, `quorum`), deterministic AVP merging, and bounded `drain_in_background` shadow traffic.
2. **100% Pure-Haskell Stack & Reusable Libraries:** Cleanly split into `proto-dict`, `radius-prime`, `airdash-common`, `airdash-client`, `airdash-ctl`, and `airdash-server` ([README.md](../README.md))—including pure-Haskell LDAPv3/LDAPS, PostgreSQL v3 (`SCRAM-SHA-256` + Extended Query), Redis/Valkey clustering, MS-CHAPv1/v2 + MPPE, and local EAP-TLS/TTLS/PEAP/PWD with zero C-FFI protocol/driver dependencies.
3. **Modern Security & Operational Hardening:** Built-in Blast-RADIUS (CVE-2024-3596) controls, declarative `attr_filters`, Argon2id/scrypt/PBKDF2/bcrypt password KDFs, zero-downtime RadSec TLS cert/CA rotation (`SIGHUP`/`SIGUSR1`) with atomic corrupt-PEM rejection, X.509 IP SAN & CRL/OCSP validation, Slowloris/TLS handshake timeouts, AVP-bomb & TLV recursion caps, per-client token-bucket rate limiting, passive circuit breakers, salted `O(log N)` sharded dedup & challenge-pinning caches, RFC 8305 Happy Eyeballs IPv6/IPv4 dialing, and `sd_notify` graceful draining.
4. **Cloud-Native Observability & Dynamic Control Plane:** Native zero-FFI OTLP/HTTP, OTLP/gRPC, and Prometheus `/metrics` with RFC 4668–4673 counter parity, bounded-cardinality labels, non-blocking backpressure-isolated queues, configurable PII redaction/hashing, plus HTTPS/mTLS Admin API + `airdash-ctl` for live client provisioning, dual-secret rotation, session inspection, CoA/DM origination, and WAL replay.
5. **Verified Carrier-Scale Single-Node Performance:** Benchmarked at **51,000–63,975 pps** on 4 shared vCPUs via multi-core `SO_REUSEPORT` listeners, single-allocation direct wire encoding, reusable UDP buffers, and per-capability sharded counters—reproducible on any Linux or macOS machine with `./scripts/benchmark.sh` ([docs/benchmarks.md](benchmarks.md)).

---

## 5. Shipped Roadmap & Remaining Backlog

*(Phases 1–6 are **100% complete**: RFC 9765 RADIUS/1.1 zero-MD5 FIPS transport, Reverse CoA/Disconnect, RFC 7930 >4096B framing, CRL/OCSP + cert-identity, RFC 2866 durable accounting WAL, RFC 5176 live session table + CoA origination + `Authorize-Only`, RFC 8559 CoA proxying, RFC 8045/9445 codecs, Admin API + `airdash-ctl`, declarative `attr_filters`, Argon2id/scrypt/PBKDF2/bcrypt KDFs, RFC 7585 NAPTR/SRV discovery, eduroam/OpenRoaming profiles, FreeRADIUS/`radsecproxy` interop CI, Dynamic Control Plane, Redis/Valkey clustering, pure-Haskell LDAPv3 & PostgreSQL v3 with `SCRAM-SHA-256`, `SO_REUSEPORT` 50k+ pps performance, MS-CHAPv1/v2 + MPPE, and local EAP-TLS/TTLS/PEAP/PWD have all landed.)*

| Remaining Gap / Limitation | Impact | Roadmap Status |
|---|---|---|
| **DTLS (RFC 7360), UDP fragmentation, `Status-Realm`, TLS-PSK** | Lower-urgency optional transport/protocol extensions (RadSec over TLS 1.2/1.3 + RFC 7585 NAPTR/SRV covers the vast majority of modern deployments). | Backlog ([`#5`](https://github.com/paul-bennett/airdash2/issues/5), [`#12`](https://github.com/paul-bennett/airdash2/issues/12), [`#25`](https://github.com/paul-bennett/airdash2/issues/25), [`#173`](https://github.com/paul-bennett/airdash2/issues/173)) |
| **Telecom SIM/AKA EAP & AD `ntlm_auth` / MySQL / Oracle** | Airdash covers EAP-TLS/TTLS/PEAP/PWD + LDAP/PostgreSQL/REST/File; carrier SIM/AKA and legacy Windows domain-join `winbind` remain FreeRADIUS/Radiator territory. | Not planned (open `AuthBackendDriver` / `PolicyExt` available) |
| **Non-RADIUS protocols & Enterprise NAC GUI** | No Diameter, 5G AUSF, TACACS+, DHCP server, profiling, posture, or web NAC UI. | Intentionally out of scope ([`#4`](https://github.com/paul-bennett/airdash2/issues/4) `wontfix`) |

---

## 6. Decision Guide: Which RADIUS Server Should You Choose?

| Use Case | Best Fit | Why |
|---|---|---|
| **High-concurrency RADIUS proxy, RadSec gateway, traffic shadowing, or multi-upstream migration/mux** | **Airdash** | First-class fan-out multiplexing, 50k+ pps `SO_REUSEPORT` throughput, mixed UDP/TCP/RadSec bridging, zero-downtime TLS reload, memory safety, and native OTel. |
| **Eduroam / OpenRoaming dynamic RadSec edge proxy** | **Airdash** (or `radsecproxy` if DTLS is mandatory) | Native RFC 7585 NAPTR/SRV discovery, built-in eduroam/OpenRoaming profiles (`Airdash.Roaming`), CUI pseudonyms, `attr_filters`, and automated interop CI with FreeRADIUS & `radsecproxy`. |
| **Custom programmable RADIUS / 802.1X EAP server backed by LDAP, PostgreSQL, or REST microservices** | **Airdash** | Pure `RadiusM` / `PolicyExt` monad, pure-Haskell EAP-TLS/TTLS/PEAP/PWD + MS-CHAPv2, native LDAPv3 & PostgreSQL (`SCRAM-SHA-256`), Redis/Valkey clustering, and deterministic pure testing. |
| **Multi-protocol ISP broadband AAA (DHCP/TACACS+/SIM-AKA) or Windows AD `ntlm_auth` domain join** | **FreeRADIUS (3.2 / 4.0)** | Unmatched legacy EAP/backend breadth, multi-protocol v4 engine, and 25+ years of community NAS workarounds. |
| **Tier-1 Telco / MNO converged 4G/5G, Diameter/RADIUS interworking, 3GPP HSS/UDM/AUSF** | **Nokia AAA** (or **Radiator** for smaller/agile carriers) | Built specifically for 3GPP/5G standards, Diameter interworking, and carrier geo-redundant SLAs. |
| **Enterprise campus 802.1X NAC, device profiling, posture checks, guest portals, TACACS+** | **Cisco ISE** (Cisco-heavy) or **HPE Aruba ClearPass** (multi-vendor) — or **PacketFence** (open-source) | Full NAC lifecycle and GUI workflows beyond raw RADIUS. |
| **Small Windows/AD-only shop with basic Wi-Fi/VPN auth** | **Microsoft NPS** | Zero extra cost and native AD integration (though migrating to Airdash, FreeRADIUS, or Cloud RADIUS is common as needs grow). |
