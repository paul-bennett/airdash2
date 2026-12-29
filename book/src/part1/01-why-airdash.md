# Chapter 1: Why Airdash?

RADIUS is one of the oldest protocols still carrying live traffic on almost every network. Every time a laptop joins campus Wi-Fi, a home router brings up a broadband session, or an employee connects to a VPN, a RADIUS packet usually decides whether to let them in, what network they land on, and how their session is billed or logged.

Despite how central it is, the software that speaks RADIUS has changed slowly. Most deployments still rely on tools designed in the late 1990s or early 2000s: single-target proxies, C daemons with hand-rolled packet parsers, or heavy commercial appliances built around web GUIs and per-endpoint licences.

Airdash was written to fill a specific gap: a fast, memory-safe RADIUS proxy, multiplexer, RadSec gateway, and local authentication server that fits naturally into modern operations — version-controlled YAML, zero-downtime certificate rotation, OpenTelemetry out of the box, and a pure-Haskell core with no C protocol drivers.

## The RADIUS Software Landscape

RADIUS servers tend to fall into four practical categories. Knowing which category a tool belongs to makes it easier to judge where Airdash fits.

1. **General-purpose modular AAA servers** — primarily **FreeRADIUS** (versions 3.2 and 4.0). FreeRADIUS has 25+ years of real-world NAS quirk workarounds, broad protocol support (v4 adds DHCP, TACACS+, and BFD), and plugins for nearly every legacy directory or database.
2. **Carrier and telco AAA platforms** — such as **Nokia AAA** and **Radiator AAA**. These target mobile operators and large ISPs that need 3GPP/5G AUSF, Diameter interworking, SIM/AKA authentication, and vendor-backed SLAs.
3. **Enterprise NAC appliances** — **Cisco ISE**, **HPE Aruba ClearPass**, and **Microsoft NPS**. ISE and ClearPass are full Network Access Control suites with web portals, endpoint posture checks, and device profiling. NPS is a basic Windows/Active Directory RADIUS service bundled with Windows Server.
4. **Proxies, multiplexers, and RadSec gateways** — **radsecproxy** and **Airdash**. These sit at the network edge or between identity systems, translating transports, enforcing attribute boundaries, fanning out requests, and bridging legacy NAS gear to modern backends.

Airdash starts in that fourth category and extends into local authentication: it can terminate 802.1X EAP (EAP-TLS, EAP-TTLS, PEAP, and EAP-PWD), verify passwords against LDAPv3/LDAPS, PostgreSQL, REST APIs, or local files, and track live sessions with CoA/Disconnect.

## How Airdash Compares

A short, honest comparison helps set expectations before you commit to a deployment.

| Tool | Where it is strongest | Where Airdash differs |
|---|---|---|
| **FreeRADIUS** | Broadest legacy ecosystem (AD `ntlm_auth`, MySQL/Oracle, EAP-SIM/AKA, DHCP/TACACS+ in v4). | Airdash gives you first-class concurrent multi-upstream fan-out, memory safety, native OpenTelemetry, a built-in HTTPS Admin API + `airdash-ctl`, and an Apache-2.0 licence (vs. GPLv2). |
| **radsecproxy** | Tiny C binary, battle-tested in eduroam, supports DTLS (RFC 7360). | Airdash matches RFC 7585 NAPTR/SRV discovery and eduroam/OpenRoaming profiles while adding fan-out multiplexing, local EAP/LDAP/PostgreSQL auth, zero-downtime TLS reload, and full telemetry. |
| **Radiator AAA** | 60+ auth methods (including SIM/AKA and MFA) and commercial support. | Airdash is compiled native multi-core code (50k–64k+ packets/sec on 4 shared vCPUs) rather than Perl, with strong static typing and no commercial licence fee. |
| **Cisco ISE / ClearPass** | Full campus NAC: web GUIs, guest portals, posture assessment, device profiling. | Airdash is not a NAC appliance. It works well *in front of* ISE or ClearPass as a RadSec gateway, load balancer, or traffic-shadowing migration proxy. |
| **Nokia AAA** | Tier-1 telco 4G/5G converged AAA, Diameter, 3GPP HSS/UDM integration. | Airdash is RADIUS-only, lightweight, single-binary, and Apache-2.0. |

## What Makes Airdash Different

![Airdash end-to-end packet lifecycle](../images/airdash-request-lifecycle.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A horizontal pipeline diagram showing a RADIUS packet entering Airdash through UDP, TCP, RadSec (TLS), or RADIUS/1.1 dual-stack IPv6 listeners. It passes into Security and Deduplication (client CIDR and shared secret verification, Message-Authenticator enforcement, AVP bomb and rate limits, and sharded STM deduplication), then into Policy and Filters (NAI normalisation and routing, AVP transforms, trust-boundary attribute filtering, and pure RadiusM policies). From there it dispatches to one of three paths: Upstream Mux and Roaming (fan-out, State pinning, RFC 7585 discovery), Local Auth and EAP (PAP, CHAP, MS-CHAPv2, and in-memory TLS), or Accounting WAL and CoA (fsync spool and live SessionTable). Underneath, the Control Plane (airdash-ctl mTLS Admin API with atomic TVar reloads) and Non-Blocking Observability (bounded TBQueue feeding Prometheus /metrics, OTLP/gRPC, and PII sanitiser) operate asynchronously without blocking packet workers.

</details>

Four design choices shape the rest of the server and show up throughout this book.

### 1. First-Class Concurrent Multiplexing

Most RADIUS proxies treat forwarding as a one-to-one operation: packet comes in, packet goes to one upstream, reply goes back. If you want to copy traffic to a second server during a migration, you get fire-and-forget replication that ignores the reply.

In Airdash, multiplexing (`Airdash.Mux`) is the default mental model. A single incoming request can be fanned out concurrently to multiple upstreams over mixed transports — for example, one legacy UDP server and one RadSec TLS 1.3 partner — with independent shared secrets on each leg. You choose how replies combine using a streaming policy:

- `primary_only` — return the primary upstream's reply immediately, while letting secondary legs finish in the background (`drain_in_background`) so you can compare results without adding latency.
- `first_accept` — return as soon as any upstream accepts, cancelling or draining the rest.
- `all_accept` or `all_ack` — require every target to agree (useful for synchronised CoA/Disconnect fan-out).
- `quorum` — require at least *N* upstreams to agree.

### 2. Pure Haskell, Zero C-FFI Protocol Drivers

RADIUS servers parse untrusted binary packets from the network, often before authentication is complete. In C, a single length-check mistake in an attribute parser or a TLS/LDAP/SQL client library turns into a crash or a remote memory bug.

Airdash is written in Haskell (GHC 9.10–9.12) with strict bounds checking and **zero C-FFI dependencies** for its protocol and backend stack. RADIUS wire framing, RadSec TLS, RFC 9765 RADIUS/1.1, LDAPv3/LDAPS, PostgreSQL v3 (`SCRAM-SHA-256` and parameterised Extended Queries), Redis/Valkey clustering, MS-CHAPv1/v2, and local EAP-TLS/TTLS/PEAP/PWD are all implemented in pure Haskell.

For operators, that means no `libpq`, `libldap`, or `libhiredis` version mismatches in containers, and no C parser CVEs from untrusted packets. For developers, it means policies can be expressed in a pure `RadiusM` monad and tested deterministically without sockets or databases.

### 3. Modern Security and Observability by Default

Old RADIUS deployments frequently run over plain UDP with short shared secrets and syslog-only debugging. Airdash treats modern security and telemetry as built-in features rather than bolt-ons:

- **Blast-RADIUS (CVE-2024-3596) controls** (`require_message_authenticator`, `limit_proxy_state`, and a one-line `strict_profile: true` hardening preset).
- **RadSec TLS 1.2/1.3** with mTLS, X.509 identity matching, CRL/OCSP revocation, zero-downtime certificate rotation (`SIGUSR1` or Admin API), and **RFC 9765 RADIUS/1.1** zero-MD5 FIPS mode.
- **Native OpenTelemetry** (OTLP/HTTP and OTLP/gRPC) plus Prometheus `/metrics` with RFC 4668–4673 counter parity and configurable PII redaction.

### 4. Built to Scale on Commodity Hardware

Airdash uses GHC's lightweight green threads, sharded Software Transactional Memory (STM) tables, multi-core `SO_REUSEPORT` UDP listeners, reusable receive buffers, and single-allocation packet encoding. On 4 shared vCPUs, `airdash-bench` sustains **51,000 to 63,975 packets per second** with sub-millisecond median latency — and you can reproduce those numbers on your own Linux or macOS machine with a single script (`./scripts/benchmark.sh`).

## When to Choose Airdash (and When Not To)

**Airdash is a strong fit when you need:**

- A high-throughput RADIUS proxy, RadSec gateway, or eduroam/OpenRoaming federation edge.
- Safe migrations from FreeRADIUS, NPS, or legacy appliances using live traffic shadowing (`primary_only` + `drain_in_background`).
- A standalone 802.1X EAP (TLS/TTLS/PEAP/PWD) or PAP/CHAP/MS-CHAPv2 server backed by LDAP, PostgreSQL, REST APIs, or YAML/JSON files.
- Programmable AAA policy in Haskell with deterministic unit and property tests.
- Native OpenTelemetry metrics, traces, and logs without running external exporters.

**Look elsewhere when you need:**

- A full campus NAC suite with web GUIs, guest captive portals, and endpoint posture checks (use Cisco ISE, Aruba ClearPass, or PacketFence).
- Non-RADIUS protocols such as Diameter, 5G AUSF, TACACS+, or a DHCP server (use Nokia AAA, Radiator, or FreeRADIUS 4.0).
- Native Windows Active Directory domain-join (`ntlm_auth`/`winbind`) or telecom SIM/AKA EAP methods (use FreeRADIUS or Radiator).

In the next chapter, we will review how modern RADIUS packets work on the wire, why Blast-RADIUS changed the rules for UDP deployments, and how RadSec and RADIUS/1.1 solve those weaknesses.
