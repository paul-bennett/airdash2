# Introduction

Welcome to **The Airdash Book** — the comprehensive guide to designing, operating, securing, benchmarking, and extending **Airdash**, a 100% pure-Haskell multiplexing RADIUS server, RadSec gateway, and local 802.1X EAP identity server.

## Who This Book Is For

Airdash sits at the intersection of modern network engineering, security protocol design, and functional systems programming. You do not need to read this book linearly; pick the path that matches your role:

- **Network & AAA Operators** migrating from FreeRADIUS, `radsecproxy`, Radiator, or Microsoft NPS:
  Start with **Part I**, read **Part II** and **Part III** for routing and RadSec, then jump to **Part VI** (Dynamic Control Plane, Clustering, Observability, Benchmarking, and Migration).
- **Security & Federation Architects** building eduroam, WBA OpenRoaming, or zero-MD5 FIPS RADIUS/1.1 infrastructure:
  Focus on **Part III** (Blast-RADIUS hardening, RadSec TLS 1.3, RFC 9765 RADIUS/1.1, RFC 7585 NAPTR/SRV discovery) and **Part IV** (Argon2id/scrypt KDFs, local EAP-TLS 1.3, pure-Haskell LDAPS & PostgreSQL `SCRAM-SHA-256`).
- **Haskell & Systems Engineers** embedding `radius-prime` / `proto-dict` or writing custom programmable AAA logic:
  Skim **Part I**, study **Chapter 18** (Performance Engineering), and dive into **Part VII** (`RadiusM`, `PolicyExt`, Template Haskell dictionaries, and custom `AuthBackendDriver`s).

## Core Design Principles

1. **100% Pure Haskell, Zero C-FFI Protocol Drivers:** Every wire codec — RADIUS, RadSec TLS, LDAPv3/LDAPS, PostgreSQL v3 (`SCRAM-SHA-256`), Redis/Valkey RESP2, MS-CHAPv1/v2, and EAP-TLS/TTLS/PEAP/PWD — is implemented in memory-safe Haskell with zero C parser attack surface.
2. **First-Class Concurrent Fan-Out Multiplexing:** Simultaneously fan out a single RADIUS request across mixed UDP, TCP, and RadSec upstreams with streaming reducers (`first_accept`, `all_accept`, `quorum`), deterministic AVP merging, and bounded background traffic shadowing.
3. **Cloud-Native & Carrier-Ready:** Native OpenTelemetry (OTLP/HTTP, OTLP/gRPC) and Prometheus `/metrics`, multi-core `SO_REUSEPORT` scaling (50k–64k+ pps on 4 shared vCPUs), HTTPS/mTLS Dynamic Control Plane + `airdash-ctl`, durable accounting WAL, and fail-open Redis/Valkey clustering.
4. **Testable by Construction:** Declarative YAML validated via `airdash-server --check-config`, and pure Haskell policies unit- and property-tested deterministically via `runPolicyPure` without sockets or databases.

## The Running Capstone: Thistle University (`thistle.example.com`)

Throughout Parts I–VII, you can follow a single evolving deployment — **Thistle University** (`thistle.example.com`) — as it grows from a laptop prototype into a hardened, clustered campus & eduroam AAA platform. Every stage has a complete, CI-validated configuration file in `book/examples/`:

| Stage | Book Part | Runnable Config | What Thistle University Adds |
|---|---|---|---|
| 1 | Part I (Ch 3) | `book/examples/01-quickstart.yaml` | Local UDP auth & accounting against `thistle-users.yaml`. |
| 2 | Part II (Ch 4–6) | `book/examples/02-proxy-mux.yaml` | Campus Wi-Fi & VPN clients, upstream pools, `attr_filters`, `Airdash.Mux` fan-out & load balancing. |
| 3 | Part III (Ch 7–9) | `book/examples/03-hardened-radsec.yaml` | `strict_profile`, TLS 1.3 RadSec (`radius/1.1`), X.509 cert matching, RFC 7585 eduroam discovery. |
| 4 | Part IV (Ch 10–12) | `book/examples/04-local-eap-backends.yaml` | Local 802.1X EAP (`eap-tls`/`ttls`/`peap`/`pwd`), LDAPS (`ldaps.thistle.example.com`), PostgreSQL (`pg.thistle.example.com`). |
| 5 | Part V (Ch 13–14) | `book/examples/05-accounting-wal-coa.yaml` | Durable `detail_wal` + `acct_spool`, live `sessions`, RFC 8559 CoA proxy, Reverse CoA for a NATted research station. |
| 6 | Part VI (Ch 15–19) | `book/examples/06-production-ha.yaml` | HTTPS/mTLS Admin API, Valkey HA cluster, OTLP/Prometheus telemetry with PII hashing, `SO_REUSEPORT` scaling. |
| 7 | Part VII (Ch 20–21) | `examples/CustomMux.hs` | Custom pure-Haskell `RadiusM` / `PolicyExt` rules tested deterministically via `runPolicyPure`. |

## Conventions Used in This Book

- **Configuration snippets** are valid YAML; every complete stage config in `book/examples/` is validated in CI by `airdash-server --check-config`.
- **Commands** assume `airdash-server`, `airdash-client`, and `airdash-ctl` are on your `PATH` (or invoked via `cabal run`).
- **Source references** point directly to modules in the [paul-bennett/airdash](https://github.com/paul-bennett/airdash) repository.
