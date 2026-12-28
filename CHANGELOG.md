# Changelog

All notable changes to Airdash are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Phase 5 — Enterprise Identity & Scale-Out (100% pure Haskell, zero new C-FFI dependencies):**
  - Dynamic Control Plane (`Airdash.ClientStore`): STM-backed runtime NAS client overlay, dual-secret rotation overlap (`SecondarySecret` with UTC expiry), opt-in Admin API (`GET/PUT/DELETE /v1/clients*`, `POST /v1/clients/<id>/rotate-secret` gated by `admin.allow_client_mutations`), and `airdash-ctl client list|get|upsert|rotate-secret|delete` (`#168`).
  - Distributed Multi-Node Clustering (`Airdash.Cluster.Redis`, `Airdash.Cluster.State`): pure-Haskell RESP2 Redis/Valkey wire client with TLS and circuit breaker, plus fail-open shared `ChallengePinCache` and `SessionTable` hooks (`#169`).
  - Native pure-Haskell RFC 4511 LDAPv3/LDAPS/StartTLS (`Airdash.Auth.LDAP`) and PostgreSQL v3.0 (`Airdash.Auth.Postgres`, including TLS `SSLRequest`, cleartext, MD5, and RFC 5802/7677 `SCRAM-SHA-256` SASL authentication) `AuthBackendDriver`s (`#140`).
  - Carrier-scale performance engineering (`#170`): multi-core `SO_REUSEPORT` UDP listeners (`startUdpListenerReusePort`, `security.udp_listener_workers`), expanded 4-workload `airdash-bench` (`udp-proxy`, `mux-fanout`, `local-auth`, `acct-ingest`) with p99.9 latency reporting, per-capability `ShardedCounter`, single-allocation direct wire encoder, and reproducible benchmarks in `docs/benchmarks.md` (51k–64k pps on 4 shared vCPUs).
- **Phase 6 — Local EAP Identity Server (100% pure Haskell, zero new C-FFI dependencies):**
  - Local MS-CHAPv1 (RFC 2433), MS-CHAPv2 (RFC 2759), NT-hash (`nt-hash:<32-hex>`, `{NT}<32-hex>`), and RFC 3079 MPPE key derivation (`MS-MPPE-Send-Key`/`MS-MPPE-Recv-Key` with `encrypt=2`) in `Network.Radius'.MSCHAP` and `Airdash.Policy.authenticateLocally` (`#10`).
  - Local RFC 3748 / RFC 3579 EAP termination state machine (`Airdash.EAP.Types`, `Airdash.EAP.PWD`, `Airdash.EAP.Server`, `type: eap` route action) supporting **EAP-TLS** (RFC 5216 TLS 1.2 & RFC 9190 TLS 1.3 via in-memory `Network.TLS` + `getTLSExporter`), **EAP-TTLSv0** (RFC 5281 inner Diameter PAP/CHAP/MS-CHAPv2), **PEAPv0 / EAP-MSCHAPv2**, **EAP-PWD** (RFC 5931 Group 19 NIST P-256), and EAP-NAK method negotiation (`#9`).
- **Hardware Benchmarking UX & Examples:**
  - One-command cross-platform benchmark script (`scripts/benchmark.sh`) for macOS and Linux supporting Docker (`Dockerfile` `bench` target stage) and `--native` runs, concurrency scaling sweeps, peak packet rate reporting, 7-bucket ASCII latency histograms, `--json` output in `airdash-bench`, and `--markdown` summaries.
  - Validated Phase 5 & 6 YAML example configurations (`examples/local-eap.yaml` and `examples/enterprise-ldap-postgres-cluster.yaml`).

## [0.1.0] - 2026-12-26

### Added
- **Phase 1 — Production Proxy & Observability:**
  - Weighted and consistent-hash load-balancing `Policy` combinators (`#2`).
  - Native Prometheus `/metrics` endpoint, OTLP/gRPC exporter, and RFC 4668–4673 operational metrics parity (`#3`, `#16`).
  - Bundled standard RFC and vendor dictionaries (`#17`).
  - Strict post-Blast-RADIUS hardening profile (`#22`).
- **Phase 2 — Modern RadSec & Next-Gen Transport:**
  - RadSec/TLS CRL/OCSP revocation, X.509 certificate identity matching (CN/SAN/SHA-256), and ALPN (`#7`).
  - `draft-ietf-radext-radiusdtls-bis` and RFC 9325 unified RadSec compliance (`#20`).
  - RFC 7930 >4096B TCP/RadSec packet framing and `Protocol-Error` (Code 52) (`#8`).
  - RFC 9765 **RADIUS/1.1** over TLS 1.3 with 16-byte Token multiplexing, 1.0↔1.1 bridging, and zero-MD5 FIPS mode (`#18`).
  - Reverse CoA/Disconnect over RadSec (`draft-ietf-radext-reverse-coa-08`) (`#19`).
- **Phase 3 — Carrier Accounting & Dynamic Authorization:**
  - RFC 2866 durable disk-backed accounting detail WAL and store-and-forward replay queue (`#14`).
  - RFC 5176 sharded accounting `SessionTable`, live CoA/Disconnect origination, and `Authorize-Only` enforcement (`#13`).
  - RFC 8559 Dynamic Authorization proxying (`Operator-NAS-Identifier`, multi-hop CoA routing) (`#21`).
  - RFC 8045 (CGNAT) and RFC 9445 (DHCP) typed codecs (`#23`).
  - Bounded HTTP/HTTPS(mTLS) Admin Control API (`#141`) and standalone `airdash-ctl` operator CLI (`#174`).
  - Six-package workspace split (`proto-dict`, `radius-prime`, `airdash-common`, `airdash-client`, `airdash-ctl`, `airdash-server`) (`#175`, `#176`).
  - Operations Guide (`docs/operations-guide.md`) and Market Analysis (`docs/market-analysis.md`).
- **Phase 4 — Roaming Federations, Hardening & Release:**
  - Declarative inbound/outbound RADIUS attribute filtering (`Airdash.AttrFilter`, `attr_filters:`) attachable per client, route, and upstream with `airdash.attr_filter.stripped` telemetry (`#144`).
  - Constant-time length-hiding PAP comparison and Argon2id, scrypt, PBKDF2-SHA256/SHA512, and bcrypt password KDF verification in `Network.Radius'.Auth` (`#178`).
  - RFC 7585 Dynamic Peer Discovery via DNS NAPTR/SRV (`Airdash.Transport.Discovery`, `type: dynamic_discovery`) with TTL/negative caching and bounded dynamic RadSec pool (`#6`).
  - WBA OpenRoaming / Passpoint and eduroam roaming federation policy profiles (`Airdash.Roaming`, RFC 5580 `Operator-Name`, RFC 7542 anonymous outer NAI, RFC 4372 CUI correlation/pseudonyms, and validated `examples/eduroam-proxy.yaml` / `examples/openroaming-proxy.yaml`) (`#24`).
  - Admin API (`GET /v1/acct-wal`, `POST /v1/acct-wal/flush`) and `airdash-ctl acct-wal status|flush` observability and replay control for the durable accounting WAL (`#181`).
  - Automated cross-implementation interoperability test suite (`tests/interop/run-interop.sh`, `.github/workflows/interop.yml`) verified against FreeRADIUS 3.2.5 (`freeradius` + `radclient`) and `radsecproxy` 1.10.0 (`#180`).
  - FreeRADIUS and `radsecproxy` migration guide (`docs/migration-guide.md`) with side-by-side configs and zero-risk traffic-shadowing canary cutover recipe (`#182`).
  - Distribution packaging: multi-stage non-root `Dockerfile`, hardened `packaging/airdash-server.service` systemd unit, and `.github/workflows/release.yml` for Linux/macOS tarballs, SHA-256 checksums, GitHub Releases, and GHCR images (`#179`).
