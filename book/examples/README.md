# Thistle University (`thistle.example.com`) Capstone Configurations

This directory contains the evolving, stage-by-stage Airdash configurations for **Thistle University** — the running deployment followed across Parts I–VII of *The Airdash Book*.

Every server configuration in this directory is validated in CI via `airdash-server --check-config`:

| File | Book Part | What Changes in This Stage |
|---|---|---|
| `01-quickstart.yaml` | Part I (Ch 3) | Local UDP auth + accounting against `thistle-users.yaml` on unprivileged ports. |
| `02-proxy-mux.yaml` | Part II (Ch 4–6) | Multi-transport listeners, CIDR clients, upstream pools, `attr_filters`, `Airdash.Mux` shadow fan-out & `consistent_hash` load balancing. |
| `03-hardened-radsec.yaml` | Part III (Ch 7–9) | `strict_profile: true`, mutual-TLS RadSec (TLS 1.3 / RADIUS 1.1), X.509 `cert_san_dns`, and RFC 7585 eduroam `dynamic_discovery`. |
| `04-local-eap-backends.yaml` | Part IV (Ch 10–12) | Local 802.1X EAP (`eap-tls`, `eap-ttls`, `peap`, `eap-pwd`), pure-Haskell LDAPS (`ldaps.thistle.example.com`), and PostgreSQL `SCRAM-SHA-256` (`pg.thistle.example.com`). |
| `05-accounting-wal-coa.yaml` | Part V (Ch 13–14) | Disk-backed `detail_wal` + `acct_spool`, live `sessions`, RFC 8559 `dyn_auth_proxy`, and `reverse_coa` over RadSec. |
| `06-production-ha.yaml` | Part VI (Ch 15–19) | Full production edge: HTTPS/mTLS `admin:` control plane, Valkey `cluster:`, OTLP/Prometheus `telemetry:` with `pii_mode: hash`, and `udp_listener_workers: 0`. |

Validate any stage locally from the repository root:

```bash
airdash-server --check-config book/examples/06-production-ha.yaml
```
