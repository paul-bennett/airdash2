# Airdash Operations Guide

This guide covers day-to-day operation of the three Airdash runtime applications:

| Application | Executable | Package | Purpose |
| :--- | :--- | :--- | :--- |
| **Airdash Server** | `airdash-server` | `packages/airdash-server` | High-performance multiplexing RADIUS server & proxy (UDP, TCP, RadSec/TLS 1.3, RADIUS/1.1, Reverse-CoA, Admin HTTP/HTTPS API, Prometheus `/metrics`) |
| **Airdash Client** | `airdash-client` | `packages/airdash-client` | Standalone interactive & scriptable RADIUS client (UDP, TCP, RadSec, RADIUS/1.1, RFC 5080 retransmissions, batch stdin/file mode, JSON output) |
| **Airdash Control CLI** | `airdash-ctl` | `packages/airdash-ctl` | Standalone remote HTTP/HTTPS(mTLS) + Bearer operator CLI for controlling and querying Airdash over its Admin API |

> **Package isolation:** `airdash-client` and `airdash-ctl` have **zero dependency** on `airdash-server` or its YAML configuration files. `airdash-ctl` has **zero dependency** on RADIUS wire codecs or dictionaries, making it lightweight and safe to deploy on remote bastion hosts, CI runners, or operator workstations.

---

## Table of Contents

1. [Building & Installing Binaries](#1-building--installing-binaries)
2. [Operating `airdash-server`](#2-operating-airdash-server)
   - [2.1 Command-Line Interface](#21-command-line-interface)
   - [2.2 Configuration Validation & Security Audits](#22-configuration-validation--security-audits)
   - [2.3 Running Under `systemd` (`sd_notify`)](#23-running-under-systemd-sd_notify)
   - [2.4 POSIX Signals & Graceful Shutdown](#24-posix-signals--graceful-shutdown)
   - [2.5 Admin HTTP/HTTPS API Configuration](#25-admin-httphttps-api-configuration)
   - [2.6 Live Session Tracking & CoA/Disconnect Origination](#26-live-session-tracking--coadisconnect-origination)
   - [2.7 Admin API Endpoint Reference](#27-admin-api-endpoint-reference)
   - [2.8 Prometheus Metrics & Telemetry](#28-prometheus-metrics--telemetry)
3. [Operating `airdash-client`](#3-operating-airdash-client)
   - [3.1 Command-Line Flags & Environment Variables](#31-command-line-flags--environment-variables)
   - [3.2 Secret Management & Precedence](#32-secret-management--precedence)
   - [3.3 Default Ports & Packet Codes](#33-default-ports--packet-codes)
   - [3.4 Input Formats (Inline, File, Stdin, Batch)](#34-input-formats-inline-file-stdin-batch)
   - [3.5 RFC 5080 Retransmission Tuning](#35-rfc-5080-retransmission-tuning)
   - [3.6 RadSec, mTLS & RADIUS/1.1 ALPN](#36-radsec-mtls--radius11-alpn)
   - [3.7 Output Formats & Exit Codes](#37-output-formats--exit-codes)
4. [Operating `airdash-ctl`](#4-operating-airdash-ctl)
   - [4.1 Global Flags, Environment Variables & Security Guardrails](#41-global-flags-environment-variables--security-guardrails)
   - [4.2 Subcommand Reference](#42-subcommand-reference)
   - [4.3 Output Formats & Semantic Exit Codes](#43-output-formats--semantic-exit-codes)
5. [Day-2 Operational Runbooks](#5-day-2-operational-runbooks)
   - [5.1 Kubernetes Liveness & Readiness Probes](#51-kubernetes-liveness--readiness-probes)
   - [5.2 Zero-Downtime Rolling Maintenance (`drain` / `undrain`)](#52-zero-downtime-rolling-maintenance-drain--undrain)
   - [5.3 Zero-Downtime TLS Certificate Rotation](#53-zero-downtime-tls-certificate-rotation)
   - [5.4 Emergency Session Disconnect & `Authorize-Only` Re-Auth](#54-emergency-session-disconnect--authorize-only-re-auth)
   - [5.5 Live Operator Monitoring](#55-live-operator-monitoring)

---

## 1. Building & Installing Binaries

Build all three executables from the repository root with Cabal:

```bash
cabal build exe:airdash-server exe:airdash-client exe:airdash-ctl
```

Or build each executable independently (for example, to build `airdash-ctl` on an operator jump host without compiling the server or RADIUS libraries):

```bash
cabal build exe:airdash-ctl
cabal build exe:airdash-client
cabal build exe:airdash-server
```

Install binaries to `~/.local/bin` (or another directory via `--installdir`):

```bash
cabal install exe:airdash-server exe:airdash-client exe:airdash-ctl \
  --install-method=copy --overwrite-policy=always
```

---

## 2. Operating `airdash-server`

### 2.1 Command-Line Interface

```text
airdash-server [OPTIONS]
```

| Flag | Short | Argument | Description |
| :--- | :--- | :--- | :--- |
| `--config` | `-c` | `FILE` | Start the Airdash server with the given YAML configuration file. |
| `--check-config` | — | `FILE` | Parse and validate the YAML configuration and all referenced dictionaries, print a summary and security/audit warnings to `stderr`, and exit (`0` valid, non-zero invalid). |
| `--dump-dictionary` | — | `FILE` | Load all dictionaries referenced by `FILE` and print all compiled attributes (`Name`, `OID`, `Type`, `Encryption`) sorted by OID. |
| `--version` | `-v` | — | Print the Airdash server version (`airdash-server 0.1.0.0`) and exit. |
| `--help` | `-h` | — | Print usage information and exit. |

Examples:

```bash
# Validate configuration before starting or reloading
airdash-server --check-config /etc/airdash/config.yaml

# Inspect compiled dictionary attributes (including custom vendor dictionaries)
airdash-server --dump-dictionary /etc/airdash/config.yaml | head -n 30

# Run the server in the foreground
airdash-server --config /etc/airdash/config.yaml
```

### 2.2 Configuration Validation & Security Audits

Always run `airdash-server --check-config` in CI/CD pipelines and before triggering a live reload. In addition to YAML schema validation and dictionary compilation, `--check-config` runs `auditConfigWarnings` and prints security/operational warnings to `stderr`, including:

- Plaintext UDP/TCP listeners missing `require_message_authenticator: true` (Blast-RADIUS / RFC 9868).
- Short or weak shared secrets (`< 16` octets) on non-RadSec clients or upstreams.
- RadSec listeners with `require_client_cert: false` or `insecure_skip_verify: true`.
- Plaintext Admin API bound to a non-loopback address without TLS.

### 2.3 Running Under `systemd` (`sd_notify`)

`airdash-server` natively implements the `systemd` `NOTIFY_SOCKET` protocol:

1. Installs `SIGINT`, `SIGTERM`, `SIGHUP`, and `SIGUSR1` handlers **before** advertising readiness.
2. Sends `READY=1` once all listeners, upstreams, telemetry, and Admin API sockets are bound and accepting traffic.
3. Sends `RELOADING=1` during a `SIGHUP` hot-reload and `READY=1` once the reload completes.
4. Sends `STOPPING=1` when graceful shutdown begins.

Recommended `/etc/systemd/system/airdash-server.service`:

```ini
[Unit]
Description=Airdash Multiplexing RADIUS Server
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=airdash
Group=airdash
ExecStartPre=/usr/local/bin/airdash-server --check-config /etc/airdash/config.yaml
ExecStart=/usr/local/bin/airdash-server --config /etc/airdash/config.yaml
ExecReload=/usr/local/bin/airdash-server --check-config /etc/airdash/config.yaml
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=2s
TimeoutStopSec=30s
LimitNOFILE=65536

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadOnlyPaths=/etc/airdash
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

### 2.4 POSIX Signals & Graceful Shutdown

| Signal | Behavior |
| :--- | :--- |
| `SIGHUP` | **Full hot-reload:** re-reads the YAML config file, recompiles dictionaries, updates clients, routes, upstreams, backends, and reloads RadSec & Admin TLS certificates. Serialized so concurrent reloads cannot race; if validation fails, the previous live generation stays active untouched. |
| `SIGUSR1` | **TLS certificate-only reload:** reloads RadSec and Admin TLS certificate/key/CA files from disk without restarting sockets or dropping active connections. New TLS handshakes immediately use the rotated certificates. |
| `SIGINT` / `SIGTERM` | **Graceful shutdown:** sends `STOPPING=1` to `systemd`, stops accepting new requests, drains in-flight RADIUS transactions up to `security.shutdown_drain_timeout_ms`, closes listeners and upstream pools cleanly, and exits `0`. |

> **Note:** Listener socket bind addresses (`listeners[].listen`) and the Admin API bind address (`admin.listen`) require a process restart to change; policies, clients, upstreams, backends, routes, and TLS certificates all reload live via `SIGHUP` / `SIGUSR1` or the Admin API.

### 2.5 Admin HTTP/HTTPS API Configuration

Add an `admin:` block to your `config.yaml` to enable the built-in control plane:

```yaml
admin:
  listen: "127.0.0.1:9091"        # host:port or [ipv6]:port (default: 127.0.0.1:9091)
  bearer_token_file: "/etc/airdash/admin.token"   # preferred over inline bearer_token
  # bearer_token: "..."           # mutually exclusive with bearer_token_file
  max_connections: 32             # bounded concurrent Admin connections (default: 32)
  read_timeout_ms: 5000           # per-request read timeout (default: 5000)
  write_timeout_ms: 5000          # per-response write timeout (default: 5000)
  # ipv6_only: true               # optional IPV6_V6ONLY socket flag
  tls:                            # required when binding non-loopback with auth
    cert_file: "/etc/airdash/certs/admin.crt"
    key_file: "/etc/airdash/certs/admin.key"
    ca_file: "/etc/airdash/certs/ca.crt"
    require_client_cert: true     # enable mutual TLS (mTLS)
    min_version: "tls13"          # "tls12" or "tls13"
```

**Security Guardrails:**

- `/healthz` and `/readyz` are intentionally **unauthenticated** so load balancers and Kubernetes probes can query them without credentials.
- All `/v1/*` endpoints require `Authorization: Bearer <token>` (compared in constant time) whenever `bearer_token` or `bearer_token_file` is configured.
- Binding `admin.listen` to a **non-loopback** interface without TLS or authentication is rejected at startup.
- Request headers are bounded to 16 KiB and request bodies to 64 KiB.

### 2.6 Live Session Tracking & CoA/Disconnect Origination

To enable `/v1/sessions*` and `/v1/coa/*` (RFC 5176 Dynamic Authorization), enable the `sessions:` block in `config.yaml` and configure per-NAS `coa_port` / `coa_secret` where needed:

```yaml
sessions:
  enabled: true                   # default: false
  shards: 16                      # STM shards for lock-free concurrency (default: 16)
  ttl_seconds: 86400              # idle session expiry in seconds (default: 86400 = 24h)
  max_entries_per_shard: 4096     # oldest-entry eviction cap per shard (default: 4096)

clients:
  - id: "nas-edge-01"
    cidr: "10.20.0.10/32"
    secret: "${NAS_SECRET}"
    coa_port: 3799                # UDP fallback CoA/DM port on the NAS (default: 3799)
    coa_secret: "${NAS_COA_SECRET}" # optional override; defaults to client secret
```

When Airdash originates a Disconnect-Request or CoA-Request via `/v1/coa/*`:

1. **Reverse-CoA preferred:** If the target NAS has an active RadSec/TCP Reverse-CoA connection, Airdash transmits the request over that persistent TLS/TCP channel.
2. **UDP fallback:** Otherwise, Airdash sends the request over UDP to the NAS's `coa_port` using `coa_secret` (or the client's shared secret).
3. **`Authorize-Only` (`Service-Type = Authorize-Only`):** Airdash automatically mints a cryptographic `State` token, stores it in the server-side `Authorize-Only` state table, and validates the subsequent `Access-Request` carrying that `State`.

### 2.7 Admin API Endpoint Reference

| Method | Path | Auth | Success | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | None | `200 OK` | Liveness probe (`{"status":"ok"}`). |
| `GET` | `/readyz` | None | `200 OK` / `503` | Readiness probe; returns `503` if shutting down or all upstreams are unavailable. |
| `GET` | `/v1/status` | Bearer | `200 OK` | Full runtime snapshot: config generation, bound listeners, upstreams (health, circuit state, drained flag, RTT, active requests), active sessions count, cache stats. |
| `POST` | `/v1/reload` | Bearer | `200 OK` | Trigger serialized full config + dictionary + TLS hot-reload; returns new generation number. |
| `POST` | `/v1/reload-tls` | Bearer | `200 OK` | Reload RadSec and Admin TLS certificates from disk without reloading full config. |
| `POST` | `/v1/upstreams/<id>/drain` | Bearer | `200 OK` / `404` | Administratively drain an upstream target (stops routing new requests to it). |
| `POST` | `/v1/upstreams/<id>/undrain` | Bearer | `200 OK` / `404` | Clear administrative drain on an upstream target. |
| `GET` | `/v1/sessions` | Bearer | `200 OK` | List active accounting sessions. Query params: `user=<name>`, `limit=<N>`. |
| `GET` | `/v1/sessions/<id>` | Bearer | `200 OK` / `404` | Inspect a single active session by `Acct-Session-Id`. |
| `POST` | `/v1/coa/disconnect` | Bearer | `200 OK` | Originate RFC 5176 `Disconnect-Request` (`session_id` or `user_name`, optional `attributes`, `dry_run`, `timeout_ms`). |
| `POST` | `/v1/coa/change` | Bearer | `200 OK` | Originate RFC 5176 `CoA-Request` attribute update. |
| `POST` | `/v1/coa/authorize-only` | Bearer | `200 OK` | Originate RFC 5176 `Authorize-Only` `CoA-Request` with server-managed `State`. |

### 2.8 Prometheus Metrics & Telemetry

Configure Prometheus exposition and optional OpenTelemetry OTLP export under `telemetry:` in `config.yaml`:

```yaml
telemetry:
  prometheus_listen: "127.0.0.1:9090"   # serves GET /metrics
  structured_logging: true
  log_level: "info"
```

Scrape `http://<host>:9090/metrics` directly from Prometheus or via `airdash-ctl metrics`.

---

## 3. Operating `airdash-client`

`airdash-client` is a standalone RADIUS client for testing, health-checking, troubleshooting, and automating RADIUS exchanges over UDP, TCP (RFC 6613), RadSec (RFC 6614), and RADIUS/1.1 over TLS 1.3 (RFC 9765).

### 3.1 Command-Line Flags & Environment Variables

```text
airdash-client -H HOST [OPTIONS]
```

#### Target, Transport & Auth

| Flag | Short | Default | Description |
| :--- | :--- | :--- | :--- |
| `--host HOST` | `-H` | *(required)* | RADIUS server IPv4, IPv6, or hostname. |
| `--port PORT` | `-P` | *(auto)* | Server port (see [§3.3](#33-default-ports--packet-codes)). |
| `--transport PROTO` | `-T` | `udp` | Transport protocol: `udp`, `tcp`, or `radsec` (alias: `tls`). |
| `--secret SECRET` | `-s` | *(none)* | RADIUS shared secret (avoid in shared environments; prefer `--secret-file` or `AIRDASH_SECRET`). |
| `--secret-file FILE` | — | *(none)* | Read shared secret from `FILE` (trailing CR/LF trimmed). |
| `--code CODE` | `-c` | `access-request` | Request packet code (see [§3.3](#33-default-ports--packet-codes)). |
| `--attrs ATTRS` | `-a` | *(stdin)* | Comma- or newline-separated `Attr = Value` pairs (repeatable). |
| `--file FILE` | `-f` | *(none)* | Read one or more packets from `FILE` (use `-` for `stdin`). |
| `--id 0..255` | `-i` | *(random)* | Explicit initial RADIUS Packet Identifier (increments mod 256 in batch mode). |
| `--message-authenticator` | `-m` | `false` | Always include `Message-Authenticator` (automatically enabled for `Status-Server` and packets containing `EAP-Message`). |
| `--dictionary FILE` | `-d` | *(bundled)* | Extra dictionary file to layer over bundled RADIUS dictionaries (repeatable). |

#### RFC 5080 Retransmission Controls

| Flag | Short | Default | Description |
| :--- | :--- | :--- | :--- |
| `--timeout MS` | `-t` | `2000` | Initial retransmission timeout (`IRT`) in ms (minimum `10`). |
| `--max-timeout MS` | — | `16000` | Maximum single retransmission timeout (`MRT`) in ms (`0` = uncapped). |
| `--retries N` | `-r` | `3` | Number of retransmissions after initial send (total attempts = `N + 1`). |
| `--max-duration MS` | — | `30000` | Maximum total elapsed duration (`MRD`) in ms (`0` = uncapped). |
| `--backoff FACTOR` | — | `2.0` | Exponential backoff multiplier (`1.0` = fixed interval). |
| `--jitter FRAC` | — | `0.1` | Random jitter fraction (`0.1` = ±10%, `0.0` = exact). |
| `--no-acct-delay-time` | — | `false` | Disable RFC 2866 `Acct-Delay-Time` updates and fresh `PacketId` on `Accounting-Request` retries. |

#### RadSec / TLS Options (`-T radsec`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--ca-file PEM` | *(system)* | CA certificate bundle for verifying the RadSec server certificate. |
| `--cert-file PEM` | *(none)* | Client certificate chain for mutual TLS (mTLS). |
| `--key-file PEM` | *(none)* | Client private key for mutual TLS (mTLS). |
| `--server-name SNI` | `--host` | Override TLS SNI and certificate hostname verification. |
| `--alpn PROTO` | `radius/1.1`, `radius/1.0` | ALPN protocol to offer (repeatable). |
| `--require-alpn` | `false` | Fail the handshake if the server does not negotiate one of the offered ALPN protocols. |
| `--tls13` | `false` | Require TLS 1.3 minimum version (RFC 9765). |
| `--insecure` | `false` | Skip server certificate verification (**lab/testing only**). |

#### Output & Diagnostics

| Flag | Short | Default | Description |
| :--- | :--- | :--- | :--- |
| `--json` | — | `false` | Output structured JSON response(s) to `stdout`. |
| `--verbose` | `-v` | `false` | Log send/retransmit attempts and timeouts to `stderr`. |

### 3.2 Secret Management & Precedence

Shared secret resolution follows this precedence order:

1. `--secret` / `-s` (mutually exclusive with `--secret-file`)
2. `--secret-file FILE` (recommended for scripts and cron jobs to avoid exposing secrets in `ps` / `/proc/<pid>/cmdline`)
3. `AIRDASH_SECRET` environment variable
4. Default `"radsec"` when `-T radsec` is used (per RFC 6614); required for `udp` and `tcp`.

### 3.3 Default Ports & Packet Codes

Supported `--code` / `-c` names (case-insensitive) and their default ports when `-P` is omitted:

| `--code` Value | Aliases | UDP/TCP Default Port | RadSec Default Port |
| :--- | :--- | :--- | :--- |
| `access-request` | `auth`, `1` | `1812` | `2083` |
| `accounting-request` | `acct`, `4` | `1813` | `2083` |
| `status-server` | `status`, `12` | `1812` | `2083` |
| `disconnect-request` | `dm`, `40` | `3799` | `2083` |
| `coa-request` | `coa`, `43` | `3799` | `2083` |
| `1..255` | *(numeric)* | `1812` | `2083` |

### 3.4 Input Formats (Inline, File, Stdin, Batch)

**Inline attributes (`-a`):**

```bash
airdash-client -H 127.0.0.1 -P 1812 --secret-file /etc/airdash/client.secret \
  -c auth -m \
  -a 'User-Name = alice@example.com' \
  -a 'User-Password = secretpass' \
  -a 'NAS-IP-Address = 192.0.2.1'
```

**Status-Server health check:**

```bash
AIRDASH_SECRET="testing123" \
  airdash-client -H 127.0.0.1 -c status -a "" --json
```

**Multi-packet batch file (`-f` or `stdin`)** — separate packets with a blank line:

```text
# packets.txt — Accounting Start followed by Accounting Stop
Acct-Status-Type = Start
Acct-Session-Id = "sess-001"
User-Name = "alice@example.com"
NAS-IP-Address = 192.0.2.10

Acct-Status-Type = Stop
Acct-Session-Id = "sess-001"
User-Name = "alice@example.com"
NAS-IP-Address = 192.0.2.10
Acct-Session-Time = 120
```

```bash
airdash-client -H 127.0.0.1 -c acct --secret-file /etc/airdash/client.secret -f packets.txt
```

If both `-a` and `-f` are provided, the `-a` attributes are prepended to every packet in the batch (useful for injecting a common `NAS-Identifier` or `NAS-IP-Address`).

### 3.5 RFC 5080 Retransmission Tuning

By default, `airdash-client` uses RFC 5080 §2.2.1 backoff (`IRT=2000ms`, `MRT=16000ms`, `retries=3` / 4 total sends, `MRD=30000ms`, `backoff=2.0`, `jitter=0.1`).

For fast synthetic probes (single attempt, 1-second timeout):

```bash
airdash-client -H 10.0.0.5 -c status -a "" --secret-file /etc/airdash/secret \
  --timeout 1000 --retries 0 --json
```

### 3.6 RadSec, mTLS & RADIUS/1.1 ALPN

**Mutual-TLS RadSec (RFC 6614 / RFC 9765):**

```bash
airdash-client -H radsec.example.com -T radsec \
  --ca-file /etc/airdash/certs/ca.crt \
  --cert-file /etc/airdash/certs/client.crt \
  --key-file /etc/airdash/certs/client.key \
  --tls13 --alpn radius/1.1 --require-alpn \
  -c auth -a 'User-Name = alice@example.com, User-Password = secretpass'
```

When `radius/1.1` is negotiated over TLS 1.3, `airdash-client` automatically applies RFC 9765 framing (`PacketId = 0`, zero-padded Request Authenticator, omitted legacy `Message-Authenticator` when not required).

### 3.7 Output Formats & Exit Codes

`airdash-client` verifies every response's **Response Authenticator**, **Response Packet Code**, and **`Message-Authenticator`** before printing output.

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Positive response (`Access-Accept`, `Accounting-Response`, `Disconnect-ACK`, `CoA-ACK`). |
| `1` | Negative response (`Access-Reject`, `Disconnect-NAK`, `CoA-NAK`). |
| `2` | `Access-Challenge`. |
| `3` | Error: invalid CLI/input/dictionary, network/TLS failure, timeout after retries, or cryptographic / `Message-Authenticator` verification failure. |

In batch mode (`-f` / `stdin`), the final exit code is the maximum exit code observed across all packets in the batch.

---

## 4. Operating `airdash-ctl`

`airdash-ctl` is a standalone operator control CLI that communicates with Airdash strictly over HTTP/HTTPS. It requires no local Airdash configuration file and can be run from any host with network reachability to the Admin API.

### 4.1 Global Flags, Environment Variables & Security Guardrails

```text
airdash-ctl [GLOBAL OPTIONS] COMMAND [COMMAND OPTIONS]
```

| Flag | Short | Env Var | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--url URL` | `-u` | `AIRDASH_ADMIN_URL` | `http://127.0.0.1:9091` | Admin API base URL. |
| `--token TOKEN` | — | `AIRDASH_ADMIN_TOKEN` | *(none)* | Bearer token for `/v1/*` endpoints (mutually exclusive with `--token-file`). |
| `--token-file FILE` | — | — | *(none)* | Read bearer token from file (trailing CR/LF trimmed; mutually exclusive with `--token`). |
| `--allow-insecure-http` | — | — | `false` | Explicitly allow sending a bearer token over plaintext `http://` to non-loopback hosts. |
| `--ca-file FILE` | — | — | *(system)* | Custom PEM CA certificate bundle for HTTPS verification. |
| `--cert-file FILE` | — | — | *(none)* | PEM client certificate chain for mTLS. |
| `--key-file FILE` | — | — | *(none)* | PEM client private key for mTLS. |
| `--server-name HOST` | — | — | *(URL host)* | Override TLS SNI and certificate hostname verification. |
| `--tls13` | — | — | `false` | Require TLS 1.3 only for HTTPS connections. |
| `--insecure` | — | — | `false` | Skip HTTPS server certificate verification (lab/self-signed only). |
| `--timeout MS` | — | — | `10000` | HTTP/TLS connect and response timeout in milliseconds. |
| `--json` | — | — | `false` | Emit raw JSON output instead of aligned human-readable tables. |

**Non-Loopback Plaintext Guardrail:**
`airdash-ctl` refuses (exit `1`) to transmit a bearer token over plaintext `http://` to any non-loopback host (`127.0.0.0/8`, `::1`, `localhost` are loopback) unless `--allow-insecure-http` is explicitly passed. Always use `https://` (preferably with mTLS) for remote administration.

### 4.2 Subcommand Reference

#### Built-In Help

```bash
# List all available commands with brief summaries
airdash-ctl help

# Show detailed behavior, endpoint, exit codes, and options for any command or subcommand
airdash-ctl health --help
airdash-ctl coa disconnect --help
airdash-ctl help status
```

#### Health & Readiness

```bash
# Unauthenticated liveness probe (GET /healthz)
airdash-ctl health

# Unauthenticated readiness probe (GET /readyz; exits 2 on 503 Not Ready)
airdash-ctl ready
```

#### Runtime Status & Live Watch

```bash
# One-shot status table (listeners, upstreams, health, RTT, sessions)
airdash-ctl --token-file /etc/airdash/admin.token status

# Poll every 2 seconds until Ctrl-C
airdash-ctl --token-file /etc/airdash/admin.token status --watch 2

# Machine-readable JSON snapshot
airdash-ctl --token-file /etc/airdash/admin.token --json status
```

#### Zero-Downtime Config & TLS Reloads

```bash
# Full configuration + dictionary + TLS reload (POST /v1/reload)
airdash-ctl --token-file /etc/airdash/admin.token reload

# TLS certificates-only reload (POST /v1/reload-tls)
airdash-ctl --token-file /etc/airdash/admin.token reload-tls
```

#### Upstream Draining

```bash
# Stop routing new requests to upstream "radius-backend-01"
airdash-ctl --token-file /etc/airdash/admin.token upstream drain radius-backend-01

# Resume routing to "radius-backend-01"
airdash-ctl --token-file /etc/airdash/admin.token upstream undrain radius-backend-01
```

#### Active Session Inspection

```bash
# List up to 100 active accounting sessions (default limit: 100)
airdash-ctl --token-file /etc/airdash/admin.token session list

# Filter sessions by User-Name with a custom limit
airdash-ctl --token-file /etc/airdash/admin.token session list --user alice@example.com --limit 25

# Inspect a single session by Acct-Session-Id
airdash-ctl --token-file /etc/airdash/admin.token session get sess-9a8b7c
```

#### RFC 5176 Dynamic Authorization (`coa`)

Every `coa` subcommand accepts either `--session ACCT_SESSION_ID` or `--user USERNAME`, plus optional repeatable `-a NAME=VALUE` attributes, `--dry-run`, and `--timeout-ms MS` (default `3000`):

```bash
# Preview disconnect targets without transmitting any RADIUS packet
airdash-ctl --token-file /etc/airdash/admin.token \
  coa disconnect --user alice@example.com --dry-run

# Disconnect a single session
airdash-ctl --token-file /etc/airdash/admin.token \
  coa disconnect --session sess-9a8b7c

# Push a live CoA attribute change (e.g., update Session-Timeout and Filter-Id)
airdash-ctl --token-file /etc/airdash/admin.token \
  coa change --session sess-9a8b7c \
  -a Session-Timeout=3600 -a Filter-Id=quarantine-acl

# Trigger RFC 5176 Authorize-Only re-authorization (server manages State automatically)
airdash-ctl --token-file /etc/airdash/admin.token \
  coa authorize-only --user alice@example.com --timeout-ms 5000
```

#### Prometheus Metrics

```bash
# Fetches http://<admin-host>:9090/metrics by default
airdash-ctl metrics

# Or specify an explicit metrics URL
airdash-ctl metrics --metrics-url http://10.0.0.5:9090/metrics
```

#### Raw Authenticated Requests

```bash
# Send an arbitrary authenticated HTTP request to the Admin API
airdash-ctl --token-file /etc/airdash/admin.token raw GET /v1/status
airdash-ctl --token-file /etc/airdash/admin.token raw POST /v1/coa/disconnect \
  --body '{"session_id":"sess-9a8b7c","dry_run":true}'
```

### 4.3 Output Formats & Semantic Exit Codes

By default, `airdash-ctl` prints aligned human-readable tables. Pass `--json` before the subcommand to emit the raw JSON payload for `jq` pipelines and automation.

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Success: HTTP `2xx` / `ready` / all CoA or Disconnect targets returned `ACK` (or `--dry-run` succeeded). |
| `1` | Hard error: invalid CLI arguments, plaintext guardrail violation, network/TLS failure, timeout, HTTP `401`/`403`, or HTTP `5xx` (other than `/readyz` `503`). |
| `2` | Operational non-success: `/readyz` returned `503 Not Ready`, HTTP `404` (unknown upstream or session), or a `coa` operation returned `NAK`, timeout, or partial failure across multiple sessions. |

---

## 5. Day-2 Operational Runbooks

### 5.1 Kubernetes Liveness & Readiness Probes

Point Kubernetes probes at the unauthenticated `/healthz` and `/readyz` endpoints on the Admin listener:

```yaml
livenessProbe:
  httpGet:
    path: /healthz
    port: 9091
    scheme: HTTPS
  initialDelaySeconds: 5
  periodSeconds: 10
readinessProbe:
  httpGet:
    path: /readyz
    port: 9091
    scheme: HTTPS
  initialDelaySeconds: 5
  periodSeconds: 5
```

### 5.2 Zero-Downtime Rolling Maintenance (`drain` / `undrain`)

When taking a downstream RADIUS server offline for maintenance:

```bash
export AIRDASH_ADMIN_URL="https://airdash-01.internal:9091"
CTL="airdash-ctl --ca-file /etc/airdash/ca.crt --cert-file /etc/airdash/ops.crt --key-file /etc/airdash/ops.key --token-file /etc/airdash/ops.token"

# 1. Drain the upstream so Airdash shifts new requests to healthy peers
$CTL upstream drain radius-core-02

# 2. Verify active in-flight count drops to 0
$CTL status

# 3. Perform maintenance on radius-core-02 ...

# 4. Return radius-core-02 to service
$CTL upstream undrain radius-core-02
```

### 5.3 Zero-Downtime TLS Certificate Rotation

When ACME / Certbot / Vault Agent writes renewed PEM files to disk, trigger a TLS-only reload without touching active RADIUS connections:

- **Local host (deploy hook):**
  ```bash
  systemctl kill -s USR1 airdash-server.service
  ```
- **Remote automation (`airdash-ctl`):**
  ```bash
  airdash-ctl -u https://airdash-01.internal:9091 \
    --ca-file /etc/airdash/ca.crt --cert-file /etc/airdash/ops.crt --key-file /etc/airdash/ops.key \
    --token-file /etc/airdash/ops.token \
    reload-tls
  ```

Verify the new certificate with `airdash-client`:

```bash
airdash-client -H airdash-01.internal -T radsec --ca-file /etc/airdash/ca.crt \
  --cert-file /etc/airdash/probe.crt --key-file /etc/airdash/probe.key \
  --tls13 -c status -a ""
```

### 5.4 Emergency Session Disconnect & `Authorize-Only` Re-Auth

1. **Inspect active sessions for the user:**
   ```bash
   $CTL session list --user compromised@example.com
   ```
2. **Dry-run the disconnect to confirm scope:**
   ```bash
   $CTL coa disconnect --user compromised@example.com --dry-run
   ```
3. **Execute the disconnect (exit `0` = all ACKed, exit `2` = NAK or partial failure):**
   ```bash
   $CTL coa disconnect --user compromised@example.com
   ```
4. **Or force re-authorization without tearing down the link:**
   ```bash
   $CTL coa authorize-only --user subscriber@example.com
   ```

### 5.5 Live Operator Monitoring

Watch upstream health, RTT, active requests, and session counts in real time from any workstation:

```bash
airdash-ctl -u https://airdash-01.internal:9091 \
  --ca-file /etc/airdash/ca.crt --cert-file /etc/airdash/ops.crt --key-file /etc/airdash/ops.key \
  --token-file /etc/airdash/ops.token \
  status --watch 2
```
