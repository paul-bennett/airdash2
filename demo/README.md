# Airdash2 Local Full-Feature Demo (macOS & Linux Quickstart)

This directory contains a self-contained local demo that exercises **all** major Airdash2 features on macOS or Linux—with minimal moving parts and a pre-built Grafana dashboard for packet rates, latency, upstream health, trace-correlated logs, and distributed traces.

## What’s Included

- **3 local Airdash2 instances** (no FreeRADIUS or other RADIUS servers needed):
  - `edge.yaml` (`airdash2-edge`): Front-end multiplexer listening on UDP (`1812` auth, `1813` acct, `3799` CoA), TCP (`2082`, RFC 6613), and RadSec TLS (`2083`, RFC 6614).
  - `upstream-udp.yaml` (`airdash2-idp-udp`): Local UDP upstream IdP (`11812` / `11813` / `13799`).
  - `upstream-radsec.yaml` (`airdash2-idp-radsec`): Local RadSec TLS upstream IdP (`12083`).
- **`users.yaml`**: Local user database for PAP/CHAP end-server authentication (`alice@local.demo`, `alice@corp.demo`, `disabled@local.demo`).
- **`grafana/`**: Pre-provisioned Grafana dashboard (**Airdash2 Demo Overview**) mounted into the all-in-one [`grafana/otel-lgtm`](https://github.com/grafana/docker-otel-lgtm) container (OpenTelemetry Collector + Prometheus + Loki + Tempo + Grafana).
- **`start-demo.sh`**: One-command launcher that generates a self-signed TLS cert (`demo/certs/`), builds & validates Airdash2, starts Grafana LGTM (auto-detecting `docker` or `podman`, and handling SELinux bind mounts automatically), and launches all 3 Airdash2 instances.
- **`send-traffic.sh`**: Walks through every feature with `airdash2-client` and generates sustained mixed traffic so Grafana graphs light up immediately.

---

## 1. One-Time Prerequisites

### macOS
Stock macOS already includes `zsh`, `curl`, and `openssl`. Install only:

1. **Xcode Command Line Tools** (`git`, `clang`, `make`):
   ```bash
   xcode-select --install
   ```
2. **Haskell toolchain (GHC + Cabal)** via [GHCup](https://www.haskell.org/ghcup/):
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://get-ghcup.haskell.org | sh
   source ~/.ghcup/env
   ```
3. **A lightweight container runtime** for `grafana/otel-lgtm`:
   - Install **[OrbStack](https://orbstack.dev/)** (recommended on macOS—fast and lightweight) or **Docker Desktop**, and make sure it is running.

### Linux (Ubuntu / Debian / Fedora / RHEL)
1. **System build tools & libraries** (required by GHC/Cabal and cert generation):
   - Ubuntu / Debian:
     ```bash
     sudo apt-get update && sudo apt-get install -y \
       build-essential curl git libffi-dev libgmp-dev libnuma-dev zlib1g-dev openssl
     ```
   - Fedora / RHEL:
     ```bash
     sudo dnf install -y gcc gcc-c++ gmp-devel libffi-devel numactl-devel zlib-devel curl git openssl
     ```
2. **Haskell toolchain (GHC + Cabal)** via [GHCup](https://www.haskell.org/ghcup/):
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://get-ghcup.haskell.org | sh
   source ~/.ghcup/env
   ```
3. **Docker Engine or Podman** (non-root access, so `cabal` runs as your regular user):
   - **Docker**: install Docker Engine, enable the service, and add your user to the `docker` group (`sudo usermod -aG docker "$USER"`, then log out and back in).
   - **Podman** (rootless out of the box): install `podman`; `start-demo.sh` automatically uses `podman` if `docker` is absent (or force it with `CONTAINER_CMD=podman ./demo/start-demo.sh`). SELinux enforcing hosts automatically get `:ro,z` bind mounts.

*(Want to skip containers completely on either OS? Pass `--no-lgtm` to `./demo/start-demo.sh`, and optionally set `enable_console: true` in `demo/edge.yaml` to print OTLP JSON straight to your terminal.)*

---

## 2. Spin Up the Demo Environment

From the repository root:

```bash
./demo/start-demo.sh
```

On the first run this will:
1. Generate a local self-signed RadSec TLS certificate in `demo/certs/`.
2. Build `airdash2` and `airdash2-client` via `cabal build` and validate all three YAML configs.
3. Start `grafana/otel-lgtm` with `--enable-feature=otlp-deltatocumulative` (required so Prometheus ingests Airdash2's Delta-temporality OTLP counters & histograms) and auto-load the **Airdash2 Demo Overview** dashboard as the Grafana home page.
4. Start both upstream IdPs and the front-end edge multiplexer.

Press **`Ctrl-C`** in this terminal at any time to cleanly shut down all 3 Airdash2 instances and the Grafana container.

---

## 3. Send Requests & Generate Traffic

Open a **second terminal** at the repository root and run:

```bash
./demo/send-traffic.sh
```

This runs a 9-step walkthrough covering:
1. Local end-server PAP auth (`alice@local.demo` → `Access-Accept`)
2. Local auth rejections (bad password + disabled user → `Access-Reject`)
3. Decorated RFC 7542 NAI (`corp.demo!alice@edge.demo`) with `strip_decoration`, `Operator-Name` transform, and concurrent UDP + RadSec fan-out (`first_accept` + `drain_in_background`)
4. RADIUS-over-TCP (RFC 6613 on `:2082`)
5. RadSec TLS/TCP (RFC 6614 on `:2083`, CA-verified)
6. Accounting shadow-multiplexing (`primary_only` UDP + background RadSec drain on `:1813`)
7. CoA fan-out (`all_ack` across UDP + RadSec on `:3799`)
8. RFC 5997 `Status-Server` hop-by-hop probe (`:1812`)
9. Trace-correlated OTLP warning logs (unmatched realm drop + bad shared secret)

Followed by a 20-second mixed traffic burst (~12 pps). Options:
- `./demo/send-traffic.sh --once` — run only the 9-step walkthrough.
- `./demo/send-traffic.sh --loop` — keep streaming mixed traffic continuously until `Ctrl-C`.

---

## 4. View Graphs, Logs, and Traces

Open **[http://localhost:3000](http://localhost:3000)** in your browser. It opens directly onto the **Airdash2 Demo Overview** dashboard showing:
- **Inbound & outbound packet rates (pps)** broken down by RADIUS packet code
- **Edge p50 / p95 request latency (ms)** and **upstream fan-out p95 latency by target**
- **Route matches & auth rejections (pps)**
- **Upstream RFC 5997 health** (`1` = Healthy, `0.5` = Zombie, `0` = Dead)
- **Live OTLP logs (Loki)** — expand any log entry and click **`trace_id`** to jump straight to its distributed trace in **Tempo**

To inspect all per-packet distributed traces (including successful ones):
- In Grafana, open **Explore** → select **Tempo** → **Search** → **Service Name: `airdash2-edge`** → **Run query**.

---

## 5. Try Live Operational Features

While `./demo/start-demo.sh` and `./demo/send-traffic.sh --loop` are running, try these using the PIDs printed at startup:

- **Upstream failover & revival:**
  ```bash
  kill <idp-radsec-pid>
  ```
  Watch `airdash_upstream_health` for `idp-radsec` step down from `1` → `0.5` → `0` on the dashboard while auth traffic continues succeeding via `idp-udp-auth`. Restart `idp-radsec` (`$(cabal list-bin exe:airdash2) -c demo/upstream-radsec.yaml &`) and watch it revive back to `1`.
- **Zero-downtime config hot-reload:**
  Edit `demo/edge.yaml` (for example, add a reply attribute or tweak `max_client_pps`) and send:
  ```bash
  kill -HUP <edge-pid>
  ```
- **Zero-downtime TLS certificate rotation:**
  Regenerate `demo/certs/server.{crt,key}` and send:
  ```bash
  kill -USR1 <edge-pid>
  ```
- **High-throughput stress benchmark:**
  ```bash
  cabal run airdash2-bench -- --packets 5000 --concurrency 128 --fanout 2
  ```
