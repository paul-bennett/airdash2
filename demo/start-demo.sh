#!/usr/bin/env bash
# Spin up the complete local Airdash2 demo stack:
#   - Self-signed RadSec TLS cert (auto-generated into demo/certs/ if missing)
#   - Grafana LGTM observability stack (Prometheus + Loki + Tempo + Grafana on :3000, OTLP on :4318)
#   - 2 local upstream Airdash2 IdPs (UDP on :11812/:11813/:13799, RadSec TLS on :12083)
#   - 1 front-end Airdash2 multiplexer (UDP :1812/:1813/:3799, TCP :2082, RadSec TLS :2083)
#
# Usage:
#   ./demo/start-demo.sh              # Start full stack including Grafana LGTM
#   ./demo/start-demo.sh --no-lgtm    # Start only the 3 Airdash2 instances (no Docker required)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

USE_LGTM=1
for arg in "$@"; do
  case "$arg" in
    --no-lgtm) USE_LGTM=0 ;;
    -h|--help)
      echo "Usage: $0 [--no-lgtm]"
      echo "  --no-lgtm   Skip launching the grafana/otel-lgtm Docker container"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

LGTM_CONTAINER="airdash2-demo-lgtm"
CONTAINER_CMD="${CONTAINER_CMD:-}"
PIDS=()
STARTED_LGTM=0

cleanup() {
  echo ""
  echo "Shutting down Airdash2 demo stack..."
  if [ ${#PIDS[@]} -gt 0 ]; then
    kill "${PIDS[@]}" 2>/dev/null || true
    wait "${PIDS[@]}" 2>/dev/null || true
  fi
  if [ "$STARTED_LGTM" -eq 1 ] && [ -n "$CONTAINER_CMD" ]; then
    "$CONTAINER_CMD" stop "$LGTM_CONTAINER" >/dev/null 2>&1 || true
  fi
  echo "Done."
}
trap cleanup INT TERM EXIT

# 1. Verify prerequisites
if ! command -v cabal >/dev/null 2>&1; then
  echo "Error: 'cabal' not found on PATH." >&2
  echo "Install GHC + Cabal via GHCup:" >&2
  echo "  curl --proto '=https' --tlsv1.2 -sSf https://get-ghcup.haskell.org | sh" >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "Error: 'openssl' not found on PATH." >&2
  exit 1
fi

if [ "$USE_LGTM" -eq 1 ]; then
  if [ -z "$CONTAINER_CMD" ]; then
    if command -v docker >/dev/null 2>&1; then
      CONTAINER_CMD="docker"
    elif command -v podman >/dev/null 2>&1; then
      CONTAINER_CMD="podman"
    fi
  fi

  if [ -z "$CONTAINER_CMD" ] || ! command -v "$CONTAINER_CMD" >/dev/null 2>&1; then
    echo "Error: neither 'docker' nor 'podman' was found on PATH." >&2
    echo "  macOS : install OrbStack (https://orbstack.dev) or Docker Desktop" >&2
    echo "  Linux : install Docker Engine or Podman" >&2
    echo "Or re-run with '--no-lgtm' to start Airdash2 without Grafana." >&2
    exit 1
  fi

  if ! "$CONTAINER_CMD" info >/dev/null 2>&1; then
    echo "Error: cannot talk to '$CONTAINER_CMD'." >&2
    echo "  macOS : start OrbStack or Docker Desktop" >&2
    echo "  Linux : start the Docker service and ensure your user is in the 'docker' group" >&2
    echo "          (sudo usermod -aG docker \$USER, then log out and back in), or use Podman" >&2
    echo "Or re-run with '--no-lgtm'." >&2
    exit 1
  fi
fi

# 2. Generate self-signed X.509 v3 RadSec TLS certificate with SAN & EKU if missing or outdated
NEED_CERT=0
if [ ! -f demo/certs/server.crt ] || [ ! -f demo/certs/server.key ]; then
  NEED_CERT=1
else
  CERT_TEXT="$(openssl x509 -in demo/certs/server.crt -noout -text 2>/dev/null || true)"
  case "$CERT_TEXT" in
    *"DNS:localhost"*"IP Address:127.0.0.1"*"TLS Web Server Authentication"*|*"IP Address:127.0.0.1"*"DNS:localhost"*"TLS Web Server Authentication"*|*"TLS Web Server Authentication"*"DNS:localhost"*"IP Address:127.0.0.1"*|*"TLS Web Server Authentication"*"IP Address:127.0.0.1"*"DNS:localhost"*) ;;
    *) NEED_CERT=1 ;;
  esac
fi

if [ "$NEED_CERT" -eq 1 ]; then
  echo "==> Generating self-signed X.509 v3 RadSec TLS certificate in demo/certs/..."
  mkdir -p demo/certs
  OPENSSL_CNF="$(mktemp)"
  cat > "$OPENSSL_CNF" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no

[dn]
CN = localhost

[v3_ext]
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyEncipherment, keyCertSign
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
EOF
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout demo/certs/server.key \
    -out demo/certs/server.crt \
    -days 30 \
    -config "$OPENSSL_CNF" 2>/dev/null
  rm -f "$OPENSSL_CNF"
fi

# 3. Build Airdash2 server & client binaries
echo "==> Building airdash2 and airdash2-client (incremental if already built)..."
cabal build exe:airdash2 exe:airdash2-client

SERVER_BIN="$(cabal list-bin exe:airdash2)"
# Cabal's Paths_proto_dict reads proto_dict_datadir when running binaries directly from dist-newstyle
export proto_dict_datadir="$REPO_ROOT/packages/proto-dict"

echo "==> Validating demo configurations..."
for cfg in demo/upstream-udp.yaml demo/upstream-radsec.yaml demo/edge.yaml; do
  "$SERVER_BIN" --check-config "$cfg"
done

# 4. Start Grafana LGTM observability stack
if [ "$USE_LGTM" -eq 1 ]; then
  MOUNT_OPTS="ro"
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null || true)" = "Enforcing" ]; then
    MOUNT_OPTS="ro,z"
  fi

  "$CONTAINER_CMD" rm -f "$LGTM_CONTAINER" >/dev/null 2>&1 || true
  echo "==> Starting grafana/otel-lgtm via $CONTAINER_CMD (Grafana :3000, OTLP/HTTP :4318)..."
  "$CONTAINER_CMD" run -d --rm --name "$LGTM_CONTAINER" \
    -p 3000:3000 \
    -p 4318:4318 \
    -e PROMETHEUS_EXTRA_ARGS="--enable-feature=otlp-deltatocumulative" \
    -e GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH=/otel-lgtm/grafana/conf/provisioning/dashboards/custom/airdash2-demo.json \
    -v "$REPO_ROOT/demo/grafana/dashboards-provisioning.yaml:/otel-lgtm/grafana/conf/provisioning/dashboards/custom.yaml:$MOUNT_OPTS" \
    -v "$REPO_ROOT/demo/grafana/airdash2-demo-dashboard.json:/otel-lgtm/grafana/conf/provisioning/dashboards/custom/airdash2-demo.json:$MOUNT_OPTS" \
    docker.io/grafana/otel-lgtm >/dev/null
  STARTED_LGTM=1

  if command -v curl >/dev/null 2>&1; then
    printf "==> Waiting for Grafana to be ready"
    READY=0
    for _ in $(seq 1 45); do
      if curl -sf http://127.0.0.1:3000/api/health >/dev/null 2>&1; then
        READY=1
        break
      fi
      printf "."
      sleep 1
    done
    echo ""
    if [ "$READY" -ne 1 ]; then
      echo "Warning: Grafana did not answer /api/health within 45s; continuing anyway (check '$CONTAINER_CMD logs $LGTM_CONTAINER')." >&2
    fi
  else
    echo "==> 'curl' not found; waiting 5s for Grafana to initialize..."
    sleep 5
  fi
fi

# 5. Launch upstream IdPs and front-end edge multiplexer
echo "==> Starting upstream IdP #1 (UDP :11812 / :11813 / :13799)..."
"$SERVER_BIN" -c demo/upstream-udp.yaml &
PID_UDP=$!
PIDS+=("$PID_UDP")

echo "==> Starting upstream IdP #2 (RadSec TLS :12083)..."
"$SERVER_BIN" -c demo/upstream-radsec.yaml &
PID_RADSEC=$!
PIDS+=("$PID_RADSEC")

sleep 1

echo "==> Starting front-end Airdash2 edge multiplexer..."
"$SERVER_BIN" -c demo/edge.yaml &
PID_EDGE=$!
PIDS+=("$PID_EDGE")

sleep 1

EDGE_PID_PAD="$(printf '%-8s' "$PID_EDGE")"
UDP_PID_PAD="$(printf '%-8s' "$PID_UDP")"
RADSEC_PID_PAD="$(printf '%-8s' "$PID_RADSEC")"

echo ""
echo "=============================================================================="
echo " Airdash2 Demo Environment is UP"
echo "=============================================================================="
echo ""
echo "  +-----------------------+"
echo "  |    airdash2-client    |  (./demo/send-traffic.sh)"
echo "  +-----------+-----------+"
echo "              | UDP :1812 (auth), :1813 (acct), :3799 (CoA)"
echo "              | TCP :2082 (RFC 6613), RadSec TLS :2083 (RFC 6614)"
echo "              v"
echo "  +------------------------------------------------------------------------+"
echo "  |  airdash2-edge   PID: ${EDGE_PID_PAD}  (127.0.0.1)                            |"
echo "  |  UDP :1812 (auth)  :1813 (acct)  :3799 (CoA)                           |"
echo "  |  TCP :2082         RadSec TLS :2083                                    |"
echo "  +-----+-------------------+--------------------------+-------------------+"
echo "        | @local.demo       | UDP fan-out + probes     | RadSec TLS fan-out"
echo "        v                   v                          v"
echo "  +---------------+  +-----------------------+  +--------------------------+"
echo "  | users.yaml    |  | airdash2-idp-udp      |  | airdash2-idp-radsec      |"
echo "  | (local file   |  | PID: ${UDP_PID_PAD}         |  | PID: ${RADSEC_PID_PAD}            |"
echo "  |  auth store)  |  | UDP :11812 (auth)     |  | RadSec TLS :12083        |"
echo "  +---------------+  | UDP :11813 (acct)     |  | (auth/acct/coa/status)   |"
echo "                     | UDP :13799 (CoA)      |  +------------+-------------+"
echo "                     +-----------+-----------+               |"
echo "                                 |                           |"
echo "        (edge + both IdPs)       +-------------+-------------+"
echo "                                               | OTLP/HTTP JSON -> :4318"
echo "                                               v"
if [ "$USE_LGTM" -eq 1 ]; then
  LGTM_HDR="$(printf '%-68s' "grafana/otel-lgtm  ($CONTAINER_CMD: $LGTM_CONTAINER)")"
  echo "  +------------------------------------------------------------------------+"
  echo "  |  ${LGTM_HDR}  |"
  echo "  |  OTLP :4318  ->  Prometheus + Loki + Tempo  ->  http://localhost:3000  |"
  echo "  +------------------------------------------------------------------------+"
else
  echo "  +------------------------------------------------------------------------+"
  echo "  |  grafana/otel-lgtm  (DISABLED via --no-lgtm)                           |"
  echo "  |  OTLP :4318 not started (set enable_console: true to log to stderr)    |"
  echo "  +------------------------------------------------------------------------+"
fi
echo ""
echo " Next step (in another terminal):"
echo "   ./demo/send-traffic.sh          # 9-step walkthrough + 20s traffic burst"
echo "   ./demo/send-traffic.sh --loop   # Continuous traffic for live graphs"
echo ""
echo " Try live ops while running:"
echo "   kill -HUP  $PID_EDGE     # Zero-downtime config + TLS reload"
echo "   kill -USR1 $PID_EDGE     # Zero-downtime TLS cert-only reload"
echo "   kill $PID_RADSEC         # Simulate RadSec upstream outage"
echo ""
echo " Press Ctrl-C here to stop all servers and Grafana."
echo "=============================================================================="

wait
