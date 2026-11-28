#!/usr/bin/env bash
# Exercise every Airdash2 feature against the running demo stack and generate
# steady traffic so Grafana packet-rate, latency, health, and log panels populate.
#
# Usage:
#   ./demo/send-traffic.sh          # Run 9-step walkthrough + 20s traffic burst
#   ./demo/send-traffic.sh --once   # Run only the 9-step walkthrough
#   ./demo/send-traffic.sh --loop   # Run walkthrough, then continuous traffic until Ctrl-C

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

MODE="burst"
for arg in "$@"; do
  case "$arg" in
    --once) MODE="once" ;;
    --loop) MODE="loop" ;;
    -h|--help)
      echo "Usage: $0 [--once | --loop]"
      echo "  (default)  Run feature walkthrough + 20-second sustained traffic burst"
      echo "  --once     Run only the 9-step feature walkthrough"
      echo "  --loop     Run walkthrough, then send continuous traffic until Ctrl-C"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

CLIENT_BIN="$(cabal list-bin exe:airdash2-client 2>/dev/null || true)"
if [ -z "$CLIENT_BIN" ] || [ ! -x "$CLIENT_BIN" ]; then
  echo "==> Building airdash2-client..."
  cabal build exe:airdash2-client
  CLIENT_BIN="$(cabal list-bin exe:airdash2-client)"
fi
# Cabal's Paths_proto_dict reads proto_dict_datadir when running binaries directly from dist-newstyle
export proto_dict_datadir="$REPO_ROOT/packages/proto-dict"

echo "=== [1/9] Local end-server PAP auth (alice@local.demo -> Access-Accept) ==="
"$CLIENT_BIN" -H 127.0.0.1 -P 1812 -s testing123 -m \
  -a 'User-Name = "alice@local.demo", User-Password = "secret", Service-Type = Framed-User'
echo ""

echo "=== [2/9] Local auth rejections (wrong password + disabled account -> Access-Reject) ==="
"$CLIENT_BIN" -H 127.0.0.1 -P 1812 -s testing123 -m \
  -a 'User-Name = "alice@local.demo", User-Password = "wrong"' || true
"$CLIENT_BIN" -H 127.0.0.1 -P 1812 -s testing123 -m \
  -a 'User-Name = "disabled@local.demo", User-Password = "secret"' || true
echo ""

echo "=== [3/9] Decorated RFC 7542 NAI + concurrent UDP/RadSec fan-out (first_accept) ==="
"$CLIENT_BIN" -H 127.0.0.1 -P 1812 -s testing123 -m -v \
  -a 'User-Name = "corp.demo!alice@edge.demo", User-Password = "secret"'
echo ""

echo "=== [4/9] RADIUS-over-TCP (RFC 6613 on :2082) ==="
"$CLIENT_BIN" -H 127.0.0.1 -P 2082 -T tcp -s testing123 -m \
  -a 'User-Name = "alice@corp.demo", User-Password = "secret"'
echo ""

echo "=== [5/9] RadSec TLS/TCP (RFC 6614 on :2083, CA-verified) ==="
"$CLIENT_BIN" -H 127.0.0.1 -P 2083 -T radsec -s testing123 \
  --ca-file demo/certs/server.crt --server-name localhost \
  -a 'User-Name = "alice@corp.demo", User-Password = "secret"'
echo ""

echo "=== [6/9] Accounting shadow-multiplex (primary_only UDP + background RadSec drain) ==="
"$CLIENT_BIN" -H 127.0.0.1 -P 1813 -s testing123 -c accounting-request \
  -a 'User-Name = "alice@corp.demo", Acct-Status-Type = Start, Acct-Session-Id = "demo-sess-1"'
echo ""

echo "=== [7/9] CoA fan-out (all_ack across UDP + RadSec) ==="
"$CLIENT_BIN" -H 127.0.0.1 -P 3799 -s testing123 -c coa-request \
  -a 'User-Name = "alice@corp.demo", Acct-Session-Id = "demo-sess-1"'
echo ""

echo "=== [8/9] RFC 5997 Status-Server hop-by-hop health check ==="
"$CLIENT_BIN" -H 127.0.0.1 -P 1812 -s testing123 -c status-server -a "" -v
echo ""

echo "=== [9/9] Triggering trace-correlated OTLP warning logs in Loki ==="
echo "  (a) Unmatched realm -> dropped packet warning (expected timeout):"
"$CLIENT_BIN" -H 127.0.0.1 -P 1812 -s testing123 -m -t 300 -r 0 \
  -a 'User-Name = "ghost@unknown.invalid", User-Password = "x"' >/dev/null 2>&1 || true
echo "  (b) Wrong shared secret -> authenticator/Blast-RADIUS failure warning (expected timeout):"
"$CLIENT_BIN" -H 127.0.0.1 -P 1812 -s wrongsecret -m -t 300 -r 0 \
  -a 'User-Name = "alice@local.demo", User-Password = "secret"' >/dev/null 2>&1 || true
echo "  Done."
echo ""

if [ "$MODE" = "once" ]; then
  echo "Walkthrough complete! Open http://localhost:3000 to view metrics, logs, and traces."
  exit 0
fi

send_wave() {
  local idx="$1"
  "$CLIENT_BIN" -H 127.0.0.1 -P 1812 -s testing123 -m \
    -a 'User-Name = "alice@local.demo", User-Password = "secret"' >/dev/null 2>&1 &
  "$CLIENT_BIN" -H 127.0.0.1 -P 1812 -s testing123 -m \
    -a 'User-Name = "corp.demo!alice@edge.demo", User-Password = "secret"' >/dev/null 2>&1 &
  "$CLIENT_BIN" -H 127.0.0.1 -P 1813 -s testing123 -c accounting-request \
    -a "User-Name = \"alice@corp.demo\", Acct-Status-Type = Interim-Update, Acct-Session-Id = \"wave-$idx\"" >/dev/null 2>&1 &
  if [ $((idx % 10)) -eq 0 ]; then
    "$CLIENT_BIN" -H 127.0.0.1 -P 1812 -s testing123 -m \
      -a 'User-Name = "alice@local.demo", User-Password = "wrong"' >/dev/null 2>&1 &
    "$CLIENT_BIN" -H 127.0.0.1 -P 3799 -s testing123 -c coa-request \
      -a "User-Name = \"alice@corp.demo\", Acct-Session-Id = \"wave-$idx\"" >/dev/null 2>&1 &
  fi
  wait || true
}

if [ "$MODE" = "loop" ]; then
  echo "=== Sending continuous mixed traffic (~12 pps). Press Ctrl-C to stop. ==="
  echo "    Watch live graphs at http://localhost:3000"
  i=1
  while true; do
    send_wave "$i"
    i=$((i + 1))
    sleep 0.25
  done
else
  echo "=== Generating 20-second mixed traffic burst for Grafana graphs (~12 pps)... ==="
  for i in $(seq 1 60); do
    send_wave "$i"
    sleep 0.25
  done
  echo "Done! Open http://localhost:3000 to see packet rates, latency, upstream health, logs, and traces."
  echo "Tip: run '$0 --loop' to keep live traffic flowing."
fi
