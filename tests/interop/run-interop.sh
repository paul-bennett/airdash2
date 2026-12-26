#!/usr/bin/env bash
# Cross-implementation RADIUS interoperability test suite (Issue #180).
# Verifies wire interoperability between:
#   - FreeRADIUS (freeradius + radclient)
#   - radsecproxy (RFC 6614 RadSec mTLS)
#   - airdash-server & airdash-client (UDP, TCP RFC 6613, RadSec RFC 6614, RFC 5997, RFC 5176, RFC 7930)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AIRDASH_SERVER_BIN="${AIRDASH_SERVER_BIN:-$(cd "$ROOT_DIR" && cabal list-bin exe:airdash-server)}"
AIRDASH_CLIENT_BIN="${AIRDASH_CLIENT_BIN:-$(cd "$ROOT_DIR" && cabal list-bin exe:airdash-client)}"

for bin in "$AIRDASH_SERVER_BIN" "$AIRDASH_CLIENT_BIN" freeradius radclient radsecproxy openssl curl; do
  if ! command -v "$bin" >/dev/null 2>&1 && [ ! -x "$bin" ]; then
    echo "ERROR: required binary not found: $bin" >&2
    exit 1
  fi
done

TMPDIR="$(mktemp -d -t airdash-interop-XXXXXX)"
mkdir -p "$TMPDIR/certs" "$TMPDIR/freeradius" "$TMPDIR/run" "$TMPDIR/log"

PIDS=()
cleanup() {
  local rc=$?
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ "$rc" -ne 0 ]; then
    echo "=== INTEROP FAILED (rc=$rc) — dumping logs ===" >&2
    for f in "$TMPDIR"/log/*.log; do
      if [ -f "$f" ]; then
        echo "--- $f ---" >&2
        tail -n 60 "$f" >&2 || true
      fi
    done
  fi
  rm -rf "$TMPDIR"
  exit "$rc"
}
trap cleanup EXIT

echo "==> [1/6] Generating ephemeral mTLS PKI..."
cat > "$TMPDIR/certs/san-server.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = localhost
[v3_ext]
subjectAltName = DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth,clientAuth
EOF

cat > "$TMPDIR/certs/san-client.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = radsecproxy.local
[v3_ext]
subjectAltName = DNS:radsecproxy.local,IP:127.0.0.1
extendedKeyUsage = clientAuth,serverAuth
EOF

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=Airdash Interop CA" \
  -keyout "$TMPDIR/certs/ca.key" \
  -out "$TMPDIR/certs/ca.crt" 2>/dev/null

openssl req -newkey rsa:2048 -nodes \
  -keyout "$TMPDIR/certs/server.key" \
  -out "$TMPDIR/certs/server.csr" \
  -config "$TMPDIR/certs/san-server.cnf" 2>/dev/null
openssl x509 -req -in "$TMPDIR/certs/server.csr" \
  -CA "$TMPDIR/certs/ca.crt" -CAkey "$TMPDIR/certs/ca.key" -CAcreateserial \
  -out "$TMPDIR/certs/server.crt" -days 1 \
  -extfile "$TMPDIR/certs/san-server.cnf" -extensions v3_ext 2>/dev/null

openssl req -newkey rsa:2048 -nodes \
  -keyout "$TMPDIR/certs/client.key" \
  -out "$TMPDIR/certs/client.csr" \
  -config "$TMPDIR/certs/san-client.cnf" 2>/dev/null
openssl x509 -req -in "$TMPDIR/certs/client.csr" \
  -CA "$TMPDIR/certs/ca.crt" -CAkey "$TMPDIR/certs/ca.key" -CAcreateserial \
  -out "$TMPDIR/certs/client.crt" -days 1 \
  -extfile "$TMPDIR/certs/san-client.cnf" -extensions v3_ext 2>/dev/null

echo "==> [2/6] Configuring and starting FreeRADIUS upstream (ports 18120/18130/13790)..."
cat > "$TMPDIR/freeradius/users" <<'EOF'
alice@corp.example Cleartext-Password := "alice-secret"
	Reply-Message := "hello-from-freeradius",
	Tunnel-Password := "tunnel-secret-42",
	Session-Timeout := 3600,
	Filter-Id := "corp-vlan-100"

rejectme@corp.example Auth-Type := Reject
	Reply-Message := "denied-by-freeradius"
EOF

cat > "$TMPDIR/freeradius/radiusd.conf" <<EOF
prefix = /usr
exec_prefix = /usr
sysconfdir = /etc
localstatedir = $TMPDIR
sbindir = /usr/sbin
logdir = $TMPDIR/log
raddbdir = $TMPDIR/freeradius
radacctdir = $TMPDIR/log
name = freeradius
confdir = $TMPDIR/freeradius
modconfdir = $TMPDIR/freeradius
certdir = $TMPDIR/certs
cadir = $TMPDIR/certs
run_dir = $TMPDIR/run
db_dir = $TMPDIR/freeradius
libdir = /usr/lib/freeradius
pidfile = $TMPDIR/run/freeradius.pid
max_request_time = 30
cleanup_delay = 5
max_requests = 1024
hostname_lookups = no

log {
	destination = files
	file = $TMPDIR/log/freeradius.log
	auth = yes
}

security {
	allow_core_dumps = no
	max_attributes = 200
	reject_delay = 0
	status_server = yes
}

client airdash {
	ipaddr = 127.0.0.1
	secret = upstream-fr-secret
}

modules {
	files {
		filename = $TMPDIR/freeradius/users
	}
	pap {
	}
	always ok {
		rcode = ok
	}
}

server default {
	listen {
		type = auth
		ipaddr = 127.0.0.1
		port = 18120
	}
	listen {
		type = acct
		ipaddr = 127.0.0.1
		port = 18130
	}
	listen {
		type = coa
		ipaddr = 127.0.0.1
		port = 13790
	}
	authorize {
		files
		pap
	}
	authenticate {
		Auth-Type PAP {
			pap
		}
	}
	accounting {
		ok
	}
	recv-coa {
		update reply {
			Message-Authenticator := 0x00
			Reply-Message := "coa-acked-by-freeradius"
		}
		ok
	}
	send-coa {
		ok
	}
}
EOF

freeradius -d "$TMPDIR/freeradius" -f -X >"$TMPDIR/log/freeradius-stdout.log" 2>&1 &
PIDS+=($!)

# Wait for FreeRADIUS to answer Status-Server on 127.0.0.1:18120
for _ in $(seq 1 30); do
  if printf 'Message-Authenticator = 0x00\n' | radclient -x -r 1 -t 1 127.0.0.1:18120 status upstream-fr-secret >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
printf 'Message-Authenticator = 0x00\n' | radclient -r 1 -t 2 127.0.0.1:18120 status upstream-fr-secret >/dev/null

export proto_dict_datadir="$ROOT_DIR/packages/proto-dict"

echo "==> [3/6] Configuring and starting airdash-server (UDP 18121/18131/13791, TCP 12082, RadSec 12083)..."
cat > "$TMPDIR/airdash.yaml" <<EOF
dictionaries:
  - $ROOT_DIR/packages/proto-dict/dictionaries/radius/dictionary

listeners:
  - name: auth-udp
    host: 127.0.0.1
    port: 18121
    transport: udp
    role: auth
  - name: acct-udp
    host: 127.0.0.1
    port: 18131
    transport: udp
    role: acct
  - name: coa-udp
    host: 127.0.0.1
    port: 13791
    transport: udp
    role: coa
  - name: auth-tcp
    host: 127.0.0.1
    port: 12082
    transport: tcp
    role: auth
  - name: radsec-tls
    host: 127.0.0.1
    port: 12083
    transport: radsec
    role: radsec
    tls:
      cert_file: $TMPDIR/certs/server.crt
      key_file: $TMPDIR/certs/server.key
      ca_file: $TMPDIR/certs/ca.crt
      require_client_cert: true

clients:
  - id: radsecproxy-peer
    name: radsecproxy mTLS Peer
    address: 127.0.0.1
    cert_san_dns: radsecproxy.local
    secret: radsec
  - id: local-radclient
    name: Local radclient
    address: 127.0.0.1
    secret: client-edge-secret

upstreams:
  - id: freeradius-auth
    host: 127.0.0.1
    port: 18120
    transport: udp
    secret: upstream-fr-secret
    timeout_ms: 3000
    retries: 1
  - id: freeradius-acct
    host: 127.0.0.1
    port: 18130
    transport: udp
    secret: upstream-fr-secret
    timeout_ms: 3000
    retries: 1
  - id: freeradius-coa
    host: 127.0.0.1
    port: 13790
    transport: udp
    secret: upstream-fr-secret
    timeout_ms: 3000
    retries: 1

routes:
  - name: rfc7930-large-tcp
    match:
      packet_codes: [access-request]
      realm_suffix: rfc7930.local
    action:
      type: accept
  - name: auth-proxy
    match:
      packet_codes: [access-request]
    action:
      type: mux
      targets: [freeradius-auth]
  - name: acct-proxy
    match:
      packet_codes: [accounting-request]
    action:
      type: mux
      targets: [freeradius-acct]
  - name: coa-proxy
    match:
      packet_codes: [coa-request, disconnect-request]
    action:
      type: mux
      targets: [freeradius-coa]
EOF

"$AIRDASH_SERVER_BIN" --config "$TMPDIR/airdash.yaml" >"$TMPDIR/log/airdash-server.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 50); do
  if printf 'Message-Authenticator = 0x00\n' | radclient -r 1 -t 1 127.0.0.1:18121 status client-edge-secret >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
printf 'Message-Authenticator = 0x00\n' | radclient -r 1 -t 2 127.0.0.1:18121 status client-edge-secret >/dev/null

echo "==> [4/6] Configuring and starting radsecproxy (UDP 18122 -> RadSec mTLS 12083)..."
cat > "$TMPDIR/radsecproxy.conf" <<EOF
ListenUDP 127.0.0.1:18122
LogLevel 4
LogDestination file://$TMPDIR/log/radsecproxy.log

tls default {
	CACertificateFile $TMPDIR/certs/ca.crt
	CertificateFile $TMPDIR/certs/client.crt
	CertificateKeyFile $TMPDIR/certs/client.key
}

client local_udp {
	host 127.0.0.1
	type udp
	secret radsecproxy-edge-secret
}

server airdash_radsec {
	host 127.0.0.1
	port 12083
	type tls
	secret radsec
	tls default
	certificateNameCheck off
}

realm * {
	server airdash_radsec
}
EOF

radsecproxy -f -c "$TMPDIR/radsecproxy.conf" >"$TMPDIR/log/radsecproxy-stdout.log" 2>&1 &
PIDS+=($!)
sleep 0.8

echo "==> [5/6] Running cross-implementation interoperability assertions..."

assert_contains() {
  local label="$1"
  local output="$2"
  local expected="$3"
  if ! printf '%s' "$output" | grep -qF "$expected"; then
    echo "FAIL [$label]: expected substring '$expected' not found in output:" >&2
    printf '%s\n' "$output" >&2
    exit 1
  fi
}

# Test 1: RFC 5997 Status-Server + Blast-RADIUS Message-Authenticator
OUT=$(printf 'Message-Authenticator = 0x00\n' | radclient -x -r 1 -t 3 127.0.0.1:18121 status client-edge-secret)
assert_contains "RFC 5997 Status-Server" "$OUT" "Received Access-Accept"
echo "  [PASS] Test 1: radclient -> airdash-server RFC 5997 Status-Server (Message-Authenticator)"

# Test 2: UDP proxy + cross-secret re-keying (encrypt=1 User-Password & encrypt=2 Tunnel-Password)
OUT=$(printf 'User-Name = "alice@corp.example"\nUser-Password = "alice-secret"\nMessage-Authenticator = 0x00\n' \
  | radclient -x -r 1 -t 3 127.0.0.1:18121 auth client-edge-secret)
assert_contains "UDP Proxy Accept" "$OUT" "Received Access-Accept"
assert_contains "UDP Proxy Reply-Message" "$OUT" 'Reply-Message = "hello-from-freeradius"'
assert_contains "UDP Proxy encrypt=2 Tunnel-Password" "$OUT" 'Tunnel-Password:0 = "tunnel-secret-42"'
assert_contains "UDP Proxy Session-Timeout" "$OUT" "Session-Timeout = 3600"
echo "  [PASS] Test 2: radclient -> airdash-server -> freeradius UDP Access-Accept + cross-secret encrypt=1/2 re-keying"

# Test 3: UDP proxy Access-Reject propagation
OUT=$(printf 'User-Name = "rejectme@corp.example"\nUser-Password = "wrong"\nMessage-Authenticator = 0x00\n' \
  | radclient -x -r 1 -t 3 127.0.0.1:18121 auth client-edge-secret || true)
assert_contains "UDP Proxy Reject" "$OUT" "Received Access-Reject"
assert_contains "UDP Proxy Reject Reply-Message" "$OUT" 'Reply-Message = "denied-by-freeradius"'
echo "  [PASS] Test 3: radclient -> airdash-server -> freeradius Access-Reject propagation"

# Test 4: UDP Accounting-Request / Accounting-Response
OUT=$(printf 'User-Name = "alice@corp.example"\nAcct-Status-Type = Start\nAcct-Session-Id = "interop-sess-1"\n' \
  | radclient -x -r 1 -t 3 127.0.0.1:18131 acct client-edge-secret)
assert_contains "UDP Accounting-Response" "$OUT" "Received Accounting-Response"
echo "  [PASS] Test 4: radclient -> airdash-server -> freeradius UDP Accounting-Request/Response"

# Test 5: Full 3-implementation RadSec mTLS chain (radclient -> radsecproxy -> airdash-server -> freeradius)
OUT=$(printf 'User-Name = "alice@corp.example"\nUser-Password = "alice-secret"\nMessage-Authenticator = 0x00\n' \
  | radclient -x -r 1 -t 5 127.0.0.1:18122 auth radsecproxy-edge-secret)
assert_contains "RadSec mTLS Accept" "$OUT" "Received Access-Accept"
assert_contains "RadSec mTLS Reply-Message" "$OUT" 'Reply-Message = "hello-from-freeradius"'
assert_contains "RadSec mTLS Tunnel-Password" "$OUT" 'Tunnel-Password:0 = "tunnel-secret-42"'
echo "  [PASS] Test 5: radclient -> radsecproxy (RadSec mTLS RFC 6614) -> airdash-server -> freeradius"

# Test 6: RFC 5176 CoA-Request proxying with Event-Timestamp replay protection & Message-Authenticator
NOW_EPOCH="$(date +%s)"
OUT=$(printf 'User-Name = "alice@corp.example"\nAcct-Session-Id = "interop-sess-1"\nEvent-Timestamp = %s\nMessage-Authenticator = 0x00\n' "$NOW_EPOCH" \
  | radclient -x -r 1 -t 3 127.0.0.1:13791 coa client-edge-secret 2>&1 || true)
assert_contains "CoA-ACK" "$OUT" "Received CoA-ACK"
assert_contains "CoA Reply-Message" "$OUT" 'Reply-Message = "coa-acked-by-freeradius"'
echo "  [PASS] Test 6: radclient -> airdash-server -> freeradius RFC 5176 CoA-Request/CoA-ACK"

# Test 7: RFC 6613 TCP-to-UDP proxy bridging (airdash-client TCP -> airdash-server -> freeradius UDP)
OUT=$("$AIRDASH_CLIENT_BIN" -H 127.0.0.1 -P 12082 -T tcp -s client-edge-secret -m \
  -a 'User-Name = "alice@corp.example", User-Password = "alice-secret"')
assert_contains "TCP RFC 6613 Accept" "$OUT" "AccessAccept"
assert_contains "TCP Reply-Message" "$OUT" "hello-from-freeradius"
assert_contains "TCP Tunnel-Password" "$OUT" "0:tunnel-secret-42"
echo "  [PASS] Test 7: airdash-client (TCP RFC 6613) -> airdash-server -> freeradius (UDP)"

# Test 8: RFC 7930 >4096B TCP packet framing (airdash-client TCP -> airdash-server)
LONG_VAL="$(printf 'x%.0s' $(seq 1 200))"
BIG_ATTRS='User-Name = "big@rfc7930.local", User-Password = "alice-secret"'
for i in $(seq 1 22); do
  BIG_ATTRS="$BIG_ATTRS, Filter-Id = \"big-$i-$LONG_VAL\""
done
OUT=$("$AIRDASH_CLIENT_BIN" -H 127.0.0.1 -P 12082 -T tcp -t 3000 -r 0 -s client-edge-secret -m -a "$BIG_ATTRS")
assert_contains "RFC 7930 >4096B Accept" "$OUT" "AccessAccept"
assert_contains "RFC 7930 >4096B Authenticators" "$OUT" "resp-auth=valid, msg-auth=valid"
echo "  [PASS] Test 8: airdash-client -> airdash-server RFC 7930 >4096B TCP packet framing"

echo "==> [6/6] All 8 cross-implementation interop tests passed!"
