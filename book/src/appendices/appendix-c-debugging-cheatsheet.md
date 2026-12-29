# Appendix C: Wire-Level Debugging & Packet Capture Cheat Sheet

When a laptop cannot join 802.1X Wi-Fi or a RadSec federation peer drops packets, you want answers in minutes, not hours. This field guide pairs `tshark`/`tcpdump` captures with `airdash-client`, `airdash-ctl`, and trace-correlated logs.

---

## 1. Capturing & Decoding RADIUS with `tcpdump` & `tshark`

### Capture All RADIUS & RadSec Ports to a PCAP File

```bash
sudo tcpdump -i any -s 0 -w radius-debug.pcap \
  'udp port 1812 or udp port 1813 or udp port 3799 or tcp port 2082 or tcp port 2083'
```

### Live Decode with `tshark`

```bash
# Summary of RADIUS codes, Packet IDs, User-Name, and Error-Cause
tshark -i any -f "udp port 1812 or udp port 1813 or udp port 3799" \
  -Y radius \
  -T fields \
  -e frame.time_relative -e ip.src -e ip.dst -e radius.code -e radius.id \
  -e radius.User_Name -e radius.Error_Cause

# Inspect TLS SNI, ALPN ("radius/1.1" vs "radius/1.0"), and handshake alerts on RadSec
tshark -r radius-debug.pcap -Y "tcp.port == 2083 && tls.handshake" \
  -T fields -e ip.src -e ip.dst -e tls.handshake.extensions_server_name \
  -e tls.handshake.extensions_alpn_str -e tls.alert_message.desc
```

---

## 2. Testing End-to-End with `airdash-client`

Before blaming a NAS or upstream, reproduce the exact exchange with `airdash-client`:

```bash
# UDP Access-Request with Message-Authenticator (-m)
airdash-client --host 127.0.0.1 --port 1812 --transport udp \
  --secret quickstart-shared-secret-16b \
  --code auth -m \
  -a 'User-Name = "alice@example.com", User-Password = "secret"'

# RadSec TLS 1.3 Status-Server probe
airdash-client --host radsec.example.com --port 2083 --transport radsec \
  --ca-file /etc/airdash/ca.crt --cert-file /etc/airdash/client.crt --key-file /etc/airdash/client.key \
  --code status-server -m -a ""

# JSON output for scripting or diffing reply AVPs
airdash-client --host 127.0.0.1 --port 1812 --secret testing123 \
  --code auth -m --json \
  -a 'User-Name = "alice@example.com", User-Password = "secret"'
```

Sample `--json` output:

```json
{
  "response_code": "Access-Accept",
  "packet_id": 42,
  "attempts": 1,
  "elapsed_ms": 1.42,
  "response_auth_valid": true,
  "message_authenticator_valid": true,
  "attributes": [
    { "name": "Filter-Id", "value": "staff-vlan-100" },
    { "name": "Session-Timeout", "value": "3600" }
  ]
}
```

---

## 3. Common Failure Signatures

| Symptom | Most Likely Cause | How to Confirm & Fix |
|---|---|---|
| **Client times out; `airdash.packets.dropped{reason="unknown_client"}` increments** | Source IP does not match any `clients[].address` CIDR (or NAT changed the source IP). | Check `airdash-ctl client list` and compare with `tshark` `ip.src`. |
| **Client times out; `bad_authenticator` or `invalid_message_authenticator` drops** | Shared secret mismatch, or NAS omitted `Message-Authenticator` while `require_message_authenticator: true` (or `limit_proxy_state: true` with `Proxy-State`). | Verify `secret`/`secret_file` (or use dual-secret rotation); check `tshark -V` for Attribute 80 (`Message-Authenticator`). |
| **EAP-TLS / PEAP stalls mid-handshake after round 2** | MTU fragmentation on UDP (`max_fragment_size` too large), or `state_pinning` disabled / not shared across multi-node cluster. | Lower `eap.max_fragment_size` (e.g., `1024`), ensure `state_pinning: true`, and verify `cluster:` Valkey connectivity. |
| **RadSec handshake fails immediately with TLS alert** | Expired cert, missing CA chain, CRL/OCSP `revoked`, `san_dns` mismatch, or `require_alpn: true` against a legacy peer without ALPN. | Inspect `tls.alert_message.desc` in `tshark`, verify cert SANs with `openssl x509 -in peer.crt -noout -text`, and check `airdash-ctl reload-tls`. |
| **TCP/RadSec returns `Protocol-Error` (Code 52)** | `Error-Cause = 601`: reply exceeded `max_packet_length`; `Error-Cause = 404`: packet code disallowed for listener `role`. | Raise `max_packet_length` (up to `65535`) or send the packet to a listener with matching `role`. |
| **Reverse CoA / `dyn_auth_proxy` returns `CoA-NAK` (`502` or `506`)** | `502`: no live Reverse-CoA RadSec tunnel for that client; `506`: target upstream is `Dead` or administratively drained. | Check `airdash-ctl status` and `airdash-ctl session list`. |

---

## 4. Correlating Packet IDs, `Proxy-State` & OpenTelemetry Trace IDs

1. Grab the inbound `Packet ID` and `User-Name` (or `Acct-Session-Id`) from `tshark`.
2. Search structured access logs for that `User-Name` (or its HMAC hash when `pii_mode: hash`) and timestamp to pull the **`trace_id`**.
3. Open that `trace_id` in Grafana Tempo / Jaeger to see every child span — client auth, route match, `attr_filters` stripped attributes, LDAP/PostgreSQL query latency, and each concurrent `Airdash.Mux` upstream leg.

---

## 5. 60-Second Emergency Triage Checklist

```bash
# 1. Is the server alive, ready, and are upstreams healthy or drained?
airdash-ctl health
airdash-ctl ready
airdash-ctl status

# 2. Are packets being dropped, rate-limited, or rejected?
airdash-ctl metrics | grep -E 'airdash_packets_(received|sent|dropped|rate_limited)'

# 3. Is the accounting WAL backing up?
airdash-ctl acct-wal status

# 4. Is the YAML config valid before reloading?
airdash-server --check-config /etc/airdash/airdash.yaml
```

---

## Key Source References

- `docs/operations-guide.md`
- `packages/airdash-client/app/Main.hs`
- `packages/airdash-ctl/src/Airdash/Ctl.hs`
