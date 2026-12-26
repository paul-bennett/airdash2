# Migrating to Airdash from FreeRADIUS and `radsecproxy`

This guide maps common **FreeRADIUS** (`3.x`) and **`radsecproxy`** configurations directly to **Airdash** YAML, covers dictionary and secret compatibility, and provides a zero-risk **traffic-shadowing canary** recipe so you can validate Airdash against live production traffic before cutting over.

---

## 1. Migrating from FreeRADIUS

### 1.1 Clients (`clients.conf` → `clients:`)

**FreeRADIUS (`clients.conf`):**
```text
client campus-edge {
    ipaddr = 10.0.0.0/8
    secret = super-strong-edge-secret
    require_message_authenticator = yes
}
```

**Airdash (`airdash.yaml`):**
```yaml
security:
  require_message_authenticator: true   # Blast-RADIUS (CVE-2024-3596) default
  limit_proxy_state: true

clients:
  - id: campus-edge
    name: Campus Edge NAS
    address: 10.0.0.0/8
    secret_file: /etc/airdash/secrets/campus-edge.secret   # or secret_env: EDGE_SECRET
```

> **Tip:** Airdash enforces Blast-RADIUS `Message-Authenticator` protections out of the box and supports `secret_file:` and `secret_env:` so secrets never need to live in YAML.

---

### 1.2 Home Servers, Pools & Realms (`proxy.conf` → `upstreams:` + `routes:`)

**FreeRADIUS (`proxy.conf`):**
```text
home_server idp1 {
    type = auth
    ipaddr = 10.10.1.10
    port = 1812
    secret = upstream-secret-1
    status_check = status-server
    check_interval = 5
}

home_server idp2 {
    type = auth
    ipaddr = 10.10.1.11
    port = 1812
    secret = upstream-secret-2
    status_check = status-server
    check_interval = 5
}

home_server_pool corp_pool {
    type = client-balance
    home_server = idp1
    home_server = idp2
}

realm corp.example {
    auth_pool = corp_pool
    nostrip
}
```

**Airdash (`airdash.yaml`):**
```yaml
upstreams:
  - id: idp1
    host: 10.10.1.10
    port: 1812
    transport: udp
    secret_file: /etc/airdash/secrets/idp1.secret
    timeout_ms: 3000
    retries: 2
    status_server_probe:
      enabled: true
      interval_ms: 5000
      timeout_ms: 2000
      unhealthy_threshold: 3
      revival_count: 2

  - id: idp2
    host: 10.10.1.11
    port: 1812
    transport: udp
    secret_file: /etc/airdash/secrets/idp2.secret
    timeout_ms: 3000
    retries: 2
    status_server_probe:
      enabled: true
      interval_ms: 5000
      timeout_ms: 2000
      unhealthy_threshold: 3
      revival_count: 2

routes:
  - name: corp-auth
    match:
      packet_codes: [access-request]
      realm_suffix: corp.example
    action:
      type: load_balance
      strategy: consistent_hash   # or weighted_round_robin / failover
      targets: [idp1, idp2]
      strip_decoration: false     # matches FreeRADIUS `nostrip`
      state_pinning: true         # pins Access-Challenge State to winning upstream
      proxy_state: true
```

---

### 1.3 Attribute Filtering (`mods-available/attr_filter` → `attr_filters:`)

**FreeRADIUS (`mods-config/attr_filter/post-proxy`):**
```text
DEFAULT
    User-Name =* ANY,
    Reply-Message =* ANY,
    Session-Timeout =* ANY,
    Chargeable-User-Identity =* ANY,
    EAP-Message =* ANY,
    State =* ANY,
    Message-Authenticator =* ANY
```

**Airdash (`airdash.yaml`):**
```yaml
attr_filters:
  roaming-boundary:
    request:
      deny: [Framed-IP-Address, Filter-Id]
    reply:
      allow:
        - User-Name
        - Reply-Message
        - Session-Timeout
        - Chargeable-User-Identity
        - EAP-Message
        - State
        - Message-Authenticator

routes:
  - name: partner-roaming
    match:
      packet_codes: [access-request]
      realm_suffix: partner.example
    attr_filter: roaming-boundary
    action:
      type: mux
      targets: [partner-radsec]
```

> **Note:** Protocol-critical attributes (`Proxy-State`, `Message-Authenticator`, `EAP-Message`, `State`) are always protected from accidental stripping unless explicitly overridden. Named profiles can be attached to any **client**, **route**, or **upstream**, and every stripped attribute increments the `airdash.attr_filter.stripped` Prometheus/OTel counter.

---

### 1.4 Local Users (`mods-config/files/authorize` → `backends:` + `type: authenticate`)

Airdash supports PAP and RFC 2865 §5.3 CHAP against YAML/JSON file backends with modern constant-time password KDF verification (**Argon2id**, **scrypt**, **PBKDF2-SHA256**, **PBKDF2-SHA512**, **bcrypt**, and salted SHA-256).

**FreeRADIUS (`users`):**
```text
alice@corp.example  Crypt-Password := "$2b$12$..."
    Session-Timeout := 3600,
    Filter-Id := "corp-vlan-100"
```

**Airdash (`users.yaml` + `airdash.yaml`):**
```yaml
# users.yaml
users:
  alice@corp.example:
    password_hash: "$argon2id$v=19$m=65536,t=3,p=1$..."   # also accepts $2b$..., $scrypt$..., $pbkdf2-sha256$...
    reply_attrs:
      Session-Timeout: "3600"
      Filter-Id: "corp-vlan-100"
```

```yaml
# airdash.yaml
backends:
  - id: local-users
    type: file
    path: /etc/airdash/users.yaml

routes:
  - name: local-auth
    match:
      packet_codes: [access-request]
      realm_suffix: corp.example
    action:
      type: authenticate
      backend: local-users
```

---

### 1.5 Durable Accounting (`mods-available/detail` → `detail_wal:`)

Replace FreeRADIUS's `detail` file + `buffered-sql` reader with Airdash's crash-safe segmented accounting WAL and store-and-forward replay queue:

```yaml
detail_wal:
  enabled: true
  directory: /var/lib/airdash/acct-wal
  segment_size_bytes: 16777216
  max_disk_bytes: 1073741824
  fsync_mode: per_write
  replay_interval_ms: 2000
  replay_batch_size: 64
```

Inspect queue depth or trigger an immediate replay using `airdash-ctl`:
```bash
airdash-ctl -u https://127.0.0.1:9091 acct-wal status
airdash-ctl -u https://127.0.0.1:9091 acct-wal flush
```

---

### 1.6 Dictionaries & CLI Tools

- **Dictionaries:** `proto-dict` natively parses standard FreeRADIUS dictionary syntax (`VENDOR`, `BEGIN-VENDOR`, `BEGIN-TLV`, `ATTRIBUTE`, `VALUE`, `$INCLUDE`, `$INCLUDE-`). Airdash ships with bundled RFC and major vendor dictionaries (Cisco, Juniper, Aruba, 3GPP, Mikrotik, Microsoft). Load custom vendor files via `dictionaries: [/etc/airdash/dictionary.custom]`.
- **`radclient` → `airdash-client`:**
  ```bash
  # FreeRADIUS radclient
  echo 'User-Name="alice@corp.example", User-Password="secret", Message-Authenticator=0x00' \
    | radclient -x 127.0.0.1:1812 auth testing123

  # Airdash equivalent (also supports -T tcp and -T radsec / RADIUS/1.1)
  airdash-client -H 127.0.0.1 -P 1812 -s testing123 -m \
    -a 'User-Name = "alice@corp.example", User-Password = "secret"'
  ```

---

## 2. Migrating from `radsecproxy`

### 2.1 Listeners, TLS & Certificate Identity Matching

**`radsecproxy.conf`:**
```text
ListenUDP *:1812
ListenTLS *:2083

tls eduroam-tls {
    CACertificateFile /etc/radsecproxy/ca.pem
    CertificateFile /etc/radsecproxy/server.pem
    CertificateKeyFile /etc/radsecproxy/server.key
}

client peer_idp {
    host 198.51.100.0/24
    type tls
    tls eduroam-tls
    matchCertificateAttribute SubjectAltName:DNS:/^idp\.partner\.edu$/
}
```

**Airdash (`airdash.yaml`):**
```yaml
listeners:
  - name: auth-udp
    host: "0.0.0.0"
    port: 1812
    transport: udp
    role: auth
  - name: radsec-tls
    host: "0.0.0.0"
    port: 2083
    transport: radsec
    role: radsec
    tls:
      cert_file: /etc/airdash/server.pem
      key_file: /etc/airdash/server.key
      ca_file: /etc/airdash/ca.pem
      require_client_cert: true
      alpn: ["radius/1.1", "radius/1.0"]   # negotiates RFC 9765 RADIUS/1.1 or RFC 6614 RadSec

clients:
  - id: peer-idp
    name: Partner IdP
    address: 198.51.100.0/24
    cert_san_dns: idp.partner.edu
    secret: radsec
```

### 2.2 Dynamic Peer Discovery (`dynamicLookupCommand` → Native RFC 7585)

Instead of shelling out to `naptr-eduroam.sh` via `radsecproxy`'s `dynamicLookupCommand`, Airdash implements **RFC 7585 DNS NAPTR/SRV discovery** natively in-process with TTL caching, negative caching, and a bounded RadSec connection pool:

```yaml
dynamic_discovery:
  enabled: true
  resolvers: ["127.0.0.53:53"]
  dns_timeout_ms: 2000
  min_ttl_seconds: 30
  max_ttl_seconds: 3600
  max_dynamic_peers: 256
  tls:
    ca_file: /etc/airdash/eduroam-ca.pem
    cert_file: /etc/airdash/client.pem
    key_file: /etc/airdash/client.key

routes:
  - name: roaming-dynamic-radsec
    match:
      packet_codes: [access-request]
    action:
      type: dynamic_discovery
      fallback_target: national-flr-radsec
```

For turnkey **eduroam** and **WBA OpenRoaming / Passpoint** deployments (including RFC 5580 `Operator-Name`, RFC 7542 anonymous outer NAI privacy, and RFC 4372 CUI correlation), see the ready-to-use templates in [`examples/eduroam-proxy.yaml`](../examples/eduroam-proxy.yaml) and [`examples/openroaming-proxy.yaml`](../examples/openroaming-proxy.yaml).

---

## 3. Zero-Risk Traffic-Shadowing Canary Migration Recipe

Airdash's concurrent fan-out multiplexer (`type: mux`) lets you deploy Airdash in front of your existing FreeRADIUS or `radsecproxy` fleet and **mirror 100% of live production traffic** to your new candidate backend while keeping your legacy server authoritative for every NAS reply.

```yaml
upstreams:
  - id: legacy-freeradius
    host: 10.20.0.10
    port: 1812
    transport: udp
    secret_file: /etc/airdash/secrets/legacy.secret
    timeout_ms: 3000
    retries: 2

  - id: candidate-new-aaa
    host: 10.20.0.20
    port: 2083
    transport: radsec
    timeout_ms: 3000
    retries: 1
    tls:
      ca_file: /etc/airdash/ca.pem
      cert_file: /etc/airdash/client.pem
      key_file: /etc/airdash/client.key

routes:
  - name: canary-shadow-auth
    match:
      packet_codes: [access-request]
    action:
      type: mux
      targets: [legacy-freeradius, candidate-new-aaa]
      response_policy:
        type: primary_only
        primary: legacy-freeradius          # NAS always gets the legacy reply
      post_decision:
        mode: drain_in_background           # candidate finishes async without adding latency
        max_concurrent: 128
      state_pinning: true
      proxy_state: true
```

### Step-by-Step Cutover Procedure

1. **Validate configuration offline:**
   ```bash
   airdash-server --check-config /etc/airdash/airdash.yaml
   ```
2. **Start shadowing:** Point a subset of NAS devices (or VIP traffic) at Airdash with `primary: legacy-freeradius` and `drain_in_background`.
3. **Compare outcomes in Prometheus & OpenTelemetry:**
   - Compare `airdash_upstream_requests_total{upstream="legacy-freeradius",code=...}` vs `upstream="candidate-new-aaa"`.
   - Inspect latency histograms (`airdash_upstream_duration_ms`) and trace spans in Grafana/Tempo for any attribute or policy divergence.
4. **Promote candidate with zero downtime:**
   - Update `primary: candidate-new-aaa` (or remove `legacy-freeradius` from `targets`).
   - Reload atomically without dropping sockets or in-flight requests:
     ```bash
     airdash-ctl -u https://127.0.0.1:9091 reload
     # or: systemctl reload airdash-server
     ```
5. **Drain and decommission legacy upstream:**
   ```bash
   airdash-ctl -u https://127.0.0.1:9091 upstream drain legacy-freeradius
   airdash-ctl -u https://127.0.0.1:9091 status
   ```

---

## 4. Pre-Cutover Verification Checklist

- [ ] `airdash-server --check-config /etc/airdash/airdash.yaml` exits `0` with no security warnings.
- [ ] Run the automated FreeRADIUS + `radsecproxy` wire interoperability suite (`tests/interop/run-interop.sh`) against your target environment.
- [ ] Verify `/readyz` and `/metrics` endpoints are scraped by your monitoring stack.
- [ ] Verify `airdash-ctl status`, `airdash-ctl reload`, and (if WAL is enabled) `airdash-ctl acct-wal status`.
- [ ] Confirm `SIGHUP` certificate/config hot-reload works cleanly under `systemd` (`systemctl reload airdash-server`).
