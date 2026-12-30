# Chapter 8: RadSec, TLS 1.3 & RADIUS/1.1 (RFC 9765)

Moving RADIUS from UDP to **RadSec** (RADIUS over TLS, RFC 6614 and `draft-ietf-radext-radiusdtls-bis`) solves UDP's structural weaknesses in one stroke: full confidentiality for every attribute (not just `User-Password`), mutual X.509 certificate authentication instead of static shared secrets, reliable TCP framing with packets up to 65,535 octets (RFC 7930), and a clean path to zero-MD5 **RFC 9765 RADIUS/1.1**.

Airdash implements its entire TLS 1.2/1.3, X.509 identity matching, CRL/OCSP revocation, and RADIUS/1.1 stack in **100% pure Haskell** with zero OpenSSL C-FFI dependencies.

## 1. RadSec Server & Client TLS Configuration (RFC 6614 / RFC 9325)

Airdash enforces RFC 9325 TLS recommendations by default: minimum TLS 1.2 (`min_version: "1.2"`), strict certificate verification (`insecure_skip_verify: false`), and mandatory mutual TLS (`require_client_cert: true`) on RadSec listeners.

### RadSec Listener and Upstream Example

```yaml
listeners:
  - name: radsec-edge
    host: "0.0.0.0"
    port: 2083
    transport: radsec
    role: radsec
    max_packet_length: 16384
    tls:
      cert_file: /etc/airdash/certs/server.crt
      key_file: /etc/airdash/certs/server.key
      ca_file: /etc/airdash/certs/federation-ca.crt
      crl_file: /etc/airdash/certs/federation.crl
      require_client_cert: true
      min_version: "1.3"
      alpn_protocols: ["radius/1.1", "radius/1.0"]
      require_alpn: false
      ocsp_enabled: true
      ocsp_fail_mode: soft_fail
      ocsp_timeout_ms: 3000

upstreams:
  - id: partner-radsec
    host: radsec.partner.example.com
    port: 2083
    transport: radsec
    # secret omitted -> defaults to "radsec" per RFC 6614 §3.4.3
    min_pool_size: 1
    max_pool_size: 8
    max_packet_length: 16384
    tls:
      ca_file: /etc/airdash/certs/federation-ca.crt
      cert_file: /etc/airdash/certs/client.crt
      key_file: /etc/airdash/certs/client.key
      server_name: radsec.partner.example.com
      crl_file: /etc/airdash/certs/federation.crl
      min_version: "1.3"
      alpn_protocols: ["radius/1.1", "radius/1.0"]
      require_alpn: false
```

### `tls:` Fields Reference

| Field | Default | Purpose |
|---|---|---|
| `cert_file`, `key_file` | — | PEM certificate chain and private key presented by the listener or upstream client. |
| `ca_file` | — | PEM trust anchor bundle used to validate peer certificates. |
| `require_client_cert` | `true` | Enforce mutual TLS (mTLS) on RadSec listeners. |
| `min_version` | `"1.2"` | Minimum TLS version (`"1.2"`/`tls12` or `"1.3"`/`tls13`). |
| `server_name` | upstream `host` | Explicit TLS SNI and hostname verification override for outbound RadSec connections. |
| `alpn_protocols` | `["radius/1.0"]` | Ordered list of ALPN identifiers offered or accepted (`"radius/1.1"`, `"radius/1.0"`). |
| `require_alpn` | `false` | Reject peers that fail to negotiate one of `alpn_protocols` (leave `false` for legacy RFC 6614 interop; set `true` for strict RADIUS/1.1). |
| `crl_file` | — | Path to a PEM or DER X.509 CRL bundle (requires `ca_file`). |
| `ocsp_enabled` | `false` | Enable active HTTP RFC 6960 OCSP revocation checks against the cert's AIA URL or `ocsp_responder_url`. |
| `ocsp_responder_url` | — | Optional explicit HTTP(S) OCSP responder URL overriding the certificate's AIA extension. |
| `ocsp_fail_mode` | `soft_fail` | Behaviour on OCSP network/timeout errors (`soft_fail` or `hard_fail`). An explicit `revoked` response **always** rejects. |
| `ocsp_timeout_ms` | `3000` | HTTP OCSP responder timeout in milliseconds. |
| `insecure_skip_verify` | `false` | Disable server certificate verification (testing only — never use in production). |

## 2. X.509 Identity Matching & CRL/OCSP Revocation

![RadSec mTLS identity matching and CRL/OCSP revocation pipeline](../images/mtls-cert-revocation.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A left-to-right verification pipeline for RadSec mTLS peers. A peer presents its X.509 leaf and chain during a TLS 1.3 handshake with RFC 9325 ciphers. Airdash verifies the CA chain and validity dates against ca_file, then runs two checks: CRL and OCSP revocation status (with configurable fail_closed or fail_open policy) and CertMatch identity rules (Subject CN, RFC 6125 SAN DNS, SAN URI, SAN IP, or normalised SHA-256 fingerprint). Passing peers are bound to their ClientDef; failures close the connection with unauthorised_cert.

</details>

With mTLS enabled, authenticating a RadSec client solely by source IP is brittle — roaming proxies and cloud gateways frequently sit behind NAT or dynamic IPs. Airdash lets you match RadSec clients directly by their verified X.509 leaf certificate in `clients:` (`Airdash.Transport.CertMatch`):

```yaml
clients:
  - id: partner-east
    name: Partner East RadSec Gateway
    address: "*"
    cert_match:
      san_dns:
        - "*.radsec.partner.example.com"
      san_uri:
        - "urn:radsec:partner-east"

  - id: pinned-gateway
    name: Pinned Appliance
    cert_sha256: "sha256:9f:86:d0:81:88:4c:7d:65:9a:2f:ea:a0:c5:5a:d0:15:a3:bf:4f:1b:2b:0b:82:2c:d1:5d:6c:15:b0:f0:0a:08"
```

### Matching Rules

- **Nested vs. Flat Syntax:** Use either a nested `cert_match:` block (`subject_cn`/`cn`, `san_dns`, `san_uri`, `san_ip`, `sha256`) or flat `cert_*` fields (`cert_cn`, `cert_san_dns`, `cert_san_uri`, `cert_san_ip`, `cert_sha256`) — the two forms cannot be mixed on the same client.
- **Boolean Logic:** Every non-empty field must match (**logical AND** across fields), and any value within a field's list satisfies that field (**logical OR** within a list).
- **RFC 6125 Wildcards:** `san_dns` matches case-insensitively and supports single-label leading wildcards (`*.partner.example.com` matches `rad1.partner.example.com`, but **not** `a.b.partner.example.com`).
- **Certificate Defaults:** When a client defines certificate matching, `address` defaults to `"*"` and `secret` defaults to `"radsec"`.

### Revocation Checking (CRL & OCSP)

During every TLS handshake, Airdash validates the peer certificate chain against `ca_file`, checks any configured `crl_file` (verifying CRL signatures against the CA store), and — when `ocsp_enabled: true` — performs an RFC 6960 HTTP OCSP check with response caching (`Airdash.Transport.Revocation`). If a certificate is listed in the CRL or returns OCSP `revoked`, the TLS handshake fails immediately before any RADIUS packet is accepted.

## 3. Zero-Downtime Certificate Rotation

Short-lived certificates (Let's Encrypt, ACME, Vault PKI, SPIFFE) require frequent rotation without dropping live 802.1X or roaming sessions. Airdash supports three zero-downtime rotation triggers:

1. **`SIGUSR1` (TLS-Only Hot Reload):**
   ```bash
   kill -USR1 "$(pidof airdash-server)"
   ```
   Re-reads all listener and upstream `cert_file`, `key_file`, `ca_file`, and `crl_file` files from disk and atomically swaps the active TLS contexts (`TVar`). Existing RadSec connections continue uninterrupted; all new handshakes immediately use the rotated certificates and updated CRLs. If any file is malformed or mismatched, Airdash logs the error and **keeps the previous working TLS context intact**.
2. **`SIGHUP` (Full Config + TLS Reload):**
   Reloads `airdash.yaml`, routes, clients, upstreams, and TLS certificates together after validating the new configuration.
3. **Admin API / `airdash-ctl`:**
   Trigger a TLS-only reload remotely over mTLS (covered in Chapter 15) directly from your certbot/ACME deploy hook.

## 4. RFC 7930 Large Packets, `Protocol-Error` (Code 52) & RFC 9765 RADIUS/1.1

### Large Packets (RFC 7930) & `Protocol-Error` (Code 52)

UDP RADIUS is permanently capped at 4,096 octets, which causes fragmentation failures on large EAP-TLS certificate chains or SAML/VSA payloads. Over TCP and RadSec, Airdash supports **RFC 7930** stream packets up to **65,535 octets** (`security.max_stream_packet_length`, overridable per listener and per upstream via `max_packet_length`).

When `security.enable_protocol_error: true` *(default)* is active on TCP or RadSec:

- If a reply exceeds the peer's maximum packet length, Airdash returns a signed **RFC 7930 `Protocol-Error` (Code 52)** with `Error-Cause = 601` (`Response-Too-Big`) instead of silently dropping the packet and forcing a multi-second timeout.
- If an authenticated request arrives with a packet code disallowed for the listener role, Airdash returns `Protocol-Error` with `Error-Cause = 404` (`Invalid-Request`).
- Unauthenticated requests are always silently discarded (never answered with `Protocol-Error`).

### RFC 9765 RADIUS/1.1 & Transparent Protocol Bridging

**RFC 9765 (RADIUS/1.1)** modernises RADIUS over TLS 1.3 by negotiating the ALPN token **`"radius/1.1"`**:

- **Zero MD5 on the wire:** Eliminates the MD5 Response Authenticator, `Message-Authenticator` HMAC-MD5, and MD5 password obfuscation — relying entirely on TLS 1.3 AEAD encryption and integrity.
- **No 8-bit packet-ID ceiling:** Removes the 256-in-flight-ID limit per connection.

To enable dual-mode negotiation (preferring RADIUS/1.1 with RADIUS/1.0 fallback for older peers), configure:

```yaml
tls:
  min_version: "1.3"
  alpn_protocols: ["radius/1.1", "radius/1.0"]
  require_alpn: false
```

To require strict zero-MD5 RADIUS/1.1 (mandatory in `security.fips_mode: true`):

```yaml
tls:
  min_version: "1.3"
  alpn_protocols: ["radius/1.1"]
  require_alpn: true
```

**Transparent 1.0 ↔ 1.1 Bridging:** When an inbound request arrives on UDP or RadSec RADIUS/1.0 and routes to a RADIUS/1.1 upstream (or vice versa), Airdash automatically bridges the wire format (`bridgeRequestTo11` / `bridgeResponseTo10` in `Network.Radius'.Crypto`), stripping or regenerating `Message-Authenticator`, re-encrypting or decrypting password/MPPE attributes, and preserving `Proxy-State`.

![Diagram showing Airdash bridging a legacy RADIUS/1.0 client using MD5 and Message-Authenticator to a zero-MD5 RFC 9765 RADIUS/1.1 upstream over TLS 1.3](../images/radsec-radius11-bridge.svg)

<details>
<summary>Text description of the RADIUS/1.0 to RADIUS/1.1 bridging diagram</summary>

Three components appear from left to right with bidirectional arrows between them:

1. **Legacy NAS / Proxy (RADIUS/1.0):** Speaks UDP/1812 or RadSec 1.0 using MD5 Response Authenticator, `Message-Authenticator` (Attr 80), and 8-bit Packet IDs (`0..255`).
2. **Airdash Gateway:** Runs `bridgeRequestTo11` and `bridgeResponseTo10`, decrypting and re-encrypting secrets, stripping or regenerating Attribute 80, and preserving `Proxy-State`.
3. **FIPS / Modern IdP (ALPN `"radius/1.1"`):** Speaks RadSec TLS 1.3 on TCP/2083 with zero MD5 on the wire, TLS 1.3 AEAD integrity, and no 256-ID ceiling.

</details>

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-common/src/Airdash/Common/Types.hs` — `TlsConfig`, `TlsMinVersion`, `OcspFailMode`, `defaultRadSecAlpn`
- `packages/airdash-common/src/Airdash/Common/Tls.hs` — Pure-Haskell TLS 1.2/1.3 parameter builder and ALPN negotiation
- `packages/airdash-server/src/Airdash/Transport/RadSec.hs` — RadSec listener/client pools, `SIGUSR1` atomic TLS reload, and RADIUS/1.1 framing
- `packages/airdash-server/src/Airdash/Transport/CertMatch.hs` — X.509 CN, DNS/URI/IP SAN, and SHA-256 fingerprint matching
- `packages/airdash-server/src/Airdash/Transport/Revocation.hs` — CRL signature verification and cached RFC 6960 HTTP OCSP client
- `packages/radius-prime/src/Network/Radius'/Crypto.hs` — RFC 9765 RADIUS/1.1 ↔ RADIUS/1.0 bridging

</details>

Static RadSec peering works well when you know every partner ahead of time. Chapter 9 puts RadSec together with RFC 7585 DNS discovery to connect dynamically to eduroam and WBA OpenRoaming federations.
