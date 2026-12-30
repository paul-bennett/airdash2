# Chapter 11: Pure-Haskell 802.1X EAP Termination

Enterprise Wi-Fi (WPA2-Enterprise / WPA3-Enterprise) and wired 802.1X ports authenticate laptops, phones, and IoT devices using **EAP (Extensible Authentication Protocol, RFC 3748)** encapsulated inside RADIUS `EAP-Message` (Attr 79) attributes (RFC 3579).

Airdash includes a **100% pure-Haskell local EAP server** (`type: eap`) supporting **EAP-TLS** (TLS 1.2 & TLS 1.3), **EAP-TTLSv0**, **PEAPv0 / EAP-MSCHAPv2**, and **EAP-PWD (Group 19 NIST P-256)** — with zero OpenSSL C-FFI dependencies and automatic **RFC 3079** `MS-MPPE-Send-Key` / `MS-MPPE-Recv-Key` derivation.

## 1. Configuring `type: eap` & Architecture of In-Memory TLS Tunnels

A local EAP route terminates EAP directly on Airdash instead of proxying `EAP-Message` to an upstream RADIUS server:

```yaml
routes:
  - name: local-8021x-eap
    match:
      packet_codes: [access-request]
      realm_suffix: campus.example.com
    action:
      type: eap
      default_method: eap-tls
      allowed_methods:
        - eap-tls
        - eap-ttls
        - peap
        - eap-pwd
      backend: campus-users
      max_fragment_size: 1024
      session_ttl_seconds: 60
      max_sessions: 8192
      require_client_cert: true
      tls:
        cert_file: /etc/airdash/eap-server.crt
        key_file: /etc/airdash/eap-server.key
        ca_file: /etc/airdash/client-ca.crt
        require_client_cert: true
      cert_match:
        san_dns: ["*.campus.example.com"]
```

### How Airdash Runs TLS Inside RADIUS Packets

Unlike HTTPS or RadSec, EAP-TLS, EAP-TTLS, and PEAP do not run over a TCP socket — TLS handshake records are fragmented across a sequence of RADIUS `Access-Request` / `Access-Challenge` packets inside `EAP-Message` (Attr 79) AVPs (chunked into ≤253-octet pieces per RFC 3579).

`Airdash.EAP.Server` bridges the two worlds purely in memory:

![Diagram of Airdash local 802.1X EAP termination showing EAPOL frames flowing through a NAS into Airdash's fragmenter, in-memory TLS pipe, and MPPE key exporter](../images/eap-in-memory-tls.svg)

<details>
<summary>Text description of the local 802.1X EAP termination diagram</summary>

Three participants communicate left to right:

1. **Supplicant (Laptop / Phone):** Exchanges 802.1X EAPOL frames with the NAS / WLC.
2. **NAS / WLC:** Encapsulates EAPOL frames into RADIUS `EAP-Message` (Attr 79) attributes, sending `Access-Request` + `State` to Airdash and receiving `Access-Challenge` or `Access-Accept` with encrypted MPPE keys.
3. **Airdash (`type: eap`):** Contains three internal layers:
   - **Fragmenter & Bounded State Store** (`max_fragment_size: 1024 B`, `State` Attr 24, `max_sessions`).
   - **In-Memory TLS 1.2/1.3 Pipe (STM)** running `cert_match` for EAP-TLS or forwarding inner PAP/MS-CHAPv2 credentials to the configured Backend.
   - **RFC 5216 / 9190 MSK to RFC 3079 MPPE Key Export** producing `MS-MPPE-Send-Key` and `MS-MPPE-Recv-Key`.

</details>

1. **In-Memory TLS Pipes:** When a supplicant starts a TLS-based EAP method, Airdash spawns an in-memory `Network.TLS` backend backed by STM channels (`TBQueue` / `TVar`) instead of a network socket.
2. **Bounded Session Store (`max_sessions` & `session_ttl_seconds`):** Each active multi-round handshake is keyed by a cryptographically random RADIUS `State` (Attr 24) token in a bounded session table (default `max_sessions: 8192`, `session_ttl_seconds: 60`). Expired or abandoned handshakes are evicted automatically so half-open 802.1X floods cannot exhaust memory.
3. **Fragmentation & Reassembly (`max_fragment_size`):** Outbound TLS records (such as server certificate chains) larger than `max_fragment_size` (default `1024` bytes, keeping total UDP RADIUS packets well below standard 1500-byte MTUs) are split with the RFC 5216 `L` (Length Included) and `M` (More Fragments) flags and reassembled symmetrically on inbound client flights.

> **Gotcha:** If EAP-TLS handshakes stall right after the server sends its certificate chain over UDP, check `max_fragment_size`. VPN/GRE tunnels and some campus switches have effective MTUs below 1400 bytes; lowering `max_fragment_size` to `1000` (or `900` over IPsec) prevents silent IP-fragmentation drops.

### `type: eap` Fields Reference

| Field | Default | Purpose |
|---|---|---|
| `default_method` | `eap-tls` | First EAP method offered after `EAP-Response/Identity` (`eap-tls`/`tls`, `eap-ttls`/`ttls`, `peap`/`peapv0`, `eap-pwd`/`pwd`). |
| `allowed_methods` | all four | Methods permitted when a supplicant counters with `EAP-NAK` (Type 3). |
| `tls` | — | Server certificate, private key, and (for EAP-TLS) client CA trust anchor / CRL / OCSP settings. |
| `backend` | — | Optional `backends:` ID for inner TTLS/PEAP/PWD credential verification and reply attribute lookup. |
| `max_fragment_size` | `1024` | Maximum TLS-EAP fragment payload size in bytes. |
| `session_ttl_seconds` | `60` | Idle expiry for in-progress EAP handshakes. |
| `max_sessions` | `8192` | Maximum concurrent in-progress EAP sessions. |
| `require_client_cert` | `true` | Require mutual client X.509 certificate for EAP-TLS. |
| `cert_match` | — | Optional X.509 `CertMatchConfig` (`subject_cn`, `san_dns`, `san_uri`, `san_ip`, `sha256`) enforced on EAP-TLS client certificates. |

## 2. EAP-TLS (RFC 5216 & RFC 9190)

**EAP-TLS** (EAP Type 13) is the gold standard for 802.1X because both the server and client authenticate with X.509 certificates and no passwords ever traverse the network:

- **TLS 1.2 (RFC 5216) & TLS 1.3 (RFC 9190):** Airdash negotiates TLS 1.2 or TLS 1.3 automatically based on `tls.min_version` and the supplicant's capabilities.
- **Certificate Validation & Identity Matching:** Client certificates are verified against `tls.ca_file` (plus optional CRL/OCSP checks) and matched against `cert_match:` (`san_dns`, `subject_cn`, `san_uri`, `san_ip`, `sha256`). If `backend:` is also configured, Airdash can fetch user-specific reply attributes (such as VLAN `Tunnel-Private-Group-Id` or `Filter-Id`) after certificate verification succeeds.
- **RFC 5216 / RFC 9190 MSK Key Export:** Upon TLS handshake completion, Airdash derives the 64-byte Master Session Key (MSK) using:
  - **TLS 1.2:** PRF (`deriveEapTls12Msk` with `"client EAP encryption"`)
  - **TLS 1.3:** RFC 9190 `EXPORTER_EAP_TLS_Key_Material` via `HKDF-Expand-Label` (`deriveEapTls13Msk`)
  The 64-byte MSK is split via `splitMskToMppeKeys` into 32-byte `MS-MPPE-Recv-Key` and `MS-MPPE-Send-Key`, encrypted per RFC 3079, and returned in `Access-Accept` alongside `EAP-Success`.

## 3. EAP-TTLSv0 (RFC 5281) & PEAPv0 / EAP-MSCHAPv2

When client certificates are impractical (BYOD devices, guest onboarding, or password-based directories), tunneled EAP methods establish a server-authenticated TLS tunnel first and run password authentication inside it:

### EAP-TTLSv0 (EAP Type 21, RFC 5281)

1. Server authenticates to the supplicant using `tls.cert_file` / `tls.key_file` (no client certificate required).
2. Inside the encrypted TLS tunnel, the supplicant sends **Diameter-formatted AVPs** carrying inner **PAP**, **CHAP**, or **MS-CHAPv2** credentials.
3. Airdash verifies the inner credentials against `backend:` (meaning **EAP-TTLS/PAP works with Argon2id, scrypt, PBKDF2, bcrypt, or LDAP bind!**), derives the MSK from the outer TLS tunnel, and emits `Access-Accept` with encrypted MPPE keys and the user's reply attributes.

### PEAPv0 / EAP-MSCHAPv2 (EAP Type 25 + Inner Type 26)

1. Server establishes a TLS tunnel (PEAPv0).
2. Inside the tunnel, Airdash runs **EAP-MSCHAPv2** (EAP Type 26) — challenge, peer response, mutual `S=` authenticator verification, and inner EAP-Success — against `backend:` (which must supply a cleartext password or `{nt}<32-hex>` NT-hash).
3. Airdash derives the outer PEAP MSK, attaches encrypted `MS-MPPE-Send-Key` / `MS-MPPE-Recv-Key`, and replies with `Access-Accept`.

## 4. EAP-PWD (RFC 5931) & EAP-NAK Negotiation

### EAP-PWD (EAP Type 52, RFC 5931)

**EAP-PWD** is a password-authenticated key exchange (PAKE) that requires **no X.509 certificates at all** while resisting offline dictionary attacks. `Airdash.EAP.PWD` implements RFC 5931 **Group 19 (NIST P-256)** in pure Haskell:

1. **ID Exchange:** Server sends salt, token, and Group 19 parameters; supplicant confirms identity.
2. **Commit Exchange:** Both sides derive the password element `PWE` on P-256 via hunt-and-peck and exchange ephemeral scalar/element commitments.
3. **Confirm Exchange:** Both sides derive the shared secret and verify mutual confirmation digests; on match, Airdash derives the 64-byte MSK and delivers encrypted MPPE keys in `Access-Accept`.

*(Note: Because EAP-PWD derives `PWE` directly from the password, the backend must store cleartext passwords for EAP-PWD users.)*

### EAP-NAK Negotiation

When a supplicant connects, Airdash offers `default_method` (for example, `eap-tls`) after receiving `EAP-Response/Identity`. If the supplicant does not support `default_method`, it replies with an **`EAP-Response/NAK` (Type 3)** listing its preferred EAP type(s). Airdash selects the first mutually supported method in `allowed_methods` and starts that handshake cleanly, or responds with `EAP-Failure` + `Access-Reject` if no allowed method matches.

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/EAP/Types.hs` — RFC 3748 EAP codec, `EapConfig`, TLS-EAP framing, RFC 5216/9190 MSK key export
- `packages/airdash-server/src/Airdash/EAP/Server.hs` — Bounded EAP session store, in-memory TLS pipes, EAP-TLS, EAP-TTLSv0, PEAPv0/EAP-MSCHAPv2, EAP-NAK negotiation
- `packages/airdash-server/src/Airdash/EAP/PWD.hs` — Pure-Haskell RFC 5931 EAP-PWD (Group 19 NIST P-256)
- `examples/local-eap.yaml` — Ready-to-validate local 802.1X EAP configuration

</details>

Both local non-EAP auth and tunneled EAP methods need somewhere to look up users and reply attributes. Chapter 12 covers Airdash's File, REST, LDAPS, and PostgreSQL backends.
