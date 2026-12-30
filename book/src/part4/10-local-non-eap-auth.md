# Chapter 10: Local Non-EAP Authentication

While Airdash excels as a RadSec proxy and multiplexer, it is also a complete local authentication server. Without forwarding to an external RADIUS server — and without a single line of C-FFI cryptography — Airdash authenticates **PAP** (RFC 2865 §5.2 & RFC 9765 §5.1.1), **CHAP** (RFC 2865 §5.3 / RFC 1994), **MS-CHAPv1** (RFC 2433), and **MS-CHAPv2** (RFC 2759) directly against any configured backend, and derives **RFC 3079** encrypted MPPE session keys (`MS-MPPE-Send-Key` / `MS-MPPE-Recv-Key`) automatically.

> **Thistle University Capstone — Stage 4:** Across Part IV (Chapters 10–12), Thistle University retires its legacy FreeRADIUS IdPs (`book/examples/04-local-eap-backends.yaml`), terminating 802.1X EAP locally for `thistle-wlc-01` against PostgreSQL (`pg.thistle.example.com`) and authenticating VPN staff via pure-Haskell LDAPS (`ldaps.thistle.example.com`).

## 1. Configuring Local Authentication (`type: authenticate`)

![Local non-EAP authentication dispatch for PAP, CHAP, and MS-CHAPv2](../images/local-auth-dispatch.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A dispatch diagram showing an Access-Request routed to type: authenticate branching into three verifiers: PAP (RFC 2865) verifying Argon2id, scrypt, PBKDF2, or bcrypt hashes with length-hiding constant-time comparison; CHAP (RFC 1994) verifying MD5(ID || secret || CHAP-Challenge) against a cleartext credential from the backend; and MS-CHAPv1/v2 (RFC 2433/2759) verifying NT-Hash challenge-response and deriving RFC 3079 MPPE-Send and MPPE-Recv keys. All three merge backend reply_attrs and emit Access-Accept (with MS-CHAP2-Success and encrypted MPPE keys when applicable) or Access-Reject.

</details>

A local authentication route pairs a `backend:` (Chapter 12) with an authentication `mode:` (`lookup` or `external`) and optional `reply_attrs:` mutations:

```yaml
routes:
  - name: vpn-local-auth
    match:
      packet_codes: [access-request]
    action:
      type: authenticate
      backend: campus-users
      mode: lookup
      reply_attrs:
        - op: add
          attr: Session-Timeout
          value: "28800"
```

When `mode: lookup` *(default)* is used, Airdash fetches the user's stored password record and reply attributes from the backend, inspects the inbound `Access-Request` to determine whether the NAS sent PAP, CHAP, MS-CHAPv1, or MS-CHAPv2 attributes, and verifies the credentials in memory using `Network.Radius'.Auth` and `Network.Radius'.MSCHAP`.

## 2. Password Storage Formats & Protocol Compatibility

Airdash supports modern memory-hard KDFs alongside legacy formats so you can store the strongest hash compatible with your authentication protocols:

| Format | Prefix / Encoding | Compatible Protocols |
|---|---|---|
| **Argon2id / i / d** *(recommended)* | PHC string: `$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>` | PAP, EAP-TTLS/PAP |
| **scrypt** | PHC string: `$scrypt$ln=...,r=...,p=...$<salt>$<hash>` | PAP, EAP-TTLS/PAP |
| **PBKDF2-HMAC-SHA256 / SHA512** | `$pbkdf2-sha256$...` / `$pbkdf2-sha512$...` | PAP, EAP-TTLS/PAP |
| **bcrypt** | Modular crypt: `$2a$`, `$2b$`, `$2y$` | PAP, EAP-TTLS/PAP |
| **Salted / Unsalted SHA-256** | `{ssha256}...` / `{sha256}...` | PAP, EAP-TTLS/PAP |
| **NT-Hash** (MD4 of UTF-16LE) | `{nt}<32-hex-chars>` | MS-CHAPv1, MS-CHAPv2, PEAPv0/MS-CHAPv2, PAP |
| **Cleartext** | Plain string | PAP, CHAP, MS-CHAPv1, MS-CHAPv2, EAP-PWD |

### DoS-Bounded KDF Verification

Because PHC strings embed cost parameters (`m`, `t`, `p` for Argon2; `ln`, `r`, `p` for scrypt; iteration count for PBKDF2), Airdash enforces strict upper bounds on memory and iteration counts inside `verifyPasswordHash` so a corrupted or attacker-supplied hash string can never trigger an out-of-memory panic or CPU stall.

### Protocol vs. Storage Trade-Offs

- **PAP (over RadSec or inside EAP-TTLS):** Works with **every** KDF (prefer **Argon2id**).
- **MS-CHAPv1 / MS-CHAPv2 (and PEAPv0):** The protocol mathematically requires the user's **NT-hash** (`MD4(UTF-16LE(password))`) — storing `{nt}<32-hex>` avoids keeping cleartext passwords on disk while still supporting Windows/macOS VPN and PEAP clients.
- **CHAP & EAP-PWD:** Both protocols require the cleartext password to compute the per-session challenge response.

## 3. Constant-Time, Length-Hiding PAP & RFC 1994 CHAP

### PAP (`Network.Radius'.Auth.verifyPap`)

1. On **RADIUS/1.0**, `extractPapPassword` decrypts `User-Password` (Attr 2) using the client's shared secret and `Request Authenticator` (RFC 2865 §5.2). On **RFC 9765 RADIUS/1.1**, `extractPapPasswordRadius11` reads the plaintext `User-Password` directly from the TLS 1.3 stream (enforcing the 128-octet maximum without MD5).
2. Duplicate `User-Password` attributes fail closed.
3. For cleartext comparisons, `constTimePasswordEq` never short-circuits on `ByteString` length — it computes two fixed 32-byte domain-separated HMAC-SHA256 tags and compares them with `constEq`, hiding both password bytes and password length from timing side channels.

### CHAP (`verifyChap` / `verifyChapStrict`)

For RFC 2865 §5.3 / RFC 1994 CHAP, Airdash reads `CHAP-Password` (Attr 3: 1-byte CHAP ID + 16-byte MD5 digest) and `CHAP-Challenge` (Attr 60, falling back to the 16-byte `Request Authenticator` when absent), computes `MD5(chapId || password || challenge)`, and compares in constant time.

> **FIPS Mode Note:** When `security.fips_mode: true` is active (Chapter 7), local CHAP-MD5 is automatically rejected (`rcFipsMode = True`) because CHAP depends on MD5.

## 4. MS-CHAPv1 (RFC 2433) & MS-CHAPv2 (RFC 2759)

Airdash implements pure-Haskell MD4, DES, SHA-1, and NT-hash primitives in `Network.Radius'.MSCHAP` — zero OpenSSL or `ntlm_auth` dependencies required:

- **MS-CHAPv1 (RFC 2433):** Reads Microsoft VSA `MS-CHAP-Challenge` (Vendor 311, Type 11) and `MS-CHAP-Response` (Vendor 311, Type 1), verifies the 24-byte NT-Response against the stored cleartext password or `{nt}` NT-hash, and rejects weak LM-only responses.
- **MS-CHAPv2 (RFC 2759):** Reads `MS-CHAP-Challenge` (16 bytes) and `MS-CHAP2-Response` (50 bytes: Ident, Flags, Peer-Challenge, Reserved, NT-Response), computes the SHA-1 ChallengeHash and 24-byte NT-Response, verifies in constant time, and emits the mutual-authentication **`MS-CHAP2-Success`** (Vendor 311, Type 26: `S=<40-hex-authenticator-response>`) attribute on `Access-Accept` (or `MS-CHAP-Error` on failure).

## 5. RFC 3079 Encrypted MPPE Key Derivation

VPN concentrators (PPTP/L2TP/IPsec) and 802.1X wireless controllers need per-session encryption keys delivered inside `Access-Accept`:

- **`MS-MPPE-Send-Key`** (Vendor 311, Type 16) and **`MS-MPPE-Recv-Key`** (Vendor 311, Type 17)
- **`MS-MPPE-Encryption-Policy`** and **`MS-MPPE-Encryption-Types`**

On successful MS-CHAPv2 (and EAP in Chapter 11), Airdash derives the master and asymmetric send/receive session keys per **RFC 3079 §3.3**, encrypts them with the **RFC 2548 §2.4.2 / §2.4.3** salt-encrypted tunnel key format using the client's shared secret and `Request Authenticator` (or delivers them directly over TLS 1.3 in RADIUS/1.1), and attaches them automatically to the `Access-Accept` reply.

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/radius-prime/src/Network/Radius'/Auth.hs` — `constTimePasswordEq`, `verifyPap`, `verifyPapRadius11`, `verifyChap`, `verifyPasswordHash` (Argon2id, scrypt, PBKDF2, bcrypt, SHA-256)
- `packages/radius-prime/src/Network/Radius'/MSCHAP.hs` — Pure-Haskell MD4/DES/SHA-1, RFC 2433 MS-CHAPv1, RFC 2759 MS-CHAPv2, and RFC 3079 MPPE key derivation
- `packages/airdash-server/src/Airdash/Policy.hs` — `authenticate` policy combinator
- `examples/local-eap.yaml` — Combined local EAP and non-EAP PAP/CHAP/MS-CHAPv2 configuration

</details>

Direct PAP, CHAP, and MS-CHAPv2 cover VPNs, switches, and broadband gateways. For enterprise Wi-Fi and wired 802.1X, devices speak EAP — which is where Chapter 11 picks up.
