# Appendix B: RFC & Standards Compliance Matrix

This matrix indexes the IETF RFCs, active RADEXT drafts, security advisories, and roaming federation specifications implemented in Airdash, along with their primary source modules.

---

## 1. Core RADIUS & Attributes

| Standard | Title / Scope | Primary Module(s) | Notes |
|---|---|---|---|
| **RFC 2865** | Remote Authentication Dial In User Service (RADIUS) | `Network.Radius'.Wire`, `Network.Radius'.Crypto`, `Network.Radius'.Auth` | Full packet codec, PAP, CHAP, 4,096 B UDP limit, lossless `[RawAvp]` pass-through. |
| **RFC 2866** | RADIUS Accounting | `Airdash.Accounting.Detail`, `Airdash.Accounting.Session`, `Airdash.Retransmit` | Start/Interim/Stop ingestion, durable WAL, §4.1 `Acct-Delay-Time` recalculation. |
| **RFC 2868 / 2869** | Tunnel Attributes & RADIUS Extensions | `Network.ProtoDict`, `Network.Radius'.Crypto` | Salt-encrypted `Tunnel-Password`, `Message-Authenticator` (Attr 80), `Event-Timestamp`. |
| **RFC 5080** | Common RADIUS Implementation Issues | `Airdash.Retransmit`, `Airdash.Dedup` | Sharded deduplication cache, exponential backoff + jitter retransmissions, reject delay. |
| **RFC 6929** | RADIUS Protocol Extensions (Extended & EVS Attributes) | `Network.ProtoDict.Compile`, `Airdash.AttrFilter` | Short-Extended (241–244), Long-Extended (245–246) M-bit fragmentation, TLV, EVS. |
| **RFC 7542** | The Network Access Identifier (NAI) | `Network.Radius'.NAI` | Strict UTF-8 NAI parser, privacy outer NAIs, `!`-decorated multi-hop stripping. |
| **RFC 8045** | Counting & Extended Data Types | `Network.ProtoDict.Types` | Dictionary data types and bounds-checked encoding. |

---

## 2. Transports, Discovery & Security

| Standard | Title / Scope | Primary Module(s) | Notes |
|---|---|---|---|
| **CVE-2024-3596** | Blast-RADIUS Remediation | `Network.Radius'.Crypto`, `Airdash.Server`, `Airdash.Types` | First-AVP `Message-Authenticator`, `require_message_authenticator`, `limit_proxy_state`, `strict_profile`. |
| **RFC 6613** | RADIUS over TCP | `Airdash.Transport.TCP` | Persistent pooled TCP listeners/upstreams with stream framing and idle timeouts. |
| **RFC 6614** | TLS Encryption for RADIUS (RadSec) | `Airdash.Transport.RadSec`, `Airdash.Common.Tls`, `Airdash.Transport.CertMatch` | Pure-Haskell TLS 1.2/1.3, mTLS, X.509 CN/SAN/SHA-256 matching, `"radsec"` default secret. |
| **RFC 6960 / 5280** | X.509 CRL & HTTP OCSP Revocation | `Airdash.Transport.Revocation` | CA-verified CRL bundles + cached HTTP OCSP (`soft_fail` / `hard_fail`). |
| **RFC 7585** | Dynamic Peer Discovery (NAPTR/SRV) | `Airdash.Transport.Discovery` | Pure-Haskell RFC 1035/2782/3403 DNS wire codec, TTL/negative cache, bounded RadSec peer pool. |
| **RFC 7930** | Larger Packets for RADIUS over TCP/TLS | `Airdash.Config`, `Airdash.Server` | Stream packets up to 65,535 B, signed `Protocol-Error` (Code 52, Error-Cause 601 / 404). |
| **RFC 8305** | Happy Eyeballs Version 2 | `Airdash.Common.Dial` | Interleaved IPv6/IPv4 staggered dialing for TCP, RadSec, LDAP, PostgreSQL, and UDP pools. |
| **RFC 9325** | Recommendations for Secure Use of TLS | `Airdash.Common.Tls` | Minimum TLS 1.2 (optional TLS 1.3), strict cert verification by default. |
| **RFC 9765** | RADIUS/1.1 over TLS 1.3 (Zero-MD5) | `Airdash.Transport.RadSec`, `Network.Radius'.Crypto` | ALPN `"radius/1.1"`, zero-MD5 `security.fips_mode`, transparent 1.0 ↔ 1.1 bridging. |
| **radext-deprecating-radius / radiusdtls-bis** | Anti-Downgrade & Port Separation | `Airdash.Types`, `Airdash.Config` | `require_message_authenticator_all`, `disable_udp`, `min_udp_secret_bytes`, `forbid_plaintext_fallback`, `strict_radsec_ports`. |

---

## 3. Authentication, EAP & Backends

| Standard | Title / Scope | Primary Module(s) | Notes |
|---|---|---|---|
| **RFC 1994** | PPP CHAP | `Network.Radius'.Auth` | Constant-time CHAP-MD5 verification (disabled automatically in `fips_mode`). |
| **RFC 2433 / 2759** | MS-CHAPv1 & MS-CHAPv2 | `Network.Radius'.MSCHAP` | 100% pure-Haskell MD4/DES/SHA-1, `{nt}` NT-hash support, `MS-CHAP2-Success`. |
| **RFC 3079 / 2548** | MPPE Key Derivation & Salt Encryption | `Network.Radius'.MSCHAP`, `Airdash.EAP.Types` | Automatic `MS-MPPE-Send-Key` / `MS-MPPE-Recv-Key` delivery. |
| **RFC 3579 / 3748** | RADIUS Support for EAP / Extensible Authentication Protocol | `Airdash.EAP.Types`, `Airdash.EAP.Server` | `EAP-Message` 253-octet chunking, `EAP-NAK` method negotiation. |
| **RFC 5216 / 9190** | EAP-TLS (TLS 1.2 & TLS 1.3) | `Airdash.EAP.Server`, `Airdash.EAP.Types` | In-memory TLS pipes, `cert_match`, TLS 1.2 PRF & TLS 1.3 HKDF MSK export. |
| **RFC 5281 / PEAPv0** | EAP-TTLSv0 & PEAPv0/EAP-MSCHAPv2 | `Airdash.EAP.Server` | Inner PAP/CHAP/MS-CHAPv2 (TTLS) and inner EAP-MSCHAPv2 (PEAPv0). |
| **RFC 5931** | EAP-PWD | `Airdash.EAP.PWD` | Pure-Haskell Group 19 (NIST P-256) PAKE. |
| **RFC 4511 / 4514 / 4515** | LDAPv3 / LDAPS / StartTLS | `Airdash.Auth.LDAP` | Pure-Haskell BER codec, injection-safe DN and search-filter escaping. |
| **RFC 5802 / 7677** | PostgreSQL v3 `SCRAM-SHA-256` | `Airdash.Auth.Postgres` | Pure-Haskell `SSLRequest` TLS, `SCRAM-SHA-256`, parameterized Extended Queries. |

---

## 4. Dynamic Authorization, Federations & Operations

| Standard | Title / Scope | Primary Module(s) | Notes |
|---|---|---|---|
| **RFC 4372** | Chargeable-User-Identity (CUI) | `Airdash.Roaming` | NUL CUI request injection and operator-scoped HMAC-SHA256 CUI pseudonyms. |
| **RFC 4668–4673** | RADIUS Auth/Acct Client & Server MIB Counters | `Airdash.Telemetry.Prometheus` | Native Prometheus `/metrics` counter parity. |
| **RFC 5176** | Dynamic Authorization Extensions (CoA / Disconnect) | `Airdash.Accounting.Session`, `Airdash.Admin`, `Airdash.Ctl` | CoA/Disconnect origination, `Event-Timestamp` replay window, `Authorize-Only` `State` store. |
| **RFC 5580 / 7593** | Location/Operator-Name & eduroam Architecture | `Airdash.Roaming`, `examples/eduroam-proxy.yaml` | Namespace `1` (REALM) & `4` (WBAID) validation, WBA OpenRoaming/Passpoint support. |
| **RFC 5997** | Use of `Status-Server` Packets | `Airdash.StatusServer` | Hop-by-hop responder + active `Healthy`/`Zombie`/`Dead` prober + passive circuit breaker. |
| **RFC 8559** | Dynamic Authorization Proxying | `Airdash.Policy`, `Airdash.Config` | `type: dyn_auth_proxy`, `Operator-NAS-Identifier` routing, `Error-Cause = 506`. |
| **radext-reverse-coa-08** | Reverse CoA / Disconnect over RadSec | `Airdash.Transport.ReverseCoa` | Server-to-NAS CoA/DM over existing RadSec tunnels, `Error-Cause = 502`. |

## 5. AAA & RADIUS Acronyms Glossary

| Acronym | Meaning |
|---|---|
| **AAA** | Authentication, Authorization, and Accounting |
| **ALPN** | Application-Layer Protocol Negotiation (TLS extension used to negotiate `"radius/1.1"` vs. `"radius/1.0"`) |
| **AVP** | Attribute-Value Pair (the Type-Length-Value building blocks inside every RADIUS packet) |
| **CoA / DM** | Change of Authorization (`CoA-Request`) / Disconnect Message (`Disconnect-Request`, RFC 5176) |
| **CRL / OCSP** | Certificate Revocation List / Online Certificate Status Protocol (X.509 revocation checks) |
| **CUI** | `Chargeable-User-Identity` (RFC 4372 privacy-preserving roaming billing pseudonym) |
| **EAP** | Extensible Authentication Protocol (RFC 3748; carried inside RADIUS `EAP-Message` for 802.1X) |
| **MPPE** | Microsoft Point-to-Point Encryption (`MS-MPPE-Send-Key` / `MS-MPPE-Recv-Key`, RFC 3079) |
| **MSK** | Master Session Key (64-byte key exported by EAP methods to derive MPPE/802.11 keys) |
| **NAI** | Network Access Identifier (`user@realm`, RFC 7542) |
| **NAS** | Network Access Server (the switch, Wi-Fi controller, or VPN gateway acting as a RADIUS client) |
| **PAKE** | Password-Authenticated Key Exchange (used by RFC 5931 EAP-PWD without X.509 certificates) |
| **RadSec** | RADIUS over TLS (RFC 6614 / RFC 9765, standard port TCP/2083) |
| **SAN** | Subject Alternative Name (X.509 DNS/IP/URI identity extension matched by `cert_match`) |
| **VSA** | Vendor-Specific Attribute (RADIUS Attribute 26 carrying vendor-defined sub-attributes) |

---

## Key Source References

- `docs/design-notes.md`
- `docs/market-analysis.md`
