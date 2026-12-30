# Appendix E: Glossary

A quick reference for the acronyms and terms used throughout this book. The **Where** column points to the chapter that explains the term in depth.

## RADIUS Protocol & Roles

| Term | Meaning | Where |
|---|---|---|
| **AAA** | Authentication, Authorisation and Accounting: the three jobs RADIUS performs. | Ch 1, 2 |
| **Access-Request / Accept / Reject / Challenge** | The four packet codes of an authentication exchange. A *Challenge* asks the client to continue a multi-round exchange such as EAP. | Ch 2 |
| **Accounting-Request / Response** | Packets that report session start, interim updates and stop events, and their acknowledgement. | Ch 13 |
| **AVP** | Attribute-Value Pair: one `Type` + `Length` + `Value` item carried in a packet. Also called an *attribute*. | Ch 2, 5 |
| **Authenticator** | The 16-byte header field that carries a random nonce in requests and an MD5 integrity hash in replies. | Ch 2 |
| **CoA** | Change of Authorisation (RFC 5176): the server asks a NAS to change an active session's attributes. | Ch 14 |
| **Disconnect-Request (DM)** | The RFC 5176 packet that asks a NAS to terminate a session. | Ch 14 |
| **Authorize-Only** | An `Access-Request` flavour (RFC 5176) that re-evaluates policy for an existing session without re-authenticating. The spelling follows the RFC. | Ch 14 |
| **Reverse CoA** | Sending CoA/Disconnect backwards over an existing RadSec TLS connection (`draft-ietf-radext-reverse-coa`), so a NAS behind NAT needs no inbound port. | Ch 14 |
| **Client** | In RADIUS terminology, the device that *sends* requests (usually a NAS or a proxy), not the end user. | Ch 2, 4 |
| **NAS** | Network Access Server: the Wi-Fi controller, switch or VPN concentrator that enforces access. | Ch 2 |
| **Supplicant** | The end-user device attempting to connect. | Ch 2 |
| **Proxy** | A RADIUS server that forwards requests to upstream servers instead of (or as well as) answering them. | Ch 4, 6 |
| **Upstream** | A server (or pool of servers) that Airdash forwards requests to. | Ch 4 |
| **VSA** | Vendor-Specific Attribute (attribute type 26): a container for vendor-defined AVPs. | Ch 5 |
| **EVS / Extended attributes** | RFC 6929 attribute types that extend the 1-byte type space and allow fragmentation of long values. | Ch 2, 5 |
| **Proxy-State** | An opaque attribute that a proxy adds to a request and that the server must echo back, so the proxy can match replies. | Ch 6 |
| **Message-Authenticator** | An HMAC-MD5 attribute that protects a whole packet. Required to defeat Blast-RADIUS. | Ch 7 |
| **Shared secret** | The password configured on both ends of a RADIUS hop, used for the Authenticator and attribute hiding. | Ch 2, 4 |
| **Duplicate / retransmission** | A request the client re-sends because it saw no reply. Airdash deduplicates in-flight requests and caches recent replies. | Ch 4, 13 |

## Identity, Roaming & Federations

| Term | Meaning | Where |
|---|---|---|
| **NAI** | Network Access Identifier: `user@realm`, the identity form used to route requests. | Ch 5, 9 |
| **Realm** | The part of an NAI after the `@`; it selects the home organisation or route. | Ch 5, 9 |
| **Decoration** | Extra routing hops encoded into an NAI (for example `home.example.com!user@visited.example.com`), which `strip_decoration` removes before forwarding. | Ch 9 |
| **Outer / inner identity** | In tunnelled EAP, the (often anonymous) identity sent in the clear versus the real identity protected inside the TLS tunnel. | Ch 11 |
| **IdP** | Identity Provider: the organisation that holds a user's credentials. | Ch 9 |
| **eduroam** | The worldwide research-and-education roaming federation, built on RADIUS and RadSec. | Ch 9 |
| **OpenRoaming** | The Wireless Broadband Alliance federation that extends roaming to commercial networks. | Ch 9 |
| **WBA** | Wireless Broadband Alliance, the body behind OpenRoaming. | Ch 9 |
| **Dynamic discovery (RFC 7585)** | Finding a peer's RadSec endpoint through DNS (`NAPTR` → `SRV` → `A`/`AAAA`) instead of static configuration. | Ch 9 |
| **NAPTR / SRV** | DNS record types used in dynamic discovery to name a service and its host and port. | Ch 9 |
| **CUI** | Chargeable-User-Identity: an opaque, privacy-preserving user identifier used for accounting between organisations. | Ch 9 |
| **Operator-Name** | An attribute that tells the home network which visited organisation originated the request. | Ch 9 |

## Transport & Cryptography

| Term | Meaning | Where |
|---|---|---|
| **UDP / TCP** | The classic RADIUS transports. UDP is the default; TCP removes the 4096-byte limit but offers no encryption. | Ch 2, 4 |
| **RadSec** | RADIUS carried inside a TLS connection (RFC 6614, with RFC 7360 for TCP framing). | Ch 8 |
| **RADIUS/1.1 (RFC 9765)** | A TLS-only dialect that negotiates the ALPN token `radius/1.1` and drops MD5-based authenticators. | Ch 8 |
| **TLS 1.3** | The current Transport Layer Security version that Airdash requires for RadSec by default. | Ch 8 |
| **ALPN** | Application-Layer Protocol Negotiation: the TLS extension used to select `radius/1.1`. | Ch 8 |
| **mTLS** | Mutual TLS: both ends present certificates. Used for RadSec peers and the Admin API. | Ch 8, 15 |
| **SAN** | Subject Alternative Name: the certificate field that lists the DNS names or addresses a certificate is valid for. | Ch 8 |
| **CA** | Certificate Authority: the issuer whose signature makes a certificate trusted. | Ch 8 |
| **CRL** | Certificate Revocation List: a published list of certificates that must no longer be trusted. | Ch 8 |
| **OCSP** | Online Certificate Status Protocol: a live query for a certificate's revocation status. | Ch 8 |
| **Blast-RADIUS** | The 2024 attack (CVE-2024-3596) that forges `Access-Accept` packets by exploiting the MD5 response authenticator when `Message-Authenticator` is absent. | Ch 2, 7 |
| **MD5 / HMAC** | The legacy hash used in RADIUS authenticators, and the keyed construction used by `Message-Authenticator`. | Ch 2, 7 |
| **CSPRNG** | Cryptographically secure pseudo-random number generator. | Ch 7, 14 |
| **FIPS** | US federal cryptographic standards (FIPS 140). `security.fips_mode: true` requires strict zero-MD5 RADIUS/1.1. | Ch 8 |
| **PII** | Personally Identifiable Information: data such as usernames and MAC addresses that Airdash can redact from telemetry. | Ch 17 |

## Authentication Methods

| Term | Meaning | Where |
|---|---|---|
| **PAP** | Password Authentication Protocol: the password is sent (hidden with the shared secret) and verified directly. | Ch 10 |
| **CHAP** | Challenge-Handshake Authentication Protocol: the client proves knowledge of the password with an MD5 response. | Ch 10 |
| **MS-CHAPv1 / v2** | Microsoft's challenge-response protocols, based on NT hashes and (for v2) mutual authentication. | Ch 10 |
| **NT hash** | The MD4 hash of a Windows password, used by MS-CHAP. | Ch 10, 12 |
| **MPPE** | Microsoft Point-to-Point Encryption keys, returned as `MS-MPPE-Send/Recv-Key` attributes after MS-CHAPv2 or EAP. | Ch 10, 11 |
| **EAP** | Extensible Authentication Protocol (RFC 3748): the framework that carries 802.1X authentication methods inside RADIUS. | Ch 11 |
| **802.1X** | The IEEE port-based network access control standard that uses EAP. | Ch 11 |
| **EAP-TLS** | Certificate-based mutual authentication. | Ch 11 |
| **EAP-TTLS / PEAP** | Tunnelled methods: a TLS tunnel is built first, and a password method runs inside it. | Ch 11 |
| **EAP-PWD** | Password-based EAP method that needs no certificates. | Ch 11 |
| **MSK** | Master Session Key: the keying material that EAP produces, returned to the NAS to derive Wi-Fi encryption keys. | Ch 11 |
| **EAP-Message** | The attribute that carries EAP packets inside RADIUS, fragmented across several AVPs when long. | Ch 11 |
| **State pinning** | Routing every round of a multi-packet exchange to the same upstream by encoding the choice in the `State` attribute. | Ch 6, 11 |
| **NAK** | In EAP, a negative acknowledgement in which the peer proposes a different method. | Ch 11 |
| **PBKDF2 / Argon2id / SCRAM** | Password-hashing and challenge-response schemes supported by local user stores and database backends. | Ch 10, 12 |
| **LDAP / LDAPS / StartTLS** | The directory protocol, its TLS-wrapped form, and the in-band TLS upgrade. | Ch 12 |

## Operations & Observability

| Term | Meaning | Where |
|---|---|---|
| **WAL** | Write-Ahead Log: the on-disk journal Airdash uses to keep accounting records safe until they are delivered. | Ch 13 |
| **Store-and-forward** | Spooling accounting packets locally and replaying them when an upstream returns. | Ch 13 |
| **fsync** | The operating-system call that forces written data to durable storage. | Ch 13 |
| **Admin API** | The HTTPS/mTLS control interface used by `airdash-ctl`. | Ch 15 |
| **Hot reload (`SIGHUP`)** | Applying a new configuration without dropping traffic, either by signal or through the Admin API. | Ch 15 |
| **Fail-open** | A circuit-breaker behaviour in which a node keeps serving from local state when the shared cluster store (Valkey/Redis) is unreachable. | Ch 16 |
| **HA** | High Availability. | Ch 16 |
| **OpenTelemetry (OTel) / OTLP** | The vendor-neutral telemetry standard and its wire protocol, used for metrics and traces. | Ch 17 |
| **Prometheus** | The metrics system that scrapes Airdash's `/metrics` endpoint. | Ch 17 |
| **Cardinality** | The number of distinct label combinations in a metric. Unbounded cardinality can exhaust memory. | Ch 17 |
| **Canary** | Sending a small share of traffic to a new deployment before cutting everything over. | Ch 19 |
| **Cutover** | The moment production traffic moves from the old system to the new one. | Ch 19 |
| **Rate limit / token bucket** | A per-client cap on request rates that protects upstreams from floods. | Ch 4, 7 |
| **AVP bomb** | A packet crafted with a huge number of attributes to exhaust memory or CPU. | Ch 7 |

## Haskell & Airdash Internals

| Term | Meaning | Where |
|---|---|---|
| **GHC** | The Glasgow Haskell Compiler. | Ch 20, App D |
| **Cabal** | Haskell's build and package tool. | App D |
| **STM / `TVar` / `TBQueue`** | Software Transactional Memory and its mutable cell and bounded queue types, used for lock-free shared state. | Ch 18, 20 |
| **Green thread** | A lightweight thread scheduled by the GHC runtime rather than the operating system. | Ch 18 |
| **FFI** | Foreign Function Interface: calling C code. Airdash's protocol stack uses none. | Ch 1, 20 |
| **`ByteString`** | Haskell's efficient packed byte-array type, used for packets. | Ch 20, App D |
| **RadiusM** | The pure monad in which Airdash policies are written. | Ch 21 |
| **PolicyExt** | The extension interface through which custom policy code plugs into the server. | Ch 21 |
| **`AuthBackendDriver`** | The record of functions that every authentication backend implements. | Ch 12, 20 |
| **`SessionTable`** | The sharded STM table of live sessions. | Ch 14 |
| **Mux** | The multiplexer that fans a request out to several upstreams and merges the replies. | Ch 6 |
| **Fan-out** | Sending one request to several upstreams at once. | Ch 6 |
