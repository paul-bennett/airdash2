# Chapter 2: A Crash Course in Modern RADIUS

If you have operated RADIUS for years, this chapter is a quick refresher on the wire details that matter when configuring Airdash. If you are new to RADIUS, it gives you just enough protocol background to read packet captures, understand Blast-RADIUS, and choose between UDP, TCP, RadSec, and RADIUS/1.1.

> **Tip:** Unfamiliar acronym? [Appendix E: Glossary](../appendices/appendix-e-glossary.md) defines every term used in this book and points to the chapter that explains it.

## The Cast of Characters

RADIUS splits network access into three roles:

- **Supplicant (End User / Device):** A laptop, phone, or home router trying to get onto a network.
- **NAS (Network Access Server / RADIUS Client):** The Wi-Fi controller, Ethernet switch, VPN concentrator, or broadband gateway sitting between the user and the network. In RADIUS terminology, this box is called a **client** because it initiates RADIUS requests.
- **RADIUS Server (and Proxy):** The service that checks credentials, applies policy, and sends back an allow/deny decision along with session settings (such as a VLAN ID or session timeout). A **proxy** forwards requests to one or more upstream servers, often translating transports or filtering attributes along the way.

## Packet Anatomy

Every classic RADIUS/1.0 packet (RFC 2865) has a fixed 20-byte header followed by zero or more **Attributes** (often called **AVPs**, for Attribute-Value Pairs):

![Diagram of the 32-bit RADIUS/1.0 wire packet layout showing Code, Identifier, Length, 16-byte Authenticator, and variable-length Type-Length-Value attributes, detailed in the table below](../images/radius-packet-anatomy.svg)

<details>
<summary>Text description of the RADIUS/1.0 packet anatomy diagram</summary>

The diagram shows a RADIUS/1.0 packet laid out in 32-bit (4-byte) rows:

- **Bytes 0 to 3:** Code (1 byte, bits 0–7, e.g., `1` for Access-Request), Identifier (1 byte, bits 8–15, values `0..255`), and Length (2 bytes, bits 16–31, `20..4096` bytes on UDP or up to `65535` bytes on TCP/RadSec).
- **Bytes 4 to 19:** Authenticator (16 bytes / 128 bits), carrying a random nonce on `Access-Request` or an MD5 integrity hash on responses, accounting, and CoA packets.
- **Bytes 20 onward:** Zero or more Attributes (AVPs) repeated up to the packet Length, where each AVP consists of a 1-byte Type (`1..255`), a 1-byte Length (`2..255`), and a 0–253 byte Value (UTF-8, IPv4/IPv6, integer, Vendor-Specific Attribute Type 26, or RFC 6929 Extended attribute).

</details>

| Byte Offset | Field | Size | Purpose |
|---:|---|---:|---|
| `0` | **Code** | 1 byte | Identifies the packet type (`Access-Request`, `Access-Accept`, `Accounting-Request`, etc.). |
| `1` | **Identifier** | 1 byte | Request/reply correlation ID (`0`–`255`) per source socket. |
| `2–3` | **Length** | 2 bytes | Total packet length in octets (`20`–`4096` on UDP; up to `65535` on TCP/RadSec via RFC 7930). |
| `4–19` | **Authenticator** | 16 bytes | Random 16-byte nonce on `Access-Request`, or MD5 integrity authenticator on responses/accounting/CoA. |
| `20+` | **Attributes (AVPs)** | Variable | Zero or more `Type` (1 B) + `Length` (1 B) + `Value` attribute-value pairs. |

Four header fields do all the work:

- **Code (1 byte):** What kind of packet this is. The ones you will see daily are:
  - `1` `Access-Request`, `2` `Access-Accept`, `3` `Access-Reject`, `11` `Access-Challenge` (authentication, usually UDP port `1812`)
  - `4` `Accounting-Request`, `5` `Accounting-Response` (session start/interim/stop records, usually UDP port `1813`)
  - `40` `Disconnect-Request`, `41` `Disconnect-ACK`, `42` `Disconnect-NAK`, `43` `CoA-Request`, `44` `CoA-ACK`, `45` `CoA-NAK` (Change of Authorization, usually UDP port `3799`)
  - `12` `Status-Server` (health probing, RFC 5997)
- **Identifier (1 byte):** A number from `0` to `255` used to match a reply to an in-flight request. Because it is only 1 byte wide, a single UDP source port can track at most **256 concurrent requests** to a given upstream. When traffic exceeds that limit, Airdash automatically opens additional sockets or connections in its upstream pool so requests do not stall.
- **Length (2 bytes):** Total packet length in bytes, from `20` up to `4096` on UDP (or up to `65535` over TCP/RadSec when RFC 7930 large packets are enabled).
- **Authenticator (16 bytes):**
  - In an `Access-Request`, this is 16 random bytes (the *Request Authenticator*).
  - In an `Access-Accept`, `Access-Reject`, `Access-Challenge`, or `Accounting-Response`, it is an MD5 hash over the response header, the original Request Authenticator, the response attributes, and the shared secret.
  - In an `Accounting-Request`, `CoA-Request`, or `Disconnect-Request`, it is an MD5 hash over the request itself (with 16 zero bytes in the authenticator slot) and the shared secret.

## Attributes, Dictionaries, and Extensions

Each attribute is encoded as Type-Length-Value (TLV): 1 byte for the attribute type, 1 byte for its total length (including the 2-byte header, so at most 253 bytes of payload), and the value bytes.

Because the wire format only carries numbers, both ends rely on a **dictionary** to map type numbers to human-readable names and data types (IP address, 32-bit integer, UTF-8 string, octets, etc.). Airdash bundles standard RFC 2865–8044 and Microsoft (RFC 2548) dictionaries and can load additional FreeRADIUS-format vendor dictionaries on top.

Two extensions keep RADIUS from running out of attribute space:

- **Vendor-Specific Attributes (VSA, Type 26):** Carries a 4-byte IANA enterprise vendor ID (for example, `311` for Microsoft or `9` for Cisco) followed by vendor-defined sub-attributes. This is where MS-CHAPv2 and MPPE Wi-Fi encryption keys live.
- **Extended Attributes (RFC 6929):** Types `241`–`246` expand the attribute namespace, support nested TLVs, and allow values longer than 253 bytes to be split across multiple attributes and reassembled.

Airdash's wire layer (`radius-prime`) preserves unknown attributes byte-for-byte, so proxying traffic with proprietary vendor attributes never silently drops or corrupts them.

## Why Classic UDP/MD5 Is Fragile: Blast-RADIUS (CVE-2024-3596)

Classic RADIUS over UDP was designed in the 1990s around MD5. Two properties of that design proved dangerous:

1. **No integrity check on `Access-Request`:** By default, the 16-byte Request Authenticator in an `Access-Request` is just random bytes — it does not sign the packet. An on-path attacker can modify attributes in flight unless the packet includes a `Message-Authenticator` attribute (Type 80), which is an HMAC-MD5 over the entire packet using the shared secret.
2. **MD5 chosen-prefix collisions (Blast-RADIUS, 2024):** Even though responses are signed with MD5, MD5 is cryptographically broken. Researchers showed that an on-path attacker who can intercept a UDP `Access-Request` and its `Access-Reject` reply can append crafted `Proxy-State` attributes to trigger a chosen-prefix MD5 collision — turning an `Access-Reject` into a valid `Access-Accept` with arbitrary privileges (such as admin access on a switch) within the packet timeout window, **without knowing the shared secret**.

The fix for UDP deployments has two parts, both enforced by Airdash's hardening controls:

- **Require `Message-Authenticator` (Type 80) as the first attribute** in `Access-Request`, `Access-Accept`, `Access-Reject`, and `Access-Challenge` packets (`require_message_authenticator: true`). HMAC-MD5 is not vulnerable to MD5 collision attacks.
- **Reject packets carrying unexpected `Proxy-State` attributes** without a valid `Message-Authenticator` (`limit_proxy_state: true`), blocking the collision-padding vector.

Even with Blast-RADIUS mitigations in place, UDP RADIUS still sends usernames, calling-station MAC addresses, and reply attributes in plaintext (only passwords and tunnel/MPPE keys are obfuscated with MD5).

## Modern Transports: TCP, RadSec, and RADIUS/1.1

Three standards address UDP's limits in progressive steps:

### RADIUS over TCP (RFC 6613)
Replaces UDP with persistent TCP connections (typically port `2082`). TCP handles congestion control, avoids UDP fragmentation, and allows packets larger than 4096 bytes (RFC 7930), but it still relies on the shared secret and does not encrypt the wire.

### RadSec — RADIUS over TLS (RFC 6614 / RFC 9325)
Wraps RADIUS/1.0 in TLS 1.2 or TLS 1.3 over TCP port `2083`. Both sides authenticate with X.509 certificates (mutual TLS), every attribute on the wire is encrypted, and the legacy RADIUS shared secret is fixed to the literal string `"radsec"` because TLS provides confidentiality and integrity. RadSec also supports **RFC 7585 Dynamic Peer Discovery**, allowing a proxy to find a realm's RadSec server automatically via DNS NAPTR and SRV records (standard in eduroam and OpenRoaming).

### RADIUS/1.1 over TLS 1.3 (RFC 9765)
RadSec still carries the legacy RADIUS/1.0 packet format inside the TLS tunnel, which means two lingering limitations remain: the 1-byte Packet Identifier (256 in-flight cap per connection) and MD5-based authenticators/password hiding (a problem in strict FIPS 140-3 environments that prohibit MD5).

**RADIUS/1.1** solves both:

- Runs exclusively over TLS 1.3 (negotiated via ALPN).
- Replaces the 1-byte Identifier + 16-byte MD5 Authenticator with a **16-byte opaque Token**, removing the 256-request-per-connection cap and eliminating MD5 completely.
- Sends attributes directly over the TLS 1.3 stream without legacy MD5 obfuscation.

Airdash supports all four transports — UDP, TCP, RadSec (TLS 1.2/1.3), and RADIUS/1.1 — and can bridge between them transparently. A legacy UDP switch on one side can talk to an upstream RADIUS/1.1 or RadSec TLS 1.3 server on the other, with Airdash handling the translation and re-keying automatically.

Now that the protocol pieces are clear, Chapter 3 walks through installing Airdash, validating a config, and sending your first live packets.
