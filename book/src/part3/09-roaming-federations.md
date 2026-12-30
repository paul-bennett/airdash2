# Chapter 9: Roaming Federations (eduroam & OpenRoaming)

In global Wi-Fi roaming federations such as **eduroam** (RFC 7593) and **WBA OpenRoaming / Passpoint (Hotspot 2.0)**, a visited campus or venue cannot maintain a static table of every home university or identity provider in the world. Instead, proxies discover home RadSec servers dynamically from DNS (**RFC 7585**), validate mutual federation PKI certificates, stamp standardised operator and billing attributes (RFC 5580 `Operator-Name` and RFC 4372 `Chargeable-User-Identity`), and enforce strict trust-boundary attribute allowlists.

This chapter shows how to deploy Airdash as an eduroam or WBA OpenRoaming edge proxy.

## 1. RFC 7585 Dynamic Peer Discovery (DNS NAPTR & SRV)

Airdash implements pure-Haskell RFC 1035 / RFC 2782 (SRV) / RFC 3403 (NAPTR) DNS wire codecs and a bounded dynamic RadSec peer manager in `Airdash.Transport.Discovery`.

When a route with `action: { type: dynamic_discovery }` matches an `Access-Request`:

![Diagram of the four-step RFC 7585 dynamic peer discovery pipeline from NAI parsing through DNS NAPTR and SRV resolution with caching to a bounded RadSec peer pool](../images/rfc7585-discovery-flow.svg)

<details>
<summary>Text description of the RFC 7585 dynamic peer discovery diagram</summary>

Four sequential stages flow from left to right, backed by a shared cache:

1. **Parse NAI:** Extracts the realm from `user@uni.example.com` and checks `allowed_realms`.
2. **DNS NAPTR:** Queries `NAPTR` records matching `x-eduroam:radius.tls` or `aaa+auth:radius.tls.tcp`.
3. **DNS SRV:** Resolves `SRV` targets and sorts them by RFC 2782 priority and weight.
4. **RadSec Peer Pool:** Dials discovered peers over mutual-TLS RadSec with X.509 SAN verification inside a bounded `max_dynamic_peers` pool.

Both the DNS NAPTR and DNS SRV stages feed into a **Bounded TTL & Negative DNS Cache** clamping positive TTLs to `min_ttl_seconds..max_ttl_seconds` and caching NXDOMAIN or timeout failures for `negative_ttl_seconds`.

</details>

1. **Realm Extraction & Safety Check:** Airdash parses `User-Name` per RFC 7542, extracts the routing realm, and rejects single-label, IP-literal, or disallowed realms (`isSafeRealmForDiscovery`, checked against `allowed_realms` if configured) before issuing any DNS query.
2. **NAPTR → SRV Resolution:** Airdash queries `NAPTR` records for the realm, filtering for the configured service tags (in preference order, defaulting to `["aaa+auth:radius.tls.tcp", "x-eduroam:radius.tls"]`). For `"s"`-flag NAPTR records, it resolves the target `SRV` record and orders peers by RFC 2782 priority and weight; for `"a"`-flag records, it dials the target hostname on port 2083 directly.
3. **Bounded TTL & Negative Caching:** Positive lookups are clamped between `min_ttl_seconds` (default `30`) and `max_ttl_seconds` (default `3600`). NXDOMAIN, empty responses, and DNS timeouts are negatively cached for `negative_ttl_seconds` (default `60`) so floods of bogus realms (`user@random123.invalid`) cannot amplify DNS traffic.
4. **Strict Federation PKI & Bounded Peer Pool:** Discovered peers are dialed exclusively over RadSec using `dynamic_discovery.tls` (which **must** specify a federation `ca_file` and `insecure_skip_verify: false` — verified against the discovered hostname's X.509 SAN). Live RadSec pools are capped at `max_dynamic_peers` (default `64`) and evicted after `peer_idle_timeout_seconds` (default `300`).

### `dynamic_discovery:` Configuration

```yaml
dynamic_discovery:
  enabled: true
  # resolvers: ["10.0.0.53:53"]   # optional; omit to read /etc/resolv.conf
  services:
    - "x-eduroam:radius.tls"
    - "aaa+auth:radius.tls.tcp"
  allowed_realms: []              # optional exact or ".suffix" allowlist
  dns_timeout_ms: 2000
  min_ttl_seconds: 60
  max_ttl_seconds: 3600
  negative_ttl_seconds: 60
  max_cached_realms: 1024
  max_dynamic_peers: 64
  peer_idle_timeout_seconds: 300
  request_timeout_ms: 3000
  tls:
    cert_file: /etc/airdash/certs/federation-client.crt
    key_file: /etc/airdash/certs/federation-client.key
    ca_file: /etc/airdash/certs/federation-ca.crt
    insecure_skip_verify: false
```

## 2. eduroam Federation Profile (RFC 7593)

An **eduroam** edge proxy sits between campus Wi-Fi controllers and the national/international eduroam RadSec hierarchy. The canonical reference configuration lives in `examples/eduroam-proxy.yaml`:

```yaml
security:
  strict_profile: true
  require_message_authenticator: true
  forbid_plaintext_fallback: true
  strict_radsec_ports: true

attr_filters:
  eduroam-boundary:
    request:
      allow_attrs:
        - User-Name
        - EAP-Message
        - State
        - Calling-Station-Id
        - Called-Station-Id
        - NAS-IP-Address
        - NAS-IPv6-Address
        - NAS-Identifier
        - Framed-MTU
        - Operator-Name
        - Chargeable-User-Identity
        - Message-Authenticator
        - Proxy-State
    reply:
      allow_attrs:
        - User-Name
        - EAP-Message
        - State
        - Class
        - Chargeable-User-Identity
        - attr: Session-Timeout
          min: 60
          max: 86400
        - MS-MPPE-Send-Key
        - MS-MPPE-Recv-Key
        - Message-Authenticator
        - Proxy-State

routes:
  - name: eduroam-dynamic-roaming
    match:
      packet_codes: [access-request]
    transforms:
      - op: set
        attr: Operator-Name
        value: "1campus.example.com"
    attr_filter: eduroam-boundary
    action:
      type: dynamic_discovery
      services: ["x-eduroam:radius.tls", "aaa+auth:radius.tls.tcp"]
      strip_decoration: true
```

### Key eduroam Requirements Enforced by Airdash

- **RFC 5580 `Operator-Name` (Namespace `1`):** eduroam requires visited sites to tag outbound requests with namespace `1` followed by their REALM FQDN (e.g., `"1campus.example.com"`). `Airdash.Roaming.validateOperatorName` validates namespace `1` and multi-label FQDN syntax.
- **Anonymous Outer NAI Privacy:** Roaming users authenticate with an outer NAI such as `@home.example.com` or `anonymous@home.example.com` while their real identity stays inside the encrypted EAP-TTLS/PEAP/EAP-TLS tunnel. In programmable `RadiusM` policies (`Airdash.Roaming.eduroamPolicy`), setting `rpRequireAnonymousOuter = True` rejects cleartext inner usernames leaked in the outer `User-Name`.
- **Strict Trust-Boundary Filtering:** `eduroam-boundary` (and the built-in `eduroamAttrFilterProfile`) ensures a visited or home peer can only exchange standard EAP/MPPE/session attributes and can never inject VLAN overrides (`Tunnel-Private-Group-Id`) or vendor admin VSAs.

## 3. WBA OpenRoaming / Passpoint & RFC 4372 CUI

**WBA OpenRoaming (Passpoint / Hotspot 2.0)** builds on the same RadSec + RFC 7585 foundation (`examples/openroaming-proxy.yaml`), with three federation-specific differences:

1. **Service Tag:** Uses `"aaa+auth:radius.tls.tcp"` against the WBA PKI trust store.
2. **RFC 5580 `Operator-Name` Namespace `4` (WBAID) & Location Attributes:** OpenRoaming Access Network Providers (ANPs) identify themselves with namespace `4` (e.g., `"4venue.openroaming.example.com"`) and pass RFC 5580 location attributes (`Location-Information`, `Location-Data`, `Basic-Location-Policy-Rules`) through the `openroaming-boundary` allowlist.
3. **RFC 4372 `Chargeable-User-Identity` (CUI) Correlation & Pseudonyms:**
   Because roaming users hide their real username behind an anonymous outer NAI (`anonymous@idp.example.com`), visited networks need an opaque, privacy-preserving identifier for abuse tracking and settlement:
   - A visited proxy requests CUI by sending a single NUL-byte `Chargeable-User-Identity` (`"\0"`) on outbound `Access-Request` (`rpRequestCui = True`).
   - A home IdP using `Airdash.Roaming` (`rpCuiSalt`) responds on `Access-Accept` with a deterministic, **operator-scoped HMAC-SHA256 pseudonym** (`generateCuiPseudonym salt operatorName innerUser`, encoded as 64 lowercase hex ASCII bytes). The same user gets a stable CUI at a given venue, but a completely unlinkable CUI across different visited `Operator-Name` values.

## 4. Validating Federation Configs & Interop Testing

Before deploying a federation edge proxy, validate both the YAML schema and live wire interoperability:

```bash
# Validate the eduroam and OpenRoaming configurations offline
airdash-server --check-config examples/eduroam-proxy.yaml
airdash-server --check-config examples/openroaming-proxy.yaml
```

Airdash also ships an automated cross-implementation interoperability suite (`tests/interop/run-interop.sh`, run in GitHub Actions on every PR) that tests Airdash directly against **FreeRADIUS** (`freeradius` / `radclient`) and **`radsecproxy`** over UDP, TCP, and mutual-TLS RadSec, verifying shared secrets, `Message-Authenticator` placement, `Proxy-State` echo, and X.509 certificate authentication end to end.

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Transport/Discovery.hs` — `DiscoveryConfig`, pure RFC 1035/2782/3403 DNS codecs, TTL/negative cache, and `DynamicPeerManager`
- `packages/airdash-server/src/Airdash/Roaming.hs` — `RoamingProfileConfig`, `validateOperatorName`, `isAnonymousOuterNai`, `generateCuiPseudonym`, `eduroamPolicy`, `openRoamingPolicy`
- `examples/eduroam-proxy.yaml` — Complete eduroam RadSec edge proxy example
- `examples/openroaming-proxy.yaml` — Complete WBA OpenRoaming / Passpoint proxy example
- `tests/interop/run-interop.sh` — Cross-implementation FreeRADIUS and `radsecproxy` interop test suite

</details>

So far, Airdash has acted as a hardened proxy and federation edge. In **Part IV**, we turn Airdash into a standalone identity server: authenticating PAP, CHAP, MS-CHAPv2, and 802.1X EAP locally against files, REST APIs, LDAPS, and PostgreSQL.
