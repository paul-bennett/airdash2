# Chapter 19: Migrating from FreeRADIUS & `radsecproxy`

Replacing a live RADIUS server is high-stakes: a single missing attribute or mismatched secret can lock every laptop and VPN user off the network. Airdash is designed to make migrations **incremental and reversible** — starting with clear side-by-side configuration mappings and culminating in a **zero-risk live shadow-traffic cutover** powered by `Airdash.Mux`.

## 1. FreeRADIUS → Airdash Translation Guide

| FreeRADIUS Concept | FreeRADIUS File | Airdash Equivalent |
|---|---|---|
| NAS clients (`client ... { ipaddr, secret }`) | `clients.conf` | `clients:` (`id`, `address` CIDR, `secret`/`secret_file`/`secret_env`) |
| `home_server` & `home_server_pool` | `proxy.conf` | `upstreams:` + route `action: { type: load_balance }` or `type: mux` |
| `realm` suffix routing | `proxy.conf` | `routes:` with `match: { realm_suffix: ... }` or `realm_exact:` |
| `unlang` `update request` / `update reply` | `sites-enabled/default` | Route `transforms:` (`set`, `add`, `delete`, `strip_decoration`) & `reply_attrs:` |
| `attr_filter` module (`attrs`, `attrs.pre-proxy`) | `mods-config/attr_filter/*` | Top-level `attr_filters:` attached to `clients`, `routes`, and `upstreams` |
| `detail` + `buffered-sql` / `copy-acct-to-home-server` | `sites-enabled/buffered-*` | `detail_wal:` + `action: { type: acct_spool, mode: fallback \| spool }` |
| `rlm_ldap` / `rlm_sql` (`postgresql`) | `mods-enabled/{ldap,sql}` | `backends:` (`type: ldaps` / `type: postgres`, zero C-FFI) |
| `rlm_eap` (`tls`, `ttls`, `peap`, `pwd`) | `mods-enabled/eap` | Route `action: { type: eap }` |
| `radmin` / `raddebug` | CLI | HTTPS/mTLS Admin API + `airdash-ctl` + OpenTelemetry traces |

### Example: `clients.conf` + `proxy.conf` → Airdash YAML

```yaml
clients:
  - id: campus-switches
    name: Campus Switches
    address: 10.20.0.0/16
    secret_env: CAMPUS_RADIUS_SECRET

upstreams:
  - id: home-idp-1
    host: 10.30.1.10
    port: 1812
    transport: udp
    secret_env: IDP_SECRET
    status_server_probe:
      enabled: true
      interval_ms: 5000
      unhealthy_threshold: 3
      revival_count: 2

routes:
  - name: corp-realm
    match:
      packet_codes: [access-request]
      realm_suffix: corp.example.com
    transforms:
      - op: set
        attr: Operator-Name
        value: "1campus.example.com"
    action:
      type: forward
      targets: [home-idp-1]
```

## 2. `radsecproxy.conf` → Airdash Translation Guide

| `radsecproxy.conf` Block | Airdash Equivalent |
|---|---|
| `ListenUDP` / `ListenTCP` / `ListenTLS` | `listeners:` (`transport: udp \| tcp \| radsec`) |
| `tls default { CACertificateFile, CertificateFile, ... }` | `tls:` on listeners, upstreams, and `dynamic_discovery:` |
| `client` (`matchCertificateAttribute`) | `clients:` with `cert_match:` (`subject_cn`, `san_dns`, `san_uri`, `san_ip`, `sha256`) |
| `server` (`type tls`, `statusServer on`) | `upstreams:` with `transport: radsec` and `status_server_probe: { enabled: true }` |
| `realm` + `dynamicLookupCommand` / NAPTR | `dynamic_discovery:` + `action: { type: dynamic_discovery }` (pure-Haskell RFC 7585) |
| `rewrite` / `addAttribute` / `removeAttribute` | `transforms:` + `attr_filters:` |

## 3. The Zero-Risk Shadow-Traffic Canary Cutover

![Zero-risk strangler-fig migration and canary cutover from FreeRADIUS](../images/migration-canary-cutover.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A strangler-fig migration diagram. The Campus NAS Fleet (switches, WLCs, VPNs) points to the Airdash Edge Proxy in a single edge cutover. Airdash acts as a Blast-RADIUS shield, routes by realm or NAS, and supports shadow/canary multiplexing with telemetry comparison. Unmigrated realms such as legacy.thistle.example.com continue proxying safely to legacy FreeRADIUS or radsecproxy until traffic reaches zero, while cut-over realms such as thistle.example.com are served natively by Airdash's local EAP, LDAP/PostgreSQL, and RadSec stack with instant rollback via live reload.

</details>

Instead of a "big-bang" midnight swap, place Airdash in front of your existing FreeRADIUS or `radsecproxy` server and cut over in **four reversible phases**:

### Phase 1: Transparent Front-End Proxy
Point NAS devices at Airdash while forwarding 100% of traffic to your existing legacy server (`targets: [legacy-freeradius]`). Validate shared secrets, Blast-RADIUS `Message-Authenticator` compliance, and Prometheus metrics.

### Phase 2: Live Shadow Traffic (`primary_only` + `drain_in_background`)
Stand up your new Airdash auth backend or target IdP (`candidate-idp`) and enable shadow multiplexing:

```yaml
routes:
  - name: migration-shadow
    match:
      packet_codes: [access-request]
    action:
      type: mux
      targets: [legacy-freeradius, candidate-idp]
      response_policy:
        type: primary_only
        primary: legacy-freeradius
      post_decision:
        mode: drain_in_background
        max_concurrent: 128
```

- **Zero user impact:** The NAS always receives `legacy-freeradius`'s exact reply immediately with zero added latency.
- **Real production verification:** Every live packet is simultaneously exercised against `candidate-idp` in the background; compare accept/reject parity and latency in OpenTelemetry traces and Prometheus before shifting a single user.

### Phase 3: Weighted Canary Rollout
Once shadow parity reaches 100%, switch the route to `type: load_balance` with `strategy: weighted` and shift traffic gradually (`10% → 50% → 100%`) with `failover: true` back to the legacy server:

```yaml
action:
  type: load_balance
  strategy: weighted
  targets: [candidate-idp, legacy-freeradius]
  weights:
    candidate-idp: 20
    legacy-freeradius: 80
  health_aware: true
  failover: true
```

### Phase 4: Cutover & Decommission
Drain `legacy-freeradius` cleanly via `airdash-ctl upstream drain legacy-freeradius`, monitor for 24–48 hours, then remove the legacy upstream and reload with `airdash-ctl reload`.

## 4. Cross-Implementation Interop Verification

Before moving production traffic, verify wire compatibility directly against FreeRADIUS and `radsecproxy` using the repository's automated interoperability suite:

```bash
bash tests/interop/run-interop.sh
```

The script spins up live FreeRADIUS, `radclient`, `radsecproxy`, and `airdash-server` instances to verify UDP, TCP, and mutual-TLS RadSec exchanges end to end.

<details>
<summary>Source modules referenced in this chapter</summary>

- `docs/migration-guide.md` — Extended migration checklists and feature-parity notes
- `tests/interop/run-interop.sh` — Automated FreeRADIUS & `radsecproxy` wire interoperability suite
- `examples/airdash.yaml` — Multi-transport shadow multiplexing reference configuration

</details>

That wraps up production operations and migration. If declarative YAML covers everything your network needs, you can stop here and keep Appendices A–C handy as field references. If you want to reuse Airdash's libraries in your own Haskell services or write custom programmable AAA policies, **Part VII** takes you inside the codebase.
