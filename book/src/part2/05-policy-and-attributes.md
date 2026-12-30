# Chapter 5: Declarative Policy & Attribute Pipelines

Once a packet passes client authentication, Blast-RADIUS checks, and deduplication, Airdash hands it to the **routing and attribute pipeline** (`Airdash.Pipeline` and `Airdash.Policy`). Unlike FreeRADIUS's imperative `unlang` scripting language, Airdash models common AAA routing declaratively in YAML:

1. **Match** an inbound packet against ordered `routes:` (first match wins).
2. **Transform** request attributes (`set`, `add`, `delete`, `strip_decoration`).
3. **Execute** a terminal action (`authenticate`, `forward`/`mux`, `load_balance`, `eap`, `acct_spool`, `dynamic_discovery`, `dyn_auth_proxy`, `reverse_coa`, `accept`, `reject`, or `drop`).
4. **Filter** request and reply attributes across trust boundaries (`client`, `route`, `upstream`) using reusable `attr_filters:` profiles.

Because the entire YAML pipeline compiles down to pure Haskell `Policy` combinators, every rule is validated at startup by `airdash-server --check-config` and behaves deterministically with zero hidden side effects.

## 1. Route Matching: Order, Criteria & Predicates

Routes are evaluated **top to bottom** in the order they appear under `routes:`. The **first** route whose `match:` block succeeds handles the packet; if no route matches, Airdash falls back to its default behaviour (rejecting or dropping the unmatched request).

Every field inside `match:` is optional, and all specified fields are combined with logical **AND**. An omitted `match:` block matches every packet (useful as a catch-all final route).

```yaml
routes:
  - name: corp-wifi-auth
    match:
      packet_codes: [access-request]
      client_ids: [campus-edge, branch-wlc]
      realm_suffix: corp.example.com
      attr_present:
        - EAP-Message
        - Calling-Station-Id
      attr_equals:
        NAS-Port-Type: "Wireless-802.11"
    transforms:
      - op: add
        attr: Operator-Name
        value: "1corp.example.com"
    action:
      type: forward
      targets: [idp-primary]
```

### Match Fields Reference

| Field | Type | Semantics |
|---|---|---|
| `packet_codes` | list of strings | Matches if the inbound packet code is in the list: `access-request`, `accounting-request`, `coa-request`, `disconnect-request`, `status-server` (case-insensitive). |
| `client_ids` | list of client IDs | Matches if the authenticated source client's `id` is in the list. |
| `realm_exact` | string | Case-insensitive exact match against the packet's RFC 7542 routing realm extracted from `User-Name`. |
| `realm_suffix` | string | Case-insensitive DNS-label suffix match against the routing realm (e.g., `corp.example.com` matches `corp.example.com` and `eng.corp.example.com`, but **not** `evilcorp.example.com`). |
| `attr_present` | list of attribute names | Matches only if **every** listed attribute exists in the packet (resolved via the loaded RADIUS dictionaries). |
| `attr_equals` | map of `Attr: Value` | Matches only if **every** listed attribute exists and equals the given string representation. |

> **Tip:** Put specific routes (such as `realm_exact: "guest.corp.example.com"` or `client_ids: [vpn-gateway]`) **above** broader suffix or catch-all routes. Because first-match wins, ordering is explicit and easy to audit in code review.

## 2. AVP Transforms (`set`, `add`, `delete`, `strip_decoration`)

Before a matched route executes its `action:`, Airdash runs the route's `transforms:` list sequentially on the request packet. Terminal actions `accept`, `reject`, and `authenticate` also accept a `reply_attrs:` list using the exact same mutation syntax to stamp attributes onto locally generated replies.

```yaml
routes:
  - name: normalize-and-tag
    match:
      packet_codes: [access-request]
      realm_suffix: partner.example.com
    transforms:
      - op: strip_decoration
      - op: delete
        attr: Filter-Id
      - op: set
        attr: Operator-Name
        value: "1airdash.example.com"
      - op: add
        attr: Reply-Message
        value: "Routed via Airdash edge"
    action:
      type: forward
      targets: [partner-radsec]
```

### Supported Transform Operations

| `op` | Required Fields | Behaviour |
|---|---|---|
| `set` | `attr`, `value` | Replaces **all** existing instances of `attr` with a single new instance carrying `value` (inserting it if absent). |
| `add` | `attr`, `value` | Appends a new instance of `attr` without removing existing instances (ideal for multi-valued attributes such as `Class`, `Reply-Message`, or `Cisco-AVPair`). |
| `delete` | `attr` | Removes all instances of `attr` from the packet. |
| `strip_decoration` | *(none)* | Strips the outermost RFC 7542 `!`-decorated roaming realm from `User-Name` (explained in the next section). |

Attribute names are validated against the compiled RADIUS dictionaries (including standard RFC attributes, VSAs, and RFC 6929 Extended attributes) during `--check-config`, catching typos before reload.

## 3. RFC 7542 NAI Normalisation & Realm Decoration Stripping

![RFC 7542 NAI normalisation and multi-hop decoration stripping](../images/nai-decoration-routing.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A three-stage left-to-right flow showing an inbound decorated NAI 'partner.example.com!Alice@THISTLE.EXAMPLE.COM' entering parseNai and normaliseNai, which preserves username case, lowercases ASCII realm labels, and extracts naiRoutingRealm as 'partner.example.com'. In the third stage, strip_decoration: true peels the outer visited hop before forwarding 'Alice@thistle.example.com' to the home IdP. A caption notes that RFC 7542 section 2.4 validation rejects control characters, whitespace, and malformed realm labels before routing.

</details>

In roaming federations and multi-tenant networks, the `User-Name` attribute (Attr 1) carries a **Network Access Identifier (NAI)** defined by **RFC 7542**. Real-world devices send four distinct shapes:

1. **Standard NAI:** `alice@eng.corp.example.com`
2. **Privacy / anonymous outer NAI (EAP):** `@eng.corp.example.com` (or `anonymous@eng.corp.example.com`)
3. **Bare username (no realm):** `alice`
4. **Decorated multi-hop roaming NAI (RFC 7542 §2.7):** `home.example.com!alice@visited.example.com` or `home.example.com!mid.example.com!alice@visited.example.com`

Airdash parses every `User-Name` strictly in `Network.Radius'.NAI` (`parseNai`):

- **Strict RFC 7542 validation:** Rejects empty strings, UTF-8 lengths > 253 octets, ASCII/Unicode control or BIDI/format characters, multiple `@` signs, invalid DNS realm labels, and legacy RFC 4282 backslash escaping (`\`).
- **Canonical routing realm (`naiRoutingRealm`):** Route matchers (`realm_exact`, `realm_suffix`) match against the **outermost routing realm** (lowercased). For `home.example.com!alice@visited.example.com`, the routing realm is `visited.example.com`.
- **Peeling one hop (`strip_decoration`):** When your proxy owns `visited.example.com` and forwards toward `home.example.com`, enabling `op: strip_decoration` (or `strip_decoration: true` on a `forward`, `mux`, `load_balance`, or `dynamic_discovery` action) peels the outermost realm:
  - `home.example.com!alice@visited.example.com` → `alice@home.example.com`
  - `home.example.com!mid.example.com!alice@visited.example.com` → `home.example.com!alice@mid.example.com`
  - Undecorated NAIs (`alice@home.example.com`) are left untouched.

This guarantees that intermediate proxies never accidentally leak visited-network routing decorations into the home IdP's authentication backend.

## 4. Trust-Boundary Attribute Filtering (`attr_filters`)

In production AAA networks, you rarely trust a partner proxy or a branch NAS to send arbitrary attributes. A rogue upstream returning `Tunnel-Private-Group-Id: "management-vlan"` or a Cisco VSA granting privileged shell access (`Cisco-AVPair: "shell:priv-lvl=15"`) can turn a roaming partner compromise into a full network breach.

Airdash solves this with **named, directional attribute filter profiles** defined at the top level under `attr_filters:` (`Airdash.AttrFilter`).

### Anatomy of an `attr_filters` Profile

Each named profile can specify independent `request` (alias `request_filter`) and `reply` (alias `reply_filter`) rule sets, each with `allow_attrs` and/or `deny_attrs`:

```yaml
attr_filters:
  eduroam-partner-egress:
    request:
      deny_attrs:
        - User-Password
        - "vendor:Cisco"
    reply:
      allow_attrs:
        - User-Name
        - Class
        - EAP-Message
        - State
        - Message-Authenticator
        - attr: Session-Timeout
          min: 60
          max: 28800
        - attr: Filter-Id
          prefixes: ["guest-", "eduroam-"]
        - attr: Tunnel-Type
          values: ["VLAN"]
        - attr: Tunnel-Medium-Type
          values: ["IEEE-802"]
        - attr: Tunnel-Private-Group-Id
          prefixes: ["vlan-guest-"]
      deny_attrs:
        - attr: Filter-Id
          value: "guest-admin"
```

A matcher entry can be either a plain string (`User-Name` matches by dictionary name; `"vendor:Cisco"` matches all VSAs and RFC 6929 EVS attributes belonging to vendor `Cisco` or its numeric enterprise ID) or an object with `attr:` / `vendor:` plus optional value constraints.

### Evaluation Semantics

1. **Allowlist (`allow_attrs`):** When non-empty, **only** attributes matching at least one `allow_attrs` entry are kept. Any unmatched, unknown, or malformed attribute **fails closed** and is stripped.
2. **Denylist (`deny_attrs`):** Any attribute matching a `deny_attrs` entry is **always stripped**, even if it also matched `allow_attrs` (**deny overrides allow**).
3. **Value Constraints:** Both `allow_attrs` and `deny_attrs` support:
   - `value` / `values` — exact string match(es)
   - `prefix` / `prefixes` — string prefix match(es)
   - `min` / `max` — inclusive integer bounds (validated at load time so `min > max` fails `--check-config`)
4. **Full Wire Awareness:** `applyAttrFilter` understands standard RFC attributes, packed multi-sub-VSA `Vendor-Specific` (Attr 26) frames (unpacking and re-encoding only the permitted sub-VSAs), RFC 6929 Short-Extended (241–244), Long-Extended (245–246, keeping M-bit fragmented runs atomic), and EVS attributes.

### Where Filters Attach and Execution Order

You can attach a named profile with `attr_filter: <profile-name>` at three layers — on a **client**, on a **route**, and on an **upstream**:

![Diagram of inbound request and outbound reply attribute filter execution order across client, route, and upstream boundaries](../images/attr-filter-pipeline.svg)

<details>
<summary>Text description of the attribute filter execution order diagram</summary>

- **Inbound request path (left to right):** Client sends request to `client.attr_filter` (request rules), then Route Match, then `route.attr_filter` (request rules), then Route Transforms, then `upstream.attr_filter` (request rules), and finally to the Upstream.
- **Outbound reply path (right to left):** Upstream sends reply to `upstream.attr_filter` (reply rules), then `route.attr_filter` (reply rules), then `client.attr_filter` (reply rules), and finally back to the Client.

</details>

This onion-layered model lets you enforce global NAS hygiene on `clients:`, service-specific policies on `routes:`, and strict federation boundaries on individual `upstreams:`. Every stripped attribute is recorded in structured audit logs and telemetry counters so you can see immediately when a peer tries to inject forbidden AVPs.

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Config.hs` — `RouteMatchConfig`, `AttrMutation`, `RouteConfig`
- `packages/airdash-server/src/Airdash/Pipeline.hs` — Route evaluation order and `applyAttrFilterPolicy`
- `packages/airdash-server/src/Airdash/Policy.hs` — Declarative `Predicate` and `Policy` combinators
- `packages/airdash-server/src/Airdash/AttrFilter.hs` — `AttrMatcher`, `AttrFilterRuleSet`, `AttrFilterProfile`, `applyAttrFilter`
- `packages/radius-prime/src/Network/Radius'/NAI.hs` — RFC 7542 `parseNai`, `naiRoutingRealm`, `stripDecoration`

</details>

Now that you can match, rewrite, and sanitise packets cleanly, Chapter 6 introduces Airdash's signature feature: fanning requests out concurrently across multiple upstreams and load-balancing stateful EAP traffic with `Airdash.Mux`.
