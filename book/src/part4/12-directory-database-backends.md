# Chapter 12: Directory & Database Backends

Airdash decouples authentication protocols (PAP, CHAP, MS-CHAPv1/v2, EAP-TLS, EAP-TTLS, PEAP, EAP-PWD) from where user records live via the **`AuthBackendDriver`** abstraction (`Airdash.Auth.Backend`). Every built-in backend — **File**, **HTTP/REST JSON**, **LDAPv3/LDAPS/StartTLS**, and **PostgreSQL v3** — is written in **100% pure Haskell with zero C-FFI libraries**, meaning no `libldap` or `libpq` version mismatches in containers and zero C wire-parser attack surface.

## 1. The `AuthBackendDriver` Abstraction (`lookup` vs. `external`)

![AuthBackendDriver modes and bounded connection pooling](../images/auth-backend-drivers.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

An architecture diagram showing AuthBackendDriver supporting lookup mode (for PAP, CHAP, and EAP) and external mode (PAP verification oracle) with uniform reply_attrs and per-backend timeouts. It fans out to four pure-Haskell drivers: File (thistle-users.yaml in-memory), HTTP/REST JSON (HTTPS with Bearer token), LDAPv3/LDAPS (StartTLS/TLS bind and search), and PostgreSQL v3 (SCRAM-SHA-256 and lookup_query). The network drivers share a bounded resource pool (min_pool_size to max_pool_size) that reuses TLS/TCP sockets with zero C-FFI dependencies and bounds tail latency.

</details>

Every backend driver implements up to three operations:

1. **`abdLookupUser` (`mode: lookup`):** Fetches a user's stored password/hash and reply attributes so Airdash verifies PAP, CHAP, MS-CHAPv1/v2, or inner EAP credentials locally.
2. **`abdVerifyExternal` (`mode: external`):** Delegates username + plaintext password verification directly to the backend (for example, an LDAP simple bind as the user's DN, or a `POST /verify` to an external identity microservice).
3. **`abdQueryAttrs`:** Fetches RADIUS reply attributes (VLANs, `Filter-Id`, `Session-Timeout`, `Class`) for an already-authenticated user — used after EAP-TLS certificate authentication or `mode: external` verification.

Choose the mode that fits your identity store:

- Use **`mode: lookup`** *(default)* when your backend stores password hashes (Argon2id, scrypt, PBKDF2, bcrypt, `{nt}` NT-hash) or cleartext passwords and you want Airdash to handle PAP, CHAP, MS-CHAPv2, or EAP locally.
- Use **`mode: external`** when the backend itself must verify the password (such as an LDAP directory that does not expose `userPassword`, or an HTTP identity API). Note that `mode: external` works with PAP and EAP-TTLS/PAP, where Airdash has the user's plaintext password.

## 2. File & HTTP/REST JSON Backends

### File Backend (`type: file`)

Ideal for small deployments, lab environments, static service accounts, or GitOps-managed user files reloaded via `SIGHUP`:

```yaml
backends:
  - id: local-users
    type: file
    path: /etc/airdash/users.yaml
```

The referenced YAML/JSON file maps usernames to either `password` (cleartext) or `password_hash` (Argon2id, scrypt, PBKDF2, bcrypt, `{ssha256}`, `{nt}`) plus optional `reply_attrs`:

```yaml
users:
  alice@campus.example.com:
    password_hash: "$argon2id$v=19$m=65536,t=3,p=1$..."
    reply_attrs:
      Filter-Id: "staff-vlan-100"
      Session-Timeout: "28800"
```

### HTTP/REST JSON Backend (`type: rest`)

Connects Airdash to modern identity providers, SaaS APIs, or custom internal microservices over HTTPS (with optional mTLS via `tls:`):

```yaml
backends:
  - id: idp-api
    type: rest
    base_url: https://identity.corp.example.com/radius
    timeout_ms: 2000
    headers:
      Authorization: "Bearer ${IDP_API_TOKEN}"
    tls:
      ca_file: /etc/airdash/corp-ca.crt
```

- `mode: lookup` calls the lookup endpoint to retrieve the user's password/hash and reply attributes.
- `mode: external` submits the username and PAP password to the verification endpoint and receives accept/reject plus reply attributes.

## 3. Pure-Haskell LDAPv3 / LDAPS / StartTLS (`type: ldap` / `ldaps`)

`Airdash.Auth.LDAP` implements a complete **RFC 4511** BER/TLV LDAPv3 client in pure Haskell — supporting implicit TLS (**LDAPS**, port 636, `use_tls: true` default), **StartTLS** upgrade over port 389 (`use_tls: false`, `start_tls: true`), Happy Eyeballs dialing, and full X.509 CA verification:

```yaml
backends:
  - id: corp-ldap
    type: ldaps
    host: ldaps.corp.example.com
    port: 636
    use_tls: true
    bind_dn: cn=airdash-svc,ou=services,dc=corp,dc=example
    bind_password: "${LDAP_BIND_PASSWORD}"
    base_dn: ou=people,dc=corp,dc=example
    user_attr: uid
    password_attr: userPassword
    attr_map:
      radiusFilterId: Filter-Id
      radiusSessionTimeout: Session-Timeout
    timeout_ms: 3000
    tls:
      ca_file: /etc/airdash/corp-ca.crt
```

### Injection-Safe RFC 4514 / RFC 4515 Escaping

Untrusted RADIUS `User-Name` values can contain characters like `*`, `(`, `)`, `\`, `,`, `+`, or NUL bytes that break naive LDAP filter interpolation. Airdash applies strict pure escaping before every LDAP operation:

- **`escapeLdapFilter` (RFC 4515 §3):** Escapes `\`, `*`, `(`, `)`, and NUL (`\00`) in search filters (e.g., `(uid=<escaped>)`).
- **`escapeLdapDnValue` (RFC 4514 §2.4):** Escapes special DN characters when constructing or comparing distinguished names.

### `mode: external` vs. `mode: lookup` on LDAP

- With **`mode: external`**, Airdash binds with `bind_dn`/`bind_password`, searches `base_dn` for `(user_attr=<escaped>)` to locate the user's real DN and mapped `attr_map:` attributes, and then performs an LDAP **Simple Bind as the user's DN** with their password.
- With **`mode: lookup`**, Airdash searches for the user entry, reads `password_attr` (default `userPassword`) and `attr_map:` attributes, and verifies credentials locally in Airdash.

## 4. Pure-Haskell PostgreSQL v3 (`type: postgres` / `postgresql`)

`Airdash.Auth.Postgres` implements the **PostgreSQL v3.0 wire protocol** directly in Haskell — with zero `libpq` dependency:

```yaml
backends:
  - id: subscriber-pg
    type: postgres
    host: pg-primary.corp.example.com
    port: 5432
    database: radius_prod
    user: airdash
    password: "${PG_SCRAM_PASSWORD}"
    lookup_query: "SELECT password_hash FROM radius_users WHERE username = $1 AND active = true"
    attrs_query: "SELECT attr_name, attr_value FROM radius_reply_attrs WHERE username = $1"
    timeout_ms: 3000
    tls:
      ca_file: /etc/airdash/pg-ca.crt
```

### Wire-Level Security Features

1. **TLS `SSLRequest` Upgrade:** When `tls:` is configured, Airdash sends the PostgreSQL `SSLRequest` frame, upgrades the TCP socket to TLS 1.2/1.3 via `Airdash.Common.Tls`, and validates the database server's certificate against `ca_file` before sending any credentials.
2. **Full `SCRAM-SHA-256` Authentication (RFC 5802 / RFC 7677):** Supports PostgreSQL's modern default `AuthenticationSASL` (`SCRAM-SHA-256`) with mutual server-signature verification, as well as `AuthenticationOk`, `AuthenticationMD5Password`, and `AuthenticationCleartextPassword`.
3. **SQL-Injection-Immune Extended Query Protocol:** `lookup_query` and `attrs_query` are never string-interpolated. Airdash sends PostgreSQL **Extended Query** frames (`Parse` → `Bind` → `Execute` → `Sync`) with `$1` bound as an out-of-band text parameter, making SQL injection via crafted `User-Name` strings structurally impossible.

### Query Result Conventions

- **`lookup_query`** (takes `$1` = `User-Name`): Column 1 is the stored password or KDF hash; optionally, column 2 (`attr_name`) and column 3 (`attr_value`) can return reply attributes in a single round trip.
- **`attrs_query`** *(optional, takes `$1` = `User-Name`)*: Returns zero or more `(attr_name, attr_value)` rows mapped directly into RADIUS reply attributes.

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Auth/Backend.hs` — `AuthBackendDriver`, `BackendRegistry`, and File/REST drivers
- `packages/airdash-server/src/Airdash/Auth/LDAP.hs` — `LdapBackendConfig`, RFC 4511 BER codec, RFC 4514/4515 escaping, LDAPS/StartTLS
- `packages/airdash-server/src/Airdash/Auth/Postgres.hs` — `PostgresBackendConfig`, `SSLRequest`, `SCRAM-SHA-256`, Extended Query codec
- `packages/airdash-server/src/Airdash/Config.hs` — `BackendConfig` YAML parser
- `examples/enterprise-ldap-postgres-cluster.yaml` — Production LDAPS + PostgreSQL `SCRAM-SHA-256` configuration

</details>

With authentication and identity backends covered, **Part V** turns to what happens *after* a user logs in: durable disk-backed accounting, live session tracking, and dynamic CoA/Disconnect control.
