# Chapter 15: Dynamic Control Plane (Admin API & `airdash-ctl`)

Every network engineer has lived through the same Tuesday afternoon ritual: a branch office brings up a new wireless controller, somebody edits `clients.conf` on two RADIUS servers, reloads the daemon, and hopes a typo didn't take down campus Wi-Fi. Rotating a shared secret across fifty switches is even worse, because the switches and the RADIUS server never flip at the exact same second.

Airdash separates day-to-day operational changes from static YAML deploys using a built-in HTTPS/mTLS **Admin API** (`Airdash.Admin`) and its companion CLI, **`airdash-ctl`**. You can check health, drain an upstream before maintenance, add or update NAS clients, rotate shared secrets with a zero-downtime overlap window, disconnect a compromised session, and flush the accounting WAL without restarting the server or editing a file on disk.

> **Thistle University Capstone — Stage 6:** Part VI (Chapters 15–19) brings Thistle University's full production configuration together in `book/examples/06-production-ha.yaml`: mTLS Admin API, Valkey HA clustering (`valkey.thistle.example.com`), OTLP + Prometheus telemetry with `pii_mode: hash`, and `udp_listener_workers: 0`.

## Securing the Control Plane

Enable the Admin API with the top-level `admin:` block:

```yaml
admin:
  listen: 127.0.0.1:9443
  bearer_token_file: /etc/airdash/admin.token
  allow_client_mutations: true
  max_connections: 64
  read_timeout_ms: 10000
  write_timeout_ms: 10000
  tls:
    cert_file: /etc/airdash/admin.crt
    key_file: /etc/airdash/admin.key
    ca_file: /etc/airdash/admin-ca.crt
    require_client_cert: true
```

Three design decisions keep the control plane safe by default:

- **Probes stay unauthenticated; everything else is locked down.** `GET /healthz` and `GET /readyz` require no credentials so Kubernetes and load balancers can probe them directly. Every `/v1/*` route requires a valid Bearer token (`bearer_token` or `bearer_token_file`, checked in constant time) and, whenever `admin.tls` is configured, TLS or mutual TLS.
- **Client mutations are opt-in.** Runtime NAS client CRUD and secret rotation (`PUT`/`POST`/`DELETE /v1/clients/*`) are rejected with `403` unless you explicitly set `allow_client_mutations: true`. If you run a purely GitOps-managed fleet where nobody should change clients out of band, leave it `false`.
- **Keep it off untrusted networks.** Bind `admin.listen` to `127.0.0.1:9443` or a dedicated management VRF, never to the same public interface that accepts roaming traffic.

## A Real-World Secret Rotation Walkthrough

![Zero-downtime control plane and dual-secret rotation timeline](../images/control-plane-rotation.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A two-row diagram. The top row shows airdash-ctl authenticating with mTLS and a Bearer token to the HTTPS Admin API, which validates configs or certificates and performs an atomic STM TVar swap so live packet workers pick up the new ClientStore and TLS contexts on the next packet with zero dropped in-flight requests. The bottom row shows the dual-secret rotation timeline: at T0 rotate-secret sets primary to new_secret and secondary to old_secret; at T1 operators roll switches and WLCs gradually during grace_seconds while both secrets are accepted; at T2 the grace window expires, secondary_secret is pruned, and only new_secret is accepted.

</details>

Suppose you need to rotate the shared secret on `branch-09` (a subnet of 12 access points) during business hours without kicking anyone off Wi-Fi.

Behind the scenes, `Airdash.ClientStore` holds an STM-backed client registry with an exact-IP index (`cssExactByHost`) alongside CIDR and certificate matchers. When you rotate a secret with a grace window, Airdash promotes the new secret to primary and keeps the old secret as a time-bounded **`SecondarySecret`**:

```bash
# 1. Confirm the current client metadata (secrets are always redacted)
airdash-ctl client get branch-09

# 2. Rotate to the new secret with a 1-hour overlap window
airdash-ctl client rotate-secret branch-09 \
  --secret "$BRANCH_09_NEW_SECRET" \
  --grace-seconds 3600
```

For the next 60 minutes, packets from `branch-09` signed with **either** the old secret or the new secret authenticate normally, and Airdash signs each reply with whichever secret the access point used. Your automation (Ansible, NetBox, or controller API) can roll the new secret across all 12 access points at a comfortable pace. Once the grace timer expires, Airdash drops the old secret automatically.

## Everyday `airdash-ctl` Commands

Point `airdash-ctl` at your server using flags (`--url`, `--token-file`, `--ca-file`, `--cert-file`, `--key-file`) or environment variables, then use the subcommands that match your workflow:

```bash
# Health, readiness, and full runtime snapshot
airdash-ctl health
airdash-ctl ready
airdash-ctl status

# Hot reloads (zero dropped packets)
airdash-ctl reload              # POST /v1/reload (full config + TLS)
airdash-ctl reload-tls          # POST /v1/reload-tls (certs and CRLs only)

# Maintenance draining (survives SIGHUP reloads)
airdash-ctl upstream drain idp-primary
airdash-ctl upstream undrain idp-primary

# Runtime NAS client management
airdash-ctl client list
airdash-ctl client upsert branch-09 \
  --name "Branch 09" \
  --address 10.90.0.0/24 \
  --secret "$BRANCH_09_SECRET" \
  --attr-filter nas-ingress
airdash-ctl client delete branch-09

# Sessions, CoA/Disconnect, WAL, and Prometheus metrics
airdash-ctl session list --user alice@corp.example.com
airdash-ctl coa disconnect --session 81a0-4f9b-0012
airdash-ctl acct-wal status
airdash-ctl acct-wal flush
airdash-ctl metrics
```

Most commands accept `--json` for scripting, and `airdash-ctl raw` lets you hit any Admin API path directly when building custom automation.

For example, `airdash-ctl status` prints a live runtime snapshot of listeners, upstreams, and caches:

```text
METRIC             VALUE
generation         3
draining           false
inflight_requests  14
admin_port         9443
sessions_enabled   true

Upstreams:
ID              ENDPOINT                   TRANSPORT  HEALTH   DRAINED  SLOTS
billing-udp     10.10.1.10:1812            udp        healthy  false    2
partner-radsec  idp.partner.example.com:2083   radsec     healthy  false    1
```

## Pairing the Control Plane with GitOps

A clean production split is to keep structural configuration (listeners, routes, `attr_filters`, upstreams, and core infrastructure NAS clients) in Git-tracked `airdash.yaml`, validated in CI with `airdash-server --check-config` and applied via `airdash-ctl reload`. Let your inventory or tenant provisioning system manage dynamic edge NAS clients through `/v1/clients`, and point your ACME/certbot or Vault Agent deploy hook at `airdash-ctl reload-tls`.

## When the Control Plane Says No

The Admin API is deliberately blunt about failures, so scripts and humans can tell what went wrong from the HTTP status alone:

| Status | Where you see it | What it means | What to do |
|---:|---|---|---|
| `200` | Every successful call | The change is live. `reload` also returns the new `generation` number. | Compare `airdash-ctl status` to confirm the generation moved. |
| `400` | `reload`, `reload-tls` | The file failed to parse or validate, or a certificate could not be loaded. The running configuration is **untouched**, because nothing is swapped until the new one is fully built. | Read the `error` text, fix the file, run `airdash-server --check-config`, then retry. |
| `401` | Any `/v1/*` route | Missing or wrong Bearer token. The reply carries `WWW-Authenticate: Bearer realm="airdash-admin"`. | Check `--token-file` or the token environment variable. |
| `403` | `/v1/clients/*` writes | `admin.allow_client_mutations` is `false`. | Enable it only if clients are meant to be managed at runtime. |
| `404` | `upstreams/<id>/drain`, unknown routes | The upstream ID does not exist in the live configuration. | List IDs with `airdash-ctl status`. |
| `408`, `413`, `431` | Any request | Slow, oversized (body over 64 KiB) or over-long-header (over 16 KiB) request. | These are guard rails; a well-behaved client never sees them. |
| `503` | `GET /readyz` | The node is shutting down, or every configured upstream is dead or drained. | Un-drain an upstream or check upstream health before sending traffic here. |

Reloads and TLS reloads are serialised behind a single lock, so two operators (or an operator and a deploy hook) cannot interleave half-applied changes.

## A Safe Change Workflow for Thistle

Putting those pieces together, this is the routine Thistle University's network team follows for any structural change, whether it is a new route or a renewed certificate:

1. **Validate offline.** CI runs `airdash-server --check-config airdash.yaml` against the proposed file, exactly as it does for the book's own examples.
2. **Drain, if the change touches an upstream.** `airdash-ctl upstream drain idp-primary` stops new traffic reaching it while in-flight requests finish, and the drain survives the reload that follows.
3. **Reload.** `airdash-ctl reload` applies the file. A `400` means nothing changed; a `200` returns the new `generation`.
4. **Verify.** `airdash-ctl ready` should return `ready`, and `airdash-ctl status` should show the incremented `generation` and healthy upstreams.
5. **Undrain.** `airdash-ctl upstream undrain idp-primary` returns the upstream to rotation.

Because step 3 either fully applies or fully refuses, the worst outcome of a typo is a failed deploy job, never a half-configured server.

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Admin.hs` — HTTPS/mTLS Admin API router and handlers
- `packages/airdash-server/src/Airdash/ClientStore.hs` — Live client registry, `cssExactByHost`, and `SecondarySecret` grace-window rotation
- `packages/airdash-server/src/Airdash/Types.hs` — `AdminConfig`
- `packages/airdash-ctl/src/Airdash/Ctl.hs` & `packages/airdash-ctl/src/Airdash/Ctl/Cli.hs` — `airdash-ctl` CLI commands and formatters

</details>

One server is easy to manage with `airdash-ctl`. In the next chapter, we scale out to an active-active cluster of Airdash nodes behind a load balancer and keep EAP sessions, deduplication, and accounting state in sync across them.
