# Chapter 15: Dynamic Control Plane (Admin API & `airdash-ctl`)

In traditional RADIUS servers, adding a new branch Wi-Fi controller, rotating a shared secret, or draining a sick upstream requires editing flat files and restarting or reloading the daemon. Airdash ships a built-in **HTTPS/mTLS Dynamic Control Plane** (`Airdash.Admin`) paired with the standalone **`airdash-ctl`** operator CLI so you can inspect and mutate live state safely without dropping packets.

---

## 1. Securing the Admin API

Configure the control plane under the top-level `admin:` block:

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

### Defense-in-Depth Security Controls

- **Unauthenticated Probes vs. Authenticated Control:** `/healthz` (liveness) and `/readyz` (readiness) are intentionally unauthenticated for Kubernetes and load-balancer probes. Every `/v1/*` operational endpoint requires a valid Bearer token (`bearer_token` or `bearer_token_file`, compared in constant time) and — whenever `admin.tls` is configured — TLS/mTLS.
- **Least-Privilege Mutations (`allow_client_mutations`):** Runtime NAS client CRUD and secret rotation endpoints (`PUT`/`POST`/`DELETE /v1/clients/*`) are **disabled by default** (`allow_client_mutations: false`) and must be explicitly opted into.
- **Loopback / Management-VRF Binding:** Bind `admin.listen` to `127.0.0.1:9443` or an internal management interface; never expose it on an untrusted public interface.

---

## 2. Runtime NAS Client CRUD & Zero-Downtime Dual-Secret Rotation

`Airdash.ClientStore` maintains an atomic, STM-backed live client registry with an exact-IP fast index (`cssExactByHost`) alongside CIDR and X.509 certificate matchers.

### Zero-Downtime Dual-Secret Rotation (`SecondarySecret`)

Rotating a RADIUS shared secret across hundreds of switches or APs normally causes an outage window because the NAS and RADIUS server cannot flip secrets at the exact same millisecond.

Airdash eliminates that outage window via **grace-window dual-secret rotation**:

1. Call `airdash-ctl client rotate-secret` (or `POST /v1/clients/<id>/rotate-secret`) with the new secret and a grace period (e.g., `3600` seconds).
2. Airdash promotes the new secret to primary and retains the previous secret as a time-bounded **`SecondarySecret`**.
3. During the grace window, inbound packets signed with **either** the new or the previous secret are accepted seamlessly (and replies are signed with whichever secret the client used).
4. Once all NAS devices have been updated — or as soon as the grace TTL expires — the secondary secret is automatically discarded.

---

## 3. Operating with `airdash-ctl`

`airdash-ctl` talks directly to the Admin API over HTTPS/mTLS with Bearer token authentication (`--url`, `--token-file`, `--ca-file`, `--cert-file`, `--key-file`, or corresponding environment variables):

```bash
# Liveness, readiness, and full runtime status
airdash-ctl health
airdash-ctl ready
airdash-ctl status

# Zero-downtime reloads
airdash-ctl reload              # POST /v1/reload (full config + TLS)
airdash-ctl reload-tls          # POST /v1/reload-tls (certs/CRLs only)

# Upstream maintenance draining (survives SIGHUP config reloads)
airdash-ctl upstream drain idp-primary
airdash-ctl upstream undrain idp-primary

# Runtime NAS client management & dual-secret rotation
airdash-ctl client list
airdash-ctl client get campus-edge
airdash-ctl client upsert --id branch-09 --name "Branch 09" \
  --address 10.90.0.0/24 --secret-file /run/secrets/branch-09.key
airdash-ctl client rotate-secret branch-09 \
  --secret-file /run/secrets/branch-09-new.key --grace-seconds 3600
airdash-ctl client delete branch-09

# Sessions, CoA/Disconnect, Durable WAL & Prometheus metrics
airdash-ctl session list --user alice@corp.example
airdash-ctl coa disconnect --session 81a0-4f9b-0012
airdash-ctl acct-wal status
airdash-ctl acct-wal flush
airdash-ctl metrics
```

---

## 4. Integrating with GitOps & Provisioning Pipelines

- **Declarative + Dynamic Hybrid:** Keep core listeners, routes, security policy, and static infrastructure NAS devices in Git-managed `airdash.yaml` (validated in CI with `airdash-server --check-config` and applied via `airdash-ctl reload`), while letting automated provisioning systems (NetBox, Ansible, Terraform, or a tenant portal) upsert/rotate edge NAS clients via `/v1/clients`.
- **Certificate Automation:** Point your ACME/certbot or Vault Agent deploy hook at `airdash-ctl reload-tls` (or `kill -USR1`) for zero-downtime certificate and CRL rotation.

---

## Key Source References

- `packages/airdash-server/src/Airdash/Admin.hs` — HTTPS/mTLS Admin API router and handlers
- `packages/airdash-server/src/Airdash/ClientStore.hs` — Live client registry, `cssExactByHost`, and `SecondarySecret` grace-window rotation
- `packages/airdash-server/src/Airdash/Types.hs` — `AdminConfig`
- `packages/airdash-ctl/src/Airdash/Ctl.hs` & `packages/airdash-ctl/src/Airdash/Ctl/Cli.hs` — `airdash-ctl` CLI commands and formatters
