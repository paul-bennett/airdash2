# Appendix A: Complete YAML Configuration Reference

This appendix is a concise schema reference for `airdash.yaml`, verified directly against `Airdash.Config` and `Airdash.Types`. Always validate changes before starting or reloading with:

```bash
airdash-server --check-config /etc/airdash/airdash.yaml
```

---

## 1. Top-Level Keys

| Key | Type | Default | Description |
|---|---|---|---|
| `dictionary` / `dictionaries` | string / list | bundled | Extra FreeRADIUS-style dictionary file(s) to load. |
| `listeners` | list | `[]` | Inbound UDP, TCP, and RadSec sockets. |
| `clients` | list | `[]` | Authorised NAS clients (IP/CIDR and/or X.509 certificate matchers). |
| `upstreams` *(alias `targets`)* | list | `[]` | Remote RADIUS/RadSec servers with pooling and health checks. |
| `backends` | list | `[]` | Local auth/attribute stores (`file`, `rest`, `ldap`/`ldaps`, `postgres`/`postgresql`). |
| `routes` | list | `[]` | Ordered first-match routing, transform, and action rules. |
| `attr_filters` | map | `{}` | Named directional (`request`/`reply`) allowlist/denylist profiles. |
| `dynamic_discovery` | object | disabled | RFC 7585 DNS NAPTR/SRV dynamic RadSec peer discovery. |
| `dedup` | object | 16 shards, 30 s, 4096/shard | Sharded RFC 5080 request deduplication cache (`shards`, `ttl_seconds`, `max_entries_per_shard`). |
| `state_pinning` | object | 16 shards, 60 s, 4096/shard | Sharded `(ClientId, State)` EAP/MFA pinning cache (`shards`, `ttl_seconds`, `max_entries_per_shard`). |
| `sessions` | object | disabled (16 shards, 86400 s, 4096/shard) | Live accounting `SessionTable` (`enabled`, `shards`, `ttl_seconds`, `max_entries_per_shard`). |
| `detail_wal` | object | disabled | Durable accounting WAL (`enabled`, `dir`, `max_segment_bytes`, `max_disk_bytes`, `replay_interval_ms`). |
| `cluster` | object | disabled | Pure-Haskell Redis/Valkey HA clustering (`enabled`, `host`, `port`, `username`, `password`, `db`, `key_prefix`, `timeout_ms`, `circuit_cooldown_ms`, `tls`). |
| `admin` | object | omitted | HTTPS/mTLS Dynamic Control Plane (`listen`, `bearer_token`, `bearer_token_file`, `tls`, `allow_client_mutations`, `max_connections`, `read_timeout_ms`, `write_timeout_ms`, `ipv6_only`). |
| `security` | object | safe defaults | Blast-RADIUS, DoS, rate limits, FIPS mode, and `SO_REUSEPORT` tuning. |
| `telemetry` | object | local only | OTLP/HTTP, OTLP/gRPC, Prometheus `/metrics`, sampling, and PII redaction. |

---

## 2. Listeners, Clients & Upstreams

### `listeners[]`
- `name` *(required)*, `host` (`"0.0.0.0"`), `port` *(required)*
- `transport`: `udp` *(default)* | `tcp` | `radsec`
- `role`: `auth` *(default)* | `acct` (`accounting`) | `coa` (`dyna`) | `radsec`
- `ipv6_only`: `true` | `false` | omitted (OS default)
- `max_packet_length`: `4096..65535` (TCP/RadSec only; UDP locked at `4096`)
- `tls`: `cert_file`, `key_file`, `ca_file`, `crl_file`, `require_client_cert` (`true`), `min_version` (`"1.2"` | `"1.3"`), `alpn_protocols` (`["radius/1.0"]`), `require_alpn` (`false`), `ocsp_enabled` (`false`), `ocsp_responder_url`, `ocsp_fail_mode` (`soft_fail` | `hard_fail`), `ocsp_timeout_ms` (`3000`), `server_name`, `insecure_skip_verify` (`false`)

### `clients[]`
- `id` *(required)*, `name` (`"unnamed-client"`), `address` (IP, CIDR, or `"*"`; defaults to `"*"` when cert matching is set)
- Secret *(mutually exclusive; defaults to `"radsec"` with cert matching)*: `secret` | `secret_file` | `secret_env`
- X.509 matching *(nested or flat, mutually exclusive)*: `cert_match: { subject_cn/cn, san_dns, san_uri, san_ip, sha256 }` or `cert_cn`, `cert_san_dns`, `cert_san_uri`, `cert_san_ip`, `cert_sha256`
- CoA & filtering: `reverse_coa` (`false`), `coa_port` (`3799`), `coa_secret` / `coa_secret_file` / `coa_secret_env`, `attr_filter`

### `upstreams[]`
- `id` *(required)*, `host` *(required)*, `port` *(required)*, `transport` (`udp` | `tcp` | `radsec`)
- Secret: `secret` | `secret_file` | `secret_env` (defaults to `"radsec"` for RadSec)
- Pooling & timing: `timeout_ms` (`3000`), `retries` (`1`), `retransmit`, `min_pool_size` (`1`), `max_pool_size` (`8`), `max_packet_length`, `reverse_coa` (`false`), `attr_filter`, `tls`
- `status_server_probe` *(alias `health_check`)*: `enabled` (`false`), `interval_ms` (`5000`), `timeout_ms` (`2000`), `unhealthy_threshold` (`3`), `revival_count` (`2`), `passive_failure_threshold` (`0`), `circuit_open_ms` (`10000`)

---

## 3. Routes: Matchers, Transforms & Action Types

### `routes[]`
- `name` *(required)*, `attr_filter` *(optional)*
- `match`: `packet_codes`, `client_ids`, `realm_exact`, `realm_suffix`, `attr_present`, `attr_equals`
- `transforms[]`: `{ op: set | add, attr, value }`, `{ op: delete, attr }`, `{ op: strip_decoration }`
- `action.type`:
  - `accept` / `reject` (`reply_attrs`) | `drop` (`reason`)
  - `authenticate` (`backend`, `mode: lookup | external`, `reply_attrs`)
  - `forward` / `mux` (`targets`, `response_policy`, `attr_merge`, `post_decision`, `strip_decoration`, `state_pinning`, `proxy_state`)
  - `load_balance` (`strategy: consistent_hash | weighted`, `targets`, `weights`, `hash_attrs`, `health_aware`, `failover`, `strip_decoration`, `state_pinning`, `proxy_state`)
  - `eap` (`default_method`, `allowed_methods`, `tls`, `backend`, `max_fragment_size`, `session_ttl_seconds`, `max_sessions`, `require_client_cert`, `cert_match`)
  - `acct_spool` (`target`, `mode: fallback | spool`, `proxy_state`)
  - `dynamic_discovery` (`services`, `strip_decoration`)
  - `dyn_auth_proxy` (`nas_targets`, `default_target`, `health_aware`, `proxy_state`)
  - `reverse_coa` (`client_id`, `timeout_ms`)

---

## 4. Security, Backends & Telemetry Quick Reference

### `security`
- `strict_profile` (`false`), `fips_mode` (`false`)
- `require_message_authenticator` (`false`), `require_message_authenticator_all` (`false`), `limit_proxy_state` (`true`)
- `disable_udp` (`false`), `min_udp_secret_bytes` (`0`), `forbid_plaintext_fallback` (`false`), `strict_radsec_ports` (`false`)
- `coa_replay_window_seconds` (`300`), `reject_delay_ms` (`0`), `max_proxy_hops` (`16`), `max_inflight_requests` (`2048`), `max_avps_per_packet` (`256`)
- `max_tcp_connections` (`512`), `max_tcp_connections_per_ip` (`0`), `stream_read_timeout_ms` (`30000`), `stream_write_timeout_ms` (`10000`), `tls_handshake_timeout_ms` (`10000`)
- `max_client_pps` (`0`), `client_burst` (`0`), `auth_fail_max_per_min` (`0`), `allowed_realms` (`[]`)
- `max_stream_packet_length` (`65535`), `enable_protocol_error` (`true`), `shutdown_drain_timeout_ms` (`5000`), `udp_listener_workers` (`1`; `0` = auto)

### `backends[]`
- `file`: `id`, `type: file`, `path`
- `rest`: `id`, `type: rest`, `base_url`, `headers`, `timeout_ms` (`2000`), `tls`
- `ldap` / `ldaps`: `id`, `type`, `host`, `port`, `use_tls` (`true`), `start_tls` (`false`), `tls`, `bind_dn`, `bind_password`, `base_dn`, `user_attr` (`uid`), `password_attr` (`userPassword`), `attr_map`, `timeout_ms` (`3000`)
- `postgres` / `postgresql`: `id`, `type`, `host`, `port` (`5432`), `database`, `user`, `password`, `tls`, `lookup_query`, `attrs_query`, `timeout_ms` (`3000`)

### `telemetry`
- `service_name` (`"airdash"`), `otlp_endpoint`, `otlp_grpc_endpoint`, `otlp_headers`, `otlp_tls`
- `sampling_ratio` (`1.0`), `queue_capacity` (`4096`), `batch_size` (`128`), `flush_interval_ms` (`1000`)
- `log_requests` (`true`), `enable_console` (`false`), `prometheus_listen`, `pii_mode` (`raw` | `hash` | `redact`), `pii_hash_key`

---

## Key Source References

- `packages/airdash-server/src/Airdash/Config.hs`
- `packages/airdash-server/src/Airdash/Types.hs`
- `packages/airdash-common/src/Airdash/Common/Types.hs`
