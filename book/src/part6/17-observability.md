# Chapter 17: Observability & Troubleshooting

When a user reports *"Wi-Fi keeps asking for my password,"* grepping plain syslog on a busy RADIUS server is miserable work. One login attempt might involve eight EAP-TLS packets, a DNS NAPTR lookup, an LDAP query, and a fan-out across two upstreams. Without structured correlation, you end up stitching timestamps together by hand.

Airdash builds **OpenTelemetry** (traces, metrics, and trace-correlated structured logs) and **Prometheus `/metrics`** directly into the server (`Airdash.Telemetry`), with no external sidecar exporters and strict non-blocking queues so a slow collector can never stall packet processing.

## Native OpenTelemetry (OTLP/HTTP & OTLP/gRPC)

Configure telemetry under the top-level `telemetry:` block:

```yaml
telemetry:
  service_name: airdash-edge
  otlp_endpoint: https://otel-collector.corp.example.com:4318       # OTLP/HTTP
  # otlp_grpc_endpoint: https://otel-collector.corp.example.com:4317 # or OTLP/gRPC
  otlp_headers:
    Authorization: "Bearer ${OTLP_TOKEN}"
  otlp_tls:
    ca_file: /etc/airdash/corp-ca.crt
  sampling_ratio: 0.25
  queue_capacity: 8192
  batch_size: 256
  flush_interval_ms: 1000
  log_requests: true
  enable_console: false
  prometheus_listen: 0.0.0.0:9090
  pii_mode: hash
  pii_hash_key: "${AIRDASH_PII_HMAC_KEY}"
```

When a packet arrives, Airdash opens a root span carrying the listener role, transport, client ID, and packet code. Every downstream step — `attr_filters` stripping, LDAP or PostgreSQL queries, EAP rounds, and each concurrent `Airdash.Mux` upstream leg — becomes a child span. Because structured access logs include the exact `trace_id` and `span_id`, you can copy a `trace_id` straight out of a failed login log line and pull up the entire multi-hop waterfall in Grafana Tempo, Jaeger, or Honeycomb.

### Choosing a Sampling Ratio

In a lab or staging environment, leave `sampling_ratio: 1.0` so every request is traced. On a busy production server pushing thousands of packets per second, drop `sampling_ratio` to `0.05`–`0.25`: metrics and access logs still cover 100% of traffic, while trace volume stays affordable.

## Prometheus `/metrics` & RFC 4668–4673 Counters

Expose Prometheus metrics either on a dedicated listener (`prometheus_listen: 0.0.0.0:9090`) or through the Admin API (`airdash-ctl metrics`). Airdash exports:

- **Core packet counters:** `airdash.packets.received`, `airdash.packets.sent`, `airdash.packets.dropped` (labelled by bounded `reason`: `unknown_client`, `auth_failed`, `rate_limited`, `malformed`, `overloaded`, and so on), and `airdash.packets.rate_limited`.
- **RFC 4668–4673 MIB parity:** Standard RADIUS Auth/Acct Client and Server counters (`Access-Requests`, `Access-Accepts`, `Access-Rejects`, `Access-Challenges`, `Accounting-Requests`, `Accounting-Responses`, malformed packets, bad authenticators, timeouts, and unknown types) so existing NOC dashboards translate cleanly.
- **Upstream health & pooling:** Per-target health state (`Healthy` / `Zombie` / `Dead`), active pool size, circuit-breaker trips, and per-leg latency histograms.
- **Sessions & accounting WAL:** Active session count, WAL pending records, disk bytes used, and replay throughput.

## Protecting the Hot Path & User Privacy

![Non-blocking telemetry and PII sanitisation pipeline](../images/telemetry-pii-pipeline.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A left-to-right observability pipeline. The RADIUS hot path emits spans, counters, histograms, and logs into a bounded TBQueue (sized by queue_capacity) with drop-on-full semantics so backpressure never blocks authentication. Background workers pass records through the PII Sanitiser (supporting raw, SHA-256 salted hash, or redact modes) and fan out to three sinks: Prometheus GET /metrics, OTLP/gRPC over HTTP/2 protobuf, and structured JSON logs on stderr or journald.

</details>

Three safeguards keep telemetry safe in production:

1. **Bounded non-blocking queues:** Telemetry records go into a fixed-capacity queue (`queue_capacity`, default `4096`) flushed asynchronously in batches (`batch_size`, `flush_interval_ms`). If your OTLP collector goes offline, Airdash drops excess telemetry rather than blocking RADIUS threads or growing memory without bound.
2. **Bounded label cardinality:** High-cardinality fields such as `User-Name` and `Calling-Station-Id` are never used as Prometheus metric labels, preventing time-series explosions. They appear only in structured logs and sampled traces.
3. **PII redaction (`pii_mode`):** RADIUS logs naturally contain usernames, MAC addresses, and client IPs. Set `pii_mode` to match your privacy policy:
   - `raw` *(default)* — log values verbatim (fine for private labs).
   - `hash` — deterministic keyed HMAC-SHA256 using `pii_hash_key`. You can still correlate all eight rounds of one user's broken EAP session without storing plaintext usernames or MAC addresses.
   - `redact` — replace PII fields with a static redacted placeholder.

## Starter Alerting Rules

If you are building your first Prometheus/Alertmanager ruleset for Airdash, start with these five high-signal alerts:

| Signal | Suggested Threshold | What It Usually Means |
|---|---|---|
| Upstream health | Any production upstream `Dead` for > 60 s | Upstream outage, firewall change, or expired RadSec cert. |
| Packet drops | Spike in `airdash_packets_dropped` with `reason="auth_failed"` or `"unknown_client"` | Shared secret mismatch or unconfigured NAS subnet after a network change. |
| Tail latency | p99 auth latency > 250 ms for 5 m | Slow LDAP/PostgreSQL query, saturated upstream pool, or GC pressure. |
| Accounting WAL | `detail_wal` usage > 75% of `max_disk_bytes` | Billing upstream has been down long enough that the spool is filling up. |
| Cluster fallback | Redis/Valkey circuit open for > 2 m | Valkey unreachable; nodes are running safely on local STM, but cross-node state is paused. |

## Reading the Metrics: A Cheat Sheet

OpenTelemetry names use dots; the Prometheus text rendering replaces every dot with an underscore and adds **no** `_total` suffix, so `airdash.packets.dropped` is scraped as `airdash_packets_dropped`. The counters you will reach for most often are:

| Prometheus series | Key labels | Question it answers |
|---|---|---|
| `airdash_packets_received` / `airdash_packets_sent` | `client`, `code` | Is traffic flowing, and is every request being answered? |
| `airdash_packets_dropped` | `client`, `code`, `reason` | *Why* was a packet discarded? (`unknown_client`, `auth_failed`, `rate_limited`, `malformed`, `too_many_avps`, `overloaded`, `policy_drop`…) |
| `airdash_auth_rejected` | `reason` | Why did local authentication refuse a user? (`unknown_user`, `disabled`, `bad_credentials`, `missing_credentials`, `external_reject`) |
| `airdash_dedup_cache_hit` / `airdash_dedup_inflight_drop` | `client`, `code` | How many retransmissions are NAS devices sending? |
| `airdash_request_duration_ms` | `client` | Histogram of end-to-end latency (buckets from 0.5 ms to 1000 ms). |
| `airdash_client_store_secondary_secret_used` | `client` | Which NAS devices are still using the *old* secret during a rotation grace window? |
| `airdash_cluster_fallback` | `op` | Is the cluster circuit breaker open (Chapter 16)? |
| `airdash_acct_wal_queue_depth` / `airdash_acct_wal_spooled_bytes` | — | Is the accounting spool filling up (Chapter 13)? |
| `airdash_tls_reload_failed` | — | Did a certificate reload fail and leave the old certificate in place? |

## Worked Example: "Wi-Fi Keeps Asking for My Password"

A Thistle University student reports repeated password prompts on the eduroam SSID. Rather than reading logs line by line, work down the metrics in a fixed order. Each step rules something out:

1. **Are requests arriving?** Compare `airdash_packets_received` with `airdash_packets_sent` for the student residence's wireless controller. If received is flat, the problem is upstream of Airdash (a firewall, a controller fault, or a changed NAS address).
2. **Are they being discarded?** Query `airdash_packets_dropped` by `reason`. A steady rise of `unknown_client` means the controller's source address no longer matches a `clients:` entry. A rise of `auth_failed` means its shared secret disagrees with Airdash's. If the secret was rotated recently, `airdash_client_store_secondary_secret_used` will show whether the controller is still using the old one.
3. **Is local authentication refusing?** `airdash_auth_rejected` by `reason` separates a mistyped password (`bad_credentials`) from a disabled or unknown account.
4. **Is a backend slow or failing?** Look at `airdash_auth_backend_error` and `airdash_backend_errors`, then the p99 of `airdash_request_duration_ms`. Latency creeping towards the 500 ms and 1000 ms buckets points to LDAP or PostgreSQL rather than to Airdash.
5. **Still stuck? Follow one login.** Take the `trace_id` from the failed access-log line, open it in your trace viewer, and read the waterfall: which EAP round stopped, which upstream leg timed out, and which filter removed which attribute.

Notice that the answer was reached without enabling debug logging, and without ever putting a username in a metric label.

## Telemetry Settings Worth Knowing

| Key | Default behaviour | When to change it |
|---|---|---|
| `sampling_ratio` | Fraction of requests traced; metrics and logs always cover everything. | Lower it on busy servers; keep `1.0` in staging. |
| `queue_capacity` | Bounded queue between packet workers and exporters (default `4096`). | Raise it if you see dropped telemetry during collector hiccups; memory use is capped by this number. |
| `pii_mode` | `raw`, `hash` or `redact` for usernames, MAC addresses and IPs in logs and spans. | Use `hash` in production so support staff can correlate one user's attempts without seeing identities. |
| `prometheus_listen` | Dedicated scrape port. | Bind to a management address; the scrape endpoint has no authentication of its own. |

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Telemetry.hs` — Non-blocking batch exporter, spans, and access logs
- `packages/airdash-server/src/Airdash/Telemetry/Types.hs` — `TelemetryConfig`, `PiiMode`, deterministic trace sampler
- `packages/airdash-server/src/Airdash/Telemetry/Prometheus.hs` — Prometheus exposition and RFC 4668–4673 counters
- `packages/airdash-server/src/Airdash/Telemetry/OTLPGrpc.hs` — Pure-Haskell OTLP/gRPC exporter

</details>

Good observability also tells you *where* every millisecond goes under load. In the next chapter, we look under the hood at how Airdash sustains 50k+ packets per second and how to benchmark your own hardware.
