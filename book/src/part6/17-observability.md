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

- **Core packet counters:** `airdash.packets.received`, `airdash.packets.sent`, `airdash.packets.dropped` (labelled by bounded `reason`: `unknown_client`, `bad_authenticator`, `rate_limited`, etc.), and `airdash.packets.rate_limited`.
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
| Packet drops | Spike in `bad_authenticator` or `unknown_client` | Shared secret mismatch or unconfigured NAS subnet after a network change. |
| Tail latency | p99 auth latency > 250 ms for 5 m | Slow LDAP/PostgreSQL query, saturated upstream pool, or GC pressure. |
| Accounting WAL | `detail_wal` usage > 75% of `max_disk_bytes` | Billing upstream has been down long enough that the spool is filling up. |
| Cluster fallback | Redis/Valkey circuit open for > 2 m | Valkey unreachable; nodes are running safely on local STM, but cross-node state is paused. |

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Telemetry.hs` — Non-blocking batch exporter, spans, and access logs
- `packages/airdash-server/src/Airdash/Telemetry/Types.hs` — `TelemetryConfig`, `PiiMode`, deterministic trace sampler
- `packages/airdash-server/src/Airdash/Telemetry/Prometheus.hs` — Prometheus exposition and RFC 4668–4673 counters
- `packages/airdash-server/src/Airdash/Telemetry/OTLPGrpc.hs` — Pure-Haskell OTLP/gRPC exporter

</details>

Good observability also tells you *where* every millisecond goes under load. In the next chapter, we look under the hood at how Airdash sustains 50k+ packets per second and how to benchmark your own hardware.
