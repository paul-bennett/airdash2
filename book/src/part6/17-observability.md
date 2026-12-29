# Chapter 17: Observability & Troubleshooting

Debugging a RADIUS outage from flat syslog lines is slow and painful — especially when a single `Access-Request` fans out across two upstreams or spans eight EAP-TLS round trips. Airdash treats observability as a first-class, non-blocking subsystem (`Airdash.Telemetry`), emitting **OpenTelemetry traces, metrics, and trace-correlated structured logs** alongside a native **Prometheus `/metrics`** endpoint with **RFC 4668–4673** counter parity.

---

## 1. Native OpenTelemetry (OTLP/HTTP & OTLP/gRPC)

Configure telemetry under the top-level `telemetry:` block:

```yaml
telemetry:
  service_name: airdash-edge
  otlp_endpoint: https://otel-collector.corp.example:4318       # OTLP/HTTP
  # otlp_grpc_endpoint: https://otel-collector.corp.example:4317 # or OTLP/gRPC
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

### Trace-Correlated Logs & End-to-End Spans

Every inbound RADIUS packet starts a root span carrying transport, client ID, listener role, and packet code. Child spans track backend lookups (LDAP/PostgreSQL/REST), EAP rounds, and each concurrent `Airdash.Mux` upstream leg. When `log_requests: true` *(default)*, structured access logs include the exact `trace_id` and `span_id`, letting you jump straight from a failed login log line to the full multi-upstream waterfall trace in Grafana Tempo, Jaeger, or Honeycomb.

---

## 2. Prometheus `/metrics` & RFC 4668–4673 Counter Parity

Setting `prometheus_listen` (e.g., `0.0.0.0:9090`) or scraping `GET /metrics` on the Admin API (`airdash-ctl metrics`) exposes native Prometheus exposition metrics with zero external exporter sidecars:

- **Packet & Decision Counters:** `airdash.packets.received`, `airdash.packets.sent`, `airdash.packets.dropped` (labeled by bounded `reason`: `rate_limited`, `bad_authenticator`, `unknown_client`, etc.), `airdash.packets.rate_limited`.
- **RFC 4668–4673 MIB Parity:** Auth client/server and Accounting client/server counters (`Access-Requests`, `Access-Accepts`, `Access-Rejects`, `Access-Challenges`, `Accounting-Requests`, `Accounting-Responses`, malformed packets, bad authenticators, timeouts, unknown types).
- **Upstream Health & Pool Gauges:** Per-target health state (`Healthy`/`Zombie`/`Dead`), active pool size, circuit-breaker trips, and per-leg latency histograms.
- **Durable WAL & Session Gauges:** Active session count, WAL pending records, disk bytes used, and replay throughput.

---

## 3. Non-Blocking Queues, Bounded Cardinality & PII Redaction

Observability must never slow down or OOM the RADIUS hot path:

1. **Bounded Non-Blocking Export Queues:** Telemetry records enter a bounded queue (`queue_capacity`, default `4096`) and are flushed asynchronously in batches (`batch_size`, `flush_interval_ms`). If the OTLP collector goes down, Airdash drops excess telemetry events rather than blocking packet handlers.
2. **Bounded-Cardinality Labels:** High-cardinality fields like `User-Name` or `Calling-Station-Id` are **never** attached as Prometheus metric labels — they appear only in structured logs and sampled traces.
3. **Configurable PII Redaction (`pii_mode`):** Control how `User-Name`, `Calling-Station-Id`, and IP addresses appear in logs and trace attributes:
   - `raw` *(default)* — log values verbatim (useful in private labs).
   - `hash` — deterministic keyed HMAC-SHA256 pseudonymization using `pii_hash_key` so you can still correlate a single user's multi-round EAP failures without storing plaintext usernames or MAC addresses.
   - `redact` — replace PII fields with a static redacted placeholder.

---

## 4. Production Alerting Rules (Starter Checklist)

| Signal | Suggested Alert Condition |
|---|---|
| Upstream health | Any production upstream in `Dead` state for > 60 s |
| Packet drops | Spike in `rate_limited` or `bad_authenticator` drops (indicates NAS secret mismatch or flood) |
| Tail latency | p99 authentication latency > 250 ms for 5 m |
| Accounting WAL | `detail_wal` disk usage > 75% of `max_disk_bytes` |
| Cluster circuit breaker | Redis/Valkey fallback active for > 2 m |

---

## Key Source References

- `packages/airdash-server/src/Airdash/Telemetry.hs` — Non-blocking batch exporter, spans, and access logs
- `packages/airdash-server/src/Airdash/Telemetry/Types.hs` — `TelemetryConfig`, `PiiMode`, deterministic trace sampler
- `packages/airdash-server/src/Airdash/Telemetry/Prometheus.hs` — Prometheus exposition and RFC 4668–4673 counters
- `packages/airdash-server/src/Airdash/Telemetry/OTLPGrpc.hs` — Pure-Haskell OTLP/gRPC exporter
