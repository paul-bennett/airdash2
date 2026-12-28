# Chapter 17: Observability & Troubleshooting

> **Status:** Scaffold — planned chapter outline.

## Overview

Instrument and debug production RADIUS fleets using Airdash's native OTLP/HTTP, OTLP/gRPC, Prometheus `/metrics`, RFC 4668–4673 counters, trace-correlated logs, and PII redaction.

## Native OpenTelemetry Traces, Metrics & Trace-Correlated Structured Logs

*TODO: Author section.*

## Prometheus `/metrics` & Full RFC 4668–4673 Counter Parity

*TODO: Author section.*

## Bounded-Cardinality Labels, Non-Blocking Export Queues & PII Redaction

*TODO: Author section.*

## Grafana Dashboards & Production Alerting Rules

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Telemetry.hs`
- `packages/airdash-server/src/Airdash/Telemetry/Prometheus.hs`
- `packages/airdash-server/src/Airdash/Telemetry/OTLPGrpc.hs`
