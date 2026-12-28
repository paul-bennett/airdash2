# Chapter 18: Performance Engineering & Benchmarking

> **Status:** Scaffold — planned chapter outline.

## Overview

Explore how Airdash reaches 50k–64k+ pps on 4 shared vCPUs and learn how to tune Linux/GHC RTS parameters and benchmark your own hardware with `./scripts/benchmark.sh`.

## Hot-Path Architecture: `SO_REUSEPORT`, Single-Allocation Wire Encoding, Reusable Buffers & `ShardedCounter`

*TODO: Author section.*

## GHC RTS & Linux Kernel Tuning (`-N -qb0`, `rmem_max`, `udp_listener_workers`)

*TODO: Author section.*

## Running Reproducible Hardware Benchmarks with `./scripts/benchmark.sh` (Docker & Native)

*TODO: Author section.*

## Interpreting Throughput Curves, p99/p99.9 Latency & 7-Bucket Histograms

*TODO: Author section.*

## Key Source & Documentation References

- `docs/benchmarks.md`
- `scripts/benchmark.sh`
- `packages/airdash-server/bench/Main.hs`
