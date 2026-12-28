# Airdash Carrier-Scale Benchmarks & Performance Tuning

This document records reproducible throughput, tail-latency, and GHC runtime (RTS) measurements for `airdash-server` using the bundled `airdash-bench` harness (`packages/airdash-server/bench/Main.hs`), alongside production tuning recommendations for carrier-scale deployments.

## Architecture Highlights (#170)

- **Multi-Core `SO_REUSEPORT` UDP Listeners (`security.udp_listener_workers`):**
  - Binds `N` independent UDP receive sockets to the same port with `SO_REUSEPORT` and pins each receive loop to a distinct GHC capability via `asyncOn`.
  - Setting `security.udp_listener_workers: 0` automatically matches `getNumCapabilities` (i.e. `+RTS -N`).
  - Falls back cleanly to a single socket if `SO_REUSEPORT` is unavailable on the host OS.
  - Reuses a single 4 KiB pinned buffer per receive worker (`recvBufFrom`) and dispatches via `forkIOWithUnmask` (avoiding per-packet `Async`/`TMVar` allocations).
- **Per-Capability Lock-Free `ShardedCounter`:**
  - Eliminates cross-core STM and CAS contention on the hot-path in-flight request counters (`srvInFlight` and `srvUdpInFlight`).
- **Single-Allocation Direct Wire Encoder (`Network.Radius'.Wire`):**
  - Encodes validated packets directly into an exact-sized `ByteString` via `unsafeCreate` + `poke`/`copyBytes` (zero intermediate `Builder` or lazy `ByteString` chunks) with `-O2` on wire and crypto modules.
- **Single-Lookup O(log n) Client Resolution & Guarded Syscalls:**
  - `ClientStore` maintains an exact-IP index (`cssExactByHost`) and resolves peer context once per UDP datagram via `startUdpListenerReusePortResolved`.
  - `getCurrentTime` is skipped on normal `Access-Request` packets when no secondary rotation secret is active.

---

## Reproducible Benchmark Results

### Test Environment
- **Host:** 4 vCPU `x86_64` Linux `6.18.65` (remote devbox)
- **Compiler:** GHC `9.10.3` (`-O2` on hot-path modules, `-threaded -rtsopts`)
- **Topology:** Co-located single-host benchmark — **Airdash server + 128 concurrent UDP client workers + mock UDP upstreams all share the same 4 vCPUs** (dedicated-host server throughput is materially higher).

### Optimized Hot Path (`+RTS -N -A32m -qb0 -s`, `udp_workers=4`, 128 client workers)

| Workload | Description | Requests | Throughput | p50 | p95 | p99 | p99.9 | Max Residency | GC Productivity |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `acct-ingest` | RFC 2866 Accounting-Request → `SessionTable` + Response | 19,968 | **51,409.1 pps** | **0.91 ms** | 4.23 ms | **8.34 ms** | 17.51 ms | 30 MiB | 89.4% |
| `local-auth` | RFC 2865 Access-Request (PAP + MA) → local File backend | 19,968 | **51,311.0 pps** | **1.51 ms** | 4.30 ms | **9.35 ms** | 16.42 ms | 42 MiB | 89.5% |
| `udp-proxy` | Single-upstream UDP proxy with full rekeying & MA | 9,984 | **8,933.9 pps** | 13.32 ms | 19.37 ms | 23.94 ms | 29.29 ms | 62 MiB | 93.5% |
| `mux-fanout` (`f=2`) | 2-way concurrent fan-out (`RpcAllAccept`, `PdcCancelRemaining`) | 9,984 | **5,212.0 pps** *(10,424.0 upstream pps)* | 23.85 ms | 30.10 ms | 33.09 ms | 34.92 ms | 69 MiB | 94.3% |

### Optimization Impact vs. Phase 5 Baseline (same 4-vCPU host)

| Workload | Baseline (`+RTS -N -qb0`) | Optimized (`+RTS -N -A32m -qb0`) | Speedup | p99 Latency Reduction |
|---|---:|---:|---:|---:|
| `acct-ingest` | 29,487.5 pps | **51,409.1 pps** | **+74%** | `25.64 ms → 8.34 ms` (**-67%**) |
| `local-auth` | 23,570.2 pps | **51,311.0 pps** | **+118% (2.18×)** | `26.16 ms → 9.35 ms` (**-64%**) |
| `udp-proxy` | 6,470.9 pps | **8,933.9 pps** | **+38%** | `30.94 ms → 23.94 ms` (**-23%**) |
| `mux-fanout` (`f=2`) | 3,581.8 pps | **5,212.0 pps** | **+46%** | `60.92 ms → 33.09 ms` (**-46%**) |

> **Scaling Note:** Because both the 128-worker client generator and Airdash share 4 vCPUs above, a dedicated 16–32 core carrier server scales linearly with capability count and `SO_REUSEPORT` RSS queues well beyond 100k+ pps.

---

## One-Command Hardware Benchmark Script (macOS & Linux)

Run [`scripts/benchmark.sh`](../scripts/benchmark.sh) to benchmark Airdash on your own hardware using Docker (zero Haskell setup required) or a native GHC/Cabal build:

```bash
# Default (Docker — builds lightweight `bench` stage and runs full suite + concurrency sweep)
./scripts/benchmark.sh

# Fast 5,000-packet smoke benchmark
./scripts/benchmark.sh --quick

# Bare-metal native build (recommended on macOS if GHC/Cabal is installed to avoid Docker VM vCPU caps)
./scripts/benchmark.sh --native --markdown
```

The script automatically detects and prints your hardware profile (Host OS, Arch, CPU model, visible container vs. host vCPUs/RAM), runs a warm-up, executes all four workloads plus a concurrency scaling sweep (`c=64, 128, 256`), and prints:
- **Maximum Packet Rate Attained** (headline peak pps + workload/concurrency)
- **Full Latency Percentiles** (`min`, `p50`, `p90`, `p95`, `p99`, `p99.9`, `max`)
- **7-Bucket ASCII Latency Distribution Histograms** (`<1ms` through `>=50ms`)
- Optional copy-pasteable Markdown summary (`--markdown`)

---

## Running `airdash-bench` Directly

```bash
# Build the benchmark executable
cabal build airdash-bench

# Run any of the four workloads: udp-proxy | mux-fanout | local-auth | acct-ingest
BENCH=$(cabal list-bin airdash-bench)
proto_dict_datadir="$PWD/packages/proto-dict" "$BENCH" \
  --workload acct-ingest \
  --packets 20000 \
  --concurrency 128 \
  --udp-workers 0 \
  +RTS -N -A32m -qb0 -s
```

### CLI Options
- `-w, --workload`: `udp-proxy`, `mux-fanout` (default), `local-auth`, or `acct-ingest`.
- `-n, --packets`: Total requests to send (rounded to a multiple of `--concurrency`).
- `-c, --concurrency`: Number of concurrent client worker threads.
- `-f, --fanout`: Upstream targets per request (used by `mux-fanout`).
- `--udp-workers`: `SO_REUSEPORT` UDP listener socket/worker count (`0` = auto-match GHC capabilities).
- `--min-pps`: Minimum sustained pps threshold for CI regression checks (exits non-zero if missed).

---

## Production Carrier Tuning Checklist

1. **Enable Multi-Core `SO_REUSEPORT` UDP Listeners:**
   ```yaml
   security:
     udp_listener_workers: 0   # 0 = auto-match CPU cores (+RTS -N)
   ```
2. **GHC RTS Flags (`systemd` / Container `ENTRYPOINT`):**
   - Recommended starting point for 8–32 core hosts:
     ```text
     +RTS -N -A32m -qb0 -I0 -RTS
     ```
   - `-N`: Use all available CPU cores.
   - `-A32m`: 32 MiB Gen 0 allocation area per capability (keeps short-lived packet buffers out of Gen 1).
   - `-qb0`: Disable parallel load-balancing in Gen 0 to reduce cache-line bouncing under high packet rates.
   - `-I0`: Disable idle-time major GC pauses.
3. **Linux Kernel Socket Buffers:**
   Airdash requests 4 MiB `SO_RCVBUF`/`SO_SNDBUF` per UDP socket. Raise the kernel ceiling so the request is honoured:
   ```bash
   sysctl -w net.core.rmem_max=16777216
   sysctl -w net.core.wmem_max=16777216
   sysctl -w net.core.netdev_max_backlog=16384
   ```
4. **Telemetry Sampling:**
   At >10k pps, keep `telemetry.sample_ratio` low (e.g., `0.01` or `0.001`) for distributed traces while keeping full Prometheus `/metrics` counters enabled.
