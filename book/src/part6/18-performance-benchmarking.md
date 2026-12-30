# Chapter 18: Performance Engineering & Benchmarking

Airdash is engineered to handle carrier-scale traffic on commodity hardware without sacrificing memory safety. On a 4-vCPU `x86_64` Linux machine sharing CPU between the server, 128 concurrent client workers, and mock upstreams, `airdash-server` sustains **51,000+ packets/second** with **sub-millisecond median latency** — and scales linearly on dedicated multi-core servers.

This chapter explains the hot-path engineering behind those numbers, how to tune Linux and the GHC Runtime System (RTS), and how to reproduce benchmarks on your own hardware with a single command.

## 1. Hot-Path Architecture

![Hot-path concurrency and sharded STM state](../images/hot-path-concurrency.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A concurrency architecture diagram showing SO_REUSEPORT UDP workers (distributed by kernel RSS across GHC capabilities) and per-connection RadSec/TCP readers (each on a lightweight green thread capped by max_inflight_requests) feeding into the GHC RTS and strict zero-copy ByteString wire decoder (+RTS -N -A32m -qn4 for sub-millisecond p99 latency). State accesses hash keys across N shards in three sharded STM tables—deduplication cache, session and State pin tables, and per-client rate limiters—avoiding global lock contention.

</details>

Five focused optimisations drive Airdash's throughput and p99 tail latency:

1. **Multi-Core `SO_REUSEPORT` UDP Listeners (`security.udp_listener_workers`):**
   Setting `security.udp_listener_workers: 0` binds one independent `SO_REUSEPORT` UDP socket per CPU core (`getNumCapabilities`) and pins each receive loop to a distinct GHC capability (`asyncOn`), letting the Linux kernel hash incoming datagrams across cores with zero lock contention. Each worker reuses a single 4 KiB pinned receive buffer (`recvBufFrom`) and dispatches via `forkIOWithUnmask`.
2. **Per-Capability Lock-Free `ShardedCounter`:**
   In-flight request counters (`srvInFlight`, `srvUdpInFlight`) are sharded per CPU capability to eliminate cross-core STM and atomic CAS bouncing.
3. **Single-Allocation Direct Wire Encoder (`Network.Radius'.Wire`):**
   Validated packets encode directly into an exact-sized `ByteString` via `unsafeCreate` + `poke`/`copyBytes` with `-O2`, avoiding intermediate `Builder` or lazy `ByteString` chunk allocations.
4. **O(log N) Exact-IP Client Lookup (`ClientStore.cssExactByHost`):**
   Peer context is resolved once per datagram via an exact-IP map before falling back to CIDR scanning, and wall-clock `getCurrentTime` syscalls are skipped on normal `Access-Request` packets when no dual-secret rotation grace window is active.
5. **O(1) `IdMask256` Upstream Pooling:**
   Upstream packet-ID allocation uses four unboxed `Word64` words (`countTrailingZeros`) with dynamic pool auto-scaling beyond the 256-ID UDP ceiling (Chapter 4).

## 2. GHC RTS & Linux Kernel Tuning

### GHC Runtime Flags

`airdash-server` is compiled with `-threaded -rtsopts "-with-rtsopts=-N -qb0"`. For high-throughput production servers (10k–100k+ pps), raising the per-core nursery allocation area (`-A32m`) dramatically reduces minor GC frequency and cuts p99 latency by over 60%:

```bash
airdash-server --config /etc/airdash/airdash.yaml +RTS -N -A32m -qb0 -RTS
```

- `-N` — use all available CPU cores (or `-N8` to pin to 8 cores).
- `-A32m` — 32 MiB nursery per core (keeps short-lived packet buffers out of generation 1).
- `-qb0` — disable parallel work-stealing in generation 0 for lower tail latency.

### Linux Kernel & `airdash.yaml` Settings

```yaml
security:
  udp_listener_workers: 0      # Auto-match CPU cores via SO_REUSEPORT
  max_inflight_requests: 8192  # Raise above default 2048 on high-core boxes
```

On busy Linux hosts, raise UDP socket receive buffers and file descriptor limits:

```bash
sudo sysctl -w net.core.rmem_max=16777216 net.core.rmem_default=4194304
sudo sysctl -w net.core.wmem_max=16777216
```

## 3. Reproducible Hardware Benchmarks (`./scripts/benchmark.sh`)

You can benchmark Airdash on any Linux or macOS machine with `./scripts/benchmark.sh` — either in Docker (zero Haskell setup required) or natively with GHC/Cabal:

```bash
# Default: Docker multi-stage bench image (4 workloads + concurrency sweep)
./scripts/benchmark.sh

# Fast 5,000-packet smoke run (skips concurrency sweep)
./scripts/benchmark.sh --quick

# Bare-metal native build with copy-pasteable Markdown summary table
./scripts/benchmark.sh --native --markdown

# Custom concurrency, packet count, and RTS flags
./scripts/benchmark.sh --native -n 40000 -c 256 --rts "-N -A32m -qb0"
```

> **macOS vs. Linux note:** On Linux, Docker shares the host kernel so container results closely track bare metal. On macOS, Docker Desktop / OrbStack / Colima run inside a Linux VM with capped vCPUs; `./scripts/benchmark.sh` prints both host and container-visible CPUs/RAM so caps are obvious. For bare-metal Apple Silicon numbers, run `./scripts/benchmark.sh --native`.

## 4. Reference Results & Interpreting Latency

On a 4-vCPU `x86_64` Linux host (server + 128 client workers + mock upstreams all sharing the same 4 vCPUs, `+RTS -N -A32m -qb0`, `udp_workers=4`):

| Workload | Description | Throughput | p50 | p99 | p99.9 | Max Residency |
|---|---|---:|---:|---:|---:|---:|
| `acct-ingest` | Accounting-Request → `SessionTable` + Response | **51,409 pps** | **0.91 ms** | **8.34 ms** | 17.51 ms | 30 MiB |
| `local-auth` | Access-Request (PAP + MA) → local File backend | **51,311 pps** | **1.51 ms** | **9.35 ms** | 16.42 ms | 42 MiB |
| `udp-proxy` | Single-upstream UDP proxy with rekeying & MA | **8,934 pps** | 13.32 ms | 23.94 ms | 29.29 ms | 62 MiB |
| `mux-fanout` (`f=2`) | 2-way concurrent fan-out (`all_accept`) | **5,212 pps** *(10,424 upstream pps)* | 23.85 ms | 33.09 ms | 34.92 ms | 69 MiB |

Watch **p99 / p99.9 latency**, **Max Residency**, and **GC Productivity** (healthy production runs stay at 88–95% productivity). If p99 climbs while throughput plateaus, try raising `-A` (e.g., `-A32m` or `-A64m`) or increasing `max_pool_size` on your upstreams so threads are not queuing for free packet IDs.

<details>
<summary>Source modules referenced in this chapter</summary>

- `docs/benchmarks.md` — Full benchmark methodology, optimisation deltas, and script reference
- `scripts/benchmark.sh` — Cross-platform Docker & native benchmark runner
- `packages/airdash-server/bench/Main.hs` — `airdash-bench` 4-workload harness

</details>

Once you have verified that Airdash comfortably meets your throughput and latency targets, the final operational step is moving live traffic off your legacy servers. Chapter 19 shows how to migrate from FreeRADIUS or `radsecproxy` without a midnight cutover.
