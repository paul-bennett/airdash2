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

## 5. Reading the Reference Table Properly

The four workloads exercise different parts of the server, so their numbers should never be compared as if they measured the same thing:

| Workload | What dominates the cost | How to read the result |
|---|---|---|
| `acct-ingest` | Decode, shared-secret check, `SessionTable` update, reply. | The ceiling for pure packet handling with no network hop to another server. |
| `local-auth` | The above plus a File-backend lookup and `Message-Authenticator` verification. | Roughly the same throughput as accounting, so local verification adds little. Expect LDAP or PostgreSQL to cost far more. |
| `udp-proxy` | A second UDP round trip to a mock upstream, plus re-keying. | Latency now includes the upstream, so p50 is an order of magnitude higher. Throughput is bounded by the number of upstream packet IDs in flight. |
| `mux-fanout` (`f=2`) | Two upstream legs per client request. | Client-visible throughput is **half** of upstream packets per second (5,212 against 10,424), and latency tracks the slower leg. |

These runs share four vCPUs between the server, 128 load-generating workers and the mock upstreams. A real deployment gives the server the whole machine and talks to real upstreams, so use the table for *relative* conclusions (what is cheap, what is expensive) and run `./scripts/benchmark.sh` on your own hardware for absolute capacity.

## 6. A Capacity Plan for Thistle University

Thistle's busiest moment is the first Monday of term, when thousands of students join Wi-Fi within minutes. The network team plans for that peak, not for the daily average:

1. **Measure a baseline** on the production hardware class with `./scripts/benchmark.sh --native --markdown`, and keep the output in the change record.
2. **Find the peak.** From `airdash_packets_received` in Prometheus, take last term's highest one-minute rate, then multiply by the number of EAP rounds per login your methods need (Chapter 11), since each round is a separate request.
3. **Leave headroom.** Plan for peak load to use no more than about half of the benchmarked `local-auth` or `udp-proxy` figure, whichever matches your deployment. Retransmissions during an outage multiply load, so headroom is what stops a small fault becoming a large one.
4. **Add nodes, not just cores.** Two nodes behind the load balancer (Chapter 16) give resilience as well as capacity. The cluster example in `book/examples/06-production-ha.yaml` already assumes this.

## 7. When Throughput Plateaus: A Tuning Checklist

Change **one** thing at a time and repeat the same benchmark after each, otherwise you will not know which change helped.

| Symptom | Likely cause | Try |
|---|---|---|
| Throughput flat while only one core is busy | A single UDP receive loop | `security.udp_listener_workers: 0` to run one `SO_REUSEPORT` socket per core. |
| p99 climbs but p50 is fine | Frequent minor garbage collections | Raise the nursery, for example `+RTS -A32m` then `-A64m`. |
| `airdash_packets_dropped{reason="overloaded"}` rising | The in-flight limit (`max_inflight_requests`) is reached, so new packets are shed | Raise it on high-core machines, but first check whether a slow backend is holding requests open. |
| Proxy latency climbs under load while upstream CPU is idle | Requests queuing for free packet IDs | Increase `max_pool_size` on the upstream (default `8`). |
| Kernel drops datagrams before Airdash sees them | Small socket receive buffers | Raise `net.core.rmem_max` and `net.core.rmem_default` as shown earlier, then check `netstat -su` for receive errors. |
| p99 high only on the Mux workload | One slow upstream leg dominates fan-out latency | Fix or drain that upstream; consider a different `strategy` from Chapter 6. |

If none of these moves the numbers, stop tuning and look at what the server is waiting for. Chapter 17's latency histogram and traces will show whether the time is going to a backend rather than to Airdash itself.

<details>
<summary>Source modules referenced in this chapter</summary>

- `docs/benchmarks.md` — Full benchmark methodology, optimisation deltas, and script reference
- `scripts/benchmark.sh` — Cross-platform Docker & native benchmark runner
- `packages/airdash-server/bench/Main.hs` — `airdash-bench` 4-workload harness

</details>

Once you have verified that Airdash comfortably meets your throughput and latency targets, the final operational step is moving live traffic off your legacy servers. Chapter 19 shows how to migrate from FreeRADIUS or `radsecproxy` without a midnight cutover.
