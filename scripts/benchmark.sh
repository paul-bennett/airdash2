#!/usr/bin/env bash
# Airdash Hardware Benchmark Suite (macOS & Linux, Docker or Native)
#
# Runs a reproducible multi-workload RADIUS benchmark suite and prints a
# hardware profile, peak packet rate attained, latency percentile tables,
# and visual latency distribution histograms.
#
# Usage:
#   ./scripts/benchmark.sh                    # Auto (Docker by default, or --native)
#   ./scripts/benchmark.sh --quick            # Fast 5k-packet smoke benchmark
#   ./scripts/benchmark.sh --native           # Run native cabal/GHC binary (recommended on macOS if GHC installed)
#   ./scripts/benchmark.sh --docker --no-build --image ghcr.io/paul-bennett/airdash:bench
#   ./scripts/benchmark.sh --markdown         # Include copy-pasteable Markdown summary
#
# Compatible with macOS default Bash 3.2+ and Linux Bash 4+.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

MODE="docker"
IMAGE_TAG="airdash-bench:local"
NO_BUILD=0
QUICK=0
DO_SWEEP=1
MARKDOWN=0
PACKETS_FAST=20000
PACKETS_PROXY=10000
CONCURRENCY=128
FANOUT=2
UDP_WORKERS=0
RTS_FLAGS="-N -A32m -qb0"
WORKLOADS="acct-ingest,local-auth,udp-proxy,mux-fanout"
SWEEP_CONCURRENCIES="64,128,256"

usage() {
  cat <<'EOF'
Airdash Hardware Benchmark Suite (macOS & Linux)

Usage: ./scripts/benchmark.sh [OPTIONS]

Execution Mode:
  --docker                Run inside Docker (default; zero Haskell setup required)
  --native                Run native airdash-bench binary via cabal (best for bare-metal macOS/Linux)
  --auto                  Use native binary if already built, otherwise Docker
  --image TAG             Docker image tag to build/use (default: airdash-bench:local)
  --no-build              Skip docker build / cabal build step

Benchmark Tuning:
  --quick                 Fast run (5,000 packets per workload, no concurrency sweep)
  -n, --packets N         Packets per workload (overrides fast/proxy defaults)
  -c, --concurrency N     Base concurrent client workers (default: 128)
  -f, --fanout N          Upstream targets for mux-fanout (default: 2)
  --udp-workers N         SO_REUSEPORT UDP listener workers (0 = auto-match cores; default: 0)
  --workloads LIST        Comma-separated workloads: acct-ingest,local-auth,udp-proxy,mux-fanout
  --no-sweep              Skip peak-throughput concurrency sweep (64, 128, 256)
  --rts "FLAGS"           GHC RTS flags (default: "-N -A32m -qb0")
  --markdown              Also print a copy-pasteable Markdown summary table
  -h, --help              Show this help message
EOF
}

CUSTOM_PACKETS=""

while [ $# -gt 0 ]; do
  case "$1" in
    --docker) MODE="docker"; shift ;;
    --native) MODE="native"; shift ;;
    --auto) MODE="auto"; shift ;;
    --image) IMAGE_TAG="$2"; shift 2 ;;
    --no-build) NO_BUILD=1; shift ;;
    --quick) QUICK=1; DO_SWEEP=0; PACKETS_FAST=5000; PACKETS_PROXY=5000; shift ;;
    -n|--packets) CUSTOM_PACKETS="$2"; shift 2 ;;
    -c|--concurrency) CONCURRENCY="$2"; shift 2 ;;
    -f|--fanout) FANOUT="$2"; shift 2 ;;
    --udp-workers) UDP_WORKERS="$2"; shift 2 ;;
    --workloads) WORKLOADS="$2"; shift 2 ;;
    --no-sweep) DO_SWEEP=0; shift ;;
    --rts) RTS_FLAGS="$2"; shift 2 ;;
    --markdown) MARKDOWN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -n "$CUSTOM_PACKETS" ]; then
  PACKETS_FAST="$CUSTOM_PACKETS"
  PACKETS_PROXY="$CUSTOM_PACKETS"
fi

# ---------------------------------------------------------------------------
# Detect Host Hardware Profile (macOS & Linux)
# ---------------------------------------------------------------------------
HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
HOST_KERNEL="$(uname -r)"
HOST_CPU="unknown"
HOST_CORES="unknown"
HOST_RAM_GB="unknown"

if [ "$HOST_OS" = "Darwin" ]; then
  HOST_CPU="$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo 'Apple Silicon / macOS')"
  HOST_CORES="$(sysctl -n hw.ncpu 2>/dev/null || echo 'unknown')"
  mem_bytes="$(sysctl -n hw.memsize 2>/dev/null || echo 0)"
  if [ "$mem_bytes" -gt 0 ] 2>/dev/null; then
    HOST_RAM_GB="$((mem_bytes / 1024 / 1024 / 1024)) GiB"
  fi
else
  HOST_CPU="$(awk -F: '/model name/ {gsub(/^[ \t]+/, "", $2); print $2; exit}' /proc/cpuinfo 2>/dev/null || echo 'Linux CPU')"
  HOST_CORES="$(nproc 2>/dev/null || echo 'unknown')"
  mem_kb="$(awk '/MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)"
  if [ "$mem_kb" -gt 0 ] 2>/dev/null; then
    HOST_RAM_GB="$((mem_kb / 1024 / 1024)) GiB"
  fi
fi

# Resolve --auto mode
NATIVE_BIN=""
find_native_bin() {
  if command -v cabal >/dev/null 2>&1; then
    (cd "$ROOT_DIR" && cabal list-bin airdash-bench 2>/dev/null) || true
  fi
}

if [ "$MODE" = "auto" ]; then
  NATIVE_BIN="$(find_native_bin)"
  if [ -n "$NATIVE_BIN" ] && [ -x "$NATIVE_BIN" ]; then
    MODE="native"
  elif command -v docker >/dev/null 2>&1; then
    MODE="docker"
  else
    echo "Error: neither a built native airdash-bench binary nor docker was found." >&2
    exit 1
  fi
fi

# Prepare execution backend
EFFECTIVE_CORES="$HOST_CORES"
EFFECTIVE_RAM="$HOST_RAM_GB"

if [ "$MODE" = "docker" ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "Error: docker is not installed or not on PATH. Try --native if GHC/Cabal is installed." >&2
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "Error: Docker daemon is not running. Start Docker Desktop / dockerd or pass --native." >&2
    exit 1
  fi
  if [ "$NO_BUILD" -eq 0 ]; then
    echo "==> Building benchmark Docker image ($IMAGE_TAG)..." >&2
    docker build --target bench -t "$IMAGE_TAG" "$ROOT_DIR" >&2
  fi
  # Inspect container-visible CPU & RAM (important on macOS Docker Desktop VMs!)
  EFFECTIVE_CORES="$(docker run --rm --entrypoint /bin/sh "$IMAGE_TAG" -c 'nproc' 2>/dev/null || echo "$HOST_CORES")"
  c_mem_kb="$(docker run --rm --entrypoint /bin/sh "$IMAGE_TAG" -c "awk '/MemTotal:/ {print \$2; exit}' /proc/meminfo" 2>/dev/null || echo 0)"
  if [ "$c_mem_kb" -gt 0 ] 2>/dev/null; then
    EFFECTIVE_RAM="$((c_mem_kb / 1024 / 1024)) GiB"
  fi
else
  if ! command -v cabal >/dev/null 2>&1; then
    echo "Error: cabal is not installed or not on PATH. Use --docker instead." >&2
    exit 1
  fi
  if [ "$NO_BUILD" -eq 0 ]; then
    echo "==> Building native airdash-bench..." >&2
    (cd "$ROOT_DIR" && cabal build airdash-bench --ghc-options="-Werror") >&2
  fi
  NATIVE_BIN="$(find_native_bin)"
  if [ -z "$NATIVE_BIN" ] || [ ! -x "$NATIVE_BIN" ]; then
    echo "Error: could not locate built airdash-bench binary." >&2
    exit 1
  fi
fi

# Helper to invoke airdash-bench with --json
# shellcheck disable=SC2086
run_bench_json() {
  local wl="$1"
  local pkts="$2"
  local conc="$3"
  local fan="$4"
  if [ "$MODE" = "docker" ]; then
    docker run --rm "$IMAGE_TAG" \
      --workload "$wl" \
      --packets "$pkts" \
      --concurrency "$conc" \
      --fanout "$fan" \
      --udp-workers "$UDP_WORKERS" \
      --min-pps 1 \
      --json \
      +RTS $RTS_FLAGS -RTS
  else
    proto_dict_datadir="$ROOT_DIR/packages/proto-dict" "$NATIVE_BIN" \
      --workload "$wl" \
      --packets "$pkts" \
      --concurrency "$conc" \
      --fanout "$fan" \
      --udp-workers "$UDP_WORKERS" \
      --min-pps 1 \
      --json \
      +RTS $RTS_FLAGS -RTS
  fi
}

TMP_RESULTS="$(mktemp "${TMPDIR:-/tmp}/airdash-bench-results.XXXXXX")"
trap 'rm -f "$TMP_RESULTS"' EXIT

echo ""
echo "================================================================================"
echo "  Airdash Hardware Benchmark Suite"
echo "================================================================================"
echo "  Host:       $HOST_OS $HOST_KERNEL ($HOST_ARCH)"
echo "  CPU:        $HOST_CPU ($HOST_CORES host CPUs, $HOST_RAM_GB RAM)"
if [ "$MODE" = "docker" ]; then
  echo "  Runtime:    Docker ($IMAGE_TAG) — $EFFECTIVE_CORES container vCPUs, $EFFECTIVE_RAM RAM"
  if [ "$HOST_OS" = "Darwin" ] && [ "$EFFECTIVE_CORES" != "$HOST_CORES" ]; then
    echo "  Note:       macOS Docker VM exposes $EFFECTIVE_CORES of $HOST_CORES host CPUs."
    echo "              Run with --native (if GHC is installed) for bare-metal Apple Silicon numbers."
  fi
else
  echo "  Runtime:    Native ($NATIVE_BIN)"
fi
echo "  RTS Flags:  +RTS $RTS_FLAGS -RTS   |   udp_workers: $UDP_WORKERS (0=auto)"
echo "  Topology:   Co-located (Airdash server + client workers + mock upstreams on same host)"
echo "================================================================================"
echo ""

# Warm-up run (discarded)
echo "==> Warming up..." >&2
run_bench_json "acct-ingest" 1024 64 1 >/dev/null

# Main workload suite
IFS=',' read -r -a WL_ARR <<< "$WORKLOADS"
for wl in "${WL_ARR[@]}"; do
  pkts="$PACKETS_FAST"
  fan=1
  if [ "$wl" = "udp-proxy" ]; then
    pkts="$PACKETS_PROXY"
    fan=1
  elif [ "$wl" = "mux-fanout" ]; then
    pkts="$PACKETS_PROXY"
    fan="$FANOUT"
  fi
  echo "==> Running workload: $wl (packets=$pkts, concurrency=$CONCURRENCY)..." >&2
  json_line="$(run_bench_json "$wl" "$pkts" "$CONCURRENCY" "$fan")"
  printf '{"phase":"suite","result":%s}\n' "$json_line" >> "$TMP_RESULTS"
done

# Optional peak-throughput concurrency sweep on acct-ingest and local-auth
if [ "$DO_SWEEP" -eq 1 ]; then
  IFS=',' read -r -a CONC_ARR <<< "$SWEEP_CONCURRENCIES"
  for wl in acct-ingest local-auth; do
    # Only sweep workloads that were requested
    case ",$WORKLOADS," in
      *,"$wl",*)
        for c in "${CONC_ARR[@]}"; do
          if [ "$c" = "$CONCURRENCY" ]; then
            continue
          fi
          echo "==> Peak sweep: $wl (packets=$PACKETS_FAST, concurrency=$c)..." >&2
          json_line="$(run_bench_json "$wl" "$PACKETS_FAST" "$c" 1)"
          printf '{"phase":"sweep","result":%s}\n' "$json_line" >> "$TMP_RESULTS"
        done
        ;;
    esac
  done
fi

# ---------------------------------------------------------------------------
# Render Summary Report (Python 3 preferred, pure awk/jq fallback)
# ---------------------------------------------------------------------------
if command -v python3 >/dev/null 2>&1; then
  python3 - "$TMP_RESULTS" "$MARKDOWN" "$HOST_OS" "$HOST_ARCH" "$HOST_CPU" "$EFFECTIVE_CORES" "$EFFECTIVE_RAM" "$MODE" "$RTS_FLAGS" <<'PYEOF'
import json
import sys

results_path = sys.argv[1]
want_md = sys.argv[2] == "1"
host_os, host_arch, host_cpu, eff_cores, eff_ram, mode, rts_flags = sys.argv[3:10]

rows = []
with open(results_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if line:
            rows.append(json.loads(line))

if not rows:
    print("No benchmark results collected.")
    sys.exit(1)

all_results = [r["result"] for r in rows]
suite_results = [r["result"] for r in rows if r["phase"] == "suite"]
peak = max(all_results, key=lambda x: x["pps"])

print("")
print("================================================================================")
print("  SUMMARY OF FINDINGS")
print("================================================================================")
print(
    f"  MAXIMUM PACKET RATE ATTAINED:  {peak['pps']:,.1f} pps"
    f"  ({peak['workload']}, concurrency={peak['concurrency']},"
    f" caps={peak['caps']}, udp_workers={peak['udp_workers']})"
)
print(
    f"  Peak Run Latency:              p50={peak['latency_ms']['p50']:.2f}ms"
    f"  p95={peak['latency_ms']['p95']:.2f}ms"
    f"  p99={peak['latency_ms']['p99']:.2f}ms"
    f"  p99.9={peak['latency_ms']['p999']:.2f}ms"
)
print("================================================================================")
print("")

# Workload table
hdr = f"{'Workload':<13} {'Conc':>5} {'Throughput':>13} {'min':>7} {'p50':>7} {'p90':>7} {'p95':>7} {'p99':>7} {'p99.9':>7} {'max':>7}"
print(hdr)
print("-" * len(hdr))
for r in suite_results:
    l = r["latency_ms"]
    tp = f"{r['pps']:,.1f} pps"
    print(
        f"{r['workload']:<13} {r['concurrency']:>5d} {tp:>13}"
        f" {l['min']:>6.2f}m {l['p50']:>6.2f}m {l['p90']:>6.2f}m"
        f" {l['p95']:>6.2f}m {l['p99']:>6.2f}m {l['p999']:>6.2f}m {l['max']:>6.2f}m"
    )
    if r["fanout"] > 1:
        print(f"  -> effective upstream fan-out (x{r['fanout']}): {r['upstream_pps']:,.1f} pps")

# Concurrency sweep table (if present)
sweep_results = [r["result"] for r in rows if r["phase"] == "sweep"]
if sweep_results:
    print("")
    print("Concurrency Scaling Sweep:")
    for wl in ("acct-ingest", "local-auth"):
        wl_runs = sorted(
            [r for r in all_results if r["workload"] == wl],
            key=lambda x: x["concurrency"],
        )
        if len(wl_runs) > 1:
            parts = [
                f"c={x['concurrency']}: {x['pps']:,.1f} pps (p99={x['latency_ms']['p99']:.2f}ms)"
                for x in wl_runs
            ]
            print(f"  {wl:<12} | " + "  |  ".join(parts))

# Latency distribution histograms for suite runs
print("")
print("Latency Distributions (Suite Runs):")
for r in suite_results:
    total = max(1, r["completed"])
    print(f"\n  [{r['workload']}] {r['pps']:,.1f} pps (n={r['completed']}, c={r['concurrency']})")
    for b in r["histogram"]:
        cnt = b["count"]
        ratio = cnt / total
        bar = "#" * int(round(ratio * 32))
        print(f"    {b['bucket']:<7} | {bar:<32} {ratio * 100:5.1f}% ({cnt})")

if want_md:
    print("")
    print("--- Copy-Pasteable Markdown Summary ---")
    print(f"### Airdash Benchmark — {host_os} ({host_arch}), {eff_cores} vCPUs, {mode} (`+RTS {rts_flags}`)")
    print(f"- **CPU:** {host_cpu} ({eff_ram} RAM)")
    print(f"- **Peak Packet Rate Attained:** **{peak['pps']:,.1f} pps** (`{peak['workload']}`, `c={peak['concurrency']}`)")
    print("")
    print("| Workload | Conc | Throughput | min | p50 | p90 | p95 | p99 | p99.9 | max |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in suite_results:
        l = r["latency_ms"]
        print(
            f"| `{r['workload']}` | {r['concurrency']} | **{r['pps']:,.1f} pps** |"
            f" {l['min']:.2f} ms | {l['p50']:.2f} ms | {l['p90']:.2f} ms |"
            f" {l['p95']:.2f} ms | {l['p99']:.2f} ms | {l['p999']:.2f} ms | {l['max']:.2f} ms |"
        )
PYEOF
else
  echo "Raw JSON benchmark results (install python3 for formatted summary tables):"
  cat "$TMP_RESULTS"
fi
