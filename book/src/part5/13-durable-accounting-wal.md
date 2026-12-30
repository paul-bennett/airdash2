# Chapter 13: Durable Accounting & Store-and-Forward

Authentication packets are ephemeral: if an `Access-Request` times out, the user's device retries immediately. **Accounting packets (RFC 2866)** are different — they drive billing, capacity planning, compliance logs, and subscriber session state. If a billing upstream is down for five minutes during a maintenance window, silently dropping `Accounting-Request` packets means permanently lost revenue and orphaned sessions.

Airdash includes a **zero-dependency, crash-safe, disk-backed accounting Write-Ahead Log (WAL)** (`Airdash.Accounting.Detail`) with automatic background store-and-forward replay and RFC 2866 §4.1 `Acct-Delay-Time` recalculation.

> **Thistle University Capstone — Stage 5:** In Part V (Chapters 13–14), Thistle University protects its billing pipeline (`book/examples/05-accounting-wal-coa.yaml`) with `detail_wal` + `acct_spool` targeting `thistle-acct-billing`, turns on live `sessions`, proxies campus CoA via RFC 8559, and enables Reverse CoA for its NATted Highland field station (`thistle-branch-radsec`).

## 1. RFC 2866 Accounting Flow & `acct_spool` Modes

![Durable accounting WAL decoupled ingest and background replay](../images/accounting-wal-replay.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A decoupled accounting pipeline diagram. A NAS or WLC sends an Accounting-Request (Start, Interim, or Stop) to the Airdash WAL Writer, which appends a framed record, calls fsync to disk on the segmented Detail WAL (000001.wal, 000002.wal, bounded by max_disk_bytes), and immediately returns Accounting-Response to the NAS. Independently, a Background Replay Cursor reads sealed segments, increments Acct-Delay-Time (Attr 41), checkpoints offsets (observable via airdash-ctl acct-wal), and delivers records to the billing upstream acct.thistle.example.com even after hours of upstream outage.

</details>

To enable durable accounting, configure the top-level `detail_wal:` store and point an accounting route at `action: { type: acct_spool }`:

```yaml
detail_wal:
  enabled: true
  dir: /var/lib/airdash/acct-wal
  max_segment_bytes: 16777216     # 16 MiB per rotating segment (default)
  max_disk_bytes: 268435456       # 256 MiB total cap across all segments (default)
  replay_interval_ms: 500         # Background replay poll/backoff interval (default)

routes:
  - name: billing-acct-durable
    match:
      packet_codes: [accounting-request]
    action:
      type: acct_spool
      target: billing-udp
      mode: fallback              # "fallback" (default) or "spool"
      proxy_state: true
```

### Choosing Between `fallback` and `spool`

| `mode` | Behaviour on Inbound `Accounting-Request` | Best For |
|---|---|---|
| **`fallback`** *(default)* | Attempts live delivery to `target` first. If the upstream replies with `Accounting-Response`, Airdash relays it immediately without touching disk. If the upstream is dead, drained, or times out, Airdash appends the packet to the disk WAL and returns `Accounting-Response` to the NAS. | Low-latency real-time billing with automatic outage protection. |
| **`spool`** | Always persists the packet to the disk WAL first and immediately returns `Accounting-Response` to the NAS, decoupling NAS acknowledgement latency completely from slow or distant billing upstreams. The background worker delivers all records asynchronously. | High-latency WAN billing links, batch analytics collectors, or smoothing massive NAS reboot storms (`Accounting-On`/`Off`). |

## 2. Disk-Backed Detail WAL Format, Durability & Rotation

`Airdash.Accounting.Detail` stores queued records in rotating binary segment files (`detail-0000000001.wal`, `detail-0000000002.wal`, …) inside `detail_wal.dir`, paired with an atomic cursor file (`checkpoint.dat`).

### Binary Record Framing (`ADW1`)

Each record on disk is framed with a fixed header and an IEEE CRC-32 checksum:

| Byte Offset | Field | Size | Encoding / Contents |
|---:|---|---:|---|
| `0–3` | **Magic** | 4 bytes | ASCII `"ADW1"` frame header magic |
| `4–7` | **Length** | 4 bytes | Unsigned 32-bit big-endian payload length |
| `8–11` | **CRC-32** | 4 bytes | IEEE CRC-32 checksum (big-endian) over the payload |
| `12+` | **Payload** | Variable | Target upstream `TargetId`, original UTC receipt timestamp, and raw RADIUS wire bytes |

- **Lossless wire preservation:** The payload stores the target `TargetId`, the original UTC receipt timestamp, and the raw RADIUS packet bytes, so every standard attribute, VSA, and RFC 6929 Extended attribute survives replay intact.
- **Corruption detection:** On replay or crash recovery, every frame's `ADW1` magic and IEEE CRC-32 checksum are verified. A truncated trailing frame from a hard power loss is detected cleanly without corrupting prior committed records.
- **Rotation & Disk Cap:** When the active segment exceeds `max_segment_bytes` (default 16 MiB), Airdash rotates to the next numbered segment. If total bytes across all un-replayed segments would exceed `max_disk_bytes` (default 256 MiB), new appends are refused rather than filling the host filesystem — applying clean backpressure so the NAS keeps retrying instead of crashing the host OS.

## 3. Background Replay, `Acct-Delay-Time` & Crash Recovery

When `detail_wal.enabled: true`, Airdash runs a background replay worker (`startDetailWalReplayer`) that drains queued records in FIFO order:

1. **RFC 2866 §4.1 `Acct-Delay-Time` Recalculation:** Before sending a spooled packet, the replayer computes the elapsed seconds since the record's original UTC receipt timestamp, adds it to any existing `Acct-Delay-Time` (Attr 41) via `applyAcctDelayTime`, allocates a fresh `PacketId`, and re-signs the `Request Authenticator` (and `Message-Authenticator` when required) with the target upstream's secret. This guarantees downstream billing databases record accurate event timestamps even hours after an outage.
2. **Atomic Checkpointing & Segment GC:** After the upstream acknowledges the replayed record with `Accounting-Response`, the worker advances `(segmentId, byteOffset)` in `checkpoint.dat` using **write-temp-and-rename** so a crash mid-checkpoint can never produce a half-written cursor. Once all records in an older segment are replayed, the segment file is automatically removed.
3. **Health & Backoff Awareness:** If the target upstream is still unreachable, the worker backs off for `replay_interval_ms` (default `500` ms) and preserves the record at the head of the queue for the next pass. On restart after a crash or `SIGTERM`, Airdash opens `checkpoint.dat` and resumes replay right where it left off.

## 4. Monitoring & Flushing the WAL (`airdash-ctl acct-wal`)

Operators can inspect queue depth, pending bytes, segment counts, and trigger an immediate replay pass via the Admin API (`GET /v1/acct-wal`, `POST /v1/acct-wal/flush`) or `airdash-ctl`:

```bash
# Check pending WAL records, disk usage, and checkpoint position
airdash-ctl acct-wal status

# Trigger an immediate replay pass after bringing a billing upstream back online
airdash-ctl acct-wal flush
```

A healthy `acct-wal status` check looks like this:

```text
FIELD           VALUE
Enabled         true
Directory       /var/lib/airdash/acct-wal
Queue Depth     0
Spooled Bytes   0
Max Disk Bytes  268435456
Write Segment   4
Read Segment    4
Read Offset     12840
```

Prometheus also exposes WAL queue depth, replay throughput, and append/failure counters on `/metrics` so you can alert before `max_disk_bytes` is approached (Chapter 17).

<details>
<summary>Source modules referenced in this chapter</summary>

- `packages/airdash-server/src/Airdash/Accounting/Detail.hs` — `DetailWalConfig`, `ADW1` CRC-32 framing, atomic checkpointing, and `startDetailWalReplayer`
- `packages/airdash-client/src/Airdash/Retransmit.hs` — `applyAcctDelayTime` RFC 2866 §4.1 delay computation
- `packages/airdash-server/src/Airdash/Config.hs` — `detail_wal:` and `type: acct_spool` YAML parsers
- `packages/airdash-ctl/src/Airdash/Ctl.hs` — `acct-wal status` (`GET /v1/acct-wal`) and `acct-wal flush` (`POST /v1/acct-wal/flush`)

</details>

Accounting records do more than feed billing databases: they also tell Airdash who is online right now and which NAS owns each session. Chapter 14 puts that live session table to work with RFC 5176 CoA/Disconnect, RFC 8559 CoA proxying, and Reverse CoA over RadSec.
