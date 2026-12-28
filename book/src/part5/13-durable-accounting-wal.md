# Chapter 13: Durable Accounting & Store-and-Forward

> **Status:** Scaffold — planned chapter outline.

## Overview

Guarantee zero lost accounting records with Airdash's RFC 2866 disk-backed detail WAL, store-and-forward spooling, crash recovery, and Admin API / `airdash-ctl` flush controls.

## RFC 2866 Accounting Flow & `acct_spool` Modes (`spool` vs. `fallback`)

*TODO: Author section.*

## Disk-Backed Detail WAL Format, fsync Durability & Rotation

*TODO: Author section.*

## Background Replay, Backpressure & Crash Recovery

*TODO: Author section.*

## Monitoring & Flushing the WAL via Admin API and `airdash-ctl acct-wal`

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Accounting/Detail.hs`
- `docs/operations-guide.md`
