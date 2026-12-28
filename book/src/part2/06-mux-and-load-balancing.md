# Chapter 6: Concurrent Fan-Out Multiplexing & Load Balancing

> **Status:** Scaffold — planned chapter outline.

## Overview

Master Airdash's signature `Airdash.Mux` fan-out engine: mixed UDP/TCP/RadSec fan-out, streaming response policies, AVP merging, background traffic shadowing, and consistent-hash load balancing.

## How `Airdash.Mux` Fans Out Across Mixed Transports

*TODO: Author section.*

## The Six Streaming Response Policies (`primary_only`, `first_accept`, `all_accept`, `quorum`, etc.)

*TODO: Author section.*

## Deterministic Attribute Merging & `drain_in_background` Shadow Traffic

*TODO: Author section.*

## Weighted & Consistent-Hash Load Balancing + EAP `State` Pinning

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Mux.hs`
- `packages/airdash-server/src/Airdash/Mux/ChallengePin.hs`
- `examples/airdash.yaml`
