# Chapter 11: Pure-Haskell 802.1X EAP Termination

> **Status:** Scaffold — planned chapter outline.

## Overview

Run Airdash as a standalone 802.1X EAP Identity Provider supporting EAP-TLS (TLS 1.2 & 1.3), EAP-TTLSv0, PEAPv0/EAP-MSCHAPv2, and EAP-PWD (Group 19 P-256) in 100% pure Haskell.

## Architecture of `type: eap`: In-Memory TLS Tunnels & Bounded Session Store

*TODO: Author section.*

## EAP-TLS (RFC 5216 / RFC 9190) with mTLS, `cert_match` & Key Export

*TODO: Author section.*

## EAP-TTLSv0 (RFC 5281) & PEAPv0 / EAP-MSCHAPv2 Inner Authentication

*TODO: Author section.*

## EAP-PWD (RFC 5931 Group 19 P-256), Fragmentation & EAP-NAK Negotiation

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/EAP/Server.hs`
- `packages/airdash-server/src/Airdash/EAP/Types.hs`
- `packages/airdash-server/src/Airdash/EAP/PWD.hs`
- `examples/local-eap.yaml`
