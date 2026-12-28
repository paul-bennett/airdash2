# Chapter 8: RadSec, TLS 1.3 & RADIUS/1.1 (RFC 9765)

> **Status:** Scaffold — planned chapter outline.

## Overview

Deploy RadSec over TLS 1.2/1.3 with mTLS, X.509 identity matching, CRL/OCSP revocation, zero-downtime certificate rotation, RFC 7930 >4096B packets, and RFC 9765 RADIUS/1.1.

## RadSec Server & Client TLS Configuration (RFC 6614 / RFC 9325)

*TODO: Author section.*

## X.509 Identity Matching (CN, DNS/IP SAN, SHA-256) & CRL/OCSP Revocation

*TODO: Author section.*

## Zero-Downtime Certificate Rotation (`SIGHUP` / `SIGUSR1` / Admin API)

*TODO: Author section.*

## RFC 7930 Large Packets, `Protocol-Error` (Code 52) & RFC 9765 RADIUS/1.1 Bridging

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Transport/RadSec.hs`
- `packages/airdash-server/src/Airdash/Transport/Revocation.hs`
- `packages/airdash-server/src/Airdash/Transport/CertMatch.hs`
