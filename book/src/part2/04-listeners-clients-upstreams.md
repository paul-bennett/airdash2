# Chapter 4: Listeners, Clients & Upstreams

> **Status:** Scaffold — planned chapter outline.

## Overview

Configure UDP, TCP (RFC 6613), and RadSec listeners, IPv4/IPv6 dual-stack binds, CIDR client matching, auto-scaling >256-ID upstream pools, Status-Server probes, and circuit breakers.

## Listener Roles (Auth, Acct, CoA, RadSec) & IPv6 `ipv6_only`

*TODO: Author section.*

## Client Definitions, CIDR Matching & Per-Client Rate Limits

*TODO: Author section.*

## Upstream Pools, `IdMask256` Auto-Scaling & Happy Eyeballs (RFC 8305)

*TODO: Author section.*

## RFC 5997 Status-Server Probes & Passive Circuit Breakers

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Config.hs`
- `packages/airdash-server/src/Airdash/StatusServer.hs`
- `packages/airdash-server/src/Airdash/Transport/UDP.hs`
