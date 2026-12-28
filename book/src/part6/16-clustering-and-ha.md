# Chapter 16: Multi-Node Clustering & High Availability

> **Status:** Scaffold — planned chapter outline.

## Overview

Scale Airdash horizontally across active-active nodes using the pure-Haskell Redis/Valkey RESP2/TLS clustering layer with automatic fail-open local STM fallback.

## Active-Active RADIUS Load Balancing & Shared State Challenges

*TODO: Author section.*

## Configuring `cluster:` with Redis / Valkey (TLS, Auth, Key Prefixes, Circuit Breaker)

*TODO: Author section.*

## Shared Challenge Pinning, Session Table, Dedup & Distributed Rate Limits

*TODO: Author section.*

## Fail-Open Local STM Degradation & Kubernetes / systemd Deployment Patterns

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Cluster/Redis.hs`
- `packages/airdash-server/src/Airdash/Cluster/State.hs`
- `packaging/airdash-server.service`
- `examples/enterprise-ldap-postgres-cluster.yaml`
