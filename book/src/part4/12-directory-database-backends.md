# Chapter 12: Directory & Database Backends

> **Status:** Scaffold — planned chapter outline.

## Overview

Connect Airdash to File, HTTP/REST JSON, pure-Haskell LDAPv3/LDAPS/StartTLS, and pure-Haskell PostgreSQL v3 (`SCRAM-SHA-256` + Extended Queries) backends.

## The `AuthBackendDriver` Abstraction (`lookup` vs. `external` Modes)

*TODO: Author section.*

## File & HTTP/REST JSON Backends

*TODO: Author section.*

## Pure-Haskell LDAPv3 / LDAPS / StartTLS (RFC 4511/4514/4515 Injection-Safe Escaping)

*TODO: Author section.*

## Pure-Haskell PostgreSQL v3 (TLS `SSLRequest`, `SCRAM-SHA-256` & Parameterized Extended Queries)

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Auth/Backend.hs`
- `packages/airdash-server/src/Airdash/Auth/LDAP.hs`
- `packages/airdash-server/src/Airdash/Auth/Postgres.hs`
- `examples/enterprise-ldap-postgres-cluster.yaml`
