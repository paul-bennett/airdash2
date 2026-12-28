# Chapter 7: Hardening & Blast-RADIUS Defense

> **Status:** Scaffold — planned chapter outline.

## Overview

Lock down Airdash for hostile networks using `strict_profile`, mandatory `Message-Authenticator`, `Proxy-State` bounds, AVP/TLV recursion limits, Slowloris timeouts, and FIPS mode.

## Post-Blast-RADIUS Defaults & `security.strict_profile`

*TODO: Author section.*

## Enforcing First-AVP `Message-Authenticator` & `limit_proxy_state`

*TODO: Author section.*

## DoS Defenses: Token-Bucket Rate Limits, In-Flight Caps, Slowloris & AVP Bombs

*TODO: Author section.*

## Zero-MD5 FIPS Mode & `forbid_plaintext_fallback`

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Types.hs`
- `docs/operations-guide.md`
