# Chapter 19: Migrating from FreeRADIUS & radsecproxy

> **Status:** Scaffold — planned chapter outline.

## Overview

Migrate existing FreeRADIUS and `radsecproxy` deployments to Airdash safely with side-by-side configuration mappings and a zero-risk shadow-traffic canary cutover.

## Side-by-Side Translation: FreeRADIUS (`clients.conf`, `proxy.conf`, `unlang`) → Airdash YAML

*TODO: Author section.*

## Side-by-Side Translation: `radsecproxy.conf` → Airdash YAML

*TODO: Author section.*

## The Zero-Risk Shadow-Traffic Canary Cutover (`primary_only` + `drain_in_background`)

*TODO: Author section.*

## Cross-Implementation Interop Verification (`tests/interop/run-interop.sh`)

*TODO: Author section.*

## Key Source & Documentation References

- `docs/migration-guide.md`
- `tests/interop/run-interop.sh`
