# Chapter 14: Sessions, CoA/Disconnect & Reverse CoA

> **Status:** Scaffold — planned chapter outline.

## Overview

Track live subscriber sessions in a sharded STM table, originate RFC 5176 CoA/Disconnect requests, proxy multi-hop CoA via RFC 8559, and run Reverse CoA over RadSec.

## Live Sharded `SessionTable` Ingestion (Start / Interim-Update / Stop)

*TODO: Author section.*

## RFC 5176 CoA-Request, Disconnect-Request & `Authorize-Only` Enforcement

*TODO: Author section.*

## RFC 8559 Dynamic Authorization Proxying (`dyn_auth_proxy` & `Operator-NAS-Identifier`)

*TODO: Author section.*

## Reverse CoA / Disconnect over RadSec (`reverse_coa`)

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Accounting/Session.hs`
- `packages/airdash-server/src/Airdash/Transport/ReverseCoa.hs`
