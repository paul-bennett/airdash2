# Chapter 15: Dynamic Control Plane (Admin API & airdash-ctl)

> **Status:** Scaffold — planned chapter outline.

## Overview

Manage NAS clients, dual-secret rotations, active sessions, CoA/Disconnect, WAL replays, and reloads live via the HTTPS/mTLS Admin API and `airdash-ctl` CLI.

## Securing the Admin API: mTLS, Bearer Token Files & `allow_client_mutations`

*TODO: Author section.*

## Runtime NAS Client CRUD & Zero-Downtime Dual-Secret Rotation (`SecondarySecret`)

*TODO: Author section.*

## Operating with `airdash-ctl` (`health`, `clients`, `sessions`, `coa`, `acct-wal`, `reload`)

*TODO: Author section.*

## Integrating with GitOps & Automated Provisioning Pipelines

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Admin.hs`
- `packages/airdash-server/src/Airdash/ClientStore.hs`
- `packages/airdash-ctl/app/Main.hs`
