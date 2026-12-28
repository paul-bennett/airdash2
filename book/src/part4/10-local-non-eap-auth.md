# Chapter 10: Local Non-EAP Authentication

> **Status:** Scaffold — planned chapter outline.

## Overview

Authenticate PAP, CHAP, MS-CHAPv1, and MS-CHAPv2 locally with Argon2id, scrypt, PBKDF2, bcrypt, NT-hashes, constant-time length-hiding verification, and RFC 3079 MPPE keys.

## Password Storage Formats: Argon2id, scrypt, PBKDF2, bcrypt, SHA-256 & NT-Hash

*TODO: Author section.*

## Constant-Time, Length-Hiding PAP & RFC 1994 CHAP Verification

*TODO: Author section.*

## MS-CHAPv1 (RFC 2433) & MS-CHAPv2 (RFC 2759) Verification

*TODO: Author section.*

## RFC 3079 Encrypted MPPE Key Derivation (`MS-MPPE-Send-Key` / `Recv-Key`)

*TODO: Author section.*

## Key Source & Documentation References

- `packages/radius-prime/src/Network/Radius'/Auth.hs`
- `packages/radius-prime/src/Network/Radius'/MSCHAP.hs`
- `packages/airdash-server/src/Airdash/Policy.hs`
