# Chapter 20: Inside the Six-Package Workspace

> **Status:** Scaffold — planned chapter outline.

## Overview

Tour Airdash's modular Cabal workspace so you can reuse `proto-dict` and `radius-prime` in your own Haskell applications or contribute cleanly to the server.

## Package Dependency Graph: `proto-dict` → `radius-prime` → `airdash-common` → `airdash-client` / `airdash-ctl` / `airdash-server`

*TODO: Author section.*

## Lossless Wire Pass-Through & Dictionary Compilation in `proto-dict`

*TODO: Author section.*

## Compile-Time Type-Safe Attributes with `Network.Radius'.TH`

*TODO: Author section.*

## Embedding `airdash-client` as a Library

*TODO: Author section.*

## Key Source & Documentation References

- `cabal.project`
- `packages/proto-dict/proto-dict.cabal`
- `packages/radius-prime/src/Network/Radius'/TH.hs`
