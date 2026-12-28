# Chapter 5: Declarative Policy & Attribute Pipelines

> **Status:** Scaffold — planned chapter outline.

## Overview

Build deterministic request/reply pipelines using route matchers, AVP transforms, RFC 7542 NAI normalization, and trust-boundary attribute filtering (`attr_filters`).

## Route Matching: Packet Codes, Realms, Client IDs & AVP Predicates

*TODO: Author section.*

## AVP Transforms (`add`, `set`, `remove`, `rewrite`)

*TODO: Author section.*

## RFC 7542 NAI Normalization & Realm Decoration Stripping

*TODO: Author section.*

## Trust-Boundary Attribute Filtering (`attr_filters` Allowlists & Denylists)

*TODO: Author section.*

## Key Source & Documentation References

- `packages/airdash-server/src/Airdash/Policy.hs`
- `packages/airdash-server/src/Airdash/AttrFilter.hs`
- `packages/radius-prime/src/Network/Radius'/NAI.hs`
