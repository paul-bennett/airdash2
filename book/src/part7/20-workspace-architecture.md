# Chapter 20: Inside the Six-Package Workspace

Airdash is not a monolith — it is organised as a clean **six-package Cabal workspace** (`cabal.project`) in GHC2021 Haskell. That modularity lets you depend on just the dictionary compiler (`proto-dict`), the pure RADIUS wire & crypto library (`radius-prime`), or the embeddable client (`airdash-client`) in your own Haskell services without pulling in the full server daemon.

*(If you are new to GHC or Cabal, see [Appendix D: Haskell, GHC & Cabal Essentials](../appendices/appendix-d-haskell-essentials.md) before diving in.)*

## 1. The Six-Package Dependency Graph

![Dependency graph of Airdash's six Cabal packages flowing from proto-dict to radius-prime to airdash-common, then fanning out to airdash-client, airdash-ctl, and airdash-server](../images/workspace-architecture.svg)

<details>
<summary>Text description of the six-package Cabal workspace dependency graph</summary>

Dependencies flow top to bottom in four tiers:

1. `proto-dict` (RADIUS dictionaries, RFC 6929 Extended & VSA codecs)
2. `radius-prime` (wire codec, crypto, PAP/CHAP/MS-CHAP, NAI, Template Haskell codegen) — depends on `proto-dict`
3. `airdash-common` (shared TLS 1.2/1.3, Happy Eyeballs, `TransportKind`) — depends on `radius-prime`
4. Three application packages depend on `airdash-common`: `airdash-client` (library + CLI test client), `airdash-ctl` (library + Admin API CLI), and `airdash-server` (library + server & benchmark executables).

</details>

| Package | Exports & Binaries | Key Responsibility |
|---|---|---|
| `proto-dict` | Library + unit & fuzz suites | Parses FreeRADIUS-style dictionaries (`$INCLUDE`, `VENDOR`, `ATTRIBUTE`, `VALUE`, `BEGIN-TLV`) and compiles fast lookup tables with zero network I/O. |
| `radius-prime` | Library + unit & fuzz suites | Lossless RADIUS/1.0 & RFC 9765 RADIUS/1.1 wire codec, `Message-Authenticator` / password / MPPE crypto, PAP/CHAP/MS-CHAPv1/v2, RFC 7542 NAI parser, and Template Haskell attribute codegen (`Network.Radius'.TH`). |
| `airdash-common` | Library + unit suite | Shared `TlsConfig`, pure-Haskell TLS 1.2/1.3 & ALPN builder (`Airdash.Common.Tls`), and RFC 8305 Happy Eyeballs dialer (`Airdash.Common.Dial`). |
| `airdash-client` | Library + `exe:airdash-client` | Embeddable UDP/TCP/RadSec/RADIUS 1.1 client with RFC 5080 retransmissions and `radclient`-compatible attribute parsing. |
| `airdash-ctl` | Library + `exe:airdash-ctl` | HTTPS/mTLS Admin API client library and operator CLI. |
| `airdash-server` | Library + `exe:airdash-server`, `exe:airdash-bench` | Listeners, `ClientStore`, `Airdash.Mux`, `RadiusM` policy engine, local EAP, LDAP/PostgreSQL backends, durable WAL, sessions/CoA, Redis clustering, telemetry, and Admin API. |

## 2. Lossless Wire Pass-Through & Dictionary Compilation (`proto-dict`)

![Lossless wire pass-through and compile-time dictionary accessors](../images/lossless-wire-passthrough.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A flow diagram showing inbound strict ByteString wire bytes containing both known attributes (such as User-Name Attr 1) and unknown vendor attributes (Vendor-X). Known attributes are decoded and mutated through type-safe accessors generated at compile time by proto-dict and Network.Radius'.TH against FreeRADIUS dictionaries, while unknown or proprietary VSAs pass through untouched as opaque RawAvp byte sequences. Both streams recombine during lossless re-encoding via finaliseResponse or rekeyRequest, preserving order and exact unknown bytes.

</details>

A common failure mode in RADIUS proxies is silently corrupting unknown Vendor-Specific Attributes (VSAs) or future RFC 6929 Extended attributes when decoding and re-encoding packets.

Airdash avoids this by representing packet attributes as **`[RawAvp]`** (`RawAvp !Word8 !ByteString`) at the wire layer:

- Attributes you do not modify pass through **byte-for-byte intact** (lossless wire pass-through), even if a vendor dictionary is not loaded.
- When you read, validate, filter, or rewrite an attribute, `proto-dict` resolves its `AttrOid` (standard 1–255, VSA 26 with vendor format, RFC 6929 Short-Extended 241–244, Long-Extended 245–246 with M-bit fragmentation, or EVS) and enforces strict length and TLV recursion bounds.
- Bundled dictionaries live under `packages/proto-dict/dictionaries/` (overridable at runtime via `proto_dict_datadir`).

## 3. Compile-Time Type-Safe Attributes with `Network.Radius'.TH`

String-based lookups (`getAttrByName "User-Name"`) are flexible for YAML configs, but when writing custom Haskell policies you want the compiler to catch misspelled attribute names and type mismatches at build time.

`Network.Radius'.TH` reads FreeRADIUS-style dictionary files (and all transitive `$INCLUDE`s) at **compile time** via Template Haskell, registers every file with `addDependentFile` for automatic incremental recompilation, lifts the compiled `Dictionary` (`radiusDictionary`), and generates strongly typed bindings:

```haskell
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TemplateHaskell #-}

import Network.Radius'
import Network.Radius'.TH

-- Generates:
--   radiusDictionary :: Dictionary
--   getUserName      :: Packet -> Either CodecError (Maybe Text)
--   setUserName      :: Text -> Packet -> Either CodecError Packet
--   setServiceType   :: Word32 -> Packet -> Either CodecError Packet
--   valServiceTypeFramedUser :: Word32
$(generateDictionaryBindings "dictionaries/radius/dictionary.rfc2865")
```

With `generateDictionaryBindingsWith`, you can customise `cgDictBindingName`, toggle `VALUE` enum generation (`cgIncludeValues`), or supply extra `cgSearchPaths` for proprietary vendor dictionaries.

## 4. Embedding `airdash-client` as a Library

Need to trigger a RADIUS authentication check, health probe, or CoA test from another Haskell service or integration test suite? Depend on `airdash-client` directly instead of shelling out to `radclient`:

```haskell
{-# LANGUAGE OverloadedStrings #-}

import Airdash.Client
import Airdash.Common.Types (TransportKind (..))
import Airdash.Retransmit (defaultClientRetransmitPolicy)
import Network.ProtoDict (loadDefaultDictionary)
import Network.Radius'.Types (PacketCode (..), SharedSecret (..))

checkUser :: IO ()
checkUser = do
  Right dict <- loadDefaultDictionary
  let target =
        ClientTarget
          { ctHost = "127.0.0.1"
          , ctPort = 18120
          , ctSecret = SharedSecret "quickstart-shared-secret-16b"
          , ctTransport = TransportUDP
          , ctTls = Nothing
          }
  -- Send with RFC 5080 retransmissions, auto-assigned PacketId, and mandatory Message-Authenticator
  eRes <-
    sendClientRequest
      dict
      target
      defaultClientRetransmitPolicy
      Nothing
      True
      AccessRequest
      [("User-Name", "alice@example.com"), ("User-Password", "secret")]
      (\_ _ -> pure ())
  print eRes
```

## 5. Following One Packet Through the Packages

The easiest way to learn where code lives is to follow a single `Access-Request` from the wire to the reply. Each row below names the module that does the work, and the package it belongs to:

| Step | What happens | Module (package) |
|---:|---|---|
| 1 | A datagram arrives on a `SO_REUSEPORT` socket, or a frame arrives on a TCP or RadSec stream. | `Airdash.Transport.UDP`, `Airdash.Transport.TCP`, `Airdash.Transport.RadSec` (`airdash-server`) |
| 2 | The bytes are decoded into a `Packet` whose attributes stay as raw bytes until needed. | `Network.Radius'.Wire` (`radius-prime`) |
| 3 | The sender is matched to a configured client by exact IP, CIDR or certificate, and its shared secret is chosen. | `Airdash.ClientStore` (`airdash-server`) |
| 4 | Duplicates are suppressed and `State` pins are looked up. | `Airdash.Mux.Dedup`, `Airdash.Mux.ChallengePin` (`airdash-server`) |
| 5 | `attr_filters` strip or clamp attributes, and routes select an action. | `Airdash.AttrFilter`, `Airdash.Pipeline` (`airdash-server`) |
| 6 | The action runs: forward or fan out to upstreams, or authenticate locally against a backend or the EAP engine. | `Airdash.Mux`, `Airdash.Transport`, `Airdash.Auth.Backend`, `Airdash.EAP.Server` (`airdash-server`) |
| 7 | The reply is re-signed with the client's secret and encoded back to bytes. | `Network.Radius'.Wire` and `Network.Radius'.Crypto` (`radius-prime`) |
| 8 | Counters, spans and logs are queued for export. | `Airdash.Telemetry` (`airdash-server`) |

Dictionaries (`proto-dict`) and TLS and dialling helpers (`airdash-common`) sit underneath all of this, which is why `airdash-client` and `airdash-ctl` can reuse them without depending on the server.

## 6. Where Would My Change Go?

Because dependencies only flow downwards, a good rule of thumb is to place new code in the *lowest* package that can host it without importing anything it should not.

| You want to… | Put it in | Why |
|---|---|---|
| Support a new vendor attribute or value name | A dictionary under `packages/proto-dict/dictionaries/` (or `proto_dict_datadir` at runtime) | Pure data, no code change. Needs no rebuild at runtime. |
| Add a new password or crypto primitive | `radius-prime` | It must stay free of I/O and testable with properties and fuzzing. |
| Change how connections are dialled or TLS is configured | `airdash-common` | The client, control CLI and server all share it. |
| Add a new YAML key | `Airdash.Types` and `Airdash.Config` in `airdash-server` | Parsing, defaults and `--check-config` validation live together. |
| Add a new authentication source | An `AuthBackendDriver` in `airdash-server` (Chapter 21) | Backends are registered by `BackendId` and referenced from routes. |
| Add a new operator command | `airdash-ctl`, plus an Admin API route in `Airdash.Admin` | The CLI is a thin client of the Admin API. |

Every package also carries its own test suite, and the dictionary and wire codecs have fuzz suites, so a change at the bottom of the graph is checked by the layers above it as well as by its own tests.

## 7. A Short Tour for New Contributors

1. Read `cabal.project` to see the six packages and the shared compiler flags (the project builds with warnings as errors in CI).
2. Run `cabal build all` and `cabal test all`, as described in Appendix D.
3. Start from `Airdash.Server`, the module that wires listeners to the rest, and follow a request through the table above.
4. Read `examples/CustomMux.hs` next. It is the smallest complete program that uses the server as a library.

<details>
<summary>Source modules referenced in this chapter</summary>

- `cabal.project` — Six-package workspace layout and compiler flags
- `packages/proto-dict/proto-dict.cabal` & `packages/radius-prime/src/Network/Radius'/TH.hs` — Dictionary compiler and Template Haskell codegen
- `packages/airdash-client/src/Airdash/Client.hs` — Embeddable RADIUS client API
- `examples/CustomMux.hs` — End-to-end Haskell library usage example

</details>

Now that you know how the six packages fit together, the final chapter puts `radius-prime`, `Network.Radius'.TH`, and `airdash-server` to work writing custom programmable policies in `RadiusM` and testing them without a single socket.
