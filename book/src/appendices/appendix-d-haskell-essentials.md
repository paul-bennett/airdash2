# Appendix D: Haskell, GHC & Cabal Essentials

You do not need to be a Haskell programmer to operate Airdash — prebuilt release tarballs and Docker images let you run the server without ever touching a compiler. However, if you want to build Airdash from source, run its test and benchmark suites, reproduce CI checks, or write custom programmable policies in Part VII, you only need a small, practical subset of the Haskell toolchain.

This appendix covers what Haskell is (in the context of Airdash), how to install the **GHC** compiler and **Cabal** build tool cleanly on Linux and macOS, and the day-to-day Cabal commands you will use in this repository.

---

## 1. What Haskell Is (and Why It Matters for Airdash)

**Haskell** is a statically typed, purely functional, compiled programming language. Airdash is written in the **GHC2021** edition of Haskell and compiled to native machine code using **GHC** (the Glasgow Haskell Compiler).

If you are coming from C, Go, Rust, Python, or Perl, four characteristics of Haskell explain both how Airdash behaves in production and how its codebase is structured:

1. **Compiled Native Binaries with Memory Safety:**
   Unlike Python or Perl, Haskell is not an interpreted scripting language. GHC compiles Airdash into standalone native executables (`airdash-server`, `airdash-client`, `airdash-ctl`, and `airdash-bench`). Unlike C, all buffer indexing and parsing is bounds-checked and garbage-collected, eliminating buffer overflows, null-pointer dereferences, and use-after-free bugs when parsing untrusted network packets.

2. **Strong Static Typing:**
   Every value, packet attribute, and configuration field has a type verified at compile time. If a change breaks a packet encoder, misses a case in a RADIUS packet-code switch, or passes an unvalidated value where a validated one is expected, GHC rejects the build before a binary is ever produced. Airdash enforces this strictly by compiling with `-Wall` and (in CI) `-Werror`.

3. **Purity and Explicit Effects (`IO` and `RadiusM`):**
   In Haskell, a function whose type does not mention `IO` cannot read files, open sockets, or mutate global state — given the same inputs, it always returns the same output. Airdash uses this property in two places:
   - Wire codecs (`proto-dict`, `radius-prime`) and attribute transforms are pure functions that can be fuzzed millions of times in memory.
   - Custom AAA policies in Part VII run in a restricted `RadiusM` monad, so you can unit-test them deterministically with `runPolicyPure` without spinning up sockets, LDAP servers, or databases.

4. **The GHC Runtime System (RTS) & Lightweight Green Threads:**
   Every compiled Haskell binary embeds the **GHC Runtime System (RTS)**, which provides a multi-core M:N green-thread scheduler, non-blocking network I/O, Software Transactional Memory (STM), and a generational garbage collector. Airdash compiles `airdash-server` and `airdash-bench` with:
   ```text
   -threaded -rtsopts "-with-rtsopts=-N -qb0"
   ```
   - `-threaded` enables the multi-core runtime.
   - `-N` automatically uses all available CPU cores.
   - `-qb0` disables parallel work-stealing in generation 0, reducing tail latency for short-lived packet allocations.
   - `-rtsopts` lets operators override runtime tuning on the command line between `+RTS` and `-RTS` markers — for example, capping core usage to 4 threads or printing GC statistics on exit:
     ```bash
     airdash-server --config /etc/airdash/airdash.yaml +RTS -N4 -s -RTS
     ```

### Haskell Ecosystem Glossary

| Term | What It Means |
|---|---|
| **GHC** | The Glasgow Haskell Compiler — compiles `.hs` source files into native binaries and libraries. |
| **Cabal** (`cabal-install`) | The standard Haskell build tool and package manager (analogous to Cargo in Rust or `go` in Go). |
| **GHCup** | The official cross-platform installer and version manager for GHC, Cabal, and Haskell Language Server (analogous to `rustup`). |
| **Hackage** | The public Haskell package registry (`hackage.haskell.org`), from which Cabal downloads dependencies. |
| **`.cabal` file** | Per-package manifest listing source directories, library/executable/test targets, compiler flags, and dependency version bounds (e.g., `packages/airdash-server/airdash-server.cabal`). |
| **`cabal.project`** | Workspace-level file at the repository root that ties multiple `.cabal` packages together into a single build. |
| **`dist-newstyle/`** | Local build directory created by Cabal inside the repository (safe to delete or clean with `cabal clean`). |
| **`~/.cabal/store/`** | User-wide cache of compiled Hackage dependencies shared across projects. |
| **Haddock** | Haskell's built-in API documentation generator (invoked via `cabal haddock`). |

---

## 2. Obtaining GHC and Cabal

Airdash requires:

- **GHC 9.10 or 9.12** (CI tests `9.10.3` and `9.12.2`; the project `Dockerfile` uses `9.10.3`).
- **Cabal 3.10 or newer** (CI uses `3.14`).

### Recommended: Install via GHCup (Linux, macOS, WSL2)

Avoid installing GHC or Cabal from Linux distribution repositories (`apt`, `dnf`, etc.) — distro packages frequently lag several major releases behind and often fail to satisfy `base >= 4.17`, `GHC2021`, or Cabal 3.10+ requirements. Instead, use **GHCup**.

#### Step 1: Install System Prerequisites

Although Airdash has zero C-FFI protocol drivers, GHC's own compiler toolchain and standard libraries require a C compiler, linker, and a few core development headers:

- **Debian / Ubuntu:**
  ```bash
  sudo apt-get update
  sudo apt-get install -y build-essential curl libffi-dev libgmp-dev libncurses-dev pkg-config zlib1g-dev
  ```
- **Fedora / RHEL:**
  ```bash
  sudo dnf install -y gcc gmp-devel libffi-devel make ncurses-devel pkgconf-pkg-config zlib-devel
  ```
- **macOS:**
  ```bash
  xcode-select --install
  ```

#### Step 2: Run the GHCup Installer

```bash
curl --proto '=https' --tlsv1.2 -sSf https://get-ghcup.haskell.org | sh
```

Follow the interactive prompts:
- Accept adding `~/.ghcup/bin` to your shell `PATH` (or add `export PATH="$HOME/.ghcup/bin:$PATH"` manually to `~/.bashrc` or `~/.zshrc`).
- You do **not** need Stack (Airdash is a Cabal workspace).
- Installing **HLS** (Haskell Language Server) is optional — choose yes if you plan to edit Haskell code in VS Code, Neovim, or Emacs (Part VII).

#### Step 3: Select a Supported GHC and Cabal Version

Open a new shell (or `source ~/.ghcup/env`) and install the exact GHC version tested in Airdash CI:

```bash
ghcup install ghc 9.10.3
ghcup set ghc 9.10.3

ghcup install cabal recommended
ghcup set cabal recommended
```

Verify your toolchain:

```bash
ghc --version     # Expected: The Glorious Glasgow Haskell Compilation System, version 9.10.3 (or 9.12.x)
cabal --version   # Expected: cabal-install version 3.10+ (e.g. 3.14.x)
```

You can inspect all installed and available versions at any time with `ghcup list` or the interactive terminal UI (`ghcup tui`).

### Alternative: Build Without Installing GHC Locally (Docker)

If you only want a compiled binary or container image and prefer not to install a Haskell toolchain on your host, the repository's multi-stage `Dockerfile` builds Airdash inside the official `haskell:9.10.3-bookworm` image and copies the stripped binaries into a minimal `debian:bookworm-slim` runtime image:

```bash
docker build -t airdash:local .
docker run --rm airdash:local --version
```

---

## 3. Building, Running, and Testing with Cabal

### Understanding Airdash's Cabal Workspace

At the root of the repository, `cabal.project` declares six local packages that Cabal resolves and builds together:

| Package | Role | Key Targets |
|---|---|---|
| `proto-dict` | RADIUS dictionary parser and binary codec primitives | library, `proto-dict-test`, `proto-dict-fuzz` |
| `radius-prime` | Pure-Haskell RADIUS packet engine and Template Haskell attribute helpers | library, `radius-prime-test`, `radius-prime-fuzz` |
| `airdash-common` | Shared types, config schema, and helpers | library, `airdash-common-test` |
| `airdash-client` | Standalone RADIUS/RadSec/RADIUS 1.1 test client | library, `exe:airdash-client`, `airdash-client-test` |
| `airdash-ctl` | Operator CLI for the HTTPS/mTLS Admin API | library, `exe:airdash-ctl`, `airdash-ctl-test` |
| `airdash-server` | Main RADIUS proxy, multiplexer, RadSec gateway, and local auth/EAP server | library, `exe:airdash-server`, `exe:airdash-bench`, `airdash-server-test` |

`cabal.project` also enables `tests: True` and `benchmarks: True`, and applies strict compiler warnings plus `-O2` optimization to every local package.

### Initial Setup and Full Build

From the root of the `airdash2` checkout:

```bash
# 1. Fetch the latest Hackage package index (run periodically or on a fresh machine)
cabal update

# 2. Build all six libraries, all four executables, and all test suites
cabal build all
```

> **Note on first-build time:** The first `cabal build` downloads and compiles third-party dependencies from Hackage into `~/.cabal/store/`. Depending on your CPU and network, this takes a few minutes. Subsequent builds reuse `~/.cabal/store/` and only recompile changed modules in `dist-newstyle/`, usually finishing in seconds.

### Building Individual Targets

You rarely need to rebuild the entire workspace when iterating on one component. Cabal lets you target a specific executable or package:

```bash
# Build just the server binary
cabal build exe:airdash-server

# Build the three production binaries with warnings treated as errors (matches CI & release builds)
cabal build --ghc-options="-Werror" exe:airdash-server exe:airdash-client exe:airdash-ctl
```

### Running Executables Without Installing

Use `cabal run` to build (if needed) and immediately execute a target. Place `--` between Cabal's options and the arguments meant for the Airdash binary:

```bash
cabal run exe:airdash-server -- --version
cabal run exe:airdash-server -- --check-config examples/airdash.yaml
cabal run exe:airdash-client -- --help
cabal run exe:airdash-ctl -- --help
cabal run exe:airdash-bench -- --help
```

### Locating and Installing Standalone Binaries

Cabal places compiled executables deep inside `dist-newstyle/`. Use `cabal list-bin` to print the exact path to a built binary:

```bash
cabal list-bin exe:airdash-server
```

To copy the binaries onto your `PATH` (for example, `~/.local/bin`):

```bash
mkdir -p ~/.local/bin
for bin in airdash-server airdash-client airdash-ctl; do
  cp "$(cabal list-bin "exe:$bin")" "$HOME/.local/bin/$bin"
done
```

> **Important — RADIUS Dictionaries (`proto_dict_datadir`):** When you run a binary via `cabal run` inside the repository, Airdash finds its bundled RADIUS dictionaries automatically. If you copy `airdash-server` or `airdash-client` to another machine or outside the source tree, also copy `packages/proto-dict/dictionaries/` (for example, to `/usr/share/airdash/dictionaries`) and set:
> ```bash
> export proto_dict_datadir=/usr/share/airdash
> ```
> This is the same mechanism used in the project `Dockerfile` and release tarballs.

### Running Tests, Fuzzers, and Docs

```bash
# Run all unit, property, and fuzz test suites with live output
cabal test all --test-show-details=direct

# Run a single test suite
cabal test airdash-server-test --test-show-details=direct

# Run the Hedgehog fuzz & differential test suites
cabal test proto-dict-fuzz radius-prime-fuzz --test-show-details=direct

# Generate local HTML API documentation (Haddock)
cabal haddock all

# Validate .cabal package manifests (also run in CI)
for pkg in proto-dict radius-prime airdash-common airdash-client airdash-ctl airdash-server; do
  (cd "packages/$pkg" && cabal check)
done
```

### Interactive Exploration with `cabal repl`

When learning the codebase or prototyping a custom `RadiusM` policy (Part VII), `cabal repl` opens **GHCi** (the interactive Haskell prompt) with a package and all of its dependencies already loaded:

```bash
cabal repl radius-prime
```

Inside GHCi, useful commands include `:t <expr>` (inspect a value's type), `:i <TypeOrFunction>` (show definition and instances), `:r` (reload after editing a file), and `:q` (quit).

### Switching GHC Versions and Cleaning Builds

If you have multiple GHC versions installed via GHCup, you can test against a specific compiler without changing your default using `-w` (`--with-compiler`):

```bash
cabal build all -w ghc-9.12.2
cabal test all -w ghc-9.12.2 --test-show-details=direct
```

To clear local build artifacts in `dist-newstyle/` (without deleting your cached Hackage dependencies in `~/.cabal/store/`):

```bash
cabal clean
```

---

## 4. Common Pitfalls & Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `cabal: Could not resolve dependencies` | Stale Hackage index or unsupported GHC version (older than 9.10). | Run `cabal update` and confirm `ghc --version` is `9.10.x` or `9.12.x`. |
| `missing C library: z` / `gmp.h: No such file or directory` | Missing OS development headers required by GHC/zlib. | Install `zlib1g-dev`, `libgmp-dev`, `libffi-dev`, `build-essential` (or `xcode-select --install` on macOS). |
| `unrecognized option '--config'` during `cabal run` | Missing `--` separator; Cabal tried to parse Airdash's flag. | Always separate arguments: `cabal run exe:airdash-server -- --config ...`. |
| Dictionary files not found when running a copied binary | Binary moved outside the source tree without `dictionaries/`. | Copy `packages/proto-dict/dictionaries` to `<dir>/dictionaries` and set `proto_dict_datadir=<dir>`. |
| Out-of-memory (OOM) killed during first `cabal build` on a small VM | Cabal compiles many packages in parallel by default. | Limit parallelism with `cabal build all -j2` (or `-j1` on 1–2 GB VMs). |

---

## 5. Where to Go Next

- **Chapter 3 (Quickstart)** — Build or pull Airdash and send your first RADIUS packets in 15 minutes.
- **Chapter 20 (Inside the Six-Package Workspace)** — Deep dive into how `proto-dict`, `radius-prime`, and the `airdash-*` packages fit together.
- **Chapter 21 (Programmable Policies with `RadiusM` & `PolicyExt`)** — Write and deterministically test custom Haskell policies.
- **External References:**
  - [GHCup](https://www.haskell.org/ghcup/) — Official Haskell toolchain installer
  - [GHC User's Guide](https://downloads.haskell.org/ghc/latest/docs/users_guide/) — Compiler and RTS flag reference
  - [Cabal User Guide](https://cabal.readthedocs.io/) — `cabal.project`, build targets, and solver documentation
  - [Hackage](https://hackage.haskell.org/) — Haskell package index and Haddock documentation
