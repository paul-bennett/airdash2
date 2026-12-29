# Chapter 3: Quickstart: Your First 15 Minutes

This chapter gets you from a fresh machine to a running Airdash server answering live authentication, accounting, and health-check packets. You will build (or pull) the binaries, write a small local-auth configuration, validate it, send test requests with `airdash-client`, and reload the configuration without dropping traffic.

> **Thistle University Capstone — Stage 1:** The complete, CI-validated Stage 1 configuration for Thistle University (`thistle.example.com`) lives in `book/examples/01-quickstart.yaml` (backed by `book/examples/thistle-users.yaml`). You can run `airdash-server --check-config book/examples/01-quickstart.yaml` directly from the repository root.

## 1. Getting Airdash

You can run Airdash in three ways:

### Option A: Build from Source (GHC 9.10–9.12 + Cabal 3.10+)

```bash
git clone https://github.com/paul-bennett/airdash.git
cd airdash
cabal build all
```

That builds all six packages, including three command-line binaries:

- `airdash-server` — the RADIUS server and proxy daemon
- `airdash-client` — a standalone RADIUS test client (UDP, TCP, RadSec, and RADIUS/1.1)
- `airdash-ctl` — the remote operator CLI for Airdash's Admin API

To run a binary without installing it globally, prefix commands with `cabal run exe:<name> -- ...`. New to Haskell, GHC, or Cabal? See [Appendix D: Haskell, GHC & Cabal Essentials](../appendices/appendix-d-haskell-essentials.md) for installation instructions and a Cabal workflow guide.

### Option B: Docker

```bash
docker build -t airdash:local .
docker run --rm airdash:local --version
```

### Option C: Prebuilt Release Tarball

Tagged releases publish Linux and macOS tarballs with SHA-256 checksums on the GitHub Releases page. Extract the archive onto your `PATH`.

## 2. Write a Minimal Configuration

![Thistle University Stage 1 quickstart lab topology](../images/thistle-stage1-quickstart.svg)

<details>
<summary>Diagram description (screen-reader text)</summary>

A topology diagram of Thistle University's Stage 1 quickstart lab. On the left, airdash-client sends a PAP Access-Request with Message-Authenticator for alice@thistle.example.com to airdash-server in the centre listening on UDP port 1812 with 01-quickstart.yaml. airdash-server looks up the user in thistle-users.yaml on the right (local file backend with VLAN 100 reply attributes, reloadable on SIGHUP), verifies the Argon2id hash in constant time, and returns Access-Accept to airdash-client. Below airdash-server, airdash-ctl connects to the Admin API on port 9090 for health, status, and live reload commands.

</details>

Create a working directory with two files: a user database (`users.yaml`) and a server configuration (`quickstart.yaml`).

First, `users.yaml`:

```yaml
users:
  alice@example.com:
    password: "correct-horse-battery"
    reply_attrs:
      Filter-Id: "staff-vlan-100"
      Session-Timeout: "3600"
```

> **Note:** Cleartext passwords are fine for a local 15-minute test. In production, store Argon2id, scrypt, PBKDF2, or bcrypt hashes in `password_hash` (covered in Chapter 10).

Next, `quickstart.yaml`:

```yaml
listeners:
  - name: auth-udp
    host: 127.0.0.1
    port: 18120
    transport: udp
    role: auth
  - name: acct-udp
    host: 127.0.0.1
    port: 18130
    transport: udp
    role: acct

clients:
  - id: local-tester
    name: Local Test Client
    address: 127.0.0.1
    secret: quickstart-shared-secret-16b

backends:
  - id: local-users
    type: file
    path: ./users.yaml

routes:
  - name: local-auth
    match:
      packet_codes: [access-request]
    action:
      type: authenticate
      backend: local-users
      mode: lookup

  - name: local-acct
    match:
      packet_codes: [accounting-request]
    action:
      type: accept

security:
  require_message_authenticator: true
  limit_proxy_state: true
```

We use unprivileged ports (`18120` and `18130`) so you do not need `root` to run this locally, and a 28-byte shared secret so Airdash does not warn about a weak UDP secret (draft-ietf-radext-deprecating-radius recommends at least 16 octets).

## 3. Validate Before Starting

Always run `--check-config` before starting or reloading a server. It parses the YAML, checks that every route points to a real backend or upstream, loads the RADIUS dictionaries, and flags security warnings without opening any sockets:

```bash
airdash-server --check-config quickstart.yaml
```

You should see a clean summary:

```text
Configuration OK: quickstart.yaml
  Listeners:   2
  Clients:     1
  Upstreams:   0
  Backends:    1
  Routes:      2
  Attributes:  388
  Encrypted:   8
```

If you want to inspect the 388 bundled dictionary attributes (names, OIDs, types, and encryption methods), run:

```bash
airdash-server --dump-dictionary quickstart.yaml | head -n 30
```

## 4. Start the Server

Start Airdash in one terminal:

```bash
airdash-server --config quickstart.yaml
```

Leave it running and open a second terminal for testing.

## 5. Send Live Requests with `airdash-client`

### Successful Authentication (`Access-Accept`)

Send an `Access-Request` with `-m` (attach `Message-Authenticator`, required by our Blast-RADIUS setting) and `-v` (verbose output):

```bash
airdash-client \
  -H 127.0.0.1 -P 18120 \
  -s quickstart-shared-secret-16b \
  -m -v \
  -a 'User-Name = "alice@example.com", User-Password = "correct-horse-battery"'
```

Airdash verifies the `Message-Authenticator`, decrypts `User-Password`, checks `users.yaml`, and returns `Access-Accept` with `Filter-Id = "staff-vlan-100"` and `Session-Timeout = 3600`. `airdash-client` exits with status `0`.

### Rejected Authentication (`Access-Reject`)

Try the wrong password:

```bash
airdash-client \
  -H 127.0.0.1 -P 18120 \
  -s quickstart-shared-secret-16b \
  -m -v \
  -a 'User-Name = "alice@example.com", User-Password = "wrong-password"'
```

Airdash returns `Access-Reject` and `airdash-client` exits with status `1`.

### Accounting (`Accounting-Request` → `Accounting-Response`)

Send an accounting start record to port `18130`:

```bash
airdash-client \
  -H 127.0.0.1 -P 18130 \
  -s quickstart-shared-secret-16b \
  -c accounting-request -v \
  -a 'User-Name = "alice@example.com", Acct-Status-Type = Start, Acct-Session-Id = "sess-001"'
```

Airdash returns `Accounting-Response` and exits `0`.

### Health Check (`Status-Server`)

Check that the server is alive using RFC 5997 `Status-Server`:

```bash
airdash-client \
  -H 127.0.0.1 -P 18120 \
  -s quickstart-shared-secret-16b \
  -c status-server -m -v -a ""
```

## 6. Hot-Reload Without Restarting

Edit `users.yaml` to change Alice's `Filter-Id` from `"staff-vlan-100"` to `"staff-vlan-200"`, then send `SIGHUP` to the running `airdash-server` process:

```bash
kill -HUP $(pgrep -n airdash-server)
```

Airdash re-reads and validates both `quickstart.yaml` and `users.yaml`, then swaps the active policy and backend atomically in memory. Re-run the `Access-Request` command from Step 5 and you will immediately see `Filter-Id = "staff-vlan-200"`. If a reload contains a syntax error or broken reference, Airdash logs the error and keeps the previous valid configuration running.

When you are finished, stop the server with `Ctrl-C` (`SIGINT`) or `SIGTERM`.

## Next Steps

You now have a working local Airdash server. In **Part II**, we move from a single local backend to real-world proxying: configuring multiple listeners and upstream pools, writing attribute pipelines, and fanning out requests concurrently with `Airdash.Mux`.
