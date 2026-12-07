# Nyx

> **Post-quantum, local-first decentralized secrets vault & zero-trust secret broker — written in Rust.**

No accounts. No central servers. No plaintext secrets leaked to shell history, `.env` files, or AI agent contexts.

> **Status:** Early alpha — core cryptography, causal CRDT vault engine, crash-safe storage, sync simulator, zero-trust HTTP/TLS/GraphQL secret broker, persistent Send & PQ reverse requests, CLI, daemon, and metadata-only MCP server are built and verified. Live multi-device transport (`nyx-net`), desktop UI, and browser autofill are next on the roadmap.

---

## Highlights

- **Hybrid Post-Quantum Cryptography (`ML-KEM-768 + X25519`)** — Every epoch key wrap and reverse secret request combines FIPS 203 ML-KEM-768 with X25519 via a domain-separated BLAKE3 combiner, alongside strict Ed25519 signatures, Padmé length-hiding XChaCha20-Poly1305 AEAD, bounded Argon2id passphrase sealing, and dedicated `mmap` + `MADV_DONTDUMP` + `mlock` zeroize-on-drop secret pages.
- **24-Word Recovery Root + Shamir M-of-N Threshold Shards** — Every vault has a `tier = 0` 256-bit BIP-39 recovery root (only the recovery root can rotate recovery or clear equivocation freezes) that can be split offline into authenticated GF(256) Shamir shards (`nyx recovery split -m 3 -n 5`).
- **Pinned-Genesis Causal DAG, RBAC & Clockless CRDT** — `VaultId` is cryptographically pinned to the genesis frame hash. Membership resolves deterministically with ancestor-relative authorization, removal cutoffs, strict epoch monotonicity (`epoch + 1`), post-resolution clean-tip checks (`needs_rotation`), and RBAC (`Owner`, `Editor`, `Reader`, `BrokerOnly` — `BrokerOnly` devices never receive vault epoch keys). Data folding derives causality strictly from verified parent hashes with zero wall clocks.
- **Crash-Safe Append-Only Storage (`nyx-store`)** — Per-vault `flock`, single-write CRC32 records, writer-only torn-tail & zero-tail recovery (lockless readers never truncate), directory `fsync`, fail-closed immutable checkpoint packs (`gen-<n>.pack`), generation-bound AEAD device state with newest-to-oldest fallback, and a hash-chained encrypted activity log.
- **Zero-Trust Secret Broker (`nyx-broker`)** —
  - `nyx run`: Registers a `SO_PEERCRED`-verified process-tree taint boundary before spawning the child and redacts raw, URL-encoded, and Base64 secrets from stdout/stderr via a streaming holdback window.
  - `nyx run --broker [--tls]`: Gives the child only placeholder tokens (`nyx_ph_...`) and a loopback URL while the broker injects real Bearer, custom Header, or AWS SigV4 credentials upstream. Includes **ephemeral per-run loopback TLS** (combined system CA bundle + ephemeral CA), a **spec-compliant GraphQL lexer/parser** (read-only single-operation mode, GET `?query=` checks, SHA-256 doc hash allowlists), **JSON-RPC method allowlists**, method-override header stripping, loopback TCP socket-owner checks on Linux, reflected-secret redaction, and an authenticated per-request audit trail.
  - Ephemeral OpenSSH Ed25519 agent broker (`SSH_AUTH_SOCK`) for signing challenges without private keys touching disk.
- **Persistent Send & Post-Quantum Reverse Secret Requests (`nyx-send`)** — 64 KiB chunked STREAM one-time shares with optional Argon2id passphrase lock that survive daemon restarts (deleting ciphertext immediately on exhaustion or revoke), plus **reverse secret requests** (`nyx request create` → `fulfill` → `open`) so anyone without a Nyx vault can hybrid-PQ-encrypt a secret directly to you.
- **Metadata-Only MCP Server (`nyx mcp`)** — JSON-RPC 2.0 stdio server for AI coding agents exposing vault/item structure, field names, password health, and audit logs while **never exposing secret values**.

---

## Workspace Architecture

```text
crates/
├── nyx-crypto   # ML-KEM-768 + X25519 hybrid KEM, Ed25519 (strict), BLAKE3, Padmé + XChaCha20-Poly1305,
│                # Argon2id, mmap/mlock/MADV_DONTDUMP LockedSecret, BIP-39, GF(256) Shamir, Ristretto255 SPAKE2
├── nyx-core     # Wire-byte signed NYX1 frames, pinned genesis, RBAC membership DAG, clean-tip epochs,
│                # DAG-causal CRDT fold, 18 item schemas, field history, RFC 6238 TOTP, offline health audit
├── nyx-store    # flock-serialized append-only RecordLog, immutable checkpoint packs, dir fsync,
│                # generation-bound device state, hash-chained encrypted ActivityLog
├── nyx-sync     # Transport-authenticated chunked sync protocol, 5-word SPAKE2 pairing,
│                # byte-hash blind object store with rollback/withholding detection, fault simulator
├── nyx-broker   # Process hardening & TaintTable, GraphQL/JSON-RPC policy engine, HTTP/TLS/SigV4 broker,
│                # streaming secret redactor, Linux loopback socket-owner verification, Ed25519 SSH agent
├── nyx-send     # Disk-persisted 64 KiB STREAM shares + PQ hybrid reverse secret requests
└── nyx-cli      # Unified `nyx` binary: CLI, 0600 Unix-socket daemon (auto-lock timer), and `nyx mcp`
```

Full cryptographic and systems design specification: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Quick Start

### Build from source

Requires Rust (edition 2024 / 1.85+):

```sh
git clone https://github.com/galawaydude/nyx.git
cd nyx
cargo build --release
# Binary is at target/release/nyx
```

### Initialize a vault (with optional Shamir 3-of-5 recovery shards)

```sh
nyx init --device my-laptop --vault personal --shamir 3/5
nyx unlock
nyx status
```

### Manage credentials, TOTP, version history & offline health

```sh
# Add items (use `field=-` to read a secret from stdin instead of argv)
nyx add "GitHub" --kind login \
  -f username=octocat \
  -f password=- \
  -f url=https://github.com \
  -f otp=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ \
  -t Work/Code --favorite --expires 2027-01-01 --rotate-days 90

nyx list
nyx list "#work is:favorite"
nyx show GitHub                  # secrets masked by default
nyx show GitHub --reveal
nyx code GitHub                  # live RFC 6238 TOTP code
nyx history GitHub               # per-field causal revision log
nyx health                       # offline zxcvbn + reuse + 2FA + expiration/rotation audit
nyx gen -l 32                    # unbiased CSPRNG password
```

### Zero-trust secret injection & brokering

```sh
# Inject into a command's env with process-tree tainting & streaming stdout/stderr redaction
nyx run --env GH_TOKEN=nyx://personal/GitHub/password -- ./deploy.sh

# Broker HTTP/HTTPS APIs so the child process NEVER sees the real API key
nyx run --broker --tls \
  --route 'openai=https://api.openai.com/v1,bearer=nyx://personal/OpenAI/credential,env=OPENAI_API_KEY,base-env=OPENAI_BASE_URL,method=POST,prefix=/chat' \
  -- python3 agent.py

# Enforce read-only GraphQL on a brokered route (blocks mutations, subscriptions, & multi-op smuggling)
nyx run --broker --tls \
  --route 'gh=https://api.github.com,bearer=nyx://personal/GitHub/token,env=GH_TOKEN,base-env=GH_API_URL,method=POST,prefix=/graphql,graphql-ro=true' \
  -- ./query_prs.sh

# Render a config template to mode 0600
nyx inject -i config.tpl -o config.json
```

### Persistent one-time Send & PQ Reverse Secret Requests

```sh
# Share a secret (persists across daemon restarts; ciphertext purged immediately on pickup or revoke)
nyx send create "staging-db-pass" --title "Staging DB" --opens 1 --ttl 3600
nyx send ls
nyx receive 'nyx-send-1:...'

# Reverse secret request: let someone WITHOUT Nyx PQ-encrypt a secret directly to you
nyx request create --title "Send me the partner API key"
# Partner runs (needs no vault):
nyx request fulfill 'nyx-req-1:...' "sk_live_partner_secret"
# You decrypt (ephemeral key deleted immediately on open):
nyx request open 'nyx-sub-1:...'
```

### Shamir M-of-N recovery, blind mirror sync, audit log & MCP

```sh
# Recombine any 3 of 5 shards back into the 24-word BIP-39 recovery kit
nyx recovery combine 'nyx-shard-1:...' 'nyx-shard-1:...' 'nyx-shard-1:...'

# Sync encrypted wire-hashed frames with a blind mirror directory (rollback-protected)
nyx sync /path/to/blind-mirror

# Inspect hash-chained encrypted activity & broker audit log
nyx activity --limit 25

# Start metadata-only MCP server over stdio for AI coding agents
nyx mcp
```

---

## Security & Threat Model

- **At rest:** Vault data is Padmé-padded and XChaCha20-Poly1305 encrypted under hybrid PQ-wrapped epoch keys; local device roots are sealed under clamped Argon2id parameters and held in `mmap`ed `MADV_DONTDUMP`/`mlock` pages wiped on drop or auto-lock.
- **Unlocked daemon boundary:** `daemon.sock` is `0600` user-only. While unlocked, ambient same-UID processes can talk to the daemon unless inside a `nyx run` taint tree. Lock explicitly (`nyx lock`) or rely on the background auto-lock timer when unattended.
- **Taint boundary & authority model:** `SO_PEERCRED` + `/proc` process-tree tainting with Linux `PR_SET_CHILD_SUBREAPER` blocks direct descendants, double-forked orphans (`(nyx read ... &)`), and forged untaint/audit calls. A hostile same-UID process invoking `systemd-run --user` still crosses out of a non-containerized user process tree unless wrapped in a dedicated Linux mount namespace / cgroup slice (planned). For multi-owner vaults, authority follows a strict partial order: the `tier = 0` 24-word recovery root can remove/demote any device (including a stolen creator laptop), while a junior `Owner` cannot remove or demote a strictly more senior `Owner`.
- **Secrets in argv:** Prefer `field=-` (stdin), `--passphrase-stdin`, or `NYX_PASSPHRASE` over passing raw secrets in command-line arguments visible to `ps` or shell history.

---

## Development & Testing

```sh
# Run the full test suite across all 7 crates (includes PoC security regressions & sync simulator)
cargo test --workspace

# Build release binary
cargo build --release
```

The test suite includes adversarial PoC regressions for:
- Non-member / `Reader` / `BrokerOnly` write rejection (`C1`, `H1`)
- Backdated `Remove` & `u64::MAX` epoch DoS prevention (`C2`)
- Concurrent removal clean-tip `needs_rotation` parking (`C3`)
- Transport-authenticated pre-gate sync rejection (`C4`)
- `RecoveryRoot`-only `RotateRecovery` & member-scoped equivocation proofs (`H2`, `H3`)
- DAG-derived causal CRDT non-resurrection across all frame permutations (`H4`)
- Pinned-genesis `VaultId` forgery rejection (`H5`)
- Padmé exact known-answer length vectors (`H6`)
- GraphQL `#`-in-string, bare-`\r` comment, block-string, and GET `?query=` smuggling blocks (`H7`)
- Zero-tail / torn-tail / mid-log corruption, fail-closed packs, and generation-bound state fallback (`H8`)
- Blind remote data-withholding detection & poison-object quarantine (`H9`)
- Loopback TLS broker auth-before-quota, method-override stripping, process-tree socket checks & reflected secret redaction (`H10`)

---

## Roadmap

- [ ] **`nyx-net` Layer 2:** Native HTTPS S3 / Cloudflare R2 (SigV4) & WebDAV blind remotes with per-device signed heads, non-delete credentials, and pairing over Layer 2 / QR
- [ ] **`nyx-net` Layer 1:** Direct LAN/mesh mutual-TLS/QUIC transport behind a pluggable transport trait (with optional `iroh` backend)
- [ ] **Linux cgroup / mount-namespace isolation** for hard same-UID containment in `nyx run`
- [ ] **Importers:** 1Password (`.1pux`/`.csv`), Bitwarden (`.json`), and Apple Passwords (`.csv`)
- [ ] **Hardware Quick-Unlock Slots:** FIDO2/YubiKey `hmac-secret` & Linux TPM2 sealing
- [ ] **Native Desktop App + Quick Panel** (zero-key thin client over `daemon.sock`) & **Browser Extension** (Chromium + Firefox)

---

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
