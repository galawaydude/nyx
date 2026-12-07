# Nyx

A clean-room, post-quantum, local-first secrets vault and zero-trust secret broker written in Rust.

## Why Nyx

- **Post-Quantum Hybrid Crypto (`nyx-crypto`)**: Every epoch wrap and reverse secret request uses **ML-KEM-768 (FIPS 203) + X25519** combined via domain-separated BLAKE3, alongside Ed25519 signatures, Padmé-padded XChaCha20-Poly1305 AEAD, Argon2id passphrase sealing, and `mlock`ed zeroize-on-drop memory.
- **24-Word Recovery + Shamir M-of-N Threshold Shards**: Split your `tier = 0` recovery root into `M-of-N` GF(256) authenticated shards (`nyx recovery split -m 3 -n 5`) with zero single point of failure.
- **Role-Based Shared Vaults & Causal CRDT (`nyx-core`)**: Signed canonical `NYX1` frames, RBAC (`Owner`, `Editor`, `Reader`, `BrokerOnly`), equivocation `FraudProof` detection, clean-tip epoch rotation with encrypted predecessor back-links, clockless CRDT folding (immune to wall-clock LWW poisoning), full per-field version history, RFC 6238 TOTP, and offline password health auditing (`zxcvbn` + ephemeral keyed reuse clustering + expiration & rotation lifecycle alerts).
- **Crash-Safe Append-Only Storage (`nyx-store`)**: Create-only / append-only / delete-only logs and immutable checkpoint packs (`gen-<n>.pack`), CRC32 framing, fsync commit boundary, torn-tail truncation, write-before-delete compaction, and an encrypted activity audit log.
- **Sync, SPAKE2 Pairing & Deterministic Simulation (`nyx-sync`)**: Membership-before-data peer sync with geometric prefix commits, 5-word Ristretto255 SPAKE2 pairing (burn-on-first-failure), blind remote mirror sync with rollback/withholding detection, and a multi-device fault-injection simulator.
- **Zero-Trust Secret Broker & Ephemeral SSH Agent (`nyx-broker`)**:
  - `nyx run`: Process-tree tainting (`(pid, start_time)` pinning) + streaming stdout/stderr secret redaction.
  - `nyx run --broker [--tls]`: Swaps placeholder tokens into Bearer, custom Header, or AWS SigV4 requests on the fly — with **ephemeral per-run loopback TLS** (exports `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` for HTTPS-only clients), **GraphQL read-only / operation allowlist** & **JSON-RPC method allowlist** semantic inspection, reflected-secret redaction, and **per-request encrypted audit logging**.
  - Ephemeral OpenSSH Ed25519 agent broker (`SSH_AUTH_SOCK`) so private keys never touch disk or child processes.
- **Persistent Send & PQ Reverse Secret Requests (`nyx-send`)**: 64 KiB chunked XChaCha20-Poly1305 STREAM shares with optional Argon2id passphrase lock that survive daemon restarts, plus **reverse secret requests** (`nyx request create` / `nyx fulfill` / `nyx request open`) so anyone can PQ-encrypt a secret directly to you without a vault.
- **Metadata-Only MCP Server (`nyx mcp`)**: Safe stdio Model Context Protocol integration for AI agents — exposes vault/item metadata, health reports, and audit logs while secret values never enter LLM context.

## Quick Start

```sh
# Build
cargo build --release

# Initialize device & hybrid PQ vault (optionally with 3-of-5 Shamir shards)
nyx init --device my-laptop --vault personal --shamir 3/5

# Unlock daemon
nyx unlock

# Add secrets
nyx add "GitHub" --kind login -f username=octocat -f password=supersecret -f url=https://github.com -t Work/Code --favorite
nyx add "OpenAI" --kind api -f credential=sk-live-example -t AI

# Inspect (masked by default), audit health, generate passwords
nyx list
nyx show GitHub
nyx health
nyx gen -l 32

# Run a command with process-tainted secret injection & output masking
nyx run --env GH_TOKEN=nyx://personal/GitHub/password -- env

# Run a command behind the zero-trust HTTPS loopback broker (child never sees the real API key!)
nyx run --broker --tls \
  --route 'openai=https://api.openai.com/v1,bearer=nyx://personal/OpenAI/credential,env=OPENAI_API_KEY,base-env=OPENAI_BASE_URL,method=POST,prefix=/chat' \
  -- python3 app.py

# Render a config template to mode 0600
nyx inject -i config.tpl -o config.json

# Persistent one-time share (with optional passphrase)
nyx send create "top-secret-value" --title "Staging Key" --opens 1 --ttl 3600
nyx receive 'nyx-send-1:...'

# Post-quantum reverse secret request (receiver -> sender -> receiver)
nyx request create --title "Send me the Stripe key"
nyx fulfill 'nyx-req-1:...' "sk_live_from_partner"
nyx request open 'nyx-sub-1:...'

# View encrypted audit log (resolves + brokered requests)
nyx activity
```

## Architecture

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full cryptographic & systems specification.
