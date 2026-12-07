# Nyx

A decentralized password manager and zero-trust secret broker, written in Rust.

No accounts, no central servers. Vaults use post-quantum hybrid encryption (`ML-KEM-768 + X25519`), signed causal DAGs, crash-safe append-only storage, and a local broker for running commands and AI agents without exposing raw secrets.

> Status: early alpha (core crypto, vault engine, storage, sync protocol/simulator, broker, Send, CLI & MCP implemented; live multi-device networking `nyx-net` next).

## Quick Start

```sh
git clone https://github.com/galawaydude/nyx.git
cd nyx
cargo build --release
```

```sh
# Create a device & vault (optional Shamir 3-of-5 recovery shards)
nyx init --device laptop --vault personal --shamir 3/5
nyx unlock

# Store & inspect items
nyx add "GitHub" --kind login -f username=octocat -f password=- -f url=https://github.com
nyx list
nyx show GitHub
nyx health

# Run commands with secret redaction or behind the zero-trust HTTP/TLS broker
nyx run --env GH_TOKEN=nyx://personal/GitHub/password -- ./deploy.sh
nyx run --broker --tls \
  --route 'openai=https://api.openai.com/v1,bearer=nyx://personal/OpenAI/credential,env=OPENAI_API_KEY,base-env=OPENAI_BASE_URL,method=POST,prefix=/chat' \
  -- python3 app.py

# One-time shares & reverse secret requests
nyx send create "staging-secret" --opens 1 --ttl 3600
nyx request create --title "Send me the partner API key"

# Metadata-only MCP server for AI agents
nyx mcp
```

## Testing & Architecture

```sh
cargo test --workspace
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the cryptographic and systems design.

## License

Dual-licensed under MIT or Apache-2.0.
