# Nyx — Architecture & Cryptographic Design

Nyx is a clean-room, local-first, post-quantum decentralized credential & secrets engine written in Rust.
It combines peer-to-peer / blind-remote cryptographic vault synchronization with a zero-trust secret
broker for developers, CI pipelines, and AI agents.

## 1. Key Advances Over Classical Local-First Vaults

1. **Hybrid Post-Quantum Key Encapsulation from Day One (`HybridKem` = ML-KEM-768 + X25519)**
   - Every epoch key wrap, offline outbox save, and reverse secret-request link uses a hybrid
     ML-KEM-768 (FIPS 203) + X25519 combiner over BLAKE3 (`nyx/v1/hybrid-kem`), eliminating
     harvest-now-decrypt-later exposure on blind HTTP remotes and intercepted relays.
2. **Threshold Recovery (`Shamir M-of-N`) + 24-Word Recovery Root**
   - Every vault has a `tier = 0` 256-bit BIP-39 recovery root that outranks ordinary devices.
   - Users can split the recovery root into `M-of-N` GF(256) Shamir shares (`nyx recovery split -m 3 -n 5`)
     with authenticated share checksums and recombine them offline without a single point of failure.
3. **Role-Based Shared Vaults (`Owner`, `Editor`, `Reader`, `BrokerOnly`)**
   - Membership frames carry explicit roles validated deterministically by the causal DAG resolver.
   - `BrokerOnly` members (e.g., CI runners or AI agent sandboxes) can only broker credentials through
     policy-enforced routes and are cryptographically rejected from authoring vault mutations.
4. **Next-Gen Zero-Trust Secret Broker (`nyx-broker`)**
   - **Loopback HTTP & Ephemeral Loopback TLS**: Generates an in-memory per-run local CA + leaf cert
     so HTTPS-only tools (`gh`, `curl`, SDKs) work seamlessly via `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`.
   - **Semantic Policy Engine**: Beyond canonical path/method/glob rules, inspects JSON-RPC method
     allowlists and GraphQL operation names + read-only mutation blocks.
   - **Full Per-Request Encrypted Audit Trail**: Every brokered call (timestamp, caller PID/exe,
     route, method, path, upstream status, latency, redaction count) is logged to the encrypted
     activity stream — never logging secret values.
   - **Process-Tree Socket Ownership**: Verifies peer socket ownership on Linux via `/proc` ancestry
     walking with `(pid, start_time)` pinning to defeat PID reuse.
   - **Ephemeral SSH Agent Broker**: Exposes a scoped Unix `SSH_AUTH_SOCK` that signs SSH challenges
     from vault keys in memory without ever writing private keys to disk or exposing them to children.
5. **Upgraded P2P Send & Reverse Secret Requests (`nyx-send`)**
   - Chunked 64 KiB XChaCha20-Poly1305 STREAM encryption with URL-fragment keys, optional passphrase
     protection, and **disk-persisted sealed shares** that survive daemon restarts.
   - **Reverse Secret Requests (`nyx request`)**: Generates a one-time link embedding an ephemeral
     `HybridKem` public key so anyone can send you a secret encrypted directly to your vault.

## 2. Cryptographic Hierarchy (`nyx-crypto`)

- **Device Seed (32 bytes)** -> domain-separated BLAKE3 KDF:
  - `DeviceSign` (Ed25519): signs `NYX1` frames and consent envelopes.
  - `DeviceKem` (`HybridKem`: X25519 + ML-KEM-768): receives wrapped epoch keys & reverse requests.
  - `DeviceNet` (Ed25519): authenticates transport sessions, decoupled from vault identity.
- **Local Device Root (32 bytes)**:
  - Seals local metadata, device seed, rollback anchors, and the encrypted activity log.
  - Wrapped by Argon2id(passphrase) (and optionally hardware FIDO2/TPM2/OS unlock slots).
  - Held in `LockedSecret` (`mlock`ed page-aligned memory, `ZeroizeOnDrop`).
- **Epoch Keys & Clean-Tip Rotation**:
  - Each epoch `e` has random 32-byte `K_e`, with key-commitment `commit = BLAKE3("nyx/v1/epoch-commit", vault_id || e || K_e)`.
  - `Data` frame bodies are Padmé-padded (floor 256 bytes) and sealed under XChaCha20-Poly1305 with
    key `BLAKE3("nyx/v1/epoch-data", K_e || frame_nonce_salt)`.
  - Device revocation rotates to a new clean-tip epoch wrapped only to surviving members + recovery root,
    with encrypted predecessor back-links (`K_back(e)`) so authorized/new members decrypt history without
    rewriting old logs.

## 3. Canonical Frames & Causal CRDT (`nyx-core`)

- **Exact Wire-Bytes `NYX1` Signed Frames (`version = 2`)**: Signatures and `FrameHash` bind exact `raw_payload` CBOR bytes (`#[serde(deny_unknown_fields)]`), with strict Ed25519 verification (`verify_strict`).
- **Pinned Genesis (`VaultId`)**: `VaultId` is the first 16 bytes of the genesis `Create` frame's BLAKE3 hash; any alternate `Create` frame is rejected deterministically.
- **Membership DAG**: `Create`, `Add(role, consent)`, `SetRole`, `Remove(cutoff_data_seq, new_epoch)`, `RotateEpoch`, `Rewrap`, `RotateRecovery` (recovery-root only), `ClearFraud` (recovery-root only).
  - **Immutable `MemberRank` & Recomputing Fixpoint**: Every member's rank `(tier, depth, add_path)` is fixed by its causal `Add` chain from genesis (zero rank ties, replay-order invariant). Cut-offs recompute to a fixpoint strictly in `MemberRank` order without attacker-controllable `seq`, `parent_epoch`, or `anc_count` tie-breaks.
  - **Recovery Rotation Pinning**: A stolen `tier = 0` recovery key can always sign a conflicting `RotateRecovery` that looks concurrent or newer. Devices pin the first accepted `RotateRecovery` hash locally (`pinned_recovery_rotations`), reject conflicting rotations, and ALWAYS surface any dual rotation from the same recovery key as a `FraudProof` parking writes for human resolution. Retired recovery keys are barred from authoring future data frames.
  - **Historical Demotion Gaps**: Removing or demoting a writer pins `cutoff_data_head: Option<FrameHash>`; re-promotion closes the gap at `repromote_frame` while keeping the old pre-demotion pin permanently enforced.
  - Strict epoch monotonicity (`new_epoch.epoch == parent_epoch + 1`) and `EpochId(epoch, commit)` keying with post-resolution clean-tip verification (`needs_rotation` parks writes if concurrent removals leave a removed key wrapped).
  - `BrokerOnly` devices are excluded from epoch key wraps and blocked from raw secret resolution.
  - Member-scoped equivocation detection voids only frames at `seq >= fork_seq` so strangers cannot freeze vaults and prior `Remove`s are never retroactively voided.
- **DAG-Causal Folding**:
  - Data frames bind `member_heads` in AEAD AAD and are authorized as-of their causal membership frontier + pinned `cutoff_data_seq`.
  - Causality is derived strictly from verified `parents: Vec<FrameHash>` (no untrusted embedded clocks or wall clocks); LWW registers resolve via maximal causal frontier + ONE strict total order `(frame_hash, op_index)`.

## 4. Crash-Safe Append-Only Storage (`nyx-store`)

Invariants:
1. **Per-vault exclusive `flock` for writers** — lockless readers never truncate logs.
2. **Single-write CRC32 records + fsync + directory fsync** — every record is written in one syscall and synced alongside directory metadata.
3. **Writer-only torn-tail & zero-tail recovery** — truncated or zero-filled power-loss suffixes are trimmed on writer open; mid-log corruption fails closed (`CorruptLog`).
4. **Fail-closed checkpoint packs** — immutable `gen-<n>.pack` snapshots fail closed on corruption unless an older verified pack + WALs exist.
5. **Generation-bound AEAD device state** — binds `generation` in AEAD AAD and falls back newest-to-oldest across `state-<gen>.sealed` on torn newest state files.
6. **Hash-chained encrypted activity log** — detects missing or tampered audit entries explicitly.

## 5. Sync, SPAKE2 Pairing & Deterministic Simulation (`nyx-sync`)

- **5-Word SPAKE2 Pairing**: 55-bit BIP-39 5-word one-time code (5 min TTL) driving Ristretto255 SPAKE2
  with transcript-bound HMAC key confirmation; a single failed confirmation burns the code immediately.
- **Membership-Before-Data Sync**: Peers exchange heads, synchronize `members.log` first, gate every
  stream on active membership, and commit data frames in incremental geometric prefixes (`1, 2, 4, 8, ...`).
- **Blind Object Store Planner**: Four-verb store (`PUT` create-only, `GET`, `LIST`, `DELETE`) with
  rollback/withholding detection.
- **Deterministic Simulation**: In-memory multi-device simulator with seeded partitions, crashes,
  packet reordering, revocation mid-sync, and automated convergence + removal-confidentiality assertions.

## 6. Daemon, Process Tainting & MCP (`nyx-cli`)

- Single `nyx` binary serving CLI, `nyx daemon` (Unix socket `0600`), `nyx broker`, `nyx ssh-agent`, and `nyx mcp`.
- **`nyx run`**: Registers `(pid, start_time)` taint before spawning the child; descendants are denied
  ambient vault reads/unlocks; stdout/stderr streams redact raw, URL-encoded, and Base64 secret forms.
- **`nyx mcp`**: Metadata-only Model Context Protocol server over stdio (`nyx_status`, `nyx_list_vaults`,
  `nyx_list_items`, `nyx_health_summary`, `nyx_broker_request`) — secret values never enter LLM context.
