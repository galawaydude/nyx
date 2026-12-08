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

## 7. Live Post-Quantum Networking & Blind Remote Server (`nyx-net`, `nyx-remote-server`)

- **TLS 1.3 + RFC 7250 Raw Public Keys**: Strictly `X25519MLKEM768` key exchange with 44-byte Ed25519
  SPKI raw public keys (no X.509/PKI), ALPN-multiplexed via `LazyConfigAcceptor`:
  - `nyx/sync/2`: Allowlist-enforced mutual auth peer sync.
  - `nyx/pair/2`: Single-offer pairing listener bound to TLS 1.3 EKM channel binding and dual `net_id` verification.
  - `nyx/send/1`: Multiplexed on the sync listener port; accepts throwaway Ed25519 receiver identities, pins the
    server `net_id` in the ticket (`nyx+tls://<net_id>@host:port`), caps `PickupReq` at 1 KiB and responses at
    256 × 64 KiB chunks (16 MiB), enforces 1 active pickup per share and 10 failures / 10 min per source IP, and
    emits uniform errors. The server never possesses `content_key`; an open is consumed when streaming begins.
- **Zero-Leakage LAN Discovery**: UDP multicast HMAC-SHA256 beacons using cached pre-derived discovery keys
  (`Arc<RwLock<...>>`), per-source packet rate limiting, inline verification with zero per-packet task spawns,
  and 60s per-source dial cooldown.
- **`nyx-remote-server` & SPKI Pinning**: Binary-only blind HTTP/TLS object store sharing `is_valid_object_key`
  and `is_valid_list_prefix` from `nyx-sync::remote`, keeping exact byte-for-byte parity with `HttpObjectStore`
  (`PUT /o/{key}` with atomic `If-None-Match: *` -> `201`/`412`, `GET /o/{key}`, `DELETE /o/{key}`, `GET /l`).
  Verifies `BLAKE3(body)` against the 64-hex key on `m/` and `d/` writes (`400` on mismatch) and makes
  content-addressed `m/` and `d/` objects immutable (`409` on overwrite, `403` on `DELETE`). Stores only SHA-256
  token hashes (constant-time compare, valid tokens exempt from per-prefix `429` NAT lockouts, 20 failures/min
  per IPv4 or IPv6 `/64`), serves `/l` from an in-memory `BTreeSet` index, offloads disk I/O via
  `spawn_blocking`, and enforces 16 MiB body / 16 KiB header / 128 global & 8 per-IPv4-or-IPv6-`/64`
  connections / `--max-bytes` (`507`) / `--allow-prefix`. Clients can pin self-signed servers via
  `RemoteConfig::tls_pin_sha256` (verifying both SPKI SHA-256 and TLS handshake signatures).

- **S3-compatible remotes** (`nyx-net/src/s3_remote.rs`, `nyx-sigv4`):
  - `S3ObjectStore` implements `BlindObjectStore`, and `AnyObjectStore`/`RemoteSpec` let the daemon treat HTTP
    and S3 remotes uniformly. `RemoteConfig.s3: Option<S3Settings>` is backward-compatible; the secret access key
    reuses the encrypted `token` slot.
  - Clients come from the same `guarded_client` as `HttpObjectStore`: DNS pinned to the vetted addresses, SSRF
    policy, no proxy, no redirects, optional SPKI pin.
  - Object keys are validated with `is_valid_object_key` before being prefixed and URI-encoded.
  - List results must start with the configured prefix and the requested list prefix and pass key validation;
    anything else is counted as quarantined.
  - Pagination is bounded (1,000 keys/page, 1,000 pages, token loop and size checks); list XML is parsed with
    `roxmltree` with DTDs disabled.
  - `409` on a conditional `PUT` is resolved by reading the key back, never by assuming it exists.
  - `nyx-sigv4` is I/O-free (canonical request, string to sign, HMAC key chain, `amz_date`). Its tests use AWS's
    published signing-key, `get-vanilla` and S3 GET/PUT/list/lifecycle examples.
  - `nyx-net`'s `test-support` feature provides `s3_mock::MockS3`, which re-verifies every request's SigV4
    signature and payload hash and implements conditional PUT, GET, DELETE and paginated `ListObjectsV2`.

## 8. Origin Matching & PSL Refresh (`nyx-core/src/origin.rs`)

- Vendors `public_suffix_list.dat` via `include_str!` with `*` wildcards and `!` exceptions, normalizing hosts
  with `url::Url` (lowercase punycode).
- Per-item optional `url_match` field (`Domain` default, `Host`, `Exact`, `Never`) applies across all `url*`
  fields. Always enforced: `https` items never match `http` pages, IP literals only match identical IPs, and
  public-suffix hosts (`co.uk`, `github.io`) fall back to `Host` matching.
- **PSL Refresh**: Update `crates/nyx-core/data/public_suffix_list.dat` from `publicsuffix.org` and bump
  `PSL_VERSION` in `crates/nyx-core/src/origin.rs` as part of every release checklist.

## 9. Import Pipeline & Trust Boundary (`nyx-cli/src/import/`)

- All untrusted file parsing (`bitwarden`, `1password-csv`, `1pux`, `keepassxc-csv`, `kdbx`, `chrome-csv`,
  `firefox-csv`, `env`) executes exclusively in the short-lived `nyx import` CLI process — never in the key-holding
  daemon. The KeePass password and key file are read by that process (TTY or stdin, never argv or environment), held
  in `Zeroizing` buffers, and dropped before any IPC.
- `zip.rs`: central-directory driven reader; rejects multi-disk, ZIP64, encrypted and unknown-method entries; checks
  declared vs actual size and CRC-32; inflates through a `take(limit + 1)` guard (export.data ≤ 256 MiB).
- `kdbx.rs`: KDBX 3.1 (hashed blocks, `StreamStartBytes` check) and 4.x (header SHA-256, header HMAC for wrong-key
  detection, per-block HMAC-SHA256 with `SHA-512(index ‖ HMAC base)`). AES-KDF / Argon2d / Argon2id with cost caps,
  AES-256-CBC (PKCS#7 checked) or ChaCha20, gzip ≤ 256 MiB, inner stream Salsa20 (hand-rolled `salsa20.rs`, checked
  against Bernstein's spec example and ECRYPT set 1 vector 0) or ChaCha20. XML via `roxmltree` with DTDs disabled.
  Protected values are decrypted in document order, history included, so the keystream stays aligned.
- Fixtures in `crates/nyx-cli/tests/fixtures/import/` are produced by `make-fixtures.js`, an independent writer that
  uses Node's OpenSSL AES/ChaCha20/HMAC, `crypto.argon2Sync`, zlib and Info-ZIP (`node make-fixtures.js` regenerates
  them).
- Regular-file-only check (`stat` before `open` to reject FIFOs/devices), 64 MiB file cap, 50,000 items cap,
  1 MiB field cap, 1 KiB title cap, and structurally redacted `ImportRowError` (indices + static field names only).
- CLI streams bounded `ImportChunk` requests (<= 500 items or 2 MiB); daemon packs `DataOp::CreateItem` ops into
  CRDT data frames <= 4 MiB with deterministic `ItemId = BLAKE3("nyx/v1/import-item", import_id || index)[..16]`
  for idempotent `--resume`.

## 10. Auto-Sync Scheduler, Approvals, Passkeys & Reserved Unlock Slots

- **Auto-Sync Scheduler**: Single background task per unlock session woken by jittered interval timer (±20%),
  10s debounced local-write notify, unlock, or inbound sync. Snapshots targets briefly under the daemon mutex,
  executes all network/blocking I/O outside the mutex, enforces single-flight locking per `(VaultId, target)`
  shared with manual `nyx sync`, applies exponential backoff (30s → 1h ±20%), and only pulls on parked vaults.
- **Approval Queue (`nyx approve` / `deny`)**: Parks up to 16 user-presence requests for up to 60s with
  daemon-generated summaries (never verbatim requester text). `ApprovalDecide` fails closed and refuses tainted
  callers, self-approval, and any descendant of the requester's `ProcId` tree (`is_descendant_checked`), and
  requires constant-time vault passphrase re-verification (serialized 1-at-a-time Argon2id KDF outside the
  daemon mutex; 3 wrong guesses burn the request and 5 wrong guesses daemon-wide auto-lock the vault). Approvals
  assume `NYX_PASSPHRASE` is not exported in the interactive shell environment where agents run.
- **Daemon-Owned Approval Prompt (`nyx-cli/src/pinentry.rs`)**: When `approval_prompt` is on, the daemon spawns
  `pinentry` itself (Assuan over stdin/stdout, bounded 8 KiB lines, 4 KiB PIN, percent-escaped text) for each
  queued request, one prompt at a time, and verifies the typed passphrase exactly like `ApprovalDecide`. The
  program path comes only from the daemon's own environment (`NYX_PINENTRY`, absolute) or a fixed list of system
  paths, never from IPC; `DaemonRequest` is `deny_unknown_fields`. The child gets a scrubbed allowlisted environment
  (no `NYX_*`), is killed when the request resolves elsewhere, times out, or the vault locks (dropping a
  `PendingApproval` trips its cancel flag), and a pinentry that hangs or leaves children behind cannot stall the
  daemon. The dialog text is daemon-built from the summary plus `/proc/<pid>/exe` of the requester and its parent.
  Anti-fatigue: a cancel denies and puts `(requester exe, parent exe)` in a 60s cooldown; 3 denials in 60s suspend
  prompting for 60s (terminal `nyx approve` still works). A requester outside the process tree still needs the
  passphrase, so the double-fork/`setsid` guarantee is unchanged. Safety of the prompt against same-user readers
  relies on Yama `ptrace_scope >= 1`; `nyx approval status` warns otherwise. The gate defends against confused or
  prompt-injected agents, not against malware with full control of the user account.
- **Passkey Foundation (`nyx-cli/src/passkey.rs`)**: ES256 (`-7`, `aws-lc-rs`) and EdDSA (`-8`, `ed25519-dalek`)
  keys stored as PKCS#8 DER inside `FieldType::Secret` `"private_key"`, decrypted and signed strictly inside the
  daemon (never crossing IPC). Enforces origin/RP-ID suffix + PSL rules. `authenticatorData` sets `UP=1`
  (post-approval), `BE=1`, `BS=1`, `AT=1` on create, and `UV=1` when the approval was verified with the vault
  passphrase (a knowledge factor checked by the authenticator, like a PIN). Every current approval path requires
  the passphrase; a future touch-only approval (FIDO2 user presence without verification) will sign with `UV=0`.
- **Reserved Hardware Unlock Slots**: `SealedDeviceFile` includes `#[serde(default)] extra_slots: Vec<UnlockSlot>`
  (`Fido2HmacSecret` and `Tpm2`), ignored during Step 3 unlock and ready for Step 4 platform unlockers.

## 11. Browser Native Messaging Host (`nyx-cli/src/native_host.rs`)

- **Boundary**: web page → extension (origin taken from the browser's sender info) → `nyx native-host`
  (spawned by the browser, verifies the calling extension ID against the IDs pinned in its wrapper) → daemon IPC.
- **Closed request set**: `HostRequest` is a `deny_unknown_fields` tagged enum (`hello`, `status`, `match-logins`,
  `fill`, `save`, `passkey-candidates`, `passkey-create`, `passkey-get`); it has no path to `ItemGet`, `ItemList`,
  `ResolveRefs`, approvals or policy. Each request is translated to exactly one daemon request and each reply is
  only rendered if its type matches the request (`unexpected-response` otherwise).
- **Framing**: 4-byte little-endian length, 1..=64 KiB inbound (a bad length ends the host), replies capped at
  1 MiB; request ids ≤ 64 chars; text fields ≤ 256 chars; id lists ≤ 64 entries; `client_data_hash` must be 32 bytes.
- **Origins**: canonicalized through `NormalizedOrigin` and restricted to `http`/`https` before reaching the daemon.
- **Daemon requests added**: `FillCredential` (re-runs `match_specificity` on the stored item, requires a role that
  can read raw secrets, returns username/password/TOTP only, logs `browser fill`), `SaveLogin` (create with the
  canonical origin as `url`, or update an existing login only if it matches the page origin), `PasskeyCandidates`
  (metadata for passkeys whose `rp_id` matches after `validate_passkey_rpid`), and `MatchLogins` now returns
  per-match details (username, match kind, TOTP presence). `PasskeyCreated` also returns the SPKI public key, the
  authenticator data and the algorithm so the extension can implement `getPublicKey()` and friends.
- **Secret handling**: `FilledCredential` zeroizes on drop and redacts in `Debug`; the host serializes replies into
  a `Zeroizing` buffer from borrowed fields.
- **Installer**: `nyx browser install` writes a `0700` wrapper (single-quoted, validated extension IDs, absolute
  paths) and the manifest (`allowed_origins` for Chromium-family browsers, `allowed_extensions` for Firefox).

## 12. Browser Extension (`extensions/browser`)

```
page (MAIN world)            content script (isolated)        background (SW / event page)      nyx native-host
webauthn-shim.js  --"nyx-req:"JSON-->  content.js  --runtime.sendMessage-->  background.js  --connectNative-->  daemon
```

- **Origin**: `NyxLib.senderOrigin` accepts only messages from this extension's own content script in frame 0 of a
  tab, with an `http(s)` URL whose origin equals `sender.origin` when the browser supplies one. That origin is the
  only origin forwarded to the host.
- **Page bridge**: the shim and content script exchange JSON strings carrying base64url fields, so page objects
  never cross the world boundary. The page could forge requests to the content script, but they only lead to
  calls a page can already make (WebAuthn for its own origin, still gated by daemon approval).
- **WebAuthn**: the content script validates the options (`NyxLib.prepareCreate/prepareGet`: challenge 16–1024 bytes,
  user handle ≤ 64 bytes, ≤ 64 credential ids, ES256/Ed25519 only), builds `clientDataJSON` from its own
  `location.origin`, and sends only the SHA-256 to the host. The returned objects inherit from the native prototypes
  and implement `getPublicKey()`, `getAuthenticatorData()`, `getPublicKeyAlgorithm()` and `toJSON()`.
- **Fallback rules**: `daemon-unavailable`, `locked`, `not-found` and unsupported options defer to the native
  implementation. `approval-denied` maps to `NotAllowedError` and `already-exists` to `InvalidStateError`;
  neither falls through.
- **Passkey gate**: `create` and `get` fall back to the browser unless `navigator.userActivation.isActive`, so a page
  cannot raise a Nyx approval prompt without a user gesture.
- **Field detection**: `NyxLib.fieldRole` sorts inputs into username, password, new-password and OTP, skipping search
  boxes, card numbers, CVV and PIN fields. The scan walks open and closed shadow roots (`dom.openOrClosedShadowRoot`
  in Chrome, `openOrClosedShadowRoot` in Firefox) up to depth 4, and remembers inputs that were ever
  `type=password`, so a "show password" toggle does not hide the field. Visibility uses `checkVisibility`, size,
  document bounds and `aria-hidden`.
- **Fill**: triggered only by a pick in the in-field menu, a popup click or the `fill-login` command. The background
  checks the active tab is the one the popup was rendered for, gets the credential from the host, and sends it to
  frame 0. The content script refuses if `location.origin` changed, anchors on the focused field's form, and fills
  only visible, enabled inputs. Each value gets focus, key events, the native value setter, then `input` and `change`.
- **In-field menu**: focusing a login field shows a Nyx button in the field and a menu under it, both in closed
  shadow roots mounted in the top layer (`popover="manual"`, or inside an open modal `<dialog>`). The menu asks
  `inline-state` for the site's logins (title, username, `has_totp`; never passwords) and `inline-fill` returns one
  credential for the asking frame's origin only. New-password fields offer "Use a strong password"
  (`NyxLib.generatePassword`: 20 characters, no look-alikes, all four classes, rejection sampling), which fills the
  password and confirmation fields and keeps the value for that tab for 30 minutes so the popup can show it. OTP
  fields list logins that have a TOTP secret. Arrow keys, Enter, Escape and Tab work; menu clicks must be trusted and
  land on the menu itself (`elementFromPoint`, no transparent ancestors).
- **Copy**: the popup's copy buttons send host `copy` (`username`, `password`, `totp`). The native host writes the
  clipboard and asks the daemon to clear it after 30 s if the hash still matches; the secret never enters the
  extension.
- **Save**:
  - **Capture.** Trusted `submit`, Enter, clicks or Enter/Space on submit-like controls (including `role=button`,
    form-less buttons, common non-English labels, and any button next to a password the user typed, but never
    "Sign in with ..." buttons) build a capture through `NyxLib.buildCapture`. It classifies login, sign-up and change-password
    forms: `new-password` fields or a repeated value win, mismatched confirmations are dropped, and OTP-looking
    password fields are ignored. Leaving a page also captures, but only for a password the user typed and only within
    3 s of a non-link button click, so following "Forgot password?" offers nothing.
  - **Two-step logins.** A username-only step sends `remember-username`; the background pairs it with a password-only
    capture from the same tab and origin within 10 minutes.
  - **Save check.** The background asks the daemon `save-check` (`LoginSaveCheck`). It answers `new`, `update` (with
    the item id and saved username), `unchanged` (password compared with `ct_eq`, usernames case-insensitively) or
    `never`. Only `new` and `update` become an offer; a password-only capture updates the site's single login.
  - **Offers.** Per tab, in `storage.session` (memory only, `TRUSTED_CONTEXTS`, survives the service worker being
    stopped), with a random id and a 5 min TTL; dropped when the tab closes or is replaced. Pages receive only
    `{id, origin, site, username, outcome, kind}`, never the password. `site` is the registrable domain from the
    daemon; the bar is pushed after a page load (`tabs.onUpdated` complete) only to pages on that site, and decisions
    from any other site are refused. Save checks are limited to 8 per tab per minute. A save that fails with a timeout
    or a lost host goes back to pending, so trying again re-checks instead of saving twice.
  - **In-page bar.** It lives in a closed shadow root on a `nyx-save-prompt` host with `!important` inline
    positioning, in the top layer like the menu, and its buttons act only on trusted clicks that land on it. On the capture page it waits while the captured password
    field is still showing and holds (badge only) if the field was cleared, which suggests a failed login. After a
    navigation it holds if the new page shows an empty password field. An offer follows the tab across at most two
    page loads, then stays in the popup until it expires.
  - **Decisions.** Save, Not now and Never must quote the current offer id. Never adds the origin to
    `DeviceStatePayload.never_save_origins` (encrypted device state, capped at 2000). The extension can only add to
    that list; `nyx browser never-save list|add|remove` manages it.
  - **Frames.** The content script runs in every frame, but a subframe only acts when it is same-origin with the top
    page; the background re-checks this with `NyxLib.frameOrigin` (frame URL against the tab URL). Such frames can
    send `capture`, `remember-username`, `frame-hello`, `save-bar-relay`, `inline-state`, `inline-fill` and
    `generated` only. The capturing frame watches for a
    failed login and then asks the background to show the bar in the top frame; the offer must name that frame.
    Fill tries the top frame first, then frames that said `frame-hello`, each of which must first answer a
    password-free `nyx-fill-probe` for the tab's origin.
  - **Older daemons.** A daemon that rejects `save-check` falls back to `match-logins` by username.
  - **Tests.** `test/browser-e2e.mjs` drives headless Chromium with the unpacked extension against local test sites
    (classic, failed then successful, two-step, form-less, link button, change password, unchanged, forgot-link,
    same-origin login frame, cross-origin frame ignored, Not now). CI runs
    it with Chrome for Testing.
- **Known limitations**: logins inside cross-origin iframes are neither captured nor filled. With several discoverable passkeys for
  one RP and no `allowCredentials`, the first is used.

## 13. Release Checklist

1. Refresh `crates/nyx-core/data/public_suffix_list.dat` and bump `PSL_VERSION`.
2. Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.
3. Verify no `unsafe` was added outside the three audited low-level files (`rg "unsafe \{" crates/` must match only
   `nyx-crypto/src/mem.rs`, `nyx-store/src/lock.rs`, and `nyx-broker/src/proc_guard.rs`).
4. Regenerate shell completions (`nyx completions bash|zsh|fish`) into `dist/completions/` (`nyx.bash`, `_nyx`,
   `nyx.fish`); CI diffs them against the built binary.
5. Bump `pkgver` in `dist/arch/PKGBUILD` and the URL plus `sha256` in `dist/homebrew/nyx.rb`. Set the PKGBUILD
   `sha256sums` from the tagged tarball.
6. Build the Debian package with `cargo build --release -p nyx-cli -p nyx-remote-server && cargo deb -p nyx-cli
   --no-build`. It ships both binaries, the systemd user unit, completions, docs and the unpacked extension.
7. Keep the extension `version` in `extensions/browser/manifest.json` in step with releases. Each store upload
   needs a higher version. `release.yml` attaches Chrome and Firefox store zips, and also a self-distributed signed
   `.xpi` when the `AMO_JWT_ISSUER`/`AMO_JWT_SECRET` secrets are set.
8. Push a `vX.Y.Z` tag that matches the `nyx-cli` version. `release.yml` builds and publishes the release, and fails if
   the tag and the version disagree.
9. `node --test extensions/browser/test/` must pass. To publish a packed CRX, sign it with the key whose public half
   is the manifest `key`; that private key is never stored in the repository.
