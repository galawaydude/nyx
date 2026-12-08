# Nyx

A decentralized password manager and zero-trust secret broker, written in Rust.

No accounts, no central servers. Vaults use post-quantum hybrid encryption (`ML-KEM-768 + X25519`), signed causal DAGs, crash-safe append-only storage, mutual-auth TLS 1.3 (`X25519MLKEM768` + RFC 7250 raw public keys) sync/pairing, and a local broker for running commands and AI agents without exposing raw secrets.

> Status: alpha (core engine, live PQ networking & LAN discovery, self-hosted blind remote server, importers, auto-sync, clipboard hygiene, opt-in HIBP check, live Send, approvals, passkey foundation, CLI, broker & MCP implemented; daemon-owned approval prompt, browser native messaging host and MV3 extension, KeePass/1Password/browser importers, S3-compatible remotes, Linux desktop app with tray; Windows and macOS desktop next).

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

# Run commands with secret redaction, ephemeral SSH agent, or zero-trust HTTP/TLS broker
nyx run --env GH_TOKEN=nyx://personal/GitHub/password -- ./deploy.sh
nyx run --ssh-key nyx://personal/deploy-ssh/private-key -- git push
nyx run --broker --tls \
  --route 'openai=https://api.openai.com/v1,bearer=nyx://personal/OpenAI/credential,env=OPENAI_API_KEY,base-env=OPENAI_BASE_URL,method=POST,prefix=/chat' \
  -- python3 app.py

# Metadata-only MCP server for AI agents
nyx mcp
```

## Desktop App (Linux)

`nyx-desktop` is a windowed app with a tray icon, for people who'd rather not use the terminal:

- First run: create a new vault (with recovery words), or add this computer to an existing Nyx by pasting a pairing code from another device.
- Unlock, search, view, copy (clipboard clears after 30 seconds), add, edit and delete logins and notes, with a password generator and live one-time codes.
- Devices (pair a new computer), Sync (sync now, auto-sync), Browsers (connect Firefox, Chrome, Chromium, Brave) and approval prompts.
- The tray shows whether Nyx is locked and offers Open, Lock and Quit. Closing the window keeps Nyx in the tray. Settings → "Start Nyx when I log in" starts it hidden.

It starts the `nyx` daemon on its own (the `nyx` binary next to it, or the one on `PATH`). `nyx-desktop --data-dir <dir>` uses another data directory.

## Import

Parsing happens strictly in the short-lived CLI process (never in the key-holding daemon) and writes idempotently in bounded chunks:

```sh
nyx import bitwarden export.json --dry-run
nyx import bitwarden export.json --vault personal --tag imported
nyx import 1password-csv 1p.csv --vault personal
nyx import keepassxc-csv keepass.csv --vault personal
nyx import env .env.prod --vault personal
nyx import 1pux export.1pux --vault personal          # 1Password unencrypted export
nyx import kdbx db.kdbx --vault personal              # prompts for the database password
nyx import kdbx db.kdbx --key-file db.keyx            # password + key file
nyx import chrome-csv "Chrome Passwords.csv"          # Chrome, Chromium, Brave, Edge
nyx import firefox-csv logins.csv
# Resume cleanly after interruption without duplicating items:
nyx import bitwarden export.json --resume <32-hex-import-id>
```

- `kdbx` reads KeePass 2.x databases in KDBX 3.1 and 4.x format:
  - key derivation: AES-KDF, Argon2d or Argon2id;
  - ciphers: AES-256 or ChaCha20;
  - optional gzip;
  - protected fields: Salsa20 or ChaCha20;
  - password, key file (XML v1/v2, 32-byte binary, 64-hex, or any file hashed), or both.
- What `kdbx` imports:
  - groups become tags, along with KDBX 4.1 tags;
  - protected custom fields become secret fields;
  - KeePassXC `otp`, KeePass `TimeOtp-Secret-Base32` and TrayTOTP seeds become the `otp` field;
  - KeePassXC passkeys become Nyx passkey items.
- What `kdbx` skips: history, the recycle bin and attachments.
- Key derivation settings above 2 GiB Argon2 memory, 1000 iterations or 10⁹ AES rounds are refused. That stops a hostile file from tying up the machine.
- `1pux` reads the archive with a built-in ZIP reader (stored or deflate, CRC-checked, size-capped, no encrypted or ZIP64 entries). It maps 1Password categories to Nyx item kinds, and section fields by type (concealed, TOTP, email, URL, date, month/year, address, SSH key). Vault names and 1Password tags become tags; archived items get the `archived` tag. Attachments are not imported.

## Self-Hosted Remote (`nyx-remote-server`)

Run a zero-knowledge blind HTTP/TLS remote with SHA-256-hashed bearer tokens and SPKI certificate pinning:

```sh
printf '%s' "my-strong-token" | sha256sum | awk '{print $1}' > tokens.sha256
nyx-remote-server --listen 0.0.0.0:8443 --data-dir /var/lib/nyx-remote \
  --token-file tokens.sha256 --self-signed --max-bytes 1073741824
# Prints: spki-sha256: <64-hex>

NYX_REMOTE_TOKEN=my-strong-token nyx remote add home https://192.168.1.10:8443 \
  --allow-private --pin-sha256 <64-hex>
nyx sync remote home
```

## S3-Compatible Remotes (AWS S3, Cloudflare R2, MinIO)

Any S3-compatible bucket can act as a blind remote. Objects are the same encrypted, content-addressed frames the self-hosted server stores; the bucket never sees plaintext or vault names.

```sh
export AWS_SECRET_ACCESS_KEY=...          # or omit to be prompted; never passed on the command line
nyx remote add-s3 r2 --endpoint https://<account>.r2.cloudflarestorage.com \
  --bucket nyx --region auto --prefix vaults/ --access-key-id <id>
nyx remote add-s3 aws --endpoint https://s3.eu-central-1.amazonaws.com \
  --bucket my-nyx --region eu-central-1 --access-key-id <id>
nyx remote add-s3 nas --endpoint https://192.168.1.20:9000 --bucket nyx \
  --access-key-id <id> --allow-private --pin-sha256 <64-hex>   # MinIO on the LAN
nyx sync remote r2
```

- `add-s3` lists the bucket once before saving the remote, so a wrong key, secret, bucket or region is reported straight away. Errors name the S3 error code and, for a wrong region, the region to use.
- Requests are signed with AWS Signature V4 (signed payload hash). The pure signer lives in `crates/nyx-sigv4` and is tested against vectors from AWS's Signature V4 test suite. `AWS_SESSION_TOKEN` is used only when the secret also comes from `AWS_SECRET_ACCESS_KEY`; temporary credentials expire, and then the remote must be added again.
- New objects use conditional `PUT` with `If-None-Match: *`, so concurrent writers can't overwrite each other. AWS S3, R2 and recent MinIO support this. If an endpoint answers HTTP 501, Nyx checks whether the object exists and then uploads it. Object names are content hashes, so a race between two writers stores the same bytes.
- The remote's secret is kept in Nyx's encrypted device state, and the stored address starts with `s3+`, so a Nyx version without S3 support refuses the remote instead of sending the secret as a bearer token.
- Lists use paginated `ListObjectsV2`, with the same caps and quarantine of unexpected keys as the HTTP remote.
- Addressing is path-style by default. `--virtual-hosted` switches to `https://<bucket>.<endpoint>`; bucket names containing dots are then refused.
- The same SSRF policy as the HTTP remote applies:
  - HTTPS only, except explicit loopback;
  - private ranges only with `--allow-private`;
  - link-local and cloud metadata addresses are always blocked;
  - redirects are refused.

## Auto-Sync

```sh
nyx sync auto on --interval 300 --remote home
nyx sync auto status
nyx sync auto off
```

## Clipboard

Writes strictly via stdin (never argv), arms a daemon timer that clears only if the clipboard BLAKE3 hash still matches, and clears immediately on `nyx lock` or `nyx stop`:

```sh
nyx copy GitHub --field password --clear-after 20
```

> Note: clipboard managers may retain history; concealed pasteboard / KDE password hints require native OS APIs (deferred to Step 4).

## Breach Check (Opt-In)

Explicit per-run $k$-anonymity check against Have I Been Pwned (sends only deduped, shuffled 5-char SHA-1 prefixes with `Add-Padding: true`; results are never written to disk):

```sh
nyx health --hibp
```

## Live Send & Reverse Requests

Serve one-time shares live over the daemon's TLS listener (`nyx/send/1`) or via local tickets. Receivers need no Nyx vault and are prompted for passphrases interactively:

```sh
# Live networked send (requires `nyx daemon --listen ...`)
nyx send create "staging-secret" --opens 1 --ttl 3600 --serve
# Optional passphrase prompt (never passed in argv)
nyx send create "staging-secret" --opens 1 --passphrase --serve
# Pick up on another machine (prompts if passphrase-protected)
nyx receive nyx-send-1:...

# Reverse PQ secret request
nyx request create --title "Send me the partner API key"
```

## Approvals & Passkeys

Passkey operations (`create`/`get`) and policy-gated broker/MCP resolves require explicit user approval from an independent (non-tainted, non-descendant) process, verified by re-entering the vault unlock passphrase (5 wrong guesses daemon-wide auto-lock the vault):

```sh
nyx approvals
nyx approve [ID]
nyx deny <ID>
nyx passkey list
nyx passkey rm <query>
```

### Approval prompt (no second terminal)

```sh
nyx approval prompt on
nyx approval status
nyx approval policy --mcp on --tainted off
```

With the prompt on, the daemon itself opens a `pinentry` dialog for every approval request and resolves it with the passphrase you type there. `nyx approve` keeps working alongside it; whichever answers first wins.

- The prompt program is chosen only from the daemon's own environment (`NYX_PINENTRY`, an absolute path) or from fixed system locations (`/usr/bin/pinentry-qt`, `pinentry-gnome3`, `pinentry-gtk`, `pinentry-mac`, ...). It can never be set over IPC, and the IPC parser rejects unknown fields.
- `pinentry` runs with a scrubbed environment: only display, locale, `HOME` and `PATH` variables are passed through, never `NYX_*`.
- The dialog text is built by the daemon: the request summary plus the requesting program's path and pid and its parent's. Text supplied by the requester (RP name, user name) never appears.
- Cancelling denies the request and blocks the same requester (program + parent program) from prompting again for 60 seconds. Three denials within 60 seconds suspend the prompt for 60 seconds; requests can still be approved with `nyx approve`.
- Wrong passphrases count toward the same limits as `nyx approve`: 3 per request, 5 per unlock session before the vault locks.
- Passkeys approved with the passphrase are signed with `UV=1`.
- The prompt's safety relies on the kernel's Yama ptrace restriction (`kernel.yama.ptrace_scope` of 1 or more, the default on most distributions); `nyx approval status` warns when it is 0.

> **Scope of the approval gate:** approvals stop agents and other processes that run as your user but are confused or prompt-injected from using secrets or passkeys without you. They do not stop malware with full control of your user account, which can edit your shell profile, `PATH` or Nyx's configuration.

> **Security note on `NYX_PASSPHRASE`:** The approval gate assumes `NYX_PASSPHRASE` is **not** exported in your interactive shell environment. If you export `NYX_PASSPHRASE`, any agent or subprocess started from that shell inherits it and can approve its own requests. Unlock interactively (TTY prompt) or via `--passphrase-stdin` in daily use, and reserve `NYX_PASSPHRASE` for isolated test/CI runs.

## Browser Integration (native messaging host)

```sh
nyx browser install chromium   # also: chrome, brave, firefox
nyx browser uninstall chromium
```

`nyx browser install` writes a small wrapper script under the data directory (`native-host/`, mode `0700`) and the browser's native messaging manifest, pinned to the Nyx extension ID (Chromium: `cefpimjdhoajpionmpnehpljoijdbnfc`, Firefox: `nyx-extension@nyx.invalid`). Pass `--extension-id` to pin a different build.

The host (`nyx native-host`, started by the browser) speaks the standard native messaging framing (4-byte length + JSON) and forwards only a closed set of requests to the daemon: status, login matches for an origin (metadata only), filling one selected login, saving or updating a login, passkey account lists, and passkey create/get.

- Incoming messages are capped at 64 KiB and outgoing replies at 1 MiB; unknown request types and unknown fields are rejected, and a malformed frame ends the host.
- Every origin is parsed and canonicalized; only `http`/`https` origins are accepted.
- The daemon re-checks every fill and update against the item's URL rules (`Exact` > `Host` > `Domain`, `Never` respected, an `https` item is never filled into an `http` page, public-suffix boundaries enforced). A mismatch returns the same `not-found` as a missing item.
- Match results never carry secrets; a fill returns only the username, password and current TOTP code of the one item the user picked.
- Passkey create/get go through the normal approval queue (with `nyx approval prompt on`, a pinentry dialog appears), and private keys never leave the daemon.
- The extension ID check stops other extensions in the same browser. It does not authenticate the host binary to the daemon: any local process could run `nyx native-host`, and such a process could already call the daemon directly, so the host adds no new access.

### Browser extension (`extensions/browser`)

One Manifest V3 source tree runs in Chromium-family browsers (121+) and Firefox (128+).

- Chromium, Chrome, Brave: open `chrome://extensions`, turn on Developer mode, choose **Load unpacked** and pick `extensions/browser`. The `key` in the manifest pins the ID to `cefpimjdhoajpionmpnehpljoijdbnfc`, which is the ID `nyx browser install` allows.
- Firefox: open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on** and pick `extensions/browser/manifest.json` (ID `nyx-extension@nyx.invalid`). If Firefox asks, allow the extension on all sites.
- Tests: `node --test extensions/browser/test/`.
- Store packages: `node dist/extension/build.mjs` writes Chrome and Firefox zips to `target/extension/`. See `dist/extension/STORE.md` for the listing text, permission justifications and the first-upload key step. The privacy policy is `PRIVACY.md`.

What it does:

- **In-field menu**: click a username or password field and a small Nyx menu opens under it with the logins saved for the site. Pick one and both fields are filled. Arrow keys, Enter and Escape work, and the Nyx icon in the field reopens the menu. On sign-up and change-password forms the menu offers **Use a strong password** (20 characters, no look-alike characters), which fills the password and its confirmation. On one-time-code fields it offers the current code of any login with a TOTP.
- **Fill**: the toolbar popup lists the logins that match the current tab (title, username, whether a TOTP is stored) and fills the one you click. `Ctrl+Shift+L` fills when exactly one login matches, and opens the popup otherwise. Nothing is filled without a pick, a click or the shortcut. Fill works in the top page and in login frames from the same site.
- **Copy**: the popup has copy buttons for the username, password and current code. Nyx writes the clipboard itself and clears a copied password or code after 30 seconds. The popup also keeps the last password Nyx suggested in that tab, so you can copy it again before saving.
- **Save**: after you sign in, sign up or change a password, a small "Save to Nyx?" bar appears at the top right of the page, including after the site redirects you. It has three buttons: **Save** (or **Update** when the password changed), **Not now**, and **Never for this site**. Nyx stays quiet when the login is already saved, when the login looks like it failed, and on sites you chose Never for. Two-step logins (username on one page, password on the next) are paired up. Nothing is written until you click. Manage the Never list with `nyx browser never-save list`, `add <site>` and `remove <site>`.
- **Passkeys**: a page-world shim answers `navigator.credentials.create/get` from Nyx (ES256 and Ed25519). Every operation goes through the daemon's approval queue. If Nyx can't help (daemon down, vault locked, no matching passkey, unsupported algorithm, conditional mediation), the browser's own WebAuthn takes over. If you deny the request, the page gets `NotAllowedError` and no other authenticator is tried.

Trust boundaries:

- The background script takes the page origin from the browser's `sender` info (top frame only, and the sender's `origin` must match its URL), never from the message.
- `clientDataJSON` is built in the isolated content script from its own `location.origin`.
- The popup never receives passwords: the background passes a fill straight to the tab's content script, which checks that the page origin is still the one the fill was issued for.
- The in-field menu lists titles and usernames only. A pick asks for that one login, for the asking frame's own origin. The menu, the field icon and the save bar sit in closed shadow roots and act only on real clicks that land on them.
- A save prompt is tied to the site where you signed in. It never appears on, and can't be answered from, another site in the same tab.

## Shell Completions

```sh
nyx completions bash > ~/.local/share/bash-completion/completions/nyx
nyx completions zsh  > ~/.zsh/completions/_nyx
nyx completions fish > ~/.config/fish/completions/nyx.fish
```

Pre-generated copies live in `dist/completions/`. CI fails if they drift from the CLI.

## Packaging & Running the Daemon as a Service

| Path | What it is |
| --- | --- |
| `dist/systemd/nyx-daemon.service` | systemd **user** unit (`UMask=0077`, no core dumps, `NoNewPrivileges`). |
| `dist/arch/PKGBUILD` | Arch Linux package: both binaries, unit, completions, docs, and the unpacked extension under `/usr/share/nyx/browser-extension`. |
| `[package.metadata.deb]` in `crates/nyx-cli/Cargo.toml` | Debian/Ubuntu package via `cargo deb -p nyx-cli` (build both release binaries first). |
| `dist/homebrew/nyx.rb` | Homebrew formula template. Fill in `sha256` from the release tarball. Includes a `brew services` entry. |
| `.github/workflows/ci.yml` | CI: clippy, tests, the unsafe audit, completion drift, extension tests, and a `.deb` artifact. |
| `.github/workflows/release.yml` | Runs on a `v*` tag. Builds x86_64 and aarch64 Linux tarballs and `.deb`s, zips the extension, and publishes a GitHub release with `SHA256SUMS`. |

```sh
systemctl --user import-environment DISPLAY WAYLAND_DISPLAY XAUTHORITY   # so pinentry approval prompts can open
systemctl --user enable --now nyx-daemon.service
nyx unlock
```

The unit starts the daemon locked. Unlocking is still an explicit `nyx unlock`. If the pinentry can't open a window, for example because the daemon has no display in its environment, the request stays in the approval queue and can still be decided from the CLI (`nyx approvals`, then `nyx approve [id]` or `nyx deny <id>`).

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | General error |
| `2` | CLI usage error (`clap`) |
| `3` | Completed with warnings (`missing_peer_refs`, quarantined objects, rejected import rows, pwned passwords found) |
| `4` | Vault parked (equivocation / clean-tip rotation / awaiting epoch key) |
| `5` | Daemon locked |
| `6` | Approval denied or timed out |
| `7` | Not found (item, share, ticket) |
| `8` | Network unreachable or remote error |

## Testing & Architecture

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the cryptographic and systems design.

## License

Dual-licensed under MIT or Apache-2.0.
