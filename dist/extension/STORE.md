# Publishing the Nyx extension

## Build the store packages

```sh
node dist/extension/build.mjs
```

This writes `target/extension/nyx-chrome-<version>.zip` and `target/extension/nyx-firefox-<version>.zip`. Each zip contains the manifest adjusted for that browser, without the `key` field and without tests.

For the **first** Chrome Web Store upload only, include the signing key so the store keeps the extension ID `cefpimjdhoajpionmpnehpljoijdbnfc`:

```sh
node dist/extension/build.mjs --chrome-key ~/.nyx-release/key.pem
```

That produces `nyx-chrome-<version>-first-upload.zip`. Never upload a zip containing `key.pem` anywhere else, and never commit the key. Later updates use the normal zip.

If the store assigns a different ID anyway, add it to `CHROMIUM_EXTENSION_ID` in `crates/nyx-cli/src/native_host.rs`, or tell users to run `nyx browser install chrome --extension-id <id>`.

Check the Firefox package with Mozilla's linter before uploading:

```sh
npx web-ext lint --source-dir target/extension/firefox
```

## Listing text

**Name:** Nyx

**Short description (Chrome, max 132 characters):**
Autofill logins and use passkeys from Nyx, a local-first, post-quantum password manager. Nothing leaves your computer.

**Full description:**

Nyx connects your browser to the Nyx password manager running on your own computer.

- Click a login field and pick a saved login from the Nyx menu under it, or press Ctrl+Shift+L.
- Get a strong password suggested on sign-up and change-password forms.
- Fill one-time codes and copy usernames, passwords and codes from the popup. Copied secrets clear from the clipboard after 30 seconds.
- Save new logins and update changed passwords after you sign in.
- Create and use passkeys stored in your Nyx vault, approved on your computer.

The extension needs the Nyx program installed. Get it at https://github.com/galawaydude/nyx and run `nyx browser install chrome` (or firefox, brave, chromium).

Privacy: the extension makes no network requests and has no analytics. It only talks to Nyx on your own machine. While a save prompt is waiting, it keeps that login in the browser's session storage, which is held in memory and cleared when the browser closes.

**Category:** Productivity (Chrome) / Privacy & Security (Firefox)

**Privacy policy URL:** https://github.com/galawaydude/nyx/blob/main/PRIVACY.md

**Homepage / support URL:** https://github.com/galawaydude/nyx

## Chrome: permission justifications

**Single purpose:** Fill and save website logins and answer passkey requests using the user's local Nyx password manager.

- `nativeMessaging`: The extension's only data source is the Nyx program on the user's computer, reached through native messaging. No remote server is involved.
- `tabs`: Reads the URL of the active tab, so the popup shows only logins for that site and the daemon can check the site before filling.
- `storage`: Uses `storage.session` only, which lives in memory and is cleared when the browser closes. It keeps a login waiting for the user's Save or Not now answer, and a password the extension just suggested, so neither is lost when the background worker is stopped. Content scripts cannot read it.
- Content scripts on all `http`/`https` sites: Logins and passkeys can be needed on any site. The scripts detect login forms, show the Nyx menu when the user focuses a login field, notice when a login form is submitted so Nyx can offer to save it, and answer passkey requests. They fill only after the user picks a login, clicks Fill or presses the shortcut.
- Remote code: No. All code ships inside the package.

## Chrome: privacy practices answers

- Data handled: **Authentication information** (usernames, passwords and one-time codes, moved between the local Nyx program and the page when the user fills a login) and **Website content** (login form fields on the page, read locally).
- Certify all three: not sold to third parties; not used or transferred for purposes unrelated to the single purpose; not used for creditworthiness or lending.
- Nothing is transmitted off the device by the extension.

## Firefox

- The manifest declares `data_collection_permissions: { required: ["none"] }`.
- Source code question: the code isn't minified or bundled, so no separate source upload is needed.
- **Listed** puts it on addons.mozilla.org after review and gives automatic updates.
- **Self-distributed** gets a signed `.xpi` back, usually within minutes, that you host yourself. If the repository secrets `AMO_JWT_ISSUER` and `AMO_JWT_SECRET` are set (API keys from https://addons.mozilla.org/developers/addon/api/key/), the release workflow signs the Firefox build as self-distributed and attaches the `.xpi` to the GitHub release.

## Screenshots

Chrome needs at least one 1280×800 or 640×400 screenshot. Firefox takes any size. Take them from a real session:

1. Install Nyx, run `nyx browser install chrome`, and load `extensions/browser` unpacked.
2. Unlock a test vault with a couple of logins, open a login page, and open the Nyx popup.
3. Capture the window at 1280×800.

Useful shots: the menu under a login field, the popup listing matching logins, the save prompt after signing in, and a passkey approval dialog.
