# Nyx Privacy Policy

Last updated: 8 December 2026

Nyx is a local-first password manager. This policy covers the Nyx browser extension and the Nyx desktop and command-line software.

## The browser extension

- The extension collects no data, and it sends nothing to the developers or to any third party.
- It makes no network requests. It talks only to the Nyx program installed on your own computer, through the browser's native messaging channel.
- It reads the address of the current tab and the login forms on the page so it can show matching logins and offer to save new ones. That happens inside your browser, and nothing about the pages you visit is recorded.
- When you focus a login field, the extension asks Nyx which logins match the site and shows their names and usernames in a menu under the field. Passwords are not part of that list.
- When you choose a login, the username, password and one-time code for that one login are passed from Nyx on your computer into the page. Nothing is filled until you pick a login from the menu, click Fill in the popup, or press the keyboard shortcut.
- Copy buttons in the popup ask Nyx to put the value on your clipboard. Nyx clears a copied password or code after 30 seconds if it is still there.
- Passkey requests from websites are forwarded to Nyx on your computer and need your approval there.
- When you submit a login form, the extension reads the username and password you typed so it can ask whether to save them. It keeps that login for up to 5 minutes, then forgets it.
- A password the extension suggests on a sign-up form is kept for that tab for up to 30 minutes, so you can copy it from the popup.
- Both are kept in the browser's session storage, which lives in memory, is never written to disk by the browser, cannot be read by websites, and is cleared when the tab or the browser closes. The extension uses no other browser storage, and it has no analytics, telemetry, advertising or tracking.
- If you choose "Never for this site", that site's address is stored in Nyx's encrypted settings on your computer, not in the browser.

## The Nyx program

- Your vault is encrypted on your own device. The developers never receive your passphrase, your keys or your items.
- Nyx connects to other machines only when you set that up:
  - syncing with your own paired devices;
  - a sync server or S3-compatible bucket that you configure;
  - the optional `nyx health --hibp` breach check. It sends only the first 5 characters of the SHA-1 hash of each password to Have I Been Pwned, never the password itself.
- Anything stored on a sync server or bucket is encrypted before it leaves your device. The server can't read your items or their names.

## Contact

Questions or concerns: open an issue at https://github.com/galawaydude/nyx/issues.
