"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const L = require("../lib.js");

let nextIndex = 0;
function field(over) {
  return Object.assign(
    {
      index: nextIndex++,
      type: "text",
      autocomplete: "",
      name: "",
      id: "",
      placeholder: "",
      label: "",
      maxLength: 0,
      visible: true,
      disabled: false,
      readOnly: false,
      form: 0,
      value: "",
    },
    over,
  );
}

function form(...defs) {
  nextIndex = 0;
  return defs.map(field);
}

test("submit-like buttons are recognised and helper buttons are not", () => {
  for (const text of ["Sign in", "Log in", "LOGIN", "Continue", "Next", "Sign up", "Create account", "Create an account", "Change password", "Save", "Register"]) {
    assert.equal(L.isSubmitLike({ type: "button", text }), true, text);
  }
  for (const text of ["Show password", "Forgot password?", "Cancel", "Back", "Remember me", "Help", "Sign in with Google? Show options", ""]) {
    assert.equal(L.isSubmitLike({ type: "button", text }), false, text);
  }
  assert.equal(L.isSubmitLike({ type: "submit", text: "→" }), true);
  assert.equal(L.isSubmitLike({ type: "submit", text: "Show" }), false);
  assert.equal(L.isSubmitLike({ type: "button", text: "Sign in ".repeat(10) }), false);
  assert.equal(L.isSubmitLike(null), false);
});

test("button intent excludes helper buttons, so leaving a page after them never captures", () => {
  assert.equal(L.isButtonIntent({ type: "button", text: "" }), true);
  assert.equal(L.isButtonIntent({ type: "button", text: "→" }), true);
  assert.equal(L.isButtonIntent({ type: "button", text: "Show password" }), false);
  assert.equal(L.isButtonIntent({ type: "button", text: "Forgot password?" }), false);
  assert.equal(L.isButtonIntent({ type: "button", text: "x".repeat(60) }), false);
  assert.equal(L.isButtonIntent(null), false);
});

test("a plain login form yields the username before the password", () => {
  const f = form(
    { type: "email", name: "email", value: " me@example.com " },
    { type: "password", name: "pw", value: "hunter2" },
  );
  assert.deepEqual(L.buildCapture(f), { kind: "login", username: "me@example.com", password: "hunter2", fieldIndex: 1 });
});

test("explicit autocomplete username wins, even when hidden", () => {
  const f = form(
    { type: "text", name: "search", value: "shoes" },
    { type: "text", autocomplete: "username", visible: false, value: "alice" },
    { type: "password", value: "pw-1" },
  );
  assert.equal(L.buildCapture(f).username, "alice");
});

test("sign-up forms take the repeated new password and are marked signup", () => {
  const f = form(
    { type: "email", value: "new@example.com" },
    { type: "password", autocomplete: "new-password", value: "Fresh-1!" },
    { type: "password", autocomplete: "new-password", value: "Fresh-1!" },
  );
  const c = L.buildCapture(f);
  assert.equal(c.kind, "signup");
  assert.equal(c.password, "Fresh-1!");
  assert.equal(c.username, "new@example.com");
});

test("mismatched new-password confirmation is not captured", () => {
  const f = form(
    { type: "password", autocomplete: "new-password", value: "Fresh-1!" },
    { type: "password", autocomplete: "new-password", value: "Fresh-2!" },
  );
  assert.equal(L.buildCapture(f), null);
});

test("change-password forms keep the new password, not the current one", () => {
  const labelled = form(
    { type: "password", autocomplete: "current-password", value: "old-pw" },
    { type: "password", autocomplete: "new-password", value: "new-pw" },
    { type: "password", autocomplete: "new-password", value: "new-pw" },
  );
  assert.deepEqual(
    [L.buildCapture(labelled).kind, L.buildCapture(labelled).password],
    ["change", "new-pw"],
  );
  const unlabelled = form({ type: "password", value: "old-pw" }, { type: "password", value: "new-pw" }, { type: "password", value: "new-pw" });
  assert.deepEqual([L.buildCapture(unlabelled).kind, L.buildCapture(unlabelled).password], ["change", "new-pw"]);
  const twoFields = form({ type: "password", value: "old-pw" }, { type: "password", value: "new-pw" });
  assert.deepEqual([L.buildCapture(twoFields).kind, L.buildCapture(twoFields).password], ["change", "new-pw"]);
});

test("one-time codes, empty and oversized passwords are ignored", () => {
  assert.equal(L.buildCapture(form({ type: "password", autocomplete: "one-time-code", value: "123456" })), null);
  assert.equal(L.buildCapture(form({ type: "password", name: "otp", maxLength: 6, value: "123456" })), null);
  assert.equal(L.buildCapture(form({ type: "password", value: "" })), null);
  assert.equal(L.buildCapture(form({ type: "password", value: "x".repeat(4097) })), null);
  assert.equal(L.buildCapture(form({ type: "password", value: "x", disabled: true })), null);
  assert.equal(
    L.buildCapture(form({ type: "password", value: "a" }, { type: "password", value: "b" }, { type: "password", value: "c" })),
    null,
  );
});

test("a username-only step is remembered, but not search boxes or pages with a password field", () => {
  assert.equal(L.usernameStep(form({ type: "email", value: "me@example.com" })), "me@example.com");
  assert.equal(L.usernameStep(form({ type: "text", name: "identifier", value: "alice" })), "alice");
  assert.equal(L.usernameStep(form({ type: "text", name: "q", value: "cheap flights" })), null);
  assert.equal(L.usernameStep(form({ type: "search", name: "email", value: "x@y.z" })), null);
  assert.equal(L.usernameStep(form({ type: "email", value: "me@example.com" }, { type: "password", value: "" })), null);
  assert.equal(L.usernameStep(form({ type: "email", value: "me@example.com", visible: false })), null);
});

test("two-step logins pair a remembered username with a later password on the same origin", () => {
  const now = 1_000_000;
  const remembered = { origin: "https://accounts.example.com", username: "me@example.com", at: now - 60_000 };
  const cap = { kind: "login", username: "", password: "pw" };
  assert.equal(L.mergeUsername(cap, remembered, "https://accounts.example.com", now).username, "me@example.com");
  assert.equal(L.mergeUsername(cap, remembered, "https://evil.example", now).username, "");
  assert.equal(L.mergeUsername(cap, { ...remembered, at: now - L.USERNAME_MEMORY_MS - 1 }, remembered.origin, now).username, "");
  assert.equal(L.mergeUsername({ ...cap, username: "typed" }, remembered, remembered.origin, now).username, "typed");
  assert.equal(L.mergeUsername(cap, null, remembered.origin, now).username, "");
});

test("the bar waits while the login form is still up and holds when a login looks failed", () => {
  const same = (o) => L.barDecision(Object.assign({ kind: "login", samePage: true }, o));
  assert.equal(same({ capturedConnected: false }), "show");
  assert.equal(same({ capturedConnected: true, capturedVisible: false }), "show");
  assert.equal(same({ capturedConnected: true, capturedVisible: true, capturedValueSame: true }), "wait");
  assert.equal(same({ capturedConnected: true, capturedVisible: true, capturedValueSame: false }), "hold");
  assert.equal(L.barDecision({ kind: "login", samePage: false, emptyPasswordVisible: true }), "hold");
  assert.equal(L.barDecision({ kind: "login", samePage: false, emptyPasswordVisible: false }), "show");
  assert.equal(L.barDecision({ kind: "signup", samePage: true, capturedConnected: true, capturedVisible: true }), "show");
  assert.equal(L.barDecision({ kind: "change", samePage: false, emptyPasswordVisible: true }), "show");
  assert.equal(L.barDecision(null), "hold");
});

test("bar text never includes the password and names the site", () => {
  const n = L.barText({ origin: "https://github.com", username: "me", outcome: "new" });
  assert.deepEqual(n, { title: "Save “me” to Nyx?", detail: "github.com", action: "Save" });
  const u = L.barText({ origin: "https://github.com:8443", username: "", outcome: "update" });
  assert.deepEqual(u, { title: "Update password for this login?", detail: "github.com:8443", action: "Update" });
  assert.equal(L.barText({ origin: "https://a.example", username: "x", outcome: "locked" }).action, "Try again");
});

test("fill prefers the login form over a newsletter box and skips off-screen honeypots", () => {
  const page = form(
    { type: "email", autocomplete: "email", name: "newsletter", form: 0 },
    { type: "text", name: "user", form: 1 },
    { type: "text", name: "website", form: 1, visible: false },
    { type: "password", form: 1 },
  );
  assert.deepEqual(L.pickLoginFields(page), { username: 1, password: 3, otp: null });
  assert.deepEqual(L.pickLoginFields(page, 1), { username: 1, password: 3, otp: null });
});

test("fill anchored on a field stays inside that field's form", () => {
  const page = form(
    { type: "text", name: "user", form: 0 },
    { type: "password", form: 0 },
    { type: "email", autocomplete: "username", form: 1 },
    { type: "password", autocomplete: "current-password", form: 1 },
  );
  assert.deepEqual(L.pickLoginFields(page, 0), { username: 0, password: 1, otp: null });
  assert.deepEqual(L.pickLoginFields(page, 3), { username: 2, password: 3, otp: null });
  const usernameFirst = form({ type: "email", autocomplete: "username webauthn", name: "identifier" });
  assert.deepEqual(L.pickLoginFields(usernameFirst, 0), { username: 0, password: null, otp: null });
});

test("card numbers, CVVs and PINs are never treated as logins", () => {
  const checkout = form(
    { type: "text", autocomplete: "cc-number", value: "4111111111111111" },
    { type: "password", autocomplete: "cc-csc", name: "cvv", value: "123" },
  );
  assert.equal(L.buildCapture(checkout), null);
  const pin = form({ type: "text", name: "account", value: "4111 1111 1111 1111" }, { type: "password", name: "atm_pin", value: "1234" });
  assert.equal(L.buildCapture(pin), null);
  const cardAsUser = form({ type: "text", name: "login", value: "4111111111111111" }, { type: "password", name: "pw", value: "pw-1" });
  assert.equal(L.buildCapture(cardAsUser).username, "");
  assert.equal(L.fieldRole(field({ type: "password", autocomplete: "cc-csc" })), null);
});

test("hidden password fields do not turn a login into a change-password form", () => {
  const page = form(
    { type: "email", autocomplete: "username", value: "me@example.com" },
    { type: "password", value: "visible-pw" },
    { type: "password", name: "hash", value: "deadbeef", visible: false },
  );
  assert.deepEqual(L.buildCapture(page), { kind: "login", username: "me@example.com", password: "visible-pw", fieldIndex: 1 });
});

test("login buttons are recognised in other languages and with helper words later in the label", () => {
  for (const text of ["Anmelden", "Se connecter", "Iniciar sesión", "Войти", "登录", "ログイン", "Proceed", "Verify", "→", "Sign in to view your orders", "Log in and go back"]) {
    assert.equal(L.isSubmitLike({ type: "button", text }), true, text);
    assert.equal(L.isButtonIntent({ type: "button", text }), true, text);
  }
  for (const text of ["Sign in with Google", "Continue with Apple", "Log in using SSO"]) {
    assert.equal(L.isSubmitLike({ type: "submit", text }), false, text);
  }
});

test("only a single username-like field is remembered as the first step of a login", () => {
  assert.equal(L.usernameStep(form({ type: "email", name: "identifier", value: "me@example.com" })), "me@example.com");
  assert.equal(L.usernameStep(form({ type: "text", name: "q", value: "kittens" })), null);
  assert.equal(L.usernameStep(form({ type: "text", name: "users_search", role: "searchbox", value: "bob" })), null);
  assert.equal(L.usernameStep(form({ type: "text", name: "coupon", value: "SAVE10" })), null);
  assert.equal(L.usernameStep(form({ type: "email", name: "email", value: "a@x" }, { type: "text", name: "username", value: "b" })), null);
});

test("field roles drive the in-field menu", () => {
  assert.equal(L.fieldRole(field({ type: "email", autocomplete: "username" })), "username");
  assert.equal(L.fieldRole(field({ type: "text", name: "search", placeholder: "Search" })), null);
  assert.equal(L.fieldRole(field({ type: "password" })), "password");
  assert.equal(L.fieldRole(field({ type: "password", autocomplete: "new-password" })), "new-password");
  assert.equal(L.fieldRole(field({ type: "text", autocomplete: "one-time-code" })), "otp");
  assert.equal(L.fieldRole(field({ type: "text", name: "totp", maxLength: 6 })), "otp");
  assert.equal(L.fieldRole(field({ type: "text", name: "first_name" })), null);
  assert.equal(L.fieldRole(field({ type: "password", disabled: true })), null);
});

test("a generated password fills the new and confirm fields but never the current password", () => {
  const change = form(
    { type: "password", autocomplete: "current-password" },
    { type: "password", autocomplete: "new-password" },
    { type: "password", autocomplete: "new-password" },
    { type: "password", autocomplete: "new-password", form: 9 },
  );
  assert.deepEqual(L.newPasswordTargets(change, 1), [1, 2]);
  const signup = form({ type: "email" }, { type: "password", name: "pw" }, { type: "password", name: "pw2" });
  assert.deepEqual(L.newPasswordTargets(signup, 1), [1, 2]);
});

test("generated passwords are long, varied and use the browser's random source", () => {
  const crypto = require("node:crypto");
  const seen = new Set();
  for (let i = 0; i < 200; i++) {
    const p = L.generatePassword((b) => crypto.getRandomValues(b), 20);
    assert.equal(p.length, 20);
    assert.match(p, /[a-z]/);
    assert.match(p, /[A-Z]/);
    assert.match(p, /[2-9]/);
    assert.match(p, /[-_.!@#%+=?]/);
    assert.doesNotMatch(p, /[O0Il1]/);
    seen.add(p);
  }
  assert.equal(seen.size, 200);
  assert.equal(L.generatePassword((b) => crypto.getRandomValues(b), 4).length, 12);
});

test("an offer belongs to its registrable site and its subdomains only", () => {
  assert.equal(L.sameSite("https://accounts.bank.example", "bank.example"), true);
  assert.equal(L.sameSite("https://bank.example:8443", "bank.example"), true);
  assert.equal(L.sameSite("https://evilbank.example", "bank.example"), false);
  assert.equal(L.sameSite("https://bank.example.evil.test", "bank.example"), false);
  assert.equal(L.sameSite("https://x.test", ""), false);
  assert.equal(L.sameSite("not a url", "x.test"), false);
});

test("passkey ids too long to be Nyx's are skipped, and an allow list of only those falls back", () => {
  const chal = L.b64urlEncode(new Uint8Array(32).fill(7));
  const long = L.b64urlEncode(new Uint8Array(200));
  const short = L.b64urlEncode(new Uint8Array(32));
  const mixed = L.prepareGet({ challenge: chal, allowCredentials: [{ type: "public-key", id: long }, { type: "public-key", id: short }] }, "x.test");
  assert.deepEqual(mixed.allow, [short]);
  const onlyLong = L.prepareGet({ challenge: chal, allowCredentials: [{ type: "public-key", id: long }] }, "x.test");
  assert.equal(onlyLong.ok, false);
  assert.equal(onlyLong.fallback, true);
});
