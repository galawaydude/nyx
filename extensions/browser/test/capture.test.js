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
