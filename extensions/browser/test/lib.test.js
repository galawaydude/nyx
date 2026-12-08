"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const L = require("../lib.js");

const RID = "cefpimjdhoajpionmpnehpljoijdbnfc";
const chal = L.b64urlEncode(new Uint8Array(32).fill(7));

test("base64url matches node and rejects malformed input", () => {
  for (let n = 0; n < 70; n++) {
    const bytes = crypto.randomBytes(n);
    const ours = L.b64urlEncode(bytes);
    assert.equal(ours, bytes.toString("base64url"));
    assert.deepEqual(Buffer.from(L.b64urlDecode(ours)), bytes);
  }
  for (const bad of ["a", "ab=", "a+b/", "abc$", "AB", null, 5]) {
    if (bad === "AB") {
      assert.throws(() => L.b64urlDecode("AB"));
      continue;
    }
    assert.throws(() => L.b64urlDecode(bad), String(bad));
  }
});

test("sender origin comes only from top-frame web content scripts of this extension", () => {
  const tab = { id: 1 };
  const ok = { id: RID, tab, frameId: 0, url: "https://github.com/login?x", origin: "https://github.com" };
  assert.equal(L.senderOrigin(ok, RID), "https://github.com");
  assert.equal(L.senderOrigin({ ...ok, origin: undefined }, RID), "https://github.com");
  assert.equal(L.senderOrigin({ ...ok, id: "other" }, RID), null);
  assert.equal(L.senderOrigin({ ...ok, tab: undefined }, RID), null);
  assert.equal(L.senderOrigin({ ...ok, frameId: 3 }, RID), null);
  assert.equal(L.senderOrigin({ ...ok, origin: "null" }, RID), null);
  assert.equal(L.senderOrigin({ ...ok, origin: "https://evil.example" }, RID), null);
  for (const url of ["file:///etc/passwd", "about:blank", "chrome://settings", "data:text/html,x", "javascript:1", "ftp://x.org/"]) {
    assert.equal(L.senderOrigin({ ...ok, url, origin: undefined }, RID), null, url);
  }
  assert.equal(L.isPopupSender({ id: RID, url: "chrome-extension://x/popup.html" }, RID, "chrome-extension://x/popup.html"), true);
  assert.equal(L.isPopupSender({ id: RID, tab, url: "chrome-extension://x/popup.html" }, RID, "chrome-extension://x/popup.html"), false);
  assert.equal(L.isPopupSender({ id: RID, url: "chrome-extension://x/other.html" }, RID, "chrome-extension://x/popup.html"), false);
});

test("frames count only when they are web pages on the same origin as their tab", () => {
  const tab = { id: 1, url: "https://www.goclasses.in/s/authenticate" };
  const frame = { id: RID, tab, frameId: 4, url: "https://www.goclasses.in/t/public/login", origin: "https://www.goclasses.in" };
  assert.equal(L.frameOrigin(frame, RID), "https://www.goclasses.in");
  assert.equal(L.frameOrigin({ ...frame, origin: undefined }, RID), "https://www.goclasses.in");
  assert.equal(L.frameOrigin({ ...frame, url: "https://accounts.example/login", origin: undefined }, RID), null);
  assert.equal(L.frameOrigin({ ...frame, origin: "https://evil.example" }, RID), null);
  assert.equal(L.frameOrigin({ ...frame, tab: { id: 1, url: "https://evil.example/" } }, RID), null);
  assert.equal(L.frameOrigin({ ...frame, tab: { id: 1 } }, RID), null);
  assert.equal(L.frameOrigin({ ...frame, url: "about:blank", origin: "null" }, RID), null);
  assert.equal(L.frameOrigin({ ...frame, frameId: undefined }, RID), null);
  assert.equal(L.frameOrigin({ ...frame, id: "other" }, RID), null);
  const top = { id: RID, tab, frameId: 0, url: tab.url, origin: "https://www.goclasses.in" };
  assert.equal(L.frameOrigin(top, RID), "https://www.goclasses.in");
  assert.equal(L.senderOrigin(frame, RID), null);
});

test("clientDataJSON is canonical and refuses bad input", () => {
  const j = L.clientDataJSON("webauthn.get", chal, "https://example.com");
  assert.equal(j, `{"type":"webauthn.get","challenge":"${chal}","origin":"https://example.com","crossOrigin":false}`);
  assert.throws(() => L.clientDataJSON("webauthn.other", chal, "https://example.com"));
  assert.throws(() => L.clientDataJSON("webauthn.get", "c2hvcnQ", "https://example.com"));
  assert.throws(() => L.clientDataJSON("webauthn.get", chal, "https://example.com/path"));
  assert.throws(() => L.clientDataJSON("webauthn.get", chal, "file:///x"));
});

function createOpts(over = {}) {
  return {
    rp: { name: "Example" },
    user: { id: L.b64urlEncode(new Uint8Array([1, 2, 3])), name: "alice@example.com", displayName: "Alice" },
    challenge: chal,
    pubKeyCredParams: [
      { type: "public-key", alg: -257 },
      { type: "public-key", alg: -8 },
      { type: "public-key", alg: -7 },
    ],
    excludeCredentials: [{ type: "public-key", id: "AAAA" }],
    ...over,
  };
}

test("prepareCreate keeps supported algorithms in order and defaults rp id to the host", () => {
  const p = L.prepareCreate(createOpts(), "login.example.com");
  assert.equal(p.ok, true);
  assert.deepEqual(p.request, {
    rp_id: "login.example.com",
    rp_name: "Example",
    user_handle: "AQID",
    user_name: "alice@example.com",
    algs: [-8, -7],
    exclude_ids: ["AAAA"],
  });
  assert.equal(L.prepareCreate(createOpts({ rp: { id: "example.com", name: "E" } }), "login.example.com").request.rp_id, "example.com");
});

test("prepareCreate falls back instead of guessing", () => {
  assert.equal(L.prepareCreate(createOpts({ pubKeyCredParams: [{ type: "public-key", alg: -257 }] }), "h").fallback, true);
  assert.equal(L.prepareCreate(createOpts({ challenge: "AAAA" }), "h").fallback, true);
  assert.equal(L.prepareCreate(createOpts({ user: { id: L.b64urlEncode(new Uint8Array(65)), name: "a" } }), "h").fallback, true);
  assert.equal(L.prepareCreate(createOpts({ user: { id: "AQID" } }), "h").fallback, true);
  assert.equal(L.prepareCreate(createOpts({ rp: { id: "x".repeat(300) } }), "h").fallback, true);
  assert.equal(L.prepareCreate(createOpts({ excludeCredentials: [{ type: "public-key", id: "not base64!" }] }), "h").fallback, true);
  assert.equal(L.prepareCreate(createOpts({ excludeCredentials: new Array(65).fill({ type: "public-key", id: "AAAA" }) }), "h").fallback, true);
  assert.equal(L.prepareCreate(null, "h").fallback, true);
});

test("prepareGet and credential choice honour allowCredentials", () => {
  const g = L.prepareGet({ challenge: chal, allowCredentials: [{ type: "public-key", id: "BBBB" }] }, "example.com");
  assert.deepEqual(g, { ok: true, challenge: chal, rpId: "example.com", allow: ["BBBB"] });
  const cands = [{ credential_id: "AAAA" }, { credential_id: "BBBB" }];
  assert.equal(L.chooseCredential(cands, ["BBBB"]), "BBBB");
  assert.equal(L.chooseCredential(cands, ["CCCC"]), null);
  assert.equal(L.chooseCredential(cands, []), "AAAA");
  assert.equal(L.chooseCredential([], []), null);
});

test("error classification never falls back after a user decision", () => {
  assert.deepEqual(L.classifyError("daemon-unavailable"), { fallback: true, name: "NotAllowedError" });
  assert.deepEqual(L.classifyError("locked"), { fallback: true, name: "NotAllowedError" });
  assert.deepEqual(L.classifyError("approval-denied"), { fallback: false, name: "NotAllowedError" });
  assert.deepEqual(L.classifyError("already-exists"), { fallback: false, name: "InvalidStateError" });
  assert.deepEqual(L.classifyError("whatever"), { fallback: false, name: "NotAllowedError" });
});

function f(index, type, extra = {}) {
  return { index, type, autocomplete: "", name: "", id: "", placeholder: "", label: "", maxLength: 0, visible: true, disabled: false, readOnly: false, form: 0, ...extra };
}

test("login field picking", () => {
  assert.deepEqual(L.pickLoginFields([f(0, "search", { name: "q" }), f(1, "text", { name: "login" }), f(2, "password")]), {
    username: 1,
    password: 2,
    otp: null,
  });
  assert.deepEqual(L.pickLoginFields([f(0, "email"), f(1, "password", { visible: false }), f(2, "text", { name: "user" }), f(3, "password")]), {
    username: 2,
    password: 3,
    otp: null,
  });
  assert.deepEqual(L.pickLoginFields([f(0, "text", { autocomplete: "username" }), f(1, "text", { name: "other" }), f(2, "password")]).username, 0);
  assert.deepEqual(L.pickLoginFields([f(0, "email", { name: "email" })]), { username: 0, password: null, otp: null });
  assert.deepEqual(L.pickLoginFields([f(0, "text", { name: "totp", maxLength: 6 })]), { username: null, password: null, otp: 0 });
  assert.deepEqual(L.pickLoginFields([f(0, "text", { autocomplete: "one-time-code" })]).otp, 0);
  assert.equal(L.pickLoginFields([f(0, "text"), f(1, "password", { disabled: true })]).password, null);
  assert.equal(L.pickLoginFields([f(0, "text", { form: 1 }), f(1, "password", { form: 2 })]).username, null);
});
