"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const SHIM = fs.readFileSync(path.join(__dirname, "..", "webauthn-shim.js"), "utf8");

function sandbox(respond) {
  const listeners = [];
  const calls = { nativeCreate: 0, nativeGet: 0, requests: [] };
  class DOMException extends Error {
    constructor(message, name) {
      super(message);
      this.name = name;
    }
  }
  class CredentialsContainer {}
  CredentialsContainer.prototype.create = async function () {
    calls.nativeCreate++;
    return "native-create";
  };
  CredentialsContainer.prototype.get = async function () {
    calls.nativeGet++;
    return "native-get";
  };
  class PublicKeyCredential {}
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => false;
  class AuthenticatorAttestationResponse {}
  class AuthenticatorAssertionResponse {}
  const window = {
    isSecureContext: true,
    addEventListener: (type, fn) => {
      if (type === "message") listeners.push(fn);
    },
    postMessage(data) {
      setImmediate(() => {
        for (const fn of listeners) fn({ source: window, data });
        if (typeof data === "string" && data.startsWith("nyx-req:")) {
          const req = JSON.parse(data.slice(8));
          calls.requests.push(req);
          const res = respond(req);
          if (res) window.postMessage("nyx-res:" + JSON.stringify({ id: req.id, ...res }));
        }
      });
    },
  };
  const ctx = {
    window,
    location: { origin: "https://example.com" },
    CredentialsContainer,
    PublicKeyCredential,
    AuthenticatorAttestationResponse,
    AuthenticatorAssertionResponse,
    DOMException,
    ArrayBuffer,
    Uint8Array,
    setTimeout,
    clearTimeout,
    JSON,
    Math,
    Object,
    Array,
    Promise,
    Error,
    TypeError,
  };
  vm.createContext(ctx);
  vm.runInContext(SHIM, ctx);
  const container = new CredentialsContainer();
  return { ctx, calls, container };
}

const challenge = new Uint8Array(32).fill(9);

test("create returns a PublicKeyCredential-shaped object with spec toJSON", async () => {
  const { ctx, calls, container } = sandbox((req) => {
    assert.equal(req.op, "create");
    assert.equal(req.options.user.id, "AQI");
    assert.equal(req.options.challenge, Buffer.from(challenge).toString("base64url"));
    return {
      ok: true,
      result: {
        id: "Y3JlZA",
        clientDataJSON: "e30",
        attestationObject: "AAEC",
        authenticatorData: "AwQF",
        publicKey: "BgcI",
        alg: -7,
      },
    };
  });
  const cred = await container.create({
    publicKey: {
      rp: { name: "Example" },
      user: { id: new Uint8Array([1, 2]), name: "a", displayName: "A" },
      challenge,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    },
  });
  assert.equal(calls.nativeCreate, 0);
  assert.ok(cred instanceof ctx.PublicKeyCredential);
  assert.ok(cred.response instanceof ctx.AuthenticatorAttestationResponse);
  assert.equal(cred.id, "Y3JlZA");
  assert.deepEqual([...new Uint8Array(cred.rawId)], [...Buffer.from("cred")]);
  assert.equal(cred.response.getPublicKeyAlgorithm(), -7);
  assert.deepEqual([...new Uint8Array(cred.response.getPublicKey())], [6, 7, 8]);
  const json = JSON.parse(JSON.stringify(cred));
  assert.equal(json.rawId, "Y3JlZA");
  assert.equal(json.response.attestationObject, "AAEC");
  assert.equal(json.response.publicKeyAlgorithm, -7);
  assert.equal(JSON.stringify(cred.getClientExtensionResults()), "{}");
});

test("get maps user handles and denial errors", async () => {
  const ok = sandbox(() => ({
    ok: true,
    result: { id: "AAAA", clientDataJSON: "e30", authenticatorData: "AQ", signature: "Ag", userHandle: "AQID" },
  }));
  const cred = await ok.container.get({ publicKey: { challenge } });
  assert.ok(cred.response instanceof ok.ctx.AuthenticatorAssertionResponse);
  assert.deepEqual([...new Uint8Array(cred.response.userHandle)], [1, 2, 3]);

  const denied = sandbox(() => ({ ok: false, fallback: false, name: "NotAllowedError" }));
  await assert.rejects(denied.container.get({ publicKey: { challenge } }), (e) => e.name === "NotAllowedError");
  assert.equal(denied.calls.nativeGet, 0, "a denial must not silently fall through to another authenticator");

  const exists = sandbox(() => ({ ok: false, fallback: false, name: "InvalidStateError" }));
  await assert.rejects(
    exists.container.create({ publicKey: { challenge, user: { id: new Uint8Array([1]) }, pubKeyCredParams: [] } }),
    (e) => e.name === "InvalidStateError",
  );
});

test("falls back to the native implementation when Nyx cannot help", async () => {
  const fb = sandbox(() => ({ ok: false, fallback: true, name: "NotAllowedError" }));
  assert.equal(await fb.container.get({ publicKey: { challenge } }), "native-get");
  assert.equal(fb.calls.nativeGet, 1);

  const cond = sandbox(() => assert.fail("conditional mediation must not reach Nyx"));
  assert.equal(await cond.container.get({ mediation: "conditional", publicKey: { challenge } }), "native-get");

  const pw = sandbox(() => assert.fail("non-WebAuthn requests must not reach Nyx"));
  assert.equal(await pw.container.get({ password: true }), "native-get");
});

test("abort signals reject with AbortError", async () => {
  const { container } = sandbox(() => null);
  const ac = new AbortController();
  const p = container.get({ publicKey: { challenge }, signal: ac.signal });
  ac.abort();
  await assert.rejects(p, (e) => e.name === "AbortError");
});

test("platform authenticator availability reflects Nyx and times out quietly", async () => {
  const yes = sandbox(() => ({ ok: true, result: { available: true } }));
  assert.equal(await yes.ctx.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(), true);
  const silent = sandbox(() => null);
  assert.equal(await silent.ctx.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(), false);
});
