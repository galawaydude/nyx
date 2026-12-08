(() => {
  "use strict";
  if (!window.isSecureContext || typeof CredentialsContainer === "undefined" || typeof PublicKeyCredential === "undefined") {
    return;
  }

  const REQ = "nyx-req:";
  const RES = "nyx-res:";
  const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const nativeCreate = CredentialsContainer.prototype.create;
  const nativeGet = CredentialsContainer.prototype.get;
  const nativeUvpa = PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable;
  const waiting = new Map();
  let seq = 0;

  function bytesOf(src) {
    if (src instanceof ArrayBuffer) return new Uint8Array(src);
    if (ArrayBuffer.isView(src)) return new Uint8Array(src.buffer, src.byteOffset, src.byteLength);
    return null;
  }

  function enc(src) {
    const bytes = bytesOf(src);
    if (!bytes) return undefined;
    let out = "";
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += ALPHABET[(n >> 18) & 63] + ALPHABET[(n >> 12) & 63] + ALPHABET[(n >> 6) & 63] + ALPHABET[n & 63];
    }
    const rest = bytes.length - i;
    if (rest === 1) {
      const n = bytes[i] << 16;
      out += ALPHABET[(n >> 18) & 63] + ALPHABET[(n >> 12) & 63];
    } else if (rest === 2) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out += ALPHABET[(n >> 18) & 63] + ALPHABET[(n >> 12) & 63] + ALPHABET[(n >> 6) & 63];
    }
    return out;
  }

  function dec(str) {
    const out = new Uint8Array(Math.floor((str.length * 3) / 4));
    let bits = 0;
    let acc = 0;
    let j = 0;
    for (let i = 0; i < str.length; i++) {
      const v = ALPHABET.indexOf(str[i]);
      if (v < 0) throw new TypeError("bad base64url");
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[j++] = (acc >> bits) & 0xff;
      }
    }
    return out.slice(0, j).buffer;
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window || typeof event.data !== "string" || !event.data.startsWith(RES)) return;
    let msg;
    try {
      msg = JSON.parse(event.data.slice(RES.length));
    } catch (_) {
      return;
    }
    const w = msg && waiting.get(msg.id);
    if (!w) return;
    waiting.delete(msg.id);
    w(msg);
  });

  function ask(op, options, signal, timeoutMs) {
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) {
        reject(new DOMException("The operation was aborted.", "AbortError"));
        return;
      }
      const id = "n" + ++seq + "-" + Math.random().toString(36).slice(2, 10);
      const timer = setTimeout(() => {
        if (waiting.delete(id)) reject(new Error("timeout"));
      }, timeoutMs);
      waiting.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      if (signal) {
        signal.addEventListener(
          "abort",
          () => {
            if (waiting.delete(id)) {
              clearTimeout(timer);
              reject(new DOMException("The operation was aborted.", "AbortError"));
            }
          },
          { once: true },
        );
      }
      window.postMessage(REQ + JSON.stringify({ id, op, options }), location.origin);
    });
  }

  function creds(list) {
    if (!Array.isArray(list)) return undefined;
    return list.map((c) => ({ type: c && c.type, id: enc(c && c.id) }));
  }

  function plainCreate(pk) {
    return {
      rp: pk.rp ? { id: pk.rp.id, name: pk.rp.name } : {},
      user: pk.user ? { id: enc(pk.user.id), name: pk.user.name, displayName: pk.user.displayName } : {},
      challenge: enc(pk.challenge),
      pubKeyCredParams: Array.isArray(pk.pubKeyCredParams)
        ? pk.pubKeyCredParams.map((p) => ({ type: p && p.type, alg: p && p.alg }))
        : [],
      excludeCredentials: creds(pk.excludeCredentials),
    };
  }

  function plainGet(pk) {
    return { rpId: pk.rpId, challenge: enc(pk.challenge), allowCredentials: creds(pk.allowCredentials) };
  }

  function define(obj, props) {
    for (const [k, v] of Object.entries(props)) {
      Object.defineProperty(obj, k, { value: v, enumerable: typeof v !== "function", configurable: true });
    }
    return obj;
  }

  function credential(r, response, responseJson) {
    const cred = Object.create(PublicKeyCredential.prototype);
    return define(cred, {
      id: r.id,
      rawId: dec(r.id),
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: r.id,
        rawId: r.id,
        type: "public-key",
        authenticatorAttachment: "platform",
        clientExtensionResults: {},
        response: responseJson,
      }),
    });
  }

  function attestationCredential(r) {
    const response = Object.create(AuthenticatorAttestationResponse.prototype);
    define(response, {
      clientDataJSON: dec(r.clientDataJSON),
      attestationObject: dec(r.attestationObject),
      getAuthenticatorData: () => dec(r.authenticatorData),
      getPublicKey: () => dec(r.publicKey),
      getPublicKeyAlgorithm: () => r.alg,
      getTransports: () => ["internal"],
    });
    return credential(r, response, {
      clientDataJSON: r.clientDataJSON,
      attestationObject: r.attestationObject,
      authenticatorData: r.authenticatorData,
      publicKey: r.publicKey,
      publicKeyAlgorithm: r.alg,
      transports: ["internal"],
    });
  }

  function assertionCredential(r) {
    const response = Object.create(AuthenticatorAssertionResponse.prototype);
    define(response, {
      clientDataJSON: dec(r.clientDataJSON),
      authenticatorData: dec(r.authenticatorData),
      signature: dec(r.signature),
      userHandle: r.userHandle ? dec(r.userHandle) : null,
    });
    return credential(r, response, {
      clientDataJSON: r.clientDataJSON,
      authenticatorData: r.authenticatorData,
      signature: r.signature,
      userHandle: r.userHandle || undefined,
    });
  }

  function wrap(nativeFn, op, plain, build) {
    return function (options) {
      const pk = options && options.publicKey;
      if (!pk || options.mediation === "conditional") return nativeFn.apply(this, arguments);
      const self = this;
      const args = arguments;
      return (async () => {
        let msg;
        try {
          msg = await ask(op, plain(pk), options.signal, 90000);
        } catch (e) {
          if (e && e.name === "AbortError") throw e;
          return nativeFn.apply(self, args);
        }
        if (msg.ok) return build(msg.result);
        if (msg.fallback) return nativeFn.apply(self, args);
        throw new DOMException(
          msg.name === "InvalidStateError"
            ? "A matching credential is already registered."
            : "The operation either timed out or was not allowed.",
          msg.name === "InvalidStateError" ? "InvalidStateError" : "NotAllowedError",
        );
      })();
    };
  }

  CredentialsContainer.prototype.create = wrap(nativeCreate, "create", plainCreate, attestationCredential);
  CredentialsContainer.prototype.get = wrap(nativeGet, "get", plainGet, assertionCredential);
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async function () {
    try {
      const msg = await ask("available", null, undefined, 1500);
      if (msg.ok && msg.result.available) return true;
    } catch (_) {}
    return nativeUvpa ? nativeUvpa.call(PublicKeyCredential) : false;
  };
})();
