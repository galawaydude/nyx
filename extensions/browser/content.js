"use strict";

(() => {
  if (window !== window.top) return;
  const api = globalThis.browser ?? globalThis.chrome;
  const L = globalThis.NyxLib;
  if (!api || !L) return;

  const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;

  function send(msg) {
    return api.runtime.sendMessage(msg).catch(() => ({
      ok: false,
      error: { code: "daemon-unavailable", message: "Nyx extension is not reachable" },
    }));
  }

  function reply(id, body) {
    window.postMessage(L.RES_PREFIX + JSON.stringify(Object.assign({ id }, body)), location.origin);
  }

  function failure(error) {
    const code = (error && error.code) || "internal";
    const c = L.classifyError(code);
    return { ok: false, fallback: c.fallback, name: c.name };
  }

  async function sha256(textValue) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(textValue));
    return L.b64urlEncode(new Uint8Array(digest));
  }

  function userHandleBytes(handle) {
    if (typeof handle !== "string" || handle.length === 0) return null;
    try {
      return L.b64urlEncode(L.b64urlDecode(handle));
    } catch (_) {
      return L.b64urlEncode(new TextEncoder().encode(handle));
    }
  }

  async function doCreate(opts) {
    const prep = L.prepareCreate(opts, location.hostname);
    if (!prep.ok) return { ok: false, fallback: true, name: "NotAllowedError" };
    const cdj = L.clientDataJSON("webauthn.create", prep.challenge, location.origin);
    const r = await send({ type: "passkey-create", request: prep.request, clientDataHash: await sha256(cdj) });
    if (!r.ok) return failure(r.error);
    return {
      ok: true,
      result: {
        id: r.result.credential_id,
        clientDataJSON: L.b64urlEncode(new TextEncoder().encode(cdj)),
        attestationObject: r.result.attestation_object,
        authenticatorData: r.result.authenticator_data,
        publicKey: r.result.public_key_spki,
        alg: r.result.alg,
      },
    };
  }

  async function doGet(opts) {
    const prep = L.prepareGet(opts, location.hostname);
    if (!prep.ok) return { ok: false, fallback: true, name: "NotAllowedError" };
    const cdj = L.clientDataJSON("webauthn.get", prep.challenge, location.origin);
    const r = await send({ type: "passkey-get", rpId: prep.rpId, allow: prep.allow, clientDataHash: await sha256(cdj) });
    if (!r.ok) return failure(r.error);
    return {
      ok: true,
      result: {
        id: r.result.credential_id,
        clientDataJSON: L.b64urlEncode(new TextEncoder().encode(cdj)),
        authenticatorData: r.result.authenticator_data,
        signature: r.result.signature,
        userHandle: userHandleBytes(r.result.user_handle),
      },
    };
  }

  window.addEventListener("message", async (event) => {
    if (event.source !== window || typeof event.data !== "string" || !event.data.startsWith(L.REQ_PREFIX)) return;
    let msg;
    try {
      msg = JSON.parse(event.data.slice(L.REQ_PREFIX.length));
    } catch (_) {
      return;
    }
    if (!msg || typeof msg.id !== "string" || msg.id.length > 64) return;
    let out;
    try {
      if (msg.op === "create") out = await doCreate(msg.options);
      else if (msg.op === "get") out = await doGet(msg.options);
      else if (msg.op === "available") {
        const r = await send({ type: "available" });
        out = { ok: true, result: { available: !!(r.ok && r.result.available) } };
      } else return;
    } catch (_) {
      out = { ok: false, fallback: true, name: "NotAllowedError" };
    }
    reply(msg.id, out);
  });

  function labelFor(el) {
    if (el.labels && el.labels.length) return el.labels[0].textContent || "";
    return el.getAttribute("aria-label") || "";
  }

  function visible(el) {
    if (!el.isConnected || el.type === "hidden") return false;
    const style = getComputedStyle(el);
    if (style.visibility === "hidden" || style.display === "none" || Number(style.opacity) === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width >= 4 && rect.height >= 4;
  }

  function scanFields(scope) {
    const inputs = Array.from((scope || document).querySelectorAll("input"));
    const forms = Array.from(document.forms);
    return {
      inputs,
      fields: inputs.map((el, index) => ({
        index,
        type: (el.getAttribute("type") || "").toLowerCase() || "text",
        autocomplete: (el.getAttribute("autocomplete") || "").toLowerCase().trim(),
        name: el.name || "",
        id: el.id || "",
        placeholder: el.placeholder || "",
        label: labelFor(el),
        maxLength: el.maxLength > 0 ? el.maxLength : 0,
        visible: visible(el),
        disabled: el.disabled,
        readOnly: el.readOnly,
        form: el.form ? forms.indexOf(el.form) : -1,
      })),
    };
  }

  function setValue(el, v) {
    el.focus();
    valueSetter.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fill(msg) {
    if (msg.origin !== location.origin) return false;
    const { inputs, fields } = scanFields();
    const pick = L.pickLoginFields(fields);
    let filled = false;
    if (pick.username !== null && msg.username) {
      setValue(inputs[pick.username], msg.username);
      filled = true;
    }
    if (pick.password !== null && msg.password) {
      setValue(inputs[pick.password], msg.password);
      filled = true;
    }
    if (pick.otp !== null && msg.totp && pick.password === null) {
      setValue(inputs[pick.otp], msg.totp);
      filled = true;
    }
    return filled;
  }

  api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!sender || sender.id !== api.runtime.id || sender.tab || !msg || msg.type !== "nyx-fill") return false;
    sendResponse({ filled: fill(msg) });
    return false;
  });

  let lastOffered = null;

  function offerFrom(scope) {
    const { inputs, fields } = scanFields(scope);
    const pwIndex = fields.findIndex((f) => f.type === "password" && inputs[f.index].value);
    if (pwIndex < 0) return;
    const newPw = fields.find((f) => f.type === "password" && f.autocomplete === "new-password" && inputs[f.index].value);
    const pwField = newPw || fields[pwIndex];
    const password = inputs[pwField.index].value;
    if (!password || password.length > 4096) return;
    const pick = L.pickLoginFields(fields.map((f) => Object.assign({}, f, { visible: true })));
    const username = pick.username !== null ? inputs[pick.username].value : "";
    const key = username + "\u0000" + password;
    if (key === lastOffered) return;
    lastOffered = key;
    send({ type: "offer-save", username, password });
  }

  document.addEventListener(
    "submit",
    (e) => {
      if (e.isTrusted && e.target instanceof HTMLFormElement) offerFrom(e.target);
    },
    true,
  );

  document.addEventListener(
    "keydown",
    (e) => {
      if (e.isTrusted && e.key === "Enter" && e.target instanceof HTMLInputElement && e.target.type === "password") {
        offerFrom(e.target.form || document);
      }
    },
    true,
  );

  document.addEventListener(
    "click",
    (e) => {
      if (!e.isTrusted) return;
      const btn = e.target instanceof Element ? e.target.closest("button, input[type=submit]") : null;
      if (btn && (btn.type === "submit" || btn.closest("form"))) offerFrom(btn.closest("form") || document);
    },
    true,
  );
})();
