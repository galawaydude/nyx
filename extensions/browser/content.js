"use strict";

(() => {
  const isTop = window === window.top;
  if (!isTop) {
    let sameSite = false;
    try {
      sameSite = window.top.location.origin === location.origin;
    } catch (_) {}
    if (!sameSite) return;
  }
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
    if (!isTop || event.source !== window || typeof event.data !== "string" || !event.data.startsWith(L.REQ_PREFIX)) return;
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

  const typed = new WeakSet();
  const RECAPTURE_MS = 10000;
  const PAGEHIDE_INTENT_MS = 3000;
  let lastButtonAt = 0;
  let captured = null;
  let lastCapture = { key: null, at: 0 };
  let watchTimer = null;
  let bar = null;

  function scanWithValues(scope) {
    const scanned = scanFields(scope);
    scanned.fields.forEach((f, i) => {
      f.value = scanned.inputs[i].value;
    });
    return scanned;
  }

  function captureFrom(scope, requireTyped) {
    let scanned = scanWithValues(scope);
    let cap = L.buildCapture(scanned.fields);
    if (!cap && scope !== document) {
      scanned = scanWithValues(document);
      cap = L.buildCapture(scanned.fields);
    }
    if (!cap) {
      const user = L.usernameStep(scanned.fields);
      if (user) send({ type: "remember-username", username: user });
      return;
    }
    const input = scanned.inputs[cap.fieldIndex];
    if (requireTyped && !typed.has(input)) return;
    if (!cap.username && scope !== document) {
      const whole = L.buildCapture(scanWithValues(document).fields);
      if (whole && whole.password === cap.password && whole.username) cap.username = whole.username;
    }
    const key = cap.kind + "\u0000" + cap.username + "\u0000" + cap.password;
    const now = Date.now();
    if (key === lastCapture.key && now - lastCapture.at < RECAPTURE_MS) return;
    lastCapture = { key, at: now };
    captured = { input: new WeakRef(input), value: input.value };
    send({ type: "capture", kind: cap.kind, username: cap.username, password: cap.password });
  }

  function buttonInfo(el) {
    const type = el instanceof HTMLButtonElement || el instanceof HTMLInputElement ? (el.type || "").toLowerCase() : "";
    const text =
      (el instanceof HTMLInputElement ? el.value : el.innerText) || el.getAttribute("aria-label") || el.title || "";
    return { type, text: String(text).slice(0, 120) };
  }

  document.addEventListener(
    "input",
    (e) => {
      if (e.isTrusted && e.target instanceof HTMLInputElement && e.target.type === "password") typed.add(e.target);
    },
    true,
  );

  document.addEventListener(
    "submit",
    (e) => {
      if (e.isTrusted && e.target instanceof HTMLFormElement) captureFrom(e.target, false);
    },
    true,
  );

  document.addEventListener(
    "keydown",
    (e) => {
      if (e.isTrusted && e.key === "Enter" && e.target instanceof HTMLInputElement) {
        captureFrom(e.target.form || document, false);
      }
    },
    true,
  );

  document.addEventListener(
    "click",
    (e) => {
      if (!e.isTrusted || !(e.target instanceof Element)) return;
      const el = e.target.closest(
        "button, input[type=submit], input[type=button], input[type=image], [role=button], a",
      );
      if (!el) return;
      const info = buttonInfo(el);
      if (el.tagName !== "A" && L.isButtonIntent(info)) lastButtonAt = Date.now();
      if (L.isSubmitLike(info)) captureFrom(el.closest("form") || document, false);
    },
    true,
  );

  window.addEventListener(
    "pagehide",
    () => {
      if (Date.now() - lastButtonAt < PAGEHIDE_INTENT_MS) captureFrom(document, true);
    },
    true,
  );

  function emptyVisiblePasswordIn(doc) {
    return Array.from(doc.querySelectorAll("input[type=password]")).some((el) => !el.value && visible(el));
  }

  function hasEmptyVisiblePassword() {
    if (emptyVisiblePasswordIn(document)) return true;
    for (const frame of document.querySelectorAll("iframe")) {
      let doc = null;
      try {
        doc = frame.contentDocument;
      } catch (_) {}
      if (doc && visible(frame) && emptyVisiblePasswordIn(doc)) return true;
    }
    return false;
  }

  function capturedState() {
    const input = captured && captured.input.deref();
    return {
      capturedConnected: !!input && input.isConnected,
      capturedVisible: !!input && input.isConnected && visible(input),
      capturedValueSame: !!input && input.value === captured.value,
    };
  }

  function stopWatching() {
    if (watchTimer) clearTimeout(watchTimer);
    watchTimer = null;
  }

  function present(view) {
    if (isTop) showBar(view);
    else send({ type: "save-bar-relay", offerId: view.id });
  }

  function watchSamePage(view) {
    stopWatching();
    let ticks = 0;
    const tick = () => {
      watchTimer = null;
      const d = L.barDecision(Object.assign({ kind: view.kind, samePage: true }, capturedState()));
      if (d === "show") present(view);
      else if (d === "wait" && ++ticks < 60) watchTimer = setTimeout(tick, 500);
    };
    watchTimer = setTimeout(tick, 400);
  }

  const BAR_CSS = `
    :host { all: initial; }
    .card { box-sizing: border-box; width: 340px; max-width: calc(100vw - 32px); padding: 14px 14px 12px;
      border-radius: 12px; background: #ffffff; color: #1b1a22; border: 1px solid rgba(23, 20, 42, 0.12);
      box-shadow: 0 12px 32px rgba(23, 20, 42, 0.22); font: 13px/1.4 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      animation: in 160ms ease-out; }
    @keyframes in { from { opacity: 0; transform: translateY(-6px); } to { opacity: 1; transform: none; } }
    @media (prefers-reduced-motion: reduce) { .card { animation: none; } }
    .head { display: flex; gap: 10px; align-items: flex-start; }
    .logo { flex: none; width: 28px; height: 28px; }
    .text { flex: 1; min-width: 0; }
    .title { font-weight: 600; overflow-wrap: anywhere; }
    .detail { color: #5d5a6e; overflow-wrap: anywhere; margin-top: 2px; }
    .close { flex: none; border: 0; background: none; color: #5d5a6e; font: inherit; font-size: 18px; line-height: 1;
      cursor: pointer; padding: 2px 4px; border-radius: 6px; }
    .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
    button.act { font: inherit; border-radius: 8px; padding: 6px 12px; cursor: pointer; border: 1px solid rgba(23, 20, 42, 0.18);
      background: transparent; color: inherit; }
    button.primary { background: #3b2f86; border-color: #3b2f86; color: #ffffff; font-weight: 600; }
    button.link { border-color: transparent; color: #5d5a6e; padding-left: 4px; padding-right: 4px; }
    button:focus-visible { outline: 2px solid #7c6cf0; outline-offset: 2px; }
    button:disabled { opacity: 0.6; cursor: default; }
    .msg { margin-top: 8px; color: #5d5a6e; }
    .msg:empty { display: none; }
    @media (prefers-color-scheme: dark) {
      .card { background: #1f1c2e; color: #ece6ff; border-color: rgba(236, 230, 255, 0.14); box-shadow: 0 12px 32px rgba(0, 0, 0, 0.5); }
      .detail, .close, .msg, button.link { color: #b3abd6; }
      button.act { border-color: rgba(236, 230, 255, 0.2); }
      button.primary { background: #ece6ff; border-color: #ece6ff; color: #17142a; }
    }
  `;

  const LOGO =
    '<svg xmlns="http://www.w3.org/2000/svg" class="logo" viewBox="0 0 128 128" aria-hidden="true"><defs><mask id="c"><rect width="128" height="128" fill="black"/>' +
    '<circle cx="62" cy="64" r="38" fill="white"/><circle cx="82" cy="52" r="34" fill="black"/></mask></defs>' +
    '<rect x="4" y="4" width="120" height="120" rx="28" fill="#17142a"/><rect width="128" height="128" fill="#ece6ff" mask="url(#c)"/>' +
    '<circle cx="88" cy="42" r="5" fill="#ece6ff"/></svg>';

  function removeBar() {
    stopWatching();
    if (bar) bar.host.remove();
    bar = null;
  }

  function el(tag, className, text) {
    const e = document.createElement(tag);
    if (className) e.className = className;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function showBar(view) {
    removeBar();
    const host = document.createElement("nyx-save-prompt");
    for (const [k, v] of [
      ["all", "initial"],
      ["position", "fixed"],
      ["top", "16px"],
      ["right", "16px"],
      ["z-index", "2147483647"],
      ["display", "block"],
    ]) {
      host.style.setProperty(k, v, "important");
    }
    const root = host.attachShadow({ mode: "closed" });
    const style = el("style");
    style.textContent = BAR_CSS;
    const card = el("div", "card");
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-label", "Nyx");
    const head = el("div", "head");
    const logo = new DOMParser().parseFromString(LOGO, "image/svg+xml").documentElement;
    const textBox = el("div", "text");
    const title = el("div", "title");
    const detail = el("div", "detail");
    textBox.append(title, detail);
    const close = el("button", "close", "×");
    close.type = "button";
    close.setAttribute("aria-label", "Close");
    head.append(document.importNode(logo, true), textBox, close);
    const actions = el("div", "actions");
    const primary = el("button", "act primary");
    const later = el("button", "act", "Not now");
    const never = el("button", "act link", "Never for this site");
    for (const b of [primary, later, never]) b.type = "button";
    actions.append(primary, later, never);
    const msg = el("div", "msg");
    msg.setAttribute("role", "status");
    card.append(head, actions, msg);
    root.append(style, card);

    const state = { view };
    const render = () => {
      const t = L.barText(state.view);
      title.textContent = t.title;
      detail.textContent = t.detail;
      primary.textContent = t.action;
    };
    render();

    const finish = (text) => {
      actions.remove();
      close.remove();
      msg.textContent = text;
      setTimeout(() => {
        if (bar && bar.host === host) removeBar();
      }, 2200);
    };

    const act = async (action, e) => {
      if (!e.isTrusted) return;
      for (const b of [primary, later, never]) b.disabled = true;
      msg.textContent = "";
      const r = await send({ type: "save-bar-decision", offerId: state.view.id, action });
      for (const b of [primary, later, never]) b.disabled = false;
      if (r && r.ok) {
        const done = r.result && r.result.done;
        if (done === "dismissed") return removeBar();
        if (done === "saved") return finish("Saved to Nyx.");
        if (done === "updated") return finish("Password updated in Nyx.");
        if (done === "never") return finish(`Nyx won't offer to save logins on ${L.hostOf(state.view.origin)}.`);
        if (done === "unchanged") return finish("This login is already in Nyx.");
        if (done === "rechecked" && r.result.offer) {
          state.view = r.result.offer;
          return render();
        }
        return removeBar();
      }
      const code = r && r.error && r.error.code;
      if (code === "expired") return finish("This login is no longer waiting to be saved.");
      if (code === "locked") {
        if (r.offer) state.view = r.offer;
        render();
        msg.textContent = "Nyx is still locked. Run `nyx unlock`, then try again.";
        return;
      }
      if (code === "daemon-unavailable" || code === "timeout") {
        msg.textContent = "Nyx isn't responding. Check that it's running.";
        return;
      }
      msg.textContent = (r && r.error && r.error.message) || "Couldn't save this login.";
    };

    primary.addEventListener("click", (e) => act("save", e));
    later.addEventListener("click", (e) => act("dismiss", e));
    never.addEventListener("click", (e) => act("never", e));
    close.addEventListener("click", (e) => {
      if (e.isTrusted) removeBar();
    });
    card.addEventListener("keydown", (e) => {
      if (e.isTrusted && e.key === "Escape") removeBar();
    });

    (document.documentElement || document.body).append(host);
    bar = { host, offerId: view.id };
  }

  api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!sender || sender.id !== api.runtime.id || sender.tab || !msg) return false;
    if (msg.type === "nyx-fill-probe") {
      sendResponse({ ready: msg.origin === location.origin && hasLoginField() });
      return false;
    }
    if (msg.type === "nyx-fill") {
      sendResponse({ filled: fill(msg) });
      return false;
    }
    if (msg.type === "nyx-save-offer" && msg.offer && typeof msg.offer.id === "string") {
      if (isTop && msg.show) {
        if (!bar || bar.offerId !== msg.offer.id) showBar(msg.offer);
      } else if (!bar || bar.offerId !== msg.offer.id) watchSamePage(msg.offer);
    }
    return false;
  });

  function hasLoginField() {
    const pick = L.pickLoginFields(scanFields().fields);
    return pick.password !== null || pick.username !== null || pick.otp !== null;
  }

  function whenReady(fn) {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", fn, { once: true });
    else fn();
  }

  if (!isTop) {
    whenReady(() => send({ type: "frame-hello" }));
    return;
  }

  whenReady(() =>
    setTimeout(async () => {
      const r = await send({ type: "save-bar-state" });
      const view = r && r.ok && r.result && r.result.offer;
      if (!view || (bar && bar.offerId === view.id)) return;
      const d = L.barDecision({ kind: view.kind, samePage: false, emptyPasswordVisible: hasEmptyVisiblePassword() });
      if (d === "show") showBar(view);
    }, 300),
  );
})();
