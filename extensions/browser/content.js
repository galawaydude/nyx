"use strict";

(() => {
  if (self.origin !== location.origin) return;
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
  const UNREACHABLE = { ok: false, error: { code: "daemon-unavailable", message: "Nyx extension is not reachable" } };

  function send(msg) {
    try {
      return api.runtime.sendMessage(msg).then(
        (r) => r || UNREACHABLE,
        () => UNREACHABLE,
      );
    } catch (_) {
      return Promise.resolve(UNREACHABLE);
    }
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

  function userIsActive() {
    const ua = navigator.userActivation;
    return !ua || ua.isActive;
  }

  if (isTop) {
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
        if ((msg.op === "create" || msg.op === "get") && !userIsActive()) {
          out = { ok: false, fallback: true, name: "NotAllowedError" };
        } else if (msg.op === "create") out = await doCreate(msg.options);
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
  }

  const SKIP_TYPES = new Set([
    "hidden", "submit", "button", "checkbox", "radio", "file", "image", "reset", "range", "color",
    "date", "datetime-local", "month", "week", "time",
  ]);
  const everPassword = new WeakSet();
  const typed = new WeakSet();
  const typedValue = new WeakMap();
  const formIds = new WeakMap();
  let nextFormId = 1;

  function shadowRootOf(el) {
    if (el.shadowRoot) return el.shadowRoot;
    if (!el.localName || !el.localName.includes("-")) return null;
    try {
      if (api.dom && typeof api.dom.openOrClosedShadowRoot === "function") return api.dom.openOrClosedShadowRoot(el) || null;
    } catch (_) {}
    try {
      return el.openOrClosedShadowRoot || null;
    } catch (_) {
      return null;
    }
  }

  const handlers = [];
  const closedHosts = new WeakSet();

  function on(type, fn) {
    const handled = new WeakSet();
    const wrapped = (e) => {
      if (handled.has(e)) return;
      const path = typeof e.composedPath === "function" ? e.composedPath() : [];
      if (path.length && closedHosts.has(path[0])) return;
      handled.add(e);
      fn(e);
    };
    handlers.push([type, wrapped]);
    document.addEventListener(type, wrapped, true);
  }

  function watchRoot(host, root) {
    if (closedHosts.has(host)) return;
    closedHosts.add(host);
    for (const [type, fn] of handlers) root.addEventListener(type, fn, true);
  }

  function enterClosed(t) {
    let cur = t;
    for (let i = 0; i < 8 && cur instanceof Element; i++) {
      const sr = shadowRootOf(cur);
      if (!sr) break;
      if (sr !== cur.shadowRoot) watchRoot(cur, sr);
      if (!sr.activeElement) break;
      cur = sr.activeElement;
    }
    return cur;
  }

  function collectInputs(root, out, depth) {
    for (const input of root.querySelectorAll("input")) {
      const t = (input.getAttribute("type") || "").toLowerCase();
      if (!SKIP_TYPES.has(t)) out.push(input);
    }
    if (depth >= 4) return;
    for (const el of root.querySelectorAll("*")) {
      if (el.localName.startsWith("nyx-")) continue;
      const sr = shadowRootOf(el);
      if (!sr) continue;
      if (sr !== el.shadowRoot) watchRoot(el, sr);
      collectInputs(sr, out, depth + 1);
    }
  }

  function composedParent(n) {
    return n.parentNode || (n instanceof ShadowRoot ? n.host : null);
  }

  function formOf(el) {
    if (el.form) return el.form;
    for (let n = composedParent(el); n; n = composedParent(n)) {
      if (n instanceof HTMLFormElement) return n;
    }
    return null;
  }

  function groupOf(el) {
    const f = formOf(el);
    if (!f) return 0;
    if (!formIds.has(f)) formIds.set(f, nextFormId++);
    return formIds.get(f);
  }

  function labelFor(el) {
    if (el.labels && el.labels.length) return el.labels[0].textContent || "";
    return el.getAttribute("aria-label") || "";
  }

  function visible(el) {
    if (!el.isConnected) return false;
    if (typeof el.checkVisibility === "function" && !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) {
      return false;
    }
    const style = getComputedStyle(el);
    if (style.visibility === "hidden" || style.display === "none" || Number(style.opacity) === 0) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width < 4 || rect.height < 4) return false;
    const docWidth = Math.max(document.documentElement.scrollWidth, window.innerWidth);
    if (rect.right + window.scrollX <= 0 || rect.bottom + window.scrollY <= 0 || rect.left + window.scrollX >= docWidth) return false;
    if (el.getAttribute("aria-hidden") === "true" && el.tabIndex < 0) return false;
    return true;
  }

  function describe(el, index) {
    const typeAttr = (el.getAttribute("type") || "").toLowerCase() || "text";
    if (typeAttr === "password") everPassword.add(el);
    return {
      index,
      type: everPassword.has(el) ? "password" : typeAttr,
      autocomplete: (el.getAttribute("autocomplete") || "").toLowerCase().trim(),
      name: el.name || "",
      id: el.id || "",
      placeholder: el.placeholder || "",
      label: labelFor(el),
      role: (el.getAttribute("role") || "").toLowerCase(),
      maxLength: el.maxLength > 0 ? el.maxLength : 0,
      visible: visible(el),
      disabled: el.disabled,
      readOnly: el.readOnly,
      form: groupOf(el),
    };
  }

  function scanFields(scope) {
    const inputs = [];
    collectInputs(scope || document, inputs, 0);
    return { inputs, fields: inputs.map(describe) };
  }

  function scanWithValues(scope, useCache) {
    const scanned = scanFields(scope);
    scanned.fields.forEach((f, i) => {
      const input = scanned.inputs[i];
      f.value = input.value || (useCache && f.type === "password" ? typedValue.get(input) || "" : input.value);
    });
    return scanned;
  }

  function deepActiveElement() {
    let a = document.activeElement;
    for (let i = 0; i < 8 && a; i++) {
      const sr = shadowRootOf(a);
      if (!sr || !sr.activeElement) break;
      a = sr.activeElement;
    }
    return a;
  }

  function fire(el, type) {
    el.dispatchEvent(new KeyboardEvent(type, { bubbles: true, cancelable: true, composed: true }));
  }

  let filling = false;

  function setValue(el, value) {
    filling = true;
    try {
      el.focus({ preventScroll: true });
    } finally {
      filling = false;
    }
    fire(el, "keydown");
    fire(el, "keyup");
    valueSetter.call(el, value);
    el.dispatchEvent(new InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText" }));
    fire(el, "keydown");
    fire(el, "keyup");
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fillWith(cred, anchor) {
    const { inputs, fields } = scanFields();
    const anchorIndex = anchor ? inputs.indexOf(anchor) : -1;
    const pick = L.pickLoginFields(fields, anchorIndex >= 0 ? anchorIndex : undefined);
    let filled = false;
    if (anchor && anchorIndex >= 0 && cred.only === "otp") {
      if (cred.totp) {
        setValue(anchor, cred.totp);
        return true;
      }
      return false;
    }
    if (pick.username !== null && cred.username) {
      setValue(inputs[pick.username], cred.username);
      filled = true;
    }
    if (pick.password !== null && cred.password) {
      setValue(inputs[pick.password], cred.password);
      filled = true;
    }
    if (pick.otp !== null && cred.totp && pick.password === null) {
      setValue(inputs[pick.otp], cred.totp);
      filled = true;
    }
    return filled;
  }

  function fill(msg) {
    if (msg.origin !== location.origin) return false;
    const active = deepActiveElement();
    const anchor = active instanceof HTMLInputElement && L.fieldRole(describe(active, 0)) ? active : null;
    return fillWith(msg, anchor);
  }

  function hasLoginField() {
    const pick = L.pickLoginFields(scanFields().fields);
    return pick.password !== null || pick.username !== null || pick.otp !== null;
  }

  const RECAPTURE_MS = 10000;
  const PAGEHIDE_INTENT_MS = 3000;
  let lastButtonAt = 0;
  let captured = null;
  let lastCapture = { key: null, at: 0 };

  function captureFrom(scope, requireTyped) {
    let scanned = scanWithValues(scope, requireTyped);
    let cap = L.buildCapture(scanned.fields);
    if (!cap && scope !== document) {
      scanned = scanWithValues(document, requireTyped);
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
      const whole = L.buildCapture(scanWithValues(document, requireTyped).fields);
      if (whole && whole.password === cap.password && whole.username) cap.username = whole.username;
    }
    const key = cap.kind + "\u0000" + cap.username + "\u0000" + cap.password;
    const now = Date.now();
    if (key === lastCapture.key && now - lastCapture.at < RECAPTURE_MS) return;
    lastCapture = { key, at: now };
    captured = { input: new WeakRef(input), value: input.value };
    send({ type: "capture", kind: cap.kind, username: cap.username, password: cap.password });
  }

  function targetOf(e) {
    const path = typeof e.composedPath === "function" ? e.composedPath() : [];
    const t = path.length ? path[0] : e.target;
    if (t instanceof Element && !(t instanceof HTMLInputElement) && t.localName.includes("-") && !t.localName.startsWith("nyx-")) {
      return enterClosed(t);
    }
    return t;
  }

  const BUTTONISH = "button, input[type=submit], input[type=button], input[type=image], [role=button], a";

  function buttonFrom(e) {
    const path = typeof e.composedPath === "function" ? e.composedPath() : [e.target];
    const inner = targetOf(e);
    if (inner !== path[0] && inner instanceof Element) {
      const b = inner.closest(BUTTONISH);
      if (b) return b;
    }
    for (const n of path) {
      if (n instanceof Element && n.matches(BUTTONISH)) return n;
      if (n === document) break;
    }
    return null;
  }

  function buttonInfo(el) {
    const type = el instanceof HTMLButtonElement || el instanceof HTMLInputElement ? (el.type || "").toLowerCase() : "";
    const text =
      (el instanceof HTMLInputElement ? el.value : el.innerText) || el.getAttribute("aria-label") || el.title || "";
    return { type, text: String(text).slice(0, 120) };
  }

  function containerOf(el) {
    return formOf(el) || document;
  }

  function hasTypedPassword(scope) {
    const inputs = [];
    collectInputs(scope, inputs, 0);
    return inputs.some((i) => typed.has(i) && i.value);
  }

  function onButton(el) {
    const info = buttonInfo(el);
    const isLink = el.tagName === "A";
    if (!isLink && L.isButtonIntent(info)) lastButtonAt = Date.now();
    const scope = containerOf(el);
    if (L.isSubmitLike(info) || (!isLink && L.isButtonIntent(info) && hasTypedPassword(scope))) captureFrom(scope, false);
  }

  on("input", (e) => {
    const t = targetOf(e);
    if (!e.isTrusted || !(t instanceof HTMLInputElement)) return;
    if (t.type === "password") everPassword.add(t);
    if (everPassword.has(t)) {
      typed.add(t);
      typedValue.set(t, t.value);
    }
  });

  on("submit", (e) => {
    if (e.isTrusted && e.target instanceof HTMLFormElement) captureFrom(e.target, false);
  });

  on("keydown", (e) => {
    if (!e.isTrusted) return;
    const t = targetOf(e);
    if (e.key === "Enter" && t instanceof HTMLInputElement) {
      captureFrom(containerOf(t), false);
      return;
    }
    if ((e.key === "Enter" || e.key === " ") && t instanceof Element && t.matches("[role=button]")) onButton(t);
  });

  on("click", (e) => {
    if (!e.isTrusted) return;
    const el = buttonFrom(e);
    if (el && !(menu && el === menu.host) && !(bar && el === bar.host)) onButton(el);
  });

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

  const LOGO =
    '<svg xmlns="http://www.w3.org/2000/svg" class="logo" viewBox="0 0 128 128" aria-hidden="true"><defs><mask id="c"><rect width="128" height="128" fill="black"/>' +
    '<circle cx="62" cy="64" r="38" fill="white"/><circle cx="82" cy="52" r="34" fill="black"/></mask></defs>' +
    '<rect x="4" y="4" width="120" height="120" rx="28" fill="#17142a"/><rect width="128" height="128" fill="#ece6ff" mask="url(#c)"/>' +
    '<circle cx="88" cy="42" r="5" fill="#ece6ff"/></svg>';

  const BASE_CSS = `
    :host { all: initial; }
    * { box-sizing: border-box; }
    button { font: inherit; color: inherit; }
    button:focus-visible { outline: 2px solid #7c6cf0; outline-offset: 2px; }
    .logo { flex: none; }
  `;

  const BAR_CSS = `
    .card { width: 340px; max-width: calc(100vw - 32px); padding: 14px 14px 12px;
      border-radius: 12px; background: #ffffff; color: #1b1a22; border: 1px solid rgba(23, 20, 42, 0.12);
      box-shadow: 0 12px 32px rgba(23, 20, 42, 0.22); font: 13px/1.4 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      animation: in 160ms ease-out; }
    @keyframes in { from { opacity: 0; transform: translateY(-6px); } to { opacity: 1; transform: none; } }
    @media (prefers-reduced-motion: reduce) { .card { animation: none; } }
    .head { display: flex; gap: 10px; align-items: flex-start; }
    .head .logo { width: 28px; height: 28px; }
    .text { flex: 1; min-width: 0; }
    .title { font-weight: 600; overflow-wrap: anywhere; }
    .detail { color: #5d5a6e; overflow-wrap: anywhere; margin-top: 2px; }
    .close { flex: none; border: 0; background: none; color: #5d5a6e; font-size: 18px; line-height: 1;
      cursor: pointer; padding: 2px 4px; border-radius: 6px; }
    .actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
    button.act { border-radius: 8px; padding: 6px 12px; cursor: pointer; border: 1px solid rgba(23, 20, 42, 0.18);
      background: transparent; }
    button.primary { background: #3b2f86; border-color: #3b2f86; color: #ffffff; font-weight: 600; }
    button.link { border-color: transparent; color: #5d5a6e; padding-left: 4px; padding-right: 4px; }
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

  const MENU_CSS = `
    .menu { min-width: 260px; max-width: min(380px, calc(100vw - 16px)); max-height: 300px; overflow-y: auto;
      padding: 6px; border-radius: 10px; background: #ffffff; color: #1b1a22; border: 1px solid rgba(23, 20, 42, 0.14);
      box-shadow: 0 10px 28px rgba(23, 20, 42, 0.22); font: 13px/1.35 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
    .brand { display: flex; align-items: center; gap: 6px; padding: 2px 6px 6px; color: #5d5a6e; font-size: 11px;
      letter-spacing: 0.02em; text-transform: uppercase; }
    .brand .logo { width: 14px; height: 14px; }
    .item { display: flex; gap: 10px; align-items: center; width: 100%; text-align: left; border: 0; background: none;
      padding: 7px 8px; border-radius: 7px; cursor: pointer; }
    .item:hover, .item:focus-visible { background: rgba(59, 47, 134, 0.1); outline: none; }
    .item .main { flex: 1; min-width: 0; }
    .item .t { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .item .s { color: #5d5a6e; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .item .pw { font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace; font-size: 12px; }
    .note { padding: 8px; color: #5d5a6e; }
    @media (prefers-color-scheme: dark) {
      .menu { background: #1f1c2e; color: #ece6ff; border-color: rgba(236, 230, 255, 0.16); box-shadow: 0 10px 28px rgba(0, 0, 0, 0.5); }
      .brand, .item .s, .note { color: #b3abd6; }
      .item:hover, .item:focus-visible { background: rgba(236, 230, 255, 0.1); }
    }
  `;

  const ICON_CSS = `
    .icon { display: flex; align-items: center; justify-content: center; width: 22px; height: 22px; padding: 0;
      border: 0; border-radius: 6px; background: transparent; cursor: pointer; opacity: 0.85; }
    .icon:hover, .icon:focus-visible { opacity: 1; background: rgba(59, 47, 134, 0.12); }
    .icon .logo { width: 18px; height: 18px; }
  `;

  function el(tag, className, text) {
    const e = document.createElement(tag);
    if (className) e.className = className;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function logo() {
    return document.importNode(new DOMParser().parseFromString(LOGO, "image/svg+xml").documentElement, true);
  }

  function styleRoot(root, css) {
    try {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(css);
      root.adoptedStyleSheets = [sheet];
      return;
    } catch (_) {}
    const style = el("style");
    style.textContent = css;
    root.append(style);
  }

  const HOST_RESET = [
    ["all", "initial"],
    ["position", "fixed"],
    ["z-index", "2147483647"],
    ["display", "block"],
    ["margin", "0"],
    ["padding", "0"],
    ["border", "0"],
    ["background", "transparent"],
    ["overflow", "visible"],
    ["width", "auto"],
    ["height", "auto"],
    ["max-width", "none"],
    ["max-height", "none"],
    ["inset", "auto"],
    ["color-scheme", "normal"],
  ];

  function makeHost(tag) {
    const host = document.createElement(tag);
    for (const [k, v] of HOST_RESET) host.style.setProperty(k, v, "important");
    return host;
  }

  function place(host, pos) {
    for (const [k, v] of Object.entries(pos)) host.style.setProperty(k, v, "important");
  }

  function openModal() {
    try {
      const all = document.querySelectorAll("dialog:modal");
      return all.length ? all[all.length - 1] : null;
    } catch (_) {
      return null;
    }
  }

  function mount(host) {
    const modal = openModal();
    const parent = modal || document.documentElement;
    if (host.parentNode !== parent) parent.append(host);
    if (!modal && typeof host.showPopover === "function") {
      if (!host.hasAttribute("popover")) host.setAttribute("popover", "manual");
      try {
        if (!host.matches(":popover-open")) host.showPopover();
      } catch (_) {}
    } else if (modal && host.hasAttribute("popover")) {
      try {
        host.hidePopover();
      } catch (_) {}
      host.removeAttribute("popover");
    }
  }

  function reallyVisible(host, e) {
    if (!e.isTrusted || !host.isConnected) return false;
    for (let n = host; n; n = n.parentElement) {
      const st = getComputedStyle(n);
      if (Number(st.opacity) < 1 || st.visibility !== "visible" || st.display === "none") return false;
    }
    if (e.detail === 0 && e.clientX === 0 && e.clientY === 0) return true;
    return document.elementFromPoint(e.clientX, e.clientY) === host;
  }

  let watchTimer = null;
  let bar = null;
  let barKeeper = null;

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

  function removeBar() {
    stopWatching();
    if (barKeeper) clearInterval(barKeeper);
    barKeeper = null;
    if (bar) bar.host.remove();
    bar = null;
  }

  function showBar(view) {
    if (!isTop || !L.sameSite(location.origin, view.site)) return;
    removeBar();
    const host = makeHost("nyx-save-prompt");
    place(host, { top: "16px", right: "16px" });
    const root = host.attachShadow({ mode: "closed" });
    styleRoot(root, BASE_CSS + BAR_CSS);
    const card = el("div", "card");
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-label", "Nyx");
    const head = el("div", "head");
    const textBox = el("div", "text");
    const title = el("div", "title");
    const detail = el("div", "detail");
    textBox.append(title, detail);
    const close = el("button", "close", "×");
    close.type = "button";
    close.setAttribute("aria-label", "Close");
    head.append(logo(), textBox, close);
    const actions = el("div", "actions");
    const primary = el("button", "act primary");
    const later = el("button", "act", "Not now");
    const never = el("button", "act link", "Never for this site");
    for (const b of [primary, later, never]) b.type = "button";
    actions.append(primary, later, never);
    const msg = el("div", "msg");
    msg.setAttribute("role", "status");
    card.append(head, actions, msg);
    root.append(card);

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
      if (!reallyVisible(host, e)) return;
      for (const b of [primary, later, never]) b.disabled = true;
      msg.textContent = "";
      const r = await send({ type: "save-bar-decision", offerId: state.view.id, action });
      for (const b of [primary, later, never]) b.disabled = false;
      if (r.ok) {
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
      const code = r.error && r.error.code;
      if (code === "expired") return finish("This login is no longer waiting to be saved.");
      if (code === "locked") {
        if (r.offer) state.view = r.offer;
        render();
        msg.textContent = "Nyx is still locked. Run `nyx unlock`, then try again.";
        return;
      }
      if (code === "daemon-unavailable" || code === "timeout" || code === "host-missing" || code === "host-forbidden") {
        msg.textContent = "Nyx isn't responding. Check that it's running, then try again.";
        return;
      }
      msg.textContent = (r.error && r.error.message) || "Couldn't save this login.";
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

    mount(host);
    bar = { host, offerId: view.id };
    barKeeper = setInterval(() => {
      if (!bar || bar.host !== host) return;
      mount(host);
    }, 1000);
  }

  function afterLoad(fn) {
    const run = () => setTimeout(fn, 300);
    if (document.readyState === "complete") run();
    else window.addEventListener("load", run, { once: true });
  }

  function arrivedAfterNavigation(view) {
    if (!L.sameSite(location.origin, view.site)) return;
    afterLoad(() => {
      if (bar && bar.offerId === view.id) return;
      const d = L.barDecision({ kind: view.kind, samePage: false, emptyPasswordVisible: hasEmptyVisiblePassword() });
      if (d === "show") present(view);
    });
  }

  function offerFromPage(view) {
    if (!isTop || !L.sameSite(location.origin, view.site) || (bar && bar.offerId === view.id)) return;
    const d = L.barDecision({ kind: view.kind, samePage: false, emptyPasswordVisible: hasEmptyVisiblePassword() });
    if (d === "show") showBar(view);
  }

  let menu = null;
  let icon = null;
  const dismissedFor = new WeakSet();

  function closeMenu() {
    if (menu && menu.host) menu.host.remove();
    menu = null;
  }

  function removeIcon() {
    if (icon) icon.host.remove();
    icon = null;
  }

  function fieldContext(input) {
    const f = describe(input, 0);
    const role = L.fieldRole(f);
    if (!role || !f.visible) return null;
    if (role === "username" && f.autocomplete !== "username" && !f.autocomplete.includes("webauthn")) {
      const group = formOf(input) || document;
      const inputs = [];
      collectInputs(group, inputs, 0);
      if (!inputs.some((i) => everPassword.has(i) || (i.getAttribute("type") || "").toLowerCase() === "password")) {
        if (!(f.type === "email" && group !== document)) return null;
      }
    }
    return { role, field: input };
  }

  function positionNear(host, input, below) {
    const r = input.getBoundingClientRect();
    if (below) {
      const left = Math.max(8, Math.min(r.left, window.innerWidth - 268));
      const spaceBelow = window.innerHeight - r.bottom;
      const top = spaceBelow < 200 && r.top > 220 ? Math.max(8, r.top - 6 - 300) : r.bottom + 4;
      place(host, { top: `${Math.round(top)}px`, left: `${Math.round(left)}px` });
    } else {
      place(host, { top: `${Math.round(r.top + (r.height - 22) / 2)}px`, left: `${Math.round(r.right - 28)}px` });
    }
  }

  function showIcon(ctx) {
    removeIcon();
    const r = ctx.field.getBoundingClientRect();
    if (r.width < 80 || r.height < 18) return;
    const host = makeHost("nyx-field-button");
    const root = host.attachShadow({ mode: "closed" });
    styleRoot(root, BASE_CSS + ICON_CSS);
    const b = el("button", "icon");
    b.type = "button";
    b.tabIndex = -1;
    b.setAttribute("aria-label", "Open Nyx for this field");
    b.title = "Nyx";
    b.append(logo());
    root.append(b);
    b.addEventListener("mousedown", (e) => e.preventDefault());
    b.addEventListener("click", (e) => {
      if (!reallyVisible(host, e)) return;
      dismissedFor.delete(ctx.field);
      openMenu(ctx, true);
    });
    positionNear(host, ctx.field, false);
    mount(host);
    icon = { host, field: ctx.field };
  }

  function menuItem(titleText, subText, mono) {
    const b = el("button", "item");
    b.type = "button";
    b.setAttribute("role", "menuitem");
    const main = el("div", "main");
    main.append(el("div", "t", titleText));
    if (subText) main.append(el("div", mono ? "s pw" : "s", subText));
    b.append(main);
    return b;
  }

  async function openMenu(ctx, explicit) {
    const field = ctx.field;
    const token = {};
    closeMenu();
    menu = { token, host: null, field, items: [] };
    const r = await send({ type: "inline-state", role: ctx.role });
    if (!menu || menu.token !== token) return;
    if (!explicit && deepActiveElement() !== field) {
      closeMenu();
      return;
    }
    const st = r.ok ? r.result : { unavailable: true };
    const entries = [];
    if (st.unavailable) {
      if (explicit) entries.push({ note: "Nyx isn't running. Start it, then try again." });
    } else if (st.locked) {
      entries.push({ title: "Nyx is locked", sub: "Run nyx unlock, then click here", action: () => openMenu(ctx, true) });
    } else {
      if (ctx.role === "new-password") {
        const pw = L.generatePassword((b) => crypto.getRandomValues(b), 20);
        entries.push({ title: "Use a strong password", sub: pw, mono: true, action: () => useGenerated(field, pw) });
      }
      const logins = (st.logins || []).filter((l) => ctx.role !== "otp" || l.has_totp);
      for (const l of logins) {
        const titleText = ctx.role === "otp" ? `Code from ${l.title || L.hostOf(location.origin)}` : l.username || l.title || "(no username)";
        const sub = ctx.role === "otp" ? l.username || "" : l.title && l.title !== l.username ? l.title : L.hostOf(location.origin);
        entries.push({ title: titleText, sub, action: () => fillFromMenu(field, l.item_id, ctx.role) });
      }
      if (!entries.length && explicit) entries.push({ note: ctx.role === "otp" ? "No saved one-time codes for this site." : "No saved logins for this site." });
    }
    if (!entries.length) {
      closeMenu();
      return;
    }
    const host = makeHost("nyx-field-menu");
    const root = host.attachShadow({ mode: "closed" });
    styleRoot(root, BASE_CSS + MENU_CSS);
    const box = el("div", "menu");
    box.setAttribute("role", "menu");
    box.setAttribute("aria-label", "Nyx");
    const brand = el("div", "brand", "Nyx");
    brand.prepend(logo());
    box.append(brand);
    const buttons = [];
    for (const entry of entries) {
      if (entry.note) {
        box.append(el("div", "note", entry.note));
        continue;
      }
      const b = menuItem(entry.title, entry.sub, entry.mono);
      b.addEventListener("mousedown", (e) => e.preventDefault());
      b.addEventListener("click", (e) => {
        if (reallyVisible(host, e)) entry.action();
      });
      b.addEventListener("keydown", (e) => {
        if (!e.isTrusted) return;
        const i = buttons.indexOf(b);
        if (e.key === "ArrowDown") buttons[(i + 1) % buttons.length].focus();
        else if (e.key === "ArrowUp") buttons[(i - 1 + buttons.length) % buttons.length].focus();
        else if (e.key === "Escape" || e.key === "Tab") {
          e.preventDefault();
          dismissedFor.add(field);
          closeMenu();
          field.focus();
          return;
        } else return;
        e.preventDefault();
      });
      buttons.push(b);
      box.append(b);
    }
    box.addEventListener("focusout", (e) => {
      setTimeout(() => {
        if (!menu || menu.host !== host) return;
        if (document.activeElement !== host && deepActiveElement() !== field) closeMenu();
      }, 0);
    });
    root.append(box);
    positionNear(host, field, true);
    mount(host);
    menu = { token, host, field, items: buttons };
  }

  async function fillFromMenu(field, itemId, role) {
    const r = await send({ type: "inline-fill", itemId });
    closeMenu();
    if (!r.ok) return;
    const cred = Object.assign({}, r.result, role === "otp" ? { only: "otp" } : {});
    fillWith(cred, field);
    removeIcon();
  }

  function useGenerated(field, pw) {
    const { inputs, fields } = scanFields();
    const idx = inputs.indexOf(field);
    const targets = idx >= 0 ? L.newPasswordTargets(fields, idx) : [];
    for (const i of targets.length ? targets : [idx]) if (inputs[i]) setValue(inputs[i], pw);
    for (const i of targets) typed.add(inputs[i]);
    send({ type: "generated", password: pw });
    closeMenu();
    removeIcon();
  }

  on("focusin", (e) => {
    if (!e.isTrusted || filling) return;
    const t = targetOf(e);
    if (menu && menu.host && t === menu.host) return;
    fieldFocused(t);
  });

  on("click", (e) => {
    if (!e.isTrusted) return;
    const t = targetOf(e);
    if (!(t instanceof HTMLInputElement) || (menu && menu.field === t)) return;
    dismissedFor.delete(t);
    fieldFocused(t);
  });

  function fieldFocused(t) {
    if (!(t instanceof HTMLInputElement)) return;
    if ((t.getAttribute("type") || "").toLowerCase() === "password") everPassword.add(t);
    const ctx = fieldContext(t);
    if (!ctx) {
      removeIcon();
      closeMenu();
      return;
    }
    showIcon(ctx);
    if (!dismissedFor.has(t)) openMenu(ctx, false);
  }

  on("focusout", (e) => {
    const t = targetOf(e);
    if (!(t instanceof HTMLInputElement)) return;
    setTimeout(() => {
      const active = deepActiveElement();
      if (menu && menu.host && (document.activeElement === menu.host || active === menu.field)) return;
      if (icon && active === icon.field) return;
      closeMenu();
      if (!(active instanceof HTMLInputElement)) removeIcon();
    }, 0);
  });

  on("keydown", (e) => {
    if (!e.isTrusted || !menu || !menu.host) return;
    const t = targetOf(e);
    if (t !== menu.field) return;
    if (e.key === "ArrowDown" && menu.items.length) {
      e.preventDefault();
      menu.items[0].focus();
    } else if (e.key === "Escape") {
      dismissedFor.add(menu.field);
      closeMenu();
    }
  });

  on("pointerdown", (e) => {
    const t = targetOf(e);
    if (menu && menu.host && t !== menu.host && t !== menu.field && !(icon && t === icon.host)) closeMenu();
  });

  let repositionQueued = false;
  function reposition() {
    if (repositionQueued) return;
    repositionQueued = true;
    requestAnimationFrame(() => {
      repositionQueued = false;
      if (icon) {
        if (!icon.field.isConnected || !visible(icon.field)) removeIcon();
        else positionNear(icon.host, icon.field, false);
      }
      if (menu && menu.host) {
        if (!menu.field.isConnected || !visible(menu.field)) closeMenu();
        else positionNear(menu.host, menu.field, true);
      }
    });
  }
  window.addEventListener("scroll", reposition, true);
  window.addEventListener("resize", reposition, true);
  on("input", (e) => {
    if (menu && menu.host && targetOf(e) === menu.field && e.isTrusted) closeMenu();
  });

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
      if (msg.mode === "show") {
        if (!bar || bar.offerId !== msg.offer.id) showBar(msg.offer);
      } else if (msg.mode === "page") {
        offerFromPage(msg.offer);
      } else if (!bar || bar.offerId !== msg.offer.id) {
        if (captured) watchSamePage(msg.offer);
        else arrivedAfterNavigation(msg.offer);
      }
    }
    return false;
  });

  if (!isTop) {
    const hello = () => send({ type: "frame-hello" });
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", hello, { once: true });
    else hello();
  }
})();
