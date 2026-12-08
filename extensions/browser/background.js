"use strict";

if (typeof importScripts === "function") {
  importScripts("lib.js");
}

const api = globalThis.browser ?? globalThis.chrome;
const L = globalThis.NyxLib;
const POPUP_URL = api.runtime.getURL("popup.html");
const SHORT_TIMEOUT_MS = 15000;
const APPROVAL_TIMEOUT_MS = 75000;
const SAVE_OFFER_TTL_MS = 5 * 60 * 1000;
const GENERATED_TTL_MS = 30 * 60 * 1000;
const MAX_BAR_PAGES = 2;
const MAX_FRAMES_PER_TAB = 16;
const CHECKS_PER_MINUTE = 10;
const KINDS = new Set(["login", "signup", "change"]);
const FRAME_TYPES = new Set([
  "capture",
  "remember-username",
  "frame-hello",
  "save-bar-relay",
  "inline-state",
  "inline-fill",
  "generated",
]);
const RETRYABLE = new Set(["timeout", "daemon-unavailable", "host-missing", "host-forbidden"]);

let port = null;
let seq = 0;
const pending = new Map();
const inflight = new Map();
const recentChecks = new Map();

const session = api.storage && api.storage.session;
const cache = new Map();
if (session && typeof session.setAccessLevel === "function") {
  session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
}

async function sget(key) {
  if (cache.has(key)) return cache.get(key);
  let value;
  if (session) {
    try {
      value = (await session.get(key))[key];
    } catch (_) {}
  }
  cache.set(key, value);
  return value;
}

async function sset(key, value) {
  cache.set(key, value);
  if (session) {
    try {
      await session.set({ [key]: value });
    } catch (_) {}
  }
}

async function sdel(key) {
  cache.set(key, undefined);
  if (session) {
    try {
      await session.remove(key);
    } catch (_) {}
  }
}

function hostErrorCode(message) {
  if (/not found|no such native application/i.test(message)) return "host-missing";
  if (/forbidden|not allowed/i.test(message)) return "host-forbidden";
  return "daemon-unavailable";
}

function failPort(p, code, message) {
  for (const [id, entry] of pending) {
    if (entry.port !== p) continue;
    pending.delete(id);
    clearTimeout(entry.timer);
    entry.resolve({ id, ok: false, error: { code, message } });
  }
}

function connect() {
  const p = api.runtime.connectNative(L.HOST_NAME);
  p.onMessage.addListener((reply) => {
    if (!reply || typeof reply.id !== "string") return;
    const entry = pending.get(reply.id);
    if (!entry || entry.port !== p) return;
    pending.delete(reply.id);
    clearTimeout(entry.timer);
    entry.resolve(reply);
  });
  p.onDisconnect.addListener(() => {
    const message = (api.runtime.lastError && api.runtime.lastError.message) || (p.error && p.error.message) || "";
    if (port === p) port = null;
    failPort(p, hostErrorCode(message), "Nyx native host is not available");
  });
  return p;
}

function call(request, timeoutMs = SHORT_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const id = String(++seq);
    let p;
    try {
      p = port || (port = connect());
    } catch (e) {
      resolve({ id, ok: false, error: { code: hostErrorCode(String(e && e.message)), message: "Nyx native host is not available" } });
      return;
    }
    const timer = setTimeout(() => {
      pending.delete(id);
      resolve({ id, ok: false, error: { code: "timeout", message: "Nyx did not answer in time" } });
    }, timeoutMs);
    pending.set(id, { resolve, timer, port: p });
    try {
      p.postMessage({ id, request });
    } catch (_) {
      pending.delete(id);
      clearTimeout(timer);
      if (port === p) port = null;
      resolve({ id, ok: false, error: { code: "daemon-unavailable", message: "Nyx native host is not available" } });
    }
  });
}

function setBadge(tabId, on) {
  try {
    const r = api.action.setBadgeText({ tabId, text: on ? "1" : "" });
    if (r && r.catch) r.catch(() => {});
  } catch (_) {}
}

const offerKey = (tabId) => `offer:${tabId}`;
const userKey = (tabId) => `user:${tabId}`;
const framesKey = (tabId) => `frames:${tabId}`;
const genKey = (tabId) => `gen:${tabId}`;

async function getOffer(tabId) {
  const o = await sget(offerKey(tabId));
  if (!o) return null;
  if (Date.now() - o.at > SAVE_OFFER_TTL_MS) {
    await clearOffer(tabId);
    return null;
  }
  return o;
}

async function putOffer(tabId, offer) {
  await sset(offerKey(tabId), offer);
  setBadge(tabId, offer.outcome !== "pending");
}

async function clearOffer(tabId) {
  await sdel(offerKey(tabId));
  setBadge(tabId, false);
}

function offerView(o) {
  return { id: o.id, origin: o.origin, site: o.site, username: o.username, outcome: o.outcome, kind: o.kind };
}

function newOfferId() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") return globalThis.crypto.randomUUID();
  return String(Date.now()) + "-" + String(++seq);
}

function hostnameOf(origin) {
  try {
    return new URL(origin).hostname;
  } catch (_) {
    return "";
  }
}

async function checkSave(origin, username, password) {
  const r = await call({ type: "save-check", origin, username, password });
  if (r.ok) {
    const res = r.result || {};
    return { outcome: res.outcome, itemId: res.item_id || null, username: res.username ?? null, site: res.site || hostnameOf(origin) };
  }
  const code = r.error && r.error.code;
  if (code === "locked") return { outcome: "locked", itemId: null, username: null, site: hostnameOf(origin) };
  if (code !== "bad-request") return null;
  const m = await call({ type: "match-logins", origin });
  if (!m.ok) {
    return m.error && m.error.code === "locked" ? { outcome: "locked", itemId: null, username: null, site: hostnameOf(origin) } : null;
  }
  const existing = m.result.logins.find((l) => (l.username || "") === username);
  return existing
    ? { outcome: "update", itemId: existing.item_id, username: existing.username || username, site: hostnameOf(origin) }
    : { outcome: "new", itemId: null, username: null, site: hostnameOf(origin) };
}

async function evaluateOffer(tabId, offer) {
  const check = await checkSave(offer.origin, offer.username, offer.password);
  const current = await getOffer(tabId);
  if (!current || current.id !== offer.id) return null;
  if (!check || check.outcome === "unchanged" || check.outcome === "never") {
    await clearOffer(tabId);
    return null;
  }
  const next = Object.assign({}, current, {
    outcome: check.outcome,
    itemId: check.outcome === "update" ? check.itemId : null,
    site: check.site,
    username: check.outcome === "update" && check.username ? check.username : current.username,
  });
  await putOffer(tabId, next);
  return next;
}

function allowCheck(tabId, origin) {
  const now = Date.now();
  const perTab = recentChecks.get(tabId) || new Map();
  recentChecks.set(tabId, perTab);
  const list = (perTab.get(origin) || []).filter((t) => now - t < 60000);
  perTab.set(origin, list);
  if (list.length >= CHECKS_PER_MINUTE) return false;
  list.push(now);
  return true;
}

async function pushToPage(tabId, url) {
  const offer = await getOffer(tabId);
  if (!offer || offer.outcome === "pending" || offer.pages >= MAX_BAR_PAGES) return;
  const origin = L.webOrigin(url || "");
  if (!origin || !L.sameSite(origin, offer.site) || offer.lastPushed === url) return;
  offer.pages += 1;
  offer.lastPushed = url;
  await putOffer(tabId, offer);
  api.tabs.sendMessage(tabId, { type: "nyx-save-offer", offer: offerView(offer), mode: "page" }, { frameId: 0 }).catch(() => {});
}

function captureLogin(sender, origin, msg) {
  const tabId = sender.tab.id;
  const entry = {};
  entry.promise = captureLoginNow(sender, origin, msg);
  inflight.set(tabId, entry);
  entry.promise.finally(() => {
    if (inflight.get(tabId) === entry) inflight.delete(tabId);
  });
  return entry.promise;
}

async function captureLoginNow(sender, origin, msg) {
  const tabId = sender.tab.id;
  if (typeof msg.password !== "string" || msg.password.length === 0 || L.byteLength(msg.password) > 4096) {
    return { ok: false, error: { code: "bad-request", message: "bad password" } };
  }
  if (!allowCheck(tabId, origin)) return { ok: true, result: { offer: null } };
  const kind = KINDS.has(msg.kind) ? msg.kind : "login";
  let username = typeof msg.username === "string" ? msg.username.trim() : "";
  if (L.byteLength(username) > 1024) username = "";
  const merged = L.mergeUsername({ username }, await sget(userKey(tabId)), origin, Date.now());
  const offer = {
    id: newOfferId(),
    origin,
    site: null,
    frameId: sender.frameId,
    pageUrl: sender.tab.url || "",
    lastPushed: null,
    kind,
    username: merged.username,
    password: msg.password,
    outcome: "pending",
    itemId: null,
    at: Date.now(),
    pages: 0,
  };
  await putOffer(tabId, offer);
  const evaluated = await evaluateOffer(tabId, offer);
  if (!evaluated) return { ok: true, result: { offer: null } };
  await sdel(userKey(tabId));
  api.tabs
    .sendMessage(tabId, { type: "nyx-save-offer", offer: offerView(evaluated), mode: "same-page" }, { frameId: sender.frameId })
    .catch(() => {});
  try {
    const tab = await api.tabs.get(tabId);
    if (tab && tab.status === "complete" && tab.url && tab.url !== evaluated.pageUrl) await pushToPage(tabId, tab.url);
  } catch (_) {}
  return { ok: true, result: { offer: offerView(evaluated) } };
}

async function decide(tabId, action) {
  const offer = await getOffer(tabId);
  if (!offer) return { ok: false, error: { code: "expired", message: "This login is no longer waiting to be saved" } };
  if (action === "dismiss") {
    await clearOffer(tabId);
    return { ok: true, result: { done: "dismissed" } };
  }
  if (action === "never") {
    const r = await call({ type: "never-save", origin: offer.origin });
    if (!r.ok) return r;
    await clearOffer(tabId);
    return { ok: true, result: { done: "never" } };
  }
  if (offer.outcome === "locked" || offer.outcome === "pending") {
    const again = await evaluateOffer(tabId, offer);
    if (!again) return { ok: true, result: { done: "unchanged" } };
    if (again.outcome === "locked") return { ok: false, error: { code: "locked", message: "Nyx is locked" }, offer: offerView(again) };
    return { ok: true, result: { done: "rechecked", offer: offerView(again) } };
  }
  const request = { type: "save", origin: offer.origin, username: offer.username, password: offer.password };
  if (offer.outcome === "update" && offer.itemId) request.item_id = offer.itemId;
  const r = await call(request);
  if (!r.ok) {
    if (RETRYABLE.has(r.error && r.error.code)) await putOffer(tabId, Object.assign({}, offer, { outcome: "pending" }));
    return r;
  }
  await clearOffer(tabId);
  return { ok: true, result: { done: offer.outcome === "update" ? "updated" : "saved" } };
}

async function activeTab() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

async function rememberFrame(tabId, frameId) {
  const frames = (await sget(framesKey(tabId))) || [];
  const next = frames.filter((f) => f !== frameId);
  next.push(frameId);
  await sset(framesKey(tabId), next.slice(-MAX_FRAMES_PER_TAB));
}

async function deliverFill(tabId, frameId, message) {
  try {
    const r = await api.tabs.sendMessage(tabId, message, { frameId });
    return !!(r && r.filled);
  } catch (_) {
    return false;
  }
}

async function frameReady(tabId, frameId, origin) {
  try {
    const r = await api.tabs.sendMessage(tabId, { type: "nyx-fill-probe", origin }, { frameId });
    return !!(r && r.ready);
  } catch (_) {
    return false;
  }
}

async function fillTab(tab, itemId) {
  const origin = tab && L.webOrigin(tab.url || "");
  if (!origin) return { ok: false, error: { code: "bad-origin", message: "This page cannot be filled" } };
  const reply = await call({ type: "fill", origin, item_id: itemId });
  if (!reply.ok) return reply;
  const r = reply.result;
  const message = { type: "nyx-fill", origin, username: r.username || null, password: r.password || null, totp: r.totp || null };
  if (await deliverFill(tab.id, 0, message)) return { ok: true, result: { filled: true } };
  const frames = (await sget(framesKey(tab.id))) || [];
  for (const frameId of [...frames].reverse()) {
    if ((await frameReady(tab.id, frameId, origin)) && (await deliverFill(tab.id, frameId, message))) {
      return { ok: true, result: { filled: true } };
    }
  }
  return { ok: false, error: { code: "no-form", message: "No login form found on this page" } };
}

async function popupState() {
  const tab = await activeTab();
  const origin = tab && L.webOrigin(tab.url || "");
  const status = await call({ type: "status" });
  const state = {
    tabId: tab ? tab.id : null,
    origin,
    status: status.ok ? status.result : null,
    error: status.ok ? null : status.error,
    logins: [],
    saveOffer: null,
    generated: null,
  };
  if (origin && status.ok && status.result.unlocked) {
    const m = await call({ type: "match-logins", origin });
    if (m.ok) state.logins = m.result.logins;
    else state.error = m.error;
  }
  if (tab) {
    const offer = await getOffer(tab.id);
    if (offer && offer.outcome !== "pending") state.saveOffer = offerView(offer);
    const gen = await sget(genKey(tab.id));
    if (gen && Date.now() - gen.at < GENERATED_TTL_MS) {
      state.generated = { password: gen.password, at: gen.at, origin: gen.origin };
    }
  }
  return state;
}

const COPY_FIELDS = new Set(["username", "password", "totp"]);

async function handlePopup(msg) {
  switch (msg && msg.type) {
    case "popup-state":
      return popupState();
    case "popup-fill": {
      const tab = await activeTab();
      if (!tab || tab.id !== msg.tabId || typeof msg.itemId !== "string") {
        return { ok: false, error: { code: "bad-request", message: "The active tab changed" } };
      }
      return fillTab(tab, msg.itemId);
    }
    case "popup-copy": {
      const tab = await activeTab();
      const origin = tab && L.webOrigin(tab.url || "");
      if (!tab || tab.id !== msg.tabId || !origin || typeof msg.itemId !== "string" || !COPY_FIELDS.has(msg.field)) {
        return { ok: false, error: { code: "bad-request", message: "The active tab changed" } };
      }
      return call({ type: "copy", origin, item_id: msg.itemId, field: msg.field });
    }
    case "popup-save": {
      if (typeof msg.tabId !== "number") return { ok: false, error: { code: "bad-request", message: "bad tab" } };
      const offer = await getOffer(msg.tabId);
      if (!offer || offer.id !== msg.offerId) {
        return { ok: false, error: { code: "expired", message: "This login is no longer waiting to be saved" } };
      }
      return decide(msg.tabId, ["save", "dismiss", "never"].includes(msg.action) ? msg.action : "dismiss");
    }
    case "popup-forget-generated": {
      if (typeof msg.tabId === "number") await sdel(genKey(msg.tabId));
      return { ok: true, result: {} };
    }
    default:
      return { ok: false, error: { code: "bad-request", message: "unknown request" } };
  }
}

async function inlineState(origin) {
  const m = await call({ type: "match-logins", origin });
  if (!m.ok) {
    const code = m.error && m.error.code;
    if (code === "locked") return { ok: true, result: { locked: true } };
    return { ok: true, result: { unavailable: true, code } };
  }
  const logins = (m.result.logins || []).slice(0, 20).map((l) => ({
    item_id: l.item_id,
    title: l.title || "",
    username: l.username || "",
    has_totp: !!l.has_totp,
  }));
  return { ok: true, result: { logins } };
}

async function handleContent(msg, sender, origin) {
  const tabId = sender.tab.id;
  switch (msg && msg.type) {
    case "available": {
      const s = await call({ type: "status" });
      return { ok: true, result: { available: !!(s.ok && s.result.unlocked) } };
    }
    case "passkey-create": {
      const r = msg.request || {};
      return call(
        {
          type: "passkey-create",
          origin,
          rp_id: r.rp_id,
          rp_name: r.rp_name,
          user_handle: r.user_handle,
          user_name: r.user_name,
          client_data_hash: msg.clientDataHash,
          algs: r.algs,
          exclude_ids: r.exclude_ids,
        },
        APPROVAL_TIMEOUT_MS,
      );
    }
    case "passkey-get": {
      const c = await call({ type: "passkey-candidates", origin, rp_id: msg.rpId });
      if (!c.ok) return c;
      const chosen = L.chooseCredential(c.result.candidates, Array.isArray(msg.allow) ? msg.allow : []);
      if (!chosen) return { ok: false, error: { code: "not-found", message: "no matching passkey" } };
      return call(
        { type: "passkey-get", origin, rp_id: msg.rpId, client_data_hash: msg.clientDataHash, allow_ids: [chosen] },
        APPROVAL_TIMEOUT_MS,
      );
    }
    case "capture":
      return captureLogin(sender, origin, msg);
    case "frame-hello":
      if (sender.frameId === 0) return { ok: false, error: { code: "bad-request", message: "not a frame" } };
      await rememberFrame(tabId, sender.frameId);
      return { ok: true, result: { known: true } };
    case "save-bar-relay": {
      const offer = await getOffer(tabId);
      if (
        !offer ||
        offer.id !== msg.offerId ||
        offer.frameId !== sender.frameId ||
        offer.outcome === "pending" ||
        !L.sameSite(origin, offer.site)
      ) {
        return { ok: false, error: { code: "expired", message: "This login is no longer waiting to be saved" } };
      }
      api.tabs.sendMessage(tabId, { type: "nyx-save-offer", offer: offerView(offer), mode: "show" }, { frameId: 0 }).catch(() => {});
      return { ok: true, result: { relayed: true } };
    }
    case "remember-username": {
      if (typeof msg.username !== "string" || !msg.username.trim() || L.byteLength(msg.username) > 1024) {
        return { ok: false, error: { code: "bad-request", message: "bad username" } };
      }
      await sset(userKey(tabId), { origin, username: msg.username.trim(), at: Date.now() });
      return { ok: true, result: { remembered: true } };
    }
    case "save-bar-decision": {
      const offer = await getOffer(tabId);
      if (!offer || offer.id !== msg.offerId || !L.sameSite(origin, offer.site)) {
        return { ok: false, error: { code: "expired", message: "This login is no longer waiting to be saved" } };
      }
      if (!["save", "dismiss", "never"].includes(msg.action)) {
        return { ok: false, error: { code: "bad-request", message: "unknown action" } };
      }
      return decide(tabId, msg.action);
    }
    case "inline-state":
      return inlineState(origin);
    case "inline-fill": {
      if (typeof msg.itemId !== "string" || msg.itemId.length > 64) {
        return { ok: false, error: { code: "bad-request", message: "bad item" } };
      }
      const r = await call({ type: "fill", origin, item_id: msg.itemId });
      if (!r.ok) return r;
      return { ok: true, result: { username: r.result.username || null, password: r.result.password || null, totp: r.result.totp || null } };
    }
    case "generated": {
      if (typeof msg.password !== "string" || !msg.password || msg.password.length > 128) {
        return { ok: false, error: { code: "bad-request", message: "bad password" } };
      }
      await sset(genKey(tabId), { origin, password: msg.password, at: Date.now() });
      return { ok: true, result: { kept: true } };
    }
    default:
      return { ok: false, error: { code: "bad-request", message: "unknown request" } };
  }
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  let work;
  if (L.isPopupSender(sender, api.runtime.id, POPUP_URL)) {
    work = handlePopup(msg);
  } else {
    const origin =
      msg && FRAME_TYPES.has(msg.type) ? L.frameOrigin(sender, api.runtime.id) : L.senderOrigin(sender, api.runtime.id);
    if (!origin) {
      sendResponse({ ok: false, error: { code: "bad-origin", message: "sender rejected" } });
      return false;
    }
    work = handleContent(msg, sender, origin);
  }
  work.then(sendResponse, () => sendResponse({ ok: false, error: { code: "internal", message: "extension error" } }));
  return true;
});

async function forgetTab(tabId) {
  inflight.delete(tabId);
  recentChecks.delete(tabId);
  await Promise.all([sdel(offerKey(tabId)), sdel(userKey(tabId)), sdel(framesKey(tabId)), sdel(genKey(tabId))]);
}

api.tabs.onRemoved.addListener((tabId) => {
  forgetTab(tabId);
});

if (api.tabs.onReplaced) {
  api.tabs.onReplaced.addListener((_added, removed) => {
    forgetTab(removed);
  });
}

api.tabs.onUpdated.addListener(async (tabId, info, tab) => {
  if (info.status !== "complete") return;
  const running = inflight.get(tabId);
  if (running) await running.promise;
  const offer = await getOffer(tabId);
  if (!offer) return;
  setBadge(tabId, offer.outcome !== "pending");
  await pushToPage(tabId, (tab && tab.url) || "");
});

api.commands.onCommand.addListener(async (command) => {
  if (command !== "fill-login") return;
  const tab = await activeTab();
  const origin = tab && L.webOrigin(tab.url || "");
  const m = origin ? await call({ type: "match-logins", origin }) : null;
  if (m && m.ok && m.result.logins.length === 1) {
    const r = await fillTab(tab, m.result.logins[0].item_id);
    if (r.ok) return;
  }
  try {
    if (api.action.openPopup) await api.action.openPopup();
  } catch (_) {}
});
