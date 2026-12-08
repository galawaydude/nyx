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
const MAX_BAR_PAGES = 2;
const KINDS = new Set(["login", "signup", "change"]);

let port = null;
let seq = 0;
const pending = new Map();
const saveOffers = new Map();
const rememberedUsernames = new Map();

function failAll(code, message) {
  for (const [id, p] of pending) {
    clearTimeout(p.timer);
    p.resolve({ id, ok: false, error: { code, message } });
  }
  pending.clear();
}

function ensurePort() {
  if (port) return port;
  port = api.runtime.connectNative(L.HOST_NAME);
  port.onMessage.addListener((reply) => {
    if (!reply || typeof reply.id !== "string") return;
    const p = pending.get(reply.id);
    if (!p) return;
    pending.delete(reply.id);
    clearTimeout(p.timer);
    p.resolve(reply);
  });
  port.onDisconnect.addListener(() => {
    port = null;
    failAll("daemon-unavailable", "Nyx native host is not available");
  });
  return port;
}

function call(request, timeoutMs = SHORT_TIMEOUT_MS) {
  return new Promise((resolve) => {
    const id = String(++seq);
    const timer = setTimeout(() => {
      pending.delete(id);
      resolve({ id, ok: false, error: { code: "timeout", message: "Nyx did not answer in time" } });
    }, timeoutMs);
    pending.set(id, { resolve, timer });
    try {
      ensurePort().postMessage({ id, request });
    } catch (_) {
      pending.delete(id);
      clearTimeout(timer);
      port = null;
      resolve({ id, ok: false, error: { code: "daemon-unavailable", message: "Nyx native host is not available" } });
    }
  });
}

function setBadge(tabId) {
  const has = saveOffers.has(tabId);
  api.action.setBadgeText({ tabId, text: has ? "1" : "" }).catch(() => {});
}

function clearOffer(tabId) {
  if (saveOffers.delete(tabId)) setBadge(tabId);
}

function liveOffer(tabId) {
  const o = saveOffers.get(tabId);
  if (!o) return null;
  if (Date.now() - o.at > SAVE_OFFER_TTL_MS) {
    clearOffer(tabId);
    return null;
  }
  return o;
}

function offerView(o) {
  return { id: o.id, origin: o.origin, username: o.username, outcome: o.outcome, kind: o.kind };
}

function newOfferId() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") return globalThis.crypto.randomUUID();
  return String(Date.now()) + "-" + String(++seq);
}

async function checkSave(origin, username, password) {
  const r = await call({ type: "save-check", origin, username, password });
  if (r.ok) {
    const res = r.result || {};
    return { outcome: res.outcome, itemId: res.item_id || null, username: res.username ?? null };
  }
  const code = r.error && r.error.code;
  if (code === "locked") return { outcome: "locked", itemId: null, username: null };
  if (code !== "bad-request") return null;
  const m = await call({ type: "match-logins", origin });
  if (!m.ok) return m.error && m.error.code === "locked" ? { outcome: "locked", itemId: null, username: null } : null;
  const existing = m.result.logins.find((l) => (l.username || "") === username);
  return existing
    ? { outcome: "update", itemId: existing.item_id, username: existing.username || username }
    : { outcome: "new", itemId: null, username: null };
}

async function evaluateOffer(tabId, offer) {
  const check = await checkSave(offer.origin, offer.username, offer.password);
  const current = saveOffers.get(tabId);
  if (current && current.id !== offer.id) return null;
  if (!check || check.outcome === "unchanged" || check.outcome === "never") {
    clearOffer(tabId);
    return null;
  }
  offer.outcome = check.outcome;
  offer.itemId = check.outcome === "update" ? check.itemId : null;
  if (check.outcome === "update" && check.username) offer.username = check.username;
  saveOffers.set(tabId, offer);
  setBadge(tabId);
  return offer;
}

async function captureLogin(tabId, origin, msg, frameId) {
  if (typeof msg.password !== "string" || msg.password.length === 0 || msg.password.length > 4096) {
    return { ok: false, error: { code: "bad-request", message: "bad password" } };
  }
  const kind = KINDS.has(msg.kind) ? msg.kind : "login";
  const raw = { username: typeof msg.username === "string" ? msg.username.trim().slice(0, 1024) : "" };
  const merged = L.mergeUsername(raw, rememberedUsernames.get(tabId), origin, Date.now());
  const offer = {
    id: newOfferId(),
    origin,
    frameId,
    kind,
    username: merged.username,
    password: msg.password,
    outcome: "pending",
    itemId: null,
    at: Date.now(),
    pages: 0,
  };
  saveOffers.set(tabId, offer);
  setTimeout(() => {
    const o = saveOffers.get(tabId);
    if (o && o.id === offer.id) clearOffer(tabId);
  }, SAVE_OFFER_TTL_MS);
  offer.ready = evaluateOffer(tabId, offer);
  const evaluated = await offer.ready;
  if (!evaluated) return { ok: true, result: { offer: null } };
  rememberedUsernames.delete(tabId);
  api.tabs
    .sendMessage(tabId, { type: "nyx-save-offer", offer: offerView(evaluated), samePage: true }, { frameId })
    .catch(() => {});
  return { ok: true, result: { offer: offerView(evaluated) } };
}

async function decide(tabId, action) {
  const offer = liveOffer(tabId);
  if (!offer) return { ok: false, error: { code: "expired", message: "This login is no longer waiting to be saved" } };
  if (action === "dismiss") {
    clearOffer(tabId);
    return { ok: true, result: { done: "dismissed" } };
  }
  if (action === "never") {
    const r = await call({ type: "never-save", origin: offer.origin });
    if (!r.ok) return r;
    clearOffer(tabId);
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
  if (!r.ok) return r;
  clearOffer(tabId);
  return { ok: true, result: { done: offer.outcome === "update" ? "updated" : "saved" } };
}

async function activeTab() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

const FRAME_TYPES = new Set(["capture", "remember-username", "frame-hello", "save-bar-relay"]);
const MAX_FRAMES_PER_TAB = 16;
const loginFrames = new Map();

function rememberFrame(tabId, frameId) {
  const frames = loginFrames.get(tabId) || [];
  const next = frames.filter((f) => f !== frameId);
  next.push(frameId);
  loginFrames.set(tabId, next.slice(-MAX_FRAMES_PER_TAB));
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
  for (const frameId of [...(loginFrames.get(tab.id) || [])].reverse()) {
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
  };
  if (origin && status.ok && status.result.unlocked) {
    const m = await call({ type: "match-logins", origin });
    if (m.ok) state.logins = m.result.logins;
    else state.error = m.error;
  }
  const offer = tab ? liveOffer(tab.id) : null;
  if (offer && offer.outcome !== "pending") state.saveOffer = offerView(offer);
  return state;
}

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
    case "popup-save": {
      if (typeof msg.tabId !== "number") return { ok: false, error: { code: "bad-request", message: "bad tab" } };
      const offer = liveOffer(msg.tabId);
      if (!offer || offer.id !== msg.offerId) {
        return { ok: false, error: { code: "expired", message: "This login is no longer waiting to be saved" } };
      }
      return decide(msg.tabId, ["save", "dismiss", "never"].includes(msg.action) ? msg.action : "dismiss");
    }
    default:
      return { ok: false, error: { code: "bad-request", message: "unknown request" } };
  }
}

async function handleContent(msg, sender, origin) {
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
      return captureLogin(sender.tab.id, origin, msg, sender.frameId);
    case "frame-hello":
      if (sender.frameId === 0) return { ok: false, error: { code: "bad-request", message: "not a frame" } };
      rememberFrame(sender.tab.id, sender.frameId);
      return { ok: true, result: { known: true } };
    case "save-bar-relay": {
      const offer = liveOffer(sender.tab.id);
      if (!offer || offer.id !== msg.offerId || offer.frameId !== sender.frameId || offer.outcome === "pending") {
        return { ok: false, error: { code: "expired", message: "This login is no longer waiting to be saved" } };
      }
      api.tabs
        .sendMessage(sender.tab.id, { type: "nyx-save-offer", offer: offerView(offer), show: true }, { frameId: 0 })
        .catch(() => {});
      return { ok: true, result: { relayed: true } };
    }
    case "remember-username": {
      if (typeof msg.username !== "string" || !msg.username.trim() || msg.username.length > 1024) {
        return { ok: false, error: { code: "bad-request", message: "bad username" } };
      }
      const entry = { origin, username: msg.username.trim(), at: Date.now() };
      rememberedUsernames.set(sender.tab.id, entry);
      setTimeout(() => {
        if (rememberedUsernames.get(sender.tab.id) === entry) rememberedUsernames.delete(sender.tab.id);
      }, L.USERNAME_MEMORY_MS);
      return { ok: true, result: { remembered: true } };
    }
    case "save-bar-state": {
      let offer = liveOffer(sender.tab.id);
      if (offer && offer.outcome === "pending" && offer.ready) {
        await offer.ready;
        offer = liveOffer(sender.tab.id);
      }
      if (!offer || offer.outcome === "pending" || offer.pages >= MAX_BAR_PAGES) return { ok: true, result: { offer: null } };
      offer.pages += 1;
      return { ok: true, result: { offer: offerView(offer) } };
    }
    case "save-bar-decision": {
      const offer = liveOffer(sender.tab.id);
      if (!offer || offer.id !== msg.offerId) {
        return { ok: false, error: { code: "expired", message: "This login is no longer waiting to be saved" } };
      }
      if (!["save", "dismiss", "never"].includes(msg.action)) {
        return { ok: false, error: { code: "bad-request", message: "unknown action" } };
      }
      return decide(sender.tab.id, msg.action);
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
      msg && FRAME_TYPES.has(msg.type)
        ? L.frameOrigin(sender, api.runtime.id)
        : L.senderOrigin(sender, api.runtime.id);
    if (!origin) {
      sendResponse({ ok: false, error: { code: "bad-origin", message: "sender rejected" } });
      return false;
    }
    work = handleContent(msg, sender, origin);
  }
  work.then(sendResponse, () => sendResponse({ ok: false, error: { code: "internal", message: "extension error" } }));
  return true;
});

api.tabs.onRemoved.addListener((tabId) => {
  saveOffers.delete(tabId);
  rememberedUsernames.delete(tabId);
  loginFrames.delete(tabId);
});

api.commands.onCommand.addListener(async (command) => {
  if (command !== "fill-login") return;
  const tab = await activeTab();
  const origin = tab && L.webOrigin(tab.url || "");
  if (!origin) return;
  const m = await call({ type: "match-logins", origin });
  if (m.ok && m.result.logins.length === 1) {
    await fillTab(tab, m.result.logins[0].item_id);
  }
});
