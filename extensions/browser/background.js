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

let port = null;
let seq = 0;
const pending = new Map();
const saveOffers = new Map();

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

function liveOffer(tabId) {
  const o = saveOffers.get(tabId);
  if (!o) return null;
  if (Date.now() - o.at > SAVE_OFFER_TTL_MS) {
    saveOffers.delete(tabId);
    setBadge(tabId);
    return null;
  }
  return o;
}

async function activeTab() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

async function fillTab(tab, itemId) {
  const origin = tab && L.webOrigin(tab.url || "");
  if (!origin) return { ok: false, error: { code: "bad-origin", message: "This page cannot be filled" } };
  const reply = await call({ type: "fill", origin, item_id: itemId });
  if (!reply.ok) return reply;
  const r = reply.result;
  try {
    const delivered = await api.tabs.sendMessage(
      tab.id,
      { type: "nyx-fill", origin, username: r.username || null, password: r.password || null, totp: r.totp || null },
      { frameId: 0 },
    );
    if (!delivered || !delivered.filled) {
      return { ok: false, error: { code: "no-form", message: "No login form found on this page" } };
    }
  } catch (_) {
    return { ok: false, error: { code: "no-form", message: "The page is not ready to be filled" } };
  }
  return { ok: true, result: { filled: true } };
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
  if (offer && offer.origin === origin) {
    const existing = state.logins.find((l) => l.username === offer.username);
    state.saveOffer = { origin: offer.origin, username: offer.username, updates: existing ? existing.item_id : null };
  }
  return state;
}

async function popupSave(tabId, accept) {
  const offer = liveOffer(tabId);
  saveOffers.delete(tabId);
  setBadge(tabId);
  if (!offer || !accept) return { ok: true, result: { dismissed: true } };
  const m = await call({ type: "match-logins", origin: offer.origin });
  const existing = m.ok ? m.result.logins.find((l) => l.username === offer.username) : null;
  const request = { type: "save", origin: offer.origin, username: offer.username, password: offer.password };
  if (existing) request.item_id = existing.item_id;
  return call(request);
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
    case "popup-save":
      if (typeof msg.tabId !== "number") return { ok: false, error: { code: "bad-request", message: "bad tab" } };
      return popupSave(msg.tabId, msg.accept === true);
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
    case "offer-save": {
      if (typeof msg.password !== "string" || msg.password.length === 0 || msg.password.length > 4096) {
        return { ok: false, error: { code: "bad-request", message: "bad password" } };
      }
      const username = typeof msg.username === "string" ? msg.username.slice(0, 1024) : "";
      saveOffers.set(sender.tab.id, { origin, username, password: msg.password, at: Date.now() });
      setBadge(sender.tab.id);
      return { ok: true, result: { offered: true } };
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
    const origin = L.senderOrigin(sender, api.runtime.id);
    if (!origin) {
      sendResponse({ ok: false, error: { code: "bad-origin", message: "sender rejected" } });
      return false;
    }
    work = handleContent(msg, sender, origin);
  }
  work.then(sendResponse, () => sendResponse({ ok: false, error: { code: "internal", message: "extension error" } }));
  return true;
});

api.tabs.onRemoved.addListener((tabId) => saveOffers.delete(tabId));
api.tabs.onUpdated.addListener((tabId, info) => {
  if (info.url) {
    const o = saveOffers.get(tabId);
    if (o && L.webOrigin(info.url) !== o.origin) {
      saveOffers.delete(tabId);
      setBadge(tabId);
    }
  }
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
