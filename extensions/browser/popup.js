"use strict";

const api = globalThis.browser ?? globalThis.chrome;
const $ = (id) => document.getElementById(id);

const MESSAGES = {
  "daemon-unavailable": "Nyx is not running. Start it with `nyx daemon` and `nyx unlock`.",
  locked: "Your vault is locked. Run `nyx unlock`.",
  expired: "That login is no longer waiting to be saved.",
  timeout: "Nyx did not answer in time.",
  "no-form": "No login form found on this page.",
};

function describe(error) {
  if (!error) return "";
  return MESSAGES[error.code] || error.message || "Something went wrong.";
}

function hostOf(origin) {
  try {
    return new URL(origin).host;
  } catch (_) {
    return "";
  }
}

function renderLogins(state) {
  const list = $("logins");
  list.replaceChildren();
  for (const login of state.logins) {
    const li = document.createElement("li");
    const who = document.createElement("div");
    who.className = "who";
    const title = document.createElement("div");
    title.textContent = login.title || hostOf(state.origin);
    const sub = document.createElement("div");
    sub.className = "sub";
    sub.textContent = [login.username || "(no username)", login.has_totp ? "TOTP" : ""].filter(Boolean).join(" · ");
    who.append(title, sub);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = "Fill";
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const r = await api.runtime.sendMessage({ type: "popup-fill", tabId: state.tabId, itemId: login.item_id });
      if (r && r.ok) window.close();
      else {
        $("status").textContent = describe(r && r.error);
        btn.disabled = false;
      }
    });
    li.append(who, btn);
    list.append(li);
  }
}

function renderSave(state) {
  const box = $("save");
  const offer = state.saveOffer;
  if (!offer) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  const text = NyxLib.barText(offer);
  $("save-text").textContent = `${text.title} (${text.detail})`;
  $("save-yes").textContent = text.action;
  const buttons = [$("save-yes"), $("save-no"), $("save-never")];
  const decide = async (action) => {
    for (const b of buttons) b.disabled = true;
    const r = await api.runtime.sendMessage({ type: "popup-save", tabId: state.tabId, offerId: offer.id, action });
    if (r && r.ok === false) $("status").textContent = describe(r.error);
    await refresh();
  };
  $("save-yes").onclick = () => decide("save");
  $("save-no").onclick = () => decide("dismiss");
  $("save-never").onclick = () => decide("never");
  for (const b of buttons) b.disabled = false;
}

async function refresh() {
  const state = await api.runtime.sendMessage({ type: "popup-state" });
  $("origin").textContent = state.origin ? hostOf(state.origin) : "";
  if (state.error) $("status").textContent = describe(state.error);
  else if (!state.origin) $("status").textContent = "Nyx only works on http and https pages.";
  else if (state.status && !state.status.unlocked) $("status").textContent = describe({ code: "locked" });
  else if (state.logins.length === 0 && !state.saveOffer) $("status").textContent = "No saved logins for this site.";
  else $("status").textContent = "";
  renderSave(state);
  renderLogins(state);
}

refresh();
