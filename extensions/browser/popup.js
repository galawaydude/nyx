"use strict";

const api = globalThis.browser ?? globalThis.chrome;
const $ = (id) => document.getElementById(id);

const MESSAGES = {
  "daemon-unavailable": "Nyx is not running. Start it with `nyx daemon` and `nyx unlock`.",
  "host-missing": "The Nyx helper is not installed for this browser. Run `nyx browser install`.",
  "host-forbidden": "This browser is not allowed to talk to Nyx. Run `nyx browser install` again.",
  locked: "Your vault is locked. Run `nyx unlock`.",
  expired: "That login is no longer waiting to be saved.",
  timeout: "Nyx did not answer in time.",
  "no-form": "No login form found on this page.",
  "clipboard-unavailable": "Couldn't reach the clipboard.",
  "too-long": "That value is too long for Nyx.",
  "not-found": "That login is no longer in Nyx.",
};

const COPY_LABELS = { username: "Username", password: "Password", totp: "Code" };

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

function say(text) {
  $("status").textContent = text;
}

async function ask(msg) {
  try {
    const r = await api.runtime.sendMessage(msg);
    return r || { ok: false, error: { code: "internal", message: "No answer from the extension." } };
  } catch (_) {
    return { ok: false, error: { code: "internal", message: "No answer from the extension." } };
  }
}

function button(text, className) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = text;
  if (className) b.className = className;
  return b;
}

function renderLogins(state) {
  const list = $("logins");
  list.replaceChildren();
  for (const login of state.logins) {
    const li = document.createElement("li");
    const top = document.createElement("div");
    top.className = "top";
    const who = document.createElement("div");
    who.className = "who";
    const title = document.createElement("div");
    title.textContent = login.title || hostOf(state.origin);
    const sub = document.createElement("div");
    sub.className = "sub";
    sub.textContent = [login.username || "(no username)", login.has_totp ? "TOTP" : ""].filter(Boolean).join(" · ");
    who.append(title, sub);
    const fillBtn = button("Fill");
    fillBtn.addEventListener("click", async () => {
      fillBtn.disabled = true;
      const r = await ask({ type: "popup-fill", tabId: state.tabId, itemId: login.item_id });
      if (r.ok) window.close();
      else {
        say(describe(r.error));
        fillBtn.disabled = false;
      }
    });
    top.append(who, fillBtn);
    const copies = document.createElement("div");
    copies.className = "copies";
    const fields = ["username", "password"];
    if (login.has_totp) fields.push("totp");
    for (const field of fields) {
      if (field === "username" && !login.username) continue;
      const b = button(COPY_LABELS[field], "ghost small");
      b.setAttribute("aria-label", `Copy ${COPY_LABELS[field].toLowerCase()}`);
      b.addEventListener("click", async () => {
        b.disabled = true;
        const r = await ask({ type: "popup-copy", tabId: state.tabId, itemId: login.item_id, field });
        b.disabled = false;
        if (!r.ok) return say(describe(r.error));
        const secs = r.result && r.result.clear_after_secs;
        say(field === "username" ? "Username copied." : `${COPY_LABELS[field]} copied. Clears in ${secs || 30} seconds.`);
      });
      copies.append(b);
    }
    li.append(top, copies);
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
    const r = await ask({ type: "popup-save", tabId: state.tabId, offerId: offer.id, action });
    await refresh();
    if (r.ok === false) say(describe(r.error));
  };
  $("save-yes").onclick = () => decide("save");
  $("save-no").onclick = () => decide("dismiss");
  $("save-never").onclick = () => decide("never");
  for (const b of buttons) b.disabled = false;
}

function renderGenerated(state) {
  const box = $("generated");
  const gen = state.generated;
  if (!gen) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  const value = $("gen-value");
  let shown = false;
  const paint = () => {
    value.textContent = shown ? gen.password : "•".repeat(Math.min(gen.password.length, 24));
    $("gen-reveal").textContent = shown ? "Hide" : "Show";
  };
  paint();
  $("gen-where").textContent = gen.origin ? `Made on ${hostOf(gen.origin)}.` : "";
  $("gen-reveal").onclick = () => {
    shown = !shown;
    paint();
  };
  $("gen-copy").onclick = async () => {
    try {
      await navigator.clipboard.writeText(gen.password);
      say("Generated password copied. Save it in Nyx once you've signed up.");
    } catch (_) {
      say(describe({ code: "clipboard-unavailable" }));
    }
  };
  $("gen-forget").onclick = async () => {
    await ask({ type: "popup-forget-generated", tabId: state.tabId });
    await refresh();
  };
}

async function refresh() {
  const state = await ask({ type: "popup-state" });
  if (state.ok === false && !("logins" in state)) {
    say(describe(state.error));
    return;
  }
  $("origin").textContent = state.origin ? hostOf(state.origin) : "";
  if (state.error) say(describe(state.error));
  else if (!state.origin) say("Nyx only works on http and https pages.");
  else if (state.status && !state.status.unlocked) say(describe({ code: "locked" }));
  else if (state.logins.length === 0 && !state.saveOffer) say("No saved logins for this site.");
  else say("");
  renderSave(state);
  renderGenerated(state);
  renderLogins(state);
}

refresh();
