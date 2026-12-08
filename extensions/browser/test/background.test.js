"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const LIB = fs.readFileSync(path.join(__dirname, "..", "lib.js"), "utf8");
const BG = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
const RID = "cefpimjdhoajpionmpnehpljoijdbnfc";
const POPUP = { id: RID, url: `chrome-extension://${RID}/popup.html` };

function siteOf(origin) {
  const host = new URL(origin).hostname;
  return host.split(".").slice(-2).join(".");
}

function fakeNyx() {
  const nyx = { locked: false, logins: [], never: new Set(), nextId: 1, oldDaemon: false, hang: new Set(), copies: [] };
  nyx.respond = (req) => {
    if (nyx.hang.has(req.type)) return null;
    if (nyx.oldDaemon && (req.type === "save-check" || req.type === "never-save")) {
      return { ok: false, error: { code: "bad-request", message: "malformed or unsupported request" } };
    }
    if (nyx.locked && req.type !== "status") return { ok: false, error: { code: "locked", message: "vault is locked" } };
    const site = nyx.logins.filter((l) => l.origin === req.origin);
    switch (req.type) {
      case "status":
        return { ok: true, result: { unlocked: !nyx.locked } };
      case "match-logins":
        return {
          ok: true,
          result: { logins: site.map((l) => ({ item_id: l.id, username: l.username, title: "Title " + l.id, has_totp: !!l.totp })) },
        };
      case "fill": {
        const l = site.find((x) => x.id === req.item_id);
        if (!l) return { ok: false, error: { code: "not-found", message: "no such login for this site" } };
        return { ok: true, result: { item_id: l.id, title: "t", username: l.username, password: l.password, totp: l.totp || null } };
      }
      case "copy": {
        const l = site.find((x) => x.id === req.item_id);
        if (!l) return { ok: false, error: { code: "not-found", message: "no such login for this site" } };
        nyx.copies.push({ id: l.id, field: req.field, origin: req.origin });
        return { ok: true, result: { copied: req.field, clear_after_secs: 30 } };
      }
      case "save-check": {
        const s = siteOf(req.origin);
        if (nyx.never.has(req.origin)) return { ok: true, result: { outcome: "never", item_id: null, username: null, site: s } };
        const user = site.find((l) => l.username.toLowerCase() === req.username.toLowerCase() || !req.username);
        if (user && user.password === req.password) {
          return { ok: true, result: { outcome: "unchanged", item_id: user.id, username: user.username, site: s } };
        }
        if (user) return { ok: true, result: { outcome: "update", item_id: user.id, username: user.username, site: s } };
        return { ok: true, result: { outcome: "new", item_id: null, username: null, site: s } };
      }
      case "save": {
        if (req.item_id) {
          const l = nyx.logins.find((x) => x.id === req.item_id);
          l.password = req.password;
          return { ok: true, result: { item_id: l.id, created: false } };
        }
        const id = "item" + nyx.nextId++;
        nyx.logins.push({ id, origin: req.origin, username: req.username, password: req.password });
        return { ok: true, result: { item_id: id, created: true } };
      }
      case "never-save":
        nyx.never.add(req.origin);
        return { ok: true, result: { never: true } };
      default:
        return { ok: false, error: { code: "bad-request", message: "unexpected " + req.type } };
    }
  };
  return nyx;
}

function harness(shared) {
  const nyx = shared ? shared.nyx : fakeNyx();
  const store = shared ? shared.store : new Map();
  const hostRequests = [];
  const tabMessages = [];
  const badges = new Map();
  const listeners = { message: [], removed: [], updated: [], replaced: [] };
  const timers = [];
  const ports = [];
  const state = { now: shared ? shared.now : 1_000_000, popupOpened: 0 };
  let uuid = shared ? shared.uuid : 0;
  const frames = { respond: () => ({}) };
  const tabs = new Map();

  function makePort() {
    const p = {
      onMessageFns: [],
      onDisconnectFns: [],
      error: null,
      onMessage: { addListener: (fn) => p.onMessageFns.push(fn) },
      onDisconnect: { addListener: (fn) => p.onDisconnectFns.push(fn) },
      postMessage(env) {
        hostRequests.push(JSON.parse(JSON.stringify(env.request)));
        const reply = nyx.respond(JSON.parse(JSON.stringify(env.request)));
        if (reply) Promise.resolve().then(() => p.onMessageFns.forEach((fn) => fn(Object.assign({ id: env.id }, reply))));
      },
    };
    ports.push(p);
    return p;
  }

  const chrome = {
    runtime: {
      id: RID,
      lastError: undefined,
      getURL: (p) => `chrome-extension://${RID}/${p}`,
      connectNative: () => makePort(),
      onMessage: { addListener: (fn) => listeners.message.push(fn) },
    },
    storage: {
      session: {
        get: async (key) => (store.has(key) ? { [key]: JSON.parse(store.get(key)) } : {}),
        set: async (obj) => {
          for (const [k, v] of Object.entries(obj)) store.set(k, JSON.stringify(v));
        },
        remove: async (key) => {
          store.delete(key);
        },
        setAccessLevel: async () => {},
      },
    },
    action: {
      setBadgeText: ({ tabId, text }) => {
        badges.set(tabId, text);
        return Promise.resolve();
      },
      openPopup: async () => {
        state.popupOpened += 1;
      },
    },
    tabs: {
      query: async () => [],
      get: async (tabId) => tabs.get(tabId) || { id: tabId, status: "loading" },
      sendMessage: async (tabId, msg, opts) => {
        tabMessages.push(JSON.parse(JSON.stringify({ tabId, msg, opts })));
        return frames.respond(tabId, msg, opts);
      },
      onRemoved: { addListener: (fn) => listeners.removed.push(fn) },
      onUpdated: { addListener: (fn) => listeners.updated.push(fn) },
      onReplaced: { addListener: (fn) => listeners.replaced.push(fn) },
    },
    commands: { onCommand: { addListener: (fn) => (listeners.command = fn) } },
  };
  class FakeDate extends Date {
    static now() {
      return state.now;
    }
  }
  const ctx = {
    chrome,
    console,
    Promise,
    URL,
    TextEncoder,
    Date: FakeDate,
    crypto: { randomUUID: () => "offer-" + ++uuid },
    setTimeout: (fn, ms) => {
      timers.push({ fn, at: state.now + ms });
      return timers.length;
    },
    clearTimeout: () => {},
  };
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(LIB, ctx);
  vm.runInContext(BG, ctx);

  const page = (tabId, url) => ({ id: RID, tab: { id: tabId, url }, frameId: 0, url, origin: new URL(url).origin });
  const frame = (tabId, topUrl, frameId, url) => ({ id: RID, tab: { id: tabId, url: topUrl }, frameId, url, origin: new URL(url).origin });
  const flush = () => new Promise((r) => setImmediate(r));
  const send = (msg, sender) =>
    new Promise((resolve) => {
      const keep = listeners.message[0](msg, sender, resolve);
      if (keep !== true) resolve(undefined);
    }).then((r) => JSON.parse(JSON.stringify(r)));
  const advance = async (ms) => {
    state.now += ms;
    for (const t of timers.splice(0)) {
      if (t.at <= state.now) t.fn();
      else timers.push(t);
    }
    await flush();
  };
  const visit = async (tabId, url) => {
    tabs.set(tabId, { id: tabId, url, status: "complete" });
    await Promise.all(listeners.updated.map((fn) => fn(tabId, { status: "complete" }, { id: tabId, url, status: "complete" })));
    await flush();
  };
  const offersTo = (tabId) => tabMessages.filter((m) => m.tabId === tabId && m.msg.type === "nyx-save-offer");
  const disconnect = (message) => {
    const p = ports.at(-1);
    chrome.runtime.lastError = message ? { message } : undefined;
    p.onDisconnectFns.forEach((fn) => fn(p));
    chrome.runtime.lastError = undefined;
  };
  const restart = () => harness({ nyx, store, now: state.now, uuid });
  return { tabs, nyx, store, hostRequests, tabMessages, badges, listeners, page, frame, frames, send, advance, flush, visit, offersTo, chrome, disconnect, restart, state };
}

const LOGIN = "https://github.com/login";

test("a new login is checked, offered without leaking the password, and saved on Save", async () => {
  const h = harness();
  const sender = h.page(7, LOGIN);
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "S3cret!" }, sender);
  assert.equal(cap.result.offer.outcome, "new");
  assert.equal(cap.result.offer.site, "github.com");
  assert.deepEqual(h.hostRequests.at(-1), { type: "save-check", origin: "https://github.com", username: "me", password: "S3cret!" });
  assert.equal(h.badges.get(7), "1");
  await h.flush();
  const offers = h.offersTo(7);
  assert.equal(offers.length, 1);
  assert.equal(offers[0].msg.mode, "same-page");
  assert.deepEqual(offers[0].opts, { frameId: 0 });
  assert.ok(!JSON.stringify(h.tabMessages).includes("S3cret!"), "the page must never receive the password");
  assert.ok(!JSON.stringify(cap).includes("S3cret!"));

  const done = await h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "save" }, sender);
  assert.equal(done.result.done, "saved");
  assert.deepEqual(h.hostRequests.at(-1), { type: "save", origin: "https://github.com", username: "me", password: "S3cret!" });
  assert.equal(h.badges.get(7), "");
  assert.equal(h.nyx.logins.length, 1);
});

test("a changed password offers an update of the existing item with its saved username", async () => {
  const h = harness();
  h.nyx.logins.push({ id: "gh", origin: "https://github.com", username: "Me@Example.com", password: "old" });
  const sender = h.page(1, LOGIN);
  const cap = await h.send({ type: "capture", kind: "change", username: "me@example.com", password: "new" }, sender);
  assert.equal(cap.result.offer.outcome, "update");
  assert.equal(cap.result.offer.username, "Me@Example.com");
  const done = await h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "save" }, sender);
  assert.equal(done.result.done, "updated");
  assert.equal(h.hostRequests.at(-1).item_id, "gh");
  assert.equal(h.nyx.logins[0].password, "new");
});

test("an unchanged login or a never-save site produces no offer", async () => {
  const h = harness();
  h.nyx.logins.push({ id: "gh", origin: "https://github.com", username: "me", password: "same" });
  const a = await h.send({ type: "capture", kind: "login", username: "me", password: "same" }, h.page(1, LOGIN));
  assert.equal(a.result.offer, null);
  h.nyx.never.add("https://example.org");
  const b = await h.send({ type: "capture", kind: "login", username: "x", password: "y" }, h.page(2, "https://example.org/"));
  assert.equal(b.result.offer, null);
  await h.flush();
  assert.equal(h.offersTo(1).length + h.offersTo(2).length, 0);
  assert.notEqual(h.badges.get(1), "1");
});

test("Never for this site records the origin and clears the offer", async () => {
  const h = harness();
  const s = h.page(3, LOGIN);
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, s);
  const r = await h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "never" }, s);
  assert.equal(r.result.done, "never");
  assert.ok(h.nyx.never.has("https://github.com"));
  const again = await h.send({ type: "capture", kind: "login", username: "me", password: "pw2" }, s);
  assert.equal(again.result.offer, null);
});

test("two-step logins pair the remembered username with the password page", async () => {
  const h = harness();
  await h.send({ type: "remember-username", username: " me@example.com " }, h.page(4, "https://accounts.example.com/identifier"));
  const cap = await h.send({ type: "capture", kind: "login", username: "", password: "pw" }, h.page(4, "https://accounts.example.com/pwd"));
  assert.equal(cap.result.offer.username, "me@example.com");
  assert.equal(h.hostRequests.at(-1).username, "me@example.com");

  const other = await h.send({ type: "remember-username", username: "victim@example.com" }, h.page(5, "https://evil.example/"));
  assert.equal(other.ok, true);
  const cross = await h.send({ type: "capture", kind: "login", username: "", password: "pw" }, h.page(5, "https://accounts.example.com/pwd"));
  assert.equal(cross.result.offer.username, "", "a username remembered on another origin must not be used");
});

test("the offer follows two page loads on the same site and never appears on another site", async () => {
  const h = harness();
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, h.page(6, LOGIN));
  await h.visit(6, "https://evil.example/");
  assert.equal(h.offersTo(6).filter((m) => m.msg.mode === "page").length, 0, "another site never gets the offer");
  await h.visit(6, "https://github.com/dashboard");
  await h.visit(6, "https://gist.github.com/");
  const pages = h.offersTo(6).filter((m) => m.msg.mode === "page");
  assert.equal(pages.length, 2);
  assert.ok(pages.every((m) => m.msg.offer.id === cap.result.offer.id && m.opts.frameId === 0));
  assert.ok(!JSON.stringify(pages).includes('"pw"'));
  await h.visit(6, "https://github.com/settings");
  assert.equal(h.offersTo(6).filter((m) => m.msg.mode === "page").length, 2);
  assert.equal(h.badges.get(6), "1");
  await h.visit(99, LOGIN);
  assert.equal(h.offersTo(99).length, 0, "other tabs never see the offer");
});

test("a page that finished loading before the capture arrived still gets the offer once", async () => {
  const h = harness();
  h.tabs.set(50, { id: 50, url: "https://github.com/home", status: "complete" });
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, h.page(50, LOGIN));
  await h.flush();
  await h.visit(50, "https://github.com/home");
  const pages = h.offersTo(50).filter((m) => m.msg.mode === "page");
  assert.equal(pages.length, 1);
  assert.equal(pages[0].msg.offer.id, cap.result.offer.id);
});

test("a page that finishes loading while the check is running still gets the offer", async () => {
  const h = harness();
  const capP = h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, h.page(8, LOGIN));
  const visitP = h.visit(8, "https://github.com/");
  const [cap] = await Promise.all([capP, visitP]);
  await h.flush();
  const pages = h.offersTo(8).filter((m) => m.msg.mode === "page");
  assert.equal(pages.length, 1);
  assert.equal(pages[0].msg.offer.id, cap.result.offer.id);
});

test("decisions need the current offer id, a known action and the offer's own site", async () => {
  const h = harness();
  const s = h.page(9, LOGIN);
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, s);
  const id = cap.result.offer.id;
  assert.equal((await h.send({ type: "save-bar-decision", offerId: "forged", action: "save" }, s)).error.code, "expired");
  assert.equal((await h.send({ type: "save-bar-decision", offerId: id, action: "delete" }, s)).error.code, "bad-request");
  assert.equal((await h.send({ type: "save-bar-decision", offerId: id, action: "save" }, h.page(10, LOGIN))).error.code, "expired");
  const evil = await h.send({ type: "save-bar-decision", offerId: id, action: "never" }, h.page(9, "https://evil.example/"));
  assert.equal(evil.error.code, "expired", "another site in the same tab cannot decide");
  assert.equal(h.nyx.logins.length, 0);
  assert.equal(h.nyx.never.size, 0);
  const sub = await h.send({ type: "save-bar-decision", offerId: id, action: "save" }, h.page(9, "https://github.com/home"));
  assert.equal(sub.result.done, "saved");
});

test("content from other-site frames, spoofed senders or non-web pages is rejected", async () => {
  const h = harness();
  const frame = h.frame(11, "https://news.example/", 2, LOGIN);
  for (const type of ["capture", "inline-state", "inline-fill", "generated"]) {
    assert.equal((await h.send({ type, kind: "login", username: "me", password: "pw", itemId: "x" }, frame)).error.code, "bad-origin", type);
  }
  const sameSite = h.frame(11, LOGIN, 2, LOGIN + "/frame");
  assert.equal((await h.send({ type: "save-bar-decision", offerId: "x", action: "save" }, sameSite)).error.code, "bad-origin");
  assert.equal((await h.send({ type: "passkey-get", rpId: "github.com" }, sameSite)).error.code, "bad-origin");
  assert.equal((await h.send({ type: "frame-hello" }, h.page(11, LOGIN))).error.code, "bad-request");
  const spoof = { ...h.page(11, LOGIN), origin: "https://evil.example" };
  assert.equal((await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, spoof)).error.code, "bad-origin");
  const sandboxed = { ...h.page(11, LOGIN), origin: "null" };
  assert.equal((await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, sandboxed)).error.code, "bad-origin");
  assert.equal(h.hostRequests.length, 0);
});

test("bad input is refused before reaching Nyx", async () => {
  const h = harness();
  const s = h.page(12, LOGIN);
  for (const password of ["", 5, "x".repeat(4097), "é".repeat(2049), null]) {
    const r = await h.send({ type: "capture", kind: "login", username: "me", password }, s);
    assert.equal(r.error.code, "bad-request");
  }
  assert.equal((await h.send({ type: "remember-username", username: "x".repeat(2000) }, s)).error.code, "bad-request");
  assert.equal((await h.send({ type: "inline-fill", itemId: "x".repeat(65) }, s)).error.code, "bad-request");
  assert.equal((await h.send({ type: "generated", password: "" }, s)).error.code, "bad-request");
  assert.equal(h.hostRequests.length, 0);
});

test("a locked vault keeps the offer and Try again saves once unlocked", async () => {
  const h = harness();
  h.nyx.locked = true;
  const s = h.page(13, LOGIN);
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, s);
  assert.equal(cap.result.offer.outcome, "locked");
  const still = await h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "save" }, s);
  assert.equal(still.error.code, "locked");
  h.nyx.locked = false;
  const re = await h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "save" }, s);
  assert.equal(re.result.done, "rechecked");
  assert.equal(re.result.offer.outcome, "new");
  const saved = await h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "save" }, s);
  assert.equal(saved.result.done, "saved");
});

test("offers expire, are dropped when the tab closes, and Nyx being down shows nothing", async () => {
  const h = harness();
  const s = h.page(14, LOGIN);
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, s);
  await h.advance(5 * 60 * 1000 + 1);
  assert.equal((await h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "save" }, s)).error.code, "expired");
  assert.equal(h.badges.get(14), "");

  const c2 = await h.send({ type: "capture", kind: "login", username: "me", password: "pw2" }, h.page(15, LOGIN));
  await Promise.all(h.listeners.removed.map((fn) => fn(15)));
  await h.flush();
  assert.equal((await h.send({ type: "save-bar-decision", offerId: c2.result.offer.id, action: "save" }, h.page(15, LOGIN))).error.code, "expired");
  assert.equal(h.store.size, 0, "nothing about a closed tab stays in session storage");

  h.nyx.respond = () => ({ ok: false, error: { code: "daemon-unavailable", message: "down" } });
  const down = await h.send({ type: "capture", kind: "login", username: "me", password: "pw3" }, h.page(16, LOGIN));
  assert.equal(down.result.offer, null);
});

test("an older Nyx without save-check still gets new-versus-update offers", async () => {
  const h = harness();
  h.nyx.oldDaemon = true;
  h.nyx.logins.push({ id: "gh", origin: "https://github.com", username: "me", password: "old" });
  const upd = await h.send({ type: "capture", kind: "login", username: "me", password: "new" }, h.page(17, LOGIN));
  assert.equal(upd.result.offer.outcome, "update");
  assert.equal(upd.result.offer.site, "github.com");
  const fresh = await h.send({ type: "capture", kind: "login", username: "someone", password: "x" }, h.page(18, LOGIN));
  assert.equal(fresh.result.offer.outcome, "new");
});

test("the popup sees the offer and can choose Never", async () => {
  const h = harness();
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, h.page(19, LOGIN));
  assert.equal((await h.send({ type: "popup-save", tabId: 19, offerId: "nope", action: "save" }, POPUP)).error.code, "expired");
  const r = await h.send({ type: "popup-save", tabId: 19, offerId: cap.result.offer.id, action: "never" }, POPUP);
  assert.equal(r.result.done, "never");
  assert.ok(h.nyx.never.has("https://github.com"));
});

test("a login inside a same-site frame is offered, and the frame asks the page to show the card", async () => {
  const h = harness();
  const top = "https://www.goclasses.in/s/authenticate";
  const frame = h.frame(21, top, 7, "https://www.goclasses.in/t/public/login");
  const r = await h.send({ type: "capture", kind: "login", username: "student@example.com", password: "pw-1" }, frame);
  assert.equal(r.result.offer.origin, "https://www.goclasses.in");
  const notice = h.offersTo(21)[0];
  assert.deepEqual(notice.opts, { frameId: 7 });
  const id = r.result.offer.id;
  assert.equal((await h.send({ type: "save-bar-relay", offerId: id }, h.frame(21, top, 8, frame.url))).error.code, "expired");
  assert.equal((await h.send({ type: "save-bar-relay", offerId: "other" }, frame)).error.code, "expired");
  assert.equal((await h.send({ type: "save-bar-relay", offerId: id }, frame)).result.relayed, true);
  await h.flush();
  const shown = h.offersTo(21).pop();
  assert.deepEqual(shown.opts, { frameId: 0 });
  assert.equal(shown.msg.mode, "show");
  assert.equal(JSON.stringify(shown).includes("pw-1"), false);
  await h.visit(21, top);
  const reload = h.offersTo(21).pop();
  assert.equal(reload.msg.mode, "page", "a parent reload to the same address still offers");
  const done = await h.send({ type: "save-bar-decision", offerId: id, action: "save" }, h.page(21, top));
  assert.equal(done.result.done, "saved");
});

test("filling reaches a same-site login frame only after it confirms its origin", async () => {
  const h = harness();
  const top = "https://www.goclasses.in/s/authenticate";
  h.nyx.logins.push({ id: "g1", origin: "https://www.goclasses.in", username: "student@example.com", password: "pw-1" });
  for (const id of [3, 5]) await h.send({ type: "frame-hello" }, h.frame(31, top, id, "https://www.goclasses.in/t/public/login"));
  h.frames.respond = (tabId, msg, opts) => {
    if (opts.frameId === 0) return { filled: false };
    if (msg.type === "nyx-fill-probe") return { ready: opts.frameId === 3 };
    if (msg.type === "nyx-fill") return { filled: true };
    return {};
  };
  h.chrome.tabs.query = async () => [{ id: 31, url: top }];
  const r = await h.send({ type: "popup-fill", tabId: 31, itemId: "g1" }, POPUP);
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.deepEqual(h.tabMessages.filter((m) => m.msg.type === "nyx-fill").map((m) => m.opts.frameId), [0, 3]);
  assert.ok(h.tabMessages.filter((m) => m.msg.type === "nyx-fill-probe").every((m) => !JSON.stringify(m).includes("pw-1")));
  await Promise.all(h.listeners.removed.map((fn) => fn(31)));
  h.tabMessages.length = 0;
  const again = await h.send({ type: "popup-fill", tabId: 31, itemId: "g1" }, POPUP);
  assert.equal(again.error.code, "no-form");
  assert.deepEqual(h.tabMessages.map((m) => m.opts.frameId), [0]);
});

test("offers, two-step usernames and login frames survive the background worker restarting", async () => {
  const h = harness();
  const top = "https://www.goclasses.in/s/authenticate";
  await h.send({ type: "remember-username", username: "first@step.example" }, h.page(41, "https://accounts.step.example/id"));
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, h.page(40, LOGIN));
  await h.send({ type: "frame-hello" }, h.frame(42, top, 9, "https://www.goclasses.in/t/public/login"));
  const h2 = h.restart();
  const later = await h2.send({ type: "capture", kind: "login", username: "", password: "pw" }, h2.page(41, "https://accounts.step.example/pw"));
  assert.equal(later.result.offer.username, "first@step.example");
  await h2.visit(40, "https://github.com/");
  assert.equal(h2.offersTo(40).pop().msg.offer.id, cap.result.offer.id);
  const done = await h2.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "save" }, h2.page(40, "https://github.com/"));
  assert.equal(done.result.done, "saved");
  h2.nyx.logins.push({ id: "g1", origin: "https://www.goclasses.in", username: "s", password: "p" });
  h2.frames.respond = (tabId, msg, opts) => (opts.frameId === 9 ? (msg.type === "nyx-fill-probe" ? { ready: true } : { filled: true }) : { filled: false });
  h2.chrome.tabs.query = async () => [{ id: 42, url: top }];
  assert.equal((await h2.send({ type: "popup-fill", tabId: 42, itemId: "g1" }, POPUP)).ok, true);
});

test("a save that times out is checked again instead of saved twice", async () => {
  const h = harness();
  const s = h.page(43, LOGIN);
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, s);
  h.nyx.hang.add("save");
  const firstP = h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "save" }, s);
  await h.flush();
  await h.advance(15001);
  assert.equal((await firstP).error.code, "timeout");
  h.nyx.hang.delete("save");
  h.nyx.logins.push({ id: "late", origin: "https://github.com", username: "me", password: "pw" });
  const retry = await h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "save" }, s);
  assert.equal(retry.result.done, "unchanged");
  assert.equal(h.hostRequests.filter((r) => r.type === "save").length, 1);
});

test("a missing or forbidden native host is reported as such, and an old port cannot fail a new one", async () => {
  const h = harness();
  h.nyx.hang.add("status");
  const missingP = h.send({ type: "popup-state" }, POPUP);
  await h.flush();
  h.disconnect("Specified native messaging host not found.");
  assert.equal((await missingP).error.code, "host-missing");
  const forbiddenP = h.send({ type: "popup-state" }, POPUP);
  await h.flush();
  h.disconnect("Access to the specified native messaging host is forbidden.");
  assert.equal((await forbiddenP).error.code, "host-forbidden");

  const firstP = h.send({ type: "popup-state" }, POPUP);
  await h.flush();
  h.disconnect("");
  h.nyx.hang.delete("status");
  const secondP = h.send({ type: "popup-state" }, POPUP);
  assert.equal((await firstP).error.code, "daemon-unavailable");
  assert.equal((await secondP).status.unlocked, true);
});

test("save checks are rate-limited per site in a tab", async () => {
  const h = harness();
  const checks = () => h.hostRequests.filter((r) => r.type === "save-check").length;
  for (let i = 0; i < 14; i++) await h.send({ type: "capture", kind: "login", username: "me", password: "pw" + i }, h.page(44, LOGIN));
  assert.equal(checks(), 10);
  await h.send({ type: "capture", kind: "login", username: "me", password: "elsewhere" }, h.page(44, "https://example.org/"));
  assert.equal(checks(), 11, "another site in the same tab has its own budget");
  await h.advance(61000);
  await h.send({ type: "capture", kind: "login", username: "me", password: "again" }, h.page(44, LOGIN));
  assert.equal(checks(), 12);
});

test("the in-field menu lists logins without passwords and fills only for the asking origin", async () => {
  const h = harness();
  h.nyx.logins.push({ id: "a", origin: "https://github.com", username: "me", password: "pw-a", totp: "123456" });
  const s = h.page(45, LOGIN);
  const st = await h.send({ type: "inline-state", role: "password" }, s);
  assert.deepEqual(st.result.logins, [{ item_id: "a", title: "Title a", username: "me", has_totp: true }]);
  assert.ok(!JSON.stringify(st).includes("pw-a"));
  const filled = await h.send({ type: "inline-fill", itemId: "a" }, s);
  assert.deepEqual(filled.result, { username: "me", password: "pw-a", totp: "123456" });
  const elsewhere = await h.send({ type: "inline-fill", itemId: "a" }, h.page(45, "https://evil.example/"));
  assert.equal(elsewhere.error.code, "not-found");
  h.nyx.locked = true;
  assert.equal((await h.send({ type: "inline-state", role: "password" }, s)).result.locked, true);
  h.nyx.respond = () => ({ ok: false, error: { code: "daemon-unavailable", message: "down" } });
  assert.equal((await h.send({ type: "inline-state", role: "password" }, s)).result.unavailable, true);
});

test("a generated password is kept for its tab so the popup can show it", async () => {
  const h = harness();
  const tab = "https://signup.example.com/join";
  await h.send({ type: "generated", password: "Gen-erated-1!" }, h.page(46, tab));
  h.chrome.tabs.query = async () => [{ id: 46, url: "https://www.example.com/welcome" }];
  assert.equal((await h.send({ type: "popup-state" }, POPUP)).generated.password, "Gen-erated-1!");
  h.chrome.tabs.query = async () => [{ id: 46, url: "https://other.test/" }];
  assert.equal((await h.send({ type: "popup-state" }, POPUP)).generated.origin, "https://signup.example.com");
  h.chrome.tabs.query = async () => [{ id: 47, url: tab }];
  assert.equal((await h.send({ type: "popup-state" }, POPUP)).generated, null, "only the tab it was made in");
  h.chrome.tabs.query = async () => [{ id: 46, url: tab }];
  await h.advance(31 * 60 * 1000);
  assert.equal((await h.send({ type: "popup-state" }, POPUP)).generated, null);
});

test("popup copy goes through Nyx for the active tab's origin only", async () => {
  const h = harness();
  h.nyx.logins.push({ id: "a", origin: "https://github.com", username: "me", password: "pw-a" });
  h.chrome.tabs.query = async () => [{ id: 47, url: LOGIN }];
  const ok = await h.send({ type: "popup-copy", tabId: 47, itemId: "a", field: "password" }, POPUP);
  assert.equal(ok.result.copied, "password");
  assert.deepEqual(h.nyx.copies, [{ id: "a", field: "password", origin: "https://github.com" }]);
  assert.ok(!JSON.stringify(ok).includes("pw-a"));
  assert.equal((await h.send({ type: "popup-copy", tabId: 99, itemId: "a", field: "password" }, POPUP)).error.code, "bad-request");
  assert.equal((await h.send({ type: "popup-copy", tabId: 47, itemId: "a", field: "notes" }, POPUP)).error.code, "bad-request");
});

test("the fill shortcut fills a single match and otherwise opens the popup", async () => {
  const h = harness();
  h.chrome.tabs.query = async () => [{ id: 48, url: LOGIN }];
  h.frames.respond = () => ({ filled: true });
  h.nyx.logins.push({ id: "a", origin: "https://github.com", username: "me", password: "pw-a" });
  await h.listeners.command("fill-login");
  assert.equal(h.tabMessages.filter((m) => m.msg.type === "nyx-fill").length, 1);
  assert.equal(h.state.popupOpened, 0);
  h.nyx.logins.push({ id: "b", origin: "https://github.com", username: "you", password: "pw-b" });
  await h.listeners.command("fill-login");
  assert.equal(h.state.popupOpened, 1);
});
