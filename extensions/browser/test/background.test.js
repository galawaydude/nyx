"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const LIB = fs.readFileSync(path.join(__dirname, "..", "lib.js"), "utf8");
const BG = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
const RID = "cefpimjdhoajpionmpnehpljoijdbnfc";

function fakeNyx() {
  const nyx = { locked: false, logins: [], never: new Set(), nextId: 1, oldDaemon: false };
  nyx.respond = (req) => {
    if (nyx.oldDaemon && (req.type === "save-check" || req.type === "never-save")) {
      return { ok: false, error: { code: "bad-request", message: "malformed or unsupported request" } };
    }
    if (nyx.locked && req.type !== "status") return { ok: false, error: { code: "locked", message: "vault is locked" } };
    const site = nyx.logins.filter((l) => l.origin === req.origin);
    switch (req.type) {
      case "status":
        return { ok: true, result: { unlocked: !nyx.locked } };
      case "match-logins":
        return { ok: true, result: { logins: site.map((l) => ({ item_id: l.id, username: l.username, title: "x" })) } };
      case "save-check": {
        if (nyx.never.has(req.origin)) return { ok: true, result: { outcome: "never", item_id: null, username: null } };
        const user = site.find((l) => l.username.toLowerCase() === req.username.toLowerCase() || !req.username);
        if (user && user.password === req.password) return { ok: true, result: { outcome: "unchanged", item_id: user.id, username: user.username } };
        if (user) return { ok: true, result: { outcome: "update", item_id: user.id, username: user.username } };
        return { ok: true, result: { outcome: "new", item_id: null, username: null } };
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

function harness() {
  const nyx = fakeNyx();
  const hostRequests = [];
  const tabMessages = [];
  const badges = new Map();
  const listeners = { message: [], removed: [] };
  const timers = [];
  let now = 1_000_000;
  let uuid = 0;
  const frames = { respond: () => ({}) };
  const port = {
    onMessage: { addListener: (fn) => (port.deliver = fn) },
    onDisconnect: { addListener: () => {} },
    postMessage(env) {
      hostRequests.push(JSON.parse(JSON.stringify(env.request)));
      const reply = nyx.respond(env.request);
      Promise.resolve().then(() => port.deliver(Object.assign({ id: env.id }, reply)));
    },
  };
  const chrome = {
    runtime: {
      id: RID,
      getURL: (p) => `chrome-extension://${RID}/${p}`,
      connectNative: () => port,
      onMessage: { addListener: (fn) => listeners.message.push(fn) },
    },
    action: {
      setBadgeText: ({ tabId, text }) => {
        badges.set(tabId, text);
        return Promise.resolve();
      },
    },
    tabs: {
      query: async () => [],
      sendMessage: async (tabId, msg, opts) => {
        tabMessages.push(JSON.parse(JSON.stringify({ tabId, msg, opts })));
        return frames.respond(tabId, msg, opts);
      },
      onRemoved: { addListener: (fn) => listeners.removed.push(fn) },
      onUpdated: { addListener: () => {} },
    },
    commands: { onCommand: { addListener: () => {} } },
  };
  class FakeDate extends Date {
    static now() {
      return now;
    }
  }
  const ctx = {
    chrome,
    console,
    Promise,
    URL,
    Date: FakeDate,
    crypto: { randomUUID: () => "offer-" + ++uuid },
    setTimeout: (fn, ms) => {
      timers.push({ fn, at: now + ms });
      return timers.length;
    },
    clearTimeout: () => {},
  };
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(LIB, ctx);
  vm.runInContext(BG, ctx);

  const page = (tabId, url) => ({ id: RID, tab: { id: tabId }, frameId: 0, url, origin: new URL(url).origin });
  const send = (msg, sender) =>
    new Promise((resolve) => {
      const keep = listeners.message[0](msg, sender, resolve);
      if (keep !== true) resolve(undefined);
    }).then((r) => JSON.parse(JSON.stringify(r)));
  const advance = (ms) => {
    now += ms;
    for (const t of timers.splice(0)) {
      if (t.at <= now) t.fn();
      else timers.push(t);
    }
  };
  const flush = () => new Promise((r) => setImmediate(r));
  const frame = (tabId, topUrl, frameId, url) => ({
    id: RID,
    tab: { id: tabId, url: topUrl },
    frameId,
    url,
    origin: new URL(url).origin,
  });
  return { nyx, hostRequests, tabMessages, badges, listeners, page, frame, frames, send, advance, flush, chrome };
}

const LOGIN = "https://github.com/login";

test("a new login is checked, offered without leaking the password, and saved on Save", async () => {
  const h = harness();
  const sender = h.page(7, LOGIN);
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "S3cret!" }, sender);
  assert.equal(cap.result.offer.outcome, "new");
  assert.deepEqual(h.hostRequests.at(-1), { type: "save-check", origin: "https://github.com", username: "me", password: "S3cret!" });
  assert.equal(h.badges.get(7), "1");
  await h.flush();
  assert.equal(h.tabMessages.length, 1);
  assert.equal(h.tabMessages[0].msg.type, "nyx-save-offer");
  assert.deepEqual(h.tabMessages[0].opts, { frameId: 0 });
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
  const s = h.page(1, LOGIN);
  const a = await h.send({ type: "capture", kind: "login", username: "me", password: "same" }, s);
  assert.equal(a.result.offer, null);
  h.nyx.never.add("https://example.org");
  const b = await h.send({ type: "capture", kind: "login", username: "x", password: "y" }, h.page(2, "https://example.org/"));
  assert.equal(b.result.offer, null);
  await h.flush();
  assert.equal(h.tabMessages.length, 0);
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
  const s = h.page(4, "https://accounts.example.com/identifier");
  await h.send({ type: "remember-username", username: " me@example.com " }, s);
  const cap = await h.send({ type: "capture", kind: "login", username: "", password: "pw" }, h.page(4, "https://accounts.example.com/pwd"));
  assert.equal(cap.result.offer.username, "me@example.com");
  assert.equal(h.hostRequests.at(-1).username, "me@example.com");

  const other = await h.send({ type: "remember-username", username: "victim@example.com" }, h.page(5, "https://evil.example/"));
  assert.equal(other.ok, true);
  const cross = await h.send({ type: "capture", kind: "login", username: "", password: "pw" }, h.page(5, "https://accounts.example.com/pwd"));
  assert.equal(cross.result.offer.username, "", "a username remembered on another origin must not be used");
});

test("the offer follows redirects for two page loads, then only the badge remains", async () => {
  const h = harness();
  const s = h.page(6, LOGIN);
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, s);
  const next = h.page(6, "https://github.com/dashboard");
  const first = await h.send({ type: "save-bar-state" }, next);
  assert.equal(first.result.offer.id, cap.result.offer.id);
  assert.ok(!JSON.stringify(first).includes('"pw"'));
  const second = await h.send({ type: "save-bar-state" }, h.page(6, "https://example.com/elsewhere"));
  assert.equal(second.result.offer.id, cap.result.offer.id);
  const third = await h.send({ type: "save-bar-state" }, next);
  assert.equal(third.result.offer, null);
  assert.equal(h.badges.get(6), "1");
  const other = await h.send({ type: "save-bar-state" }, h.page(99, LOGIN));
  assert.equal(other.result.offer, null, "other tabs never see the offer");
});

test("a page asking before the daemon has answered waits for the check", async () => {
  const h = harness();
  const s = h.page(8, LOGIN);
  const capP = h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, s);
  const stateP = h.send({ type: "save-bar-state" }, h.page(8, "https://github.com/"));
  const [cap, state] = await Promise.all([capP, stateP]);
  assert.equal(state.result.offer.id, cap.result.offer.id);
});

test("decisions need the current offer id and a known action", async () => {
  const h = harness();
  const s = h.page(9, LOGIN);
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, s);
  const wrong = await h.send({ type: "save-bar-decision", offerId: "forged", action: "save" }, s);
  assert.equal(wrong.error.code, "expired");
  const bad = await h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "delete" }, s);
  assert.equal(bad.error.code, "bad-request");
  const otherTab = await h.send({ type: "save-bar-decision", offerId: cap.result.offer.id, action: "save" }, h.page(10, LOGIN));
  assert.equal(otherTab.error.code, "expired");
  assert.equal(h.nyx.logins.length, 0);
});

test("content from other-site frames, spoofed senders or non-web pages is rejected", async () => {
  const h = harness();
  const frame = h.frame(11, "https://news.example/", 2, LOGIN);
  const r = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, frame);
  assert.equal(r.error.code, "bad-origin");
  const sameSite = h.frame(11, LOGIN, 2, LOGIN + "/frame");
  assert.equal((await h.send({ type: "save-bar-state" }, sameSite)).error.code, "bad-origin");
  assert.equal((await h.send({ type: "save-bar-decision", offerId: "x", action: "save" }, sameSite)).error.code, "bad-origin");
  assert.equal((await h.send({ type: "passkey-get", rpId: "github.com" }, sameSite)).error.code, "bad-origin");
  assert.equal((await h.send({ type: "frame-hello" }, h.page(11, LOGIN))).error.code, "bad-request");
  const spoof = { ...h.page(11, LOGIN), origin: "https://evil.example" };
  assert.equal((await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, spoof)).error.code, "bad-origin");
  assert.equal(h.hostRequests.length, 0);
});

test("bad input is refused before reaching Nyx", async () => {
  const h = harness();
  const s = h.page(12, LOGIN);
  for (const password of ["", 5, "x".repeat(4097), null]) {
    const r = await h.send({ type: "capture", kind: "login", username: "me", password }, s);
    assert.equal(r.error.code, "bad-request");
  }
  const r = await h.send({ type: "remember-username", username: "x".repeat(2000) }, s);
  assert.equal(r.error.code, "bad-request");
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
  await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, s);
  h.advance(5 * 60 * 1000 + 1);
  assert.equal(h.badges.get(14), "");
  assert.equal((await h.send({ type: "save-bar-state" }, s)).result.offer, null);

  await h.send({ type: "capture", kind: "login", username: "me", password: "pw2" }, h.page(15, LOGIN));
  h.listeners.removed[0](15);
  assert.equal((await h.send({ type: "save-bar-state" }, h.page(15, LOGIN))).result.offer, null);

  h.nyx.respond = () => ({ ok: false, error: { code: "daemon-unavailable", message: "down" } });
  const down = await h.send({ type: "capture", kind: "login", username: "me", password: "pw3" }, h.page(16, LOGIN));
  assert.equal(down.result.offer, null);
});

test("an older Nyx without save-check still gets new-versus-update offers", async () => {
  const h = harness();
  h.nyx.oldDaemon = true;
  h.nyx.logins.push({ id: "gh", origin: "https://github.com", username: "me", password: "old" });
  const s = h.page(17, LOGIN);
  const upd = await h.send({ type: "capture", kind: "login", username: "me", password: "new" }, s);
  assert.equal(upd.result.offer.outcome, "update");
  const fresh = await h.send({ type: "capture", kind: "login", username: "someone", password: "x" }, h.page(18, LOGIN));
  assert.equal(fresh.result.offer.outcome, "new");
});

test("the popup sees the offer and can choose Never", async () => {
  const h = harness();
  const s = h.page(19, LOGIN);
  const cap = await h.send({ type: "capture", kind: "login", username: "me", password: "pw" }, s);
  const popup = { id: RID, url: `chrome-extension://${RID}/popup.html` };
  const stale = await h.send({ type: "popup-save", tabId: 19, offerId: "nope", action: "save" }, popup);
  assert.equal(stale.error.code, "expired");
  const r = await h.send({ type: "popup-save", tabId: 19, offerId: cap.result.offer.id, action: "never" }, popup);
  assert.equal(r.result.done, "never");
  assert.ok(h.nyx.never.has("https://github.com"));
});

test("a login inside a same-site frame is offered, and the frame asks the page to show the card", async () => {
  const h = harness();
  const top = "https://www.goclasses.in/s/authenticate";
  const frame = h.frame(21, top, 7, "https://www.goclasses.in/t/public/login");
  const r = await h.send({ type: "capture", kind: "login", username: "student@example.com", password: "pw-1" }, frame);
  assert.equal(r.result.offer.origin, "https://www.goclasses.in");
  assert.equal(r.result.offer.username, "student@example.com");
  const notice = h.tabMessages.find((m) => m.msg.type === "nyx-save-offer");
  assert.deepEqual(notice.opts, { frameId: 7 });
  const id = r.result.offer.id;
  assert.equal((await h.send({ type: "save-bar-relay", offerId: id }, h.frame(21, top, 8, frame.url))).error.code, "expired");
  assert.equal((await h.send({ type: "save-bar-relay", offerId: "other" }, frame)).error.code, "expired");
  assert.equal((await h.send({ type: "save-bar-relay", offerId: id }, frame)).result.relayed, true);
  await h.flush();
  const shown = h.tabMessages.filter((m) => m.msg.type === "nyx-save-offer").pop();
  assert.deepEqual(shown.opts, { frameId: 0 });
  assert.equal(shown.msg.show, true);
  assert.equal(shown.msg.offer.id, id);
  assert.equal(JSON.stringify(shown).includes("pw-1"), false);
  const pageAfter = await h.send({ type: "save-bar-state" }, h.page(21, top));
  const done = await h.send({ type: "save-bar-decision", offerId: pageAfter.result.offer.id, action: "save" }, h.page(21, top));
  assert.equal(done.result.done, "saved");
  assert.equal(h.nyx.logins[0].origin, "https://www.goclasses.in");
});

test("filling reaches a same-site login frame only after it confirms its origin", async () => {
  const h = harness();
  const top = "https://www.goclasses.in/s/authenticate";
  h.nyx.logins.push({ id: "g1", origin: "https://www.goclasses.in", username: "student@example.com", password: "pw-1" });
  h.nyx.respond = ((orig) => (req) =>
    req.type === "fill" ? { ok: true, result: { username: "student@example.com", password: "pw-1", totp: null } } : orig(req))(h.nyx.respond);
  for (const id of [3, 5]) await h.send({ type: "frame-hello" }, h.frame(31, top, id, "https://www.goclasses.in/t/public/login"));
  h.frames.respond = (tabId, msg, opts) => {
    if (opts.frameId === 0) return { filled: false };
    if (msg.type === "nyx-fill-probe") return { ready: opts.frameId === 3 };
    if (msg.type === "nyx-fill") return { filled: true };
    return {};
  };
  h.chrome.tabs.query = async () => [{ id: 31, url: top }];
  const r = await h.send({ type: "popup-fill", tabId: 31, itemId: "g1" }, { id: RID, url: `chrome-extension://${RID}/popup.html` });
  assert.equal(r.ok, true, JSON.stringify(r));
  const passwordTo = h.tabMessages.filter((m) => m.msg.type === "nyx-fill").map((m) => m.opts.frameId);
  assert.deepEqual(passwordTo, [0, 3]);
  const probed = h.tabMessages.filter((m) => m.msg.type === "nyx-fill-probe");
  assert.ok(probed.every((m) => !JSON.stringify(m).includes("pw-1")));
  h.listeners.removed.forEach((fn) => fn(31));
  h.tabMessages.length = 0;
  const again = await h.send({ type: "popup-fill", tabId: 31, itemId: "g1" }, { id: RID, url: `chrome-extension://${RID}/popup.html` });
  assert.equal(again.error.code, "no-form");
  assert.deepEqual(h.tabMessages.map((m) => m.opts.frameId), [0]);
});
