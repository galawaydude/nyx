import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const extDir = join(root, "extensions", "browser");
const nyxBin = process.env.NYX_BIN || join(root, "target", "debug", "nyx");
const chromiumBin = process.env.CHROMIUM_BIN || "chromium";
const shotsDir = process.env.NYX_E2E_SHOTS || null;
const PASS = "browser e2e passphrase 1234";

const work = mkdtempSync(join(tmpdir(), "nyx-browser-e2e-"));
const env = { ...process.env, NYX_DATA_DIR: join(work, "data"), XDG_CONFIG_HOME: join(work, "xdg"), HOME: work };
delete env.NYX_PINENTRY;

function nyx(args, input) {
  const r = spawnSync(nyxBin, args, { env, input, encoding: "utf8" });
  if (r.status !== 0) throw new Error(`nyx ${args.join(" ")} failed: ${r.stderr}`);
  return r.stdout;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function until(what, fn, timeoutMs = 10000) {
  const end = Date.now() + timeoutMs;
  let last;
  while (Date.now() < end) {
    last = await fn();
    if (last) return last;
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${what}`);
}

const page = (title, body, script = "") =>
  `<!doctype html><meta charset="utf-8"><title>${title}</title><body style="font:16px sans-serif;margin:40px">${body}<script>${script}</script></body>`;

const loginForm = (action, error = "") =>
  page(
    "Sign in",
    `${error ? `<p id="err" style="color:#b00">${error}</p>` : ""}<form method="post" action="${action}">
       <label>Email <input id="email" type="email" name="email" autocomplete="username"></label><br>
       <label>Password <input id="pw" type="password" name="password" autocomplete="current-password"></label><br>
       <button id="go" type="submit">Sign in</button></form>`,
  );

const welcome = page("Welcome", `<h1 id="home">Welcome back</h1><p>Signed in.</p>`);

function readBody(req) {
  return new Promise((r) => {
    let s = "";
    req.on("data", (c) => (s += c));
    req.on("end", () => r(new URLSearchParams(s)));
  });
}

let otherPort = 0;
let mainPort = 0;
const port = () => mainPort;
const server = createServer(async (req, res) => {
  const host = (req.headers.host || "").split(":")[0];
  const url = new URL(req.url, "http://x");
  const send = (html) => res.writeHead(200, { "content-type": "text/html" }).end(html);
  const redirect = (to) => res.writeHead(303, { location: to }).end();
  if (url.pathname === "/home") return send(welcome);
  if (host === "shop.localhost" || host === "forum.localhost") {
    if (url.pathname === "/login" && req.method === "GET") return send(loginForm("/login"));
    if (url.pathname === "/login") {
      const b = await readBody(req);
      const good = host === "forum.localhost" ? "forum-right-pw" : b.get("password");
      return b.get("password") === good ? redirect("/home") : send(loginForm("/login", "Wrong password"));
    }
    if (url.pathname === "/forgot-start") {
      return send(
        page(
          "Sign in",
          `<input id="email" type="email" autocomplete="username"><input id="pw" type="password">
           <a id="forgot" href="/forgot">Forgot password?</a>`,
        ),
      );
    }
    if (url.pathname === "/forgot") return send(page("Reset", `<h1 id="reset">Reset your password</h1>`));
    if (url.pathname === "/link-login") {
      return send(
        page(
          "Sign in",
          `<input id="email" type="text" name="username" placeholder="Username"><input id="pw" type="password">
           <a id="go" class="btn" href="/home">Log In</a>`,
        ),
      );
    }
    if (url.pathname === "/change" && req.method === "GET") {
      return send(
        page(
          "Change password",
          `<form method="post" action="/change">
             <input id="cur" type="password" autocomplete="current-password">
             <input id="new1" type="password" autocomplete="new-password">
             <input id="new2" type="password" autocomplete="new-password">
             <button id="go" type="submit">Change password</button></form>`,
        ),
      );
    }
    if (url.pathname === "/change") return redirect("/home");
  }
  if (host === "school.localhost") {
    const signedIn = /(?:^|; )school=1/.test(req.headers.cookie || "");
    if (url.pathname === "/authenticate") {
      if (signedIn) return send(welcome);
      return send(page("Sign in", `<iframe id="frame" src="/frame-login" style="width:600px;height:300px;border:0"></iframe>`));
    }
    if (url.pathname === "/frame-login" && req.method === "GET") return send(loginForm("/frame-login"));
    if (url.pathname === "/frame-login") {
      const b = await readBody(req);
      if (b.get("password") !== "school-right-pw") return send(loginForm("/frame-login", "Wrong password"));
      res.setHeader("set-cookie", "school=1; Path=/");
      return send(page("Signing in", "", "window.parent.location.reload()"));
    }
    if (url.pathname === "/embeds-other-site") {
      return send(page("Embed", `<iframe id="frame" src="http://school.localhost:${otherPort}/frame-login" style="width:600px;height:300px;border:0"></iframe>`));
    }
  }
  if (host === "accounts.localhost") {
    if (url.pathname === "/identifier" && req.method === "GET") {
      return send(
        page(
          "Sign in",
          `<form method="post" action="/identifier"><input id="email" type="email" name="identifier">
           <button id="next" type="submit">Next</button></form>`,
        ),
      );
    }
    if (url.pathname === "/identifier") return redirect("/challenge");
    if (url.pathname === "/challenge" && req.method === "GET") {
      return send(
        page(
          "Enter your password",
          `<form method="post" action="/challenge"><input id="pw" type="password" name="password">
           <button id="go" type="submit">Sign in</button></form>`,
        ),
      );
    }
    if (url.pathname === "/challenge") return redirect("/home");
  }
  if (host === "gen.localhost") {
    if (url.pathname === "/signup" && req.method === "GET") {
      return send(
        page(
          "Create account",
          `<form method="post" action="/signup">
             <input id="email" type="email" name="email" autocomplete="email">
             <input id="new1" type="password" name="password" autocomplete="new-password">
             <input id="new2" type="password" name="confirm" autocomplete="new-password">
             <button id="go" type="submit">Create account</button></form>`,
        ),
      );
    }
    if (url.pathname === "/signup") return redirect("/home");
    if (url.pathname === "/otp") {
      return send(page("Verify", `<form onsubmit="return false"><input id="code" name="otp" autocomplete="one-time-code" inputmode="numeric"></form>`));
    }
    if (url.pathname === "/reveal" && req.method === "GET") {
      return send(
        page(
          "Sign in",
          `<form method="post" action="/reveal"><input id="email" type="email" name="email" autocomplete="username">
             <input id="pw" type="password" name="password">
             <button id="eye" type="button">Show</button>
             <button id="go" type="submit">Sign in</button></form>`,
          `document.getElementById("eye").addEventListener("click", () => { const p = document.getElementById("pw"); p.type = p.type === "password" ? "text" : "password"; });`,
        ),
      );
    }
    if (url.pathname === "/reveal") return redirect("/home");
    if (url.pathname === "/shadow") {
      return send(
        page(
          "Sign in",
          `<login-box id="box"></login-box><div id="dash" hidden><h1>Dashboard</h1></div>`,
          `customElements.define("login-box", class extends HTMLElement {
             constructor() { super(); const r = this.attachShadow({ mode: "closed" }); window.shadowRootForTest = r;
               r.innerHTML = '<form><input id="email" type="email" autocomplete="username"><input id="pw" type="password"><button id="go" type="submit">Log in</button></form>';
               r.querySelector("form").addEventListener("submit", (e) => { e.preventDefault(); setTimeout(() => { this.remove(); document.getElementById("dash").hidden = false; }, 100); }); } });`,
        ),
      );
    }
    if (url.pathname === "/modal") {
      return send(
        page(
          "Shop",
          `<button id="open">Sign in</button><dialog id="dlg"><form id="f"><input id="email" type="email" autocomplete="username">
             <input id="pw" type="password"><button id="go" type="submit">Sign in</button></form></dialog><p id="state">out</p>`,
          `const d = document.getElementById("dlg"); d.showModal();
           document.getElementById("f").addEventListener("submit", (e) => { e.preventDefault();
             setTimeout(() => { document.getElementById("f").replaceChildren(Object.assign(document.createElement("p"), { id: "thanks", textContent: "Signed in" }));
               document.getElementById("state").textContent = "in"; }, 100); });`,
        ),
      );
    }
    if (url.pathname === "/sso" && req.method === "GET") return send(loginForm("/sso"));
    if (url.pathname === "/sso") return redirect(`http://elsewhere.localhost:${port()}/home`);
  }
  if (host === "app.localhost" && url.pathname === "/") {
    return send(
      page(
        "App",
        `<div id="login"><input id="user" type="text" name="username" placeholder="Username">
         <input id="pw" type="password" placeholder="Password">
         <div id="go" role="button" tabindex="0" style="display:inline-block;padding:6px 12px;background:#36c;color:#fff">Sign in</div></div>
         <div id="dash" hidden><h1>Dashboard</h1></div>`,
        `document.getElementById("go").addEventListener("click", () => setTimeout(() => {
           document.getElementById("login").remove(); document.getElementById("dash").hidden = false; }, 150));`,
      ),
    );
  }
  res.writeHead(404).end("not found");
});

class Cdp {
  constructor(url) {
    this.ws = new WebSocket(url);
    this.seq = 0;
    this.waiting = new Map();
    this.listeners = [];
    this.ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.waiting.has(msg.id)) {
        const { resolve, reject } = this.waiting.get(msg.id);
        this.waiting.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else {
        for (const l of this.listeners) l(msg);
      }
    };
  }
  open() {
    return new Promise((r, j) => {
      this.ws.onopen = r;
      this.ws.onerror = j;
    });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.seq;
    this.ws.send(JSON.stringify({ id, method, params, sessionId }));
    return new Promise((resolve, reject) => this.waiting.set(id, { resolve, reject }));
  }
}

let browser;
let cdp;
let session;

async function evaluate(expression) {
  const r = await cdp.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true }, session);
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
  return r.result.value;
}

async function navigate(url) {
  await cdp.send("Page.navigate", { url }, session);
  await until(`load of ${url}`, async () => (await evaluate("document.readyState")) === "complete" && (await evaluate("location.href")) === url);
}

async function clickAt(x, y) {
  for (const type of ["mouseMoved", "mousePressed", "mouseReleased"]) {
    await cdp.send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 }, session);
  }
}

async function click(selector) {
  const box = await evaluate(
    `(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`,
  );
  await clickAt(box[0], box[1]);
}

async function type(selector, text) {
  await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
  await cdp.send("Input.insertText", { text }, session);
}

async function typeInFrame(selector, text) {
  await evaluate(`document.querySelector("#frame").contentDocument.querySelector(${JSON.stringify(selector)}).focus()`);
  await cdp.send("Input.insertText", { text }, session);
}

async function clickInFrame(selector) {
  const box = await evaluate(
    `(() => { const f = document.querySelector("#frame").getBoundingClientRect(); const r = document.querySelector("#frame").contentDocument.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return [f.x + r.x + r.width / 2, f.y + r.y + r.height / 2]; })()`,
  );
  await clickAt(box[0], box[1]);
}

async function barNodes(tag = "NYX-SAVE-PROMPT") {
  const { root: doc } = await cdp.send("DOM.getDocument", { depth: -1, pierce: true }, session);
  const found = [];
  const walk = (n, inBar) => {
    const isBar = n.nodeName === tag;
    if (inBar || isBar) found.push(n);
    for (const c of n.children || []) walk(c, inBar || isBar);
    for (const s of n.shadowRoots || []) walk(s, inBar || isBar);
  };
  walk(doc, false);
  return found;
}

async function bar() {
  const nodes = await barNodes();
  if (!nodes.length) return null;
  const textOf = (n) => (n.children || []).filter((c) => c.nodeType === 3).map((c) => c.nodeValue).join("");
  const title = nodes.find((n) => n.attributes && n.attributes.includes("title"));
  const buttons = nodes.filter((n) => n.nodeName === "BUTTON").map((n) => ({ id: n.nodeId, text: textOf(n) }));
  return { title: title ? textOf(title) : "", buttons, text: nodes.map(textOf).join(" ") };
}

async function clickBar(label) {
  const b = await until(`bar button ${label}`, async () => {
    const v = await bar();
    return v && v.buttons.find((x) => x.text === label);
  });
  const { model } = await cdp.send("DOM.getBoxModel", { nodeId: b.id }, session);
  const q = model.content;
  await clickAt((q[0] + q[4]) / 2, (q[1] + q[5]) / 2);
}

const textOf = (n) => (n.children || []).filter((c) => c.nodeType === 3).map((c) => c.nodeValue).join("");

async function menuItems() {
  const nodes = await barNodes("NYX-FIELD-MENU");
  if (!nodes.length) return null;
  const items = [];
  const deep = (n) => [textOf(n), ...(n.children || []).map(deep)].join(" ").replace(/\s+/g, " ").trim();
  for (const n of nodes) {
    if (n.nodeName === "BUTTON") items.push({ id: n.nodeId, text: deep(n) });
  }
  return items;
}

async function clickNode(nodeId) {
  const { model } = await cdp.send("DOM.getBoxModel", { nodeId }, session);
  const q = model.content;
  await clickAt((q[0] + q[4]) / 2, (q[1] + q[5]) / 2);
}

async function pickFromMenu(match) {
  const item = await until(`menu item ${match}`, async () => {
    const items = await menuItems();
    return items && items.find((i) => match.test(i.text));
  });
  await clickNode(item.id);
}

async function press(key, code, keyCode, text) {
  await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key, code, windowsVirtualKeyCode: keyCode, ...(text ? { text } : {}) }, session);
  await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key, code, windowsVirtualKeyCode: keyCode }, session);
}

const value = (selector) => evaluate(`document.querySelector(${JSON.stringify(selector)}).value`);

async function shot(name) {
  if (!shotsDir) return;
  const { data } = await cdp.send("Page.captureScreenshot", { format: "png" }, session);
  writeFileSync(join(shotsDir, `${name}.png`), Buffer.from(data, "base64"));
}

function logins() {
  const r = JSON.parse(nyx(["list", "--json"]));
  return Array.isArray(r) ? r : r.items || [];
}

function secretOf(title) {
  return JSON.parse(nyx(["show", title, "--reveal", "--json"]));
}

async function main() {
  nyx(["init", "--device", "e2e", "--vault", "personal", "--passphrase-stdin", "--fast-kdf"], `${PASS}\n`);
  nyx(["unlock", "--passphrase-stdin"], `${PASS}\n`);
  nyx(["browser", "install", "chromium"]);

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  mainPort = server.address().port;
  const at = (host, path) => `http://${host}:${mainPort}${path}`;
  const other = createServer((req, res) => server.emit("request", req, res));
  await new Promise((r) => other.listen(0, "127.0.0.1", r));
  otherPort = other.address().port;
  other.unref();

  browser = spawn(
    chromiumBin,
    [
      "--headless=new",
      `--user-data-dir=${join(work, "xdg", "chromium")}`,
      `--load-extension=${extDir}`,
      `--disable-extensions-except=${extDir}`,
      "--remote-debugging-port=0",
      "--no-first-run",
      "--no-default-browser-check",
      "--window-size=1280,800",
      "--host-resolver-rules=MAP *.localhost 127.0.0.1",
      ...(process.env.NYX_E2E_NO_SANDBOX ? ["--no-sandbox"] : []),
      "about:blank",
    ],
    { env, stdio: ["ignore", "ignore", "pipe"] },
  );
  const wsUrl = await new Promise((r, j) => {
    let buf = "";
    browser.stderr.on("data", (d) => {
      buf += d;
      const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) r(m[1]);
    });
    browser.on("exit", (c) => j(new Error(`chromium exited ${c}: ${buf}`)));
  });
  cdp = new Cdp(wsUrl);
  await cdp.open();
  const { targetInfos } = await cdp.send("Target.getTargets");
  const pageTarget = targetInfos.find((t) => t.type === "page");
  ({ sessionId: session } = await cdp.send("Target.attachToTarget", { targetId: pageTarget.targetId, flatten: true }));
  await cdp.send("Page.enable", {}, session);
  await cdp.send("DOM.enable", {}, session);
  await until("extension service worker", async () => {
    const { targetInfos: t } = await cdp.send("Target.getTargets");
    return t.some((x) => x.type === "service_worker" && x.url.includes("background.js"));
  });

  const results = [];
  const scenario = async (name, fn) => {
    await fn();
    results.push(name);
    console.log(`ok - ${name}`);
  };

  await scenario("classic form login shows the bar after the redirect and saves", async () => {
    await navigate(at("shop.localhost", "/login"));
    await type("#email", "shopper@example.com");
    await type("#pw", "shop-pw-1");
    await click("#go");
    await until("welcome page", async () => (await evaluate("location.pathname")) === "/home");
    const b = await until("save bar", bar);
    assert.match(b.title, /Save “shopper@example.com” to Nyx\?/);
    assert.ok(!b.text.includes("shop-pw-1"), "the bar must not show the password");
    await shot("bar-save");
    await clickBar("Save");
    await until("saved", async () => logins().some((i) => i.title === "shop.localhost"));
    const s = secretOf("shop.localhost");
    assert.equal(JSON.stringify(s).includes("shop-pw-1"), true);
    assert.equal(JSON.stringify(s).includes("shopper@example.com"), true);
    await until("bar closes", async () => !(await bar()));
  });

  await scenario("a failed login shows no bar; the successful retry saves the right password", async () => {
    await navigate(at("forum.localhost", "/login"));
    await type("#email", "poster@example.com");
    await type("#pw", "forum-wrong-pw");
    await click("#go");
    await until("error page", async () => (await evaluate("!!document.getElementById('err')")) === true);
    await sleep(1500);
    assert.equal(await bar(), null, "no bar on the failed-login page");
    await type("#email", "poster@example.com");
    await type("#pw", "forum-right-pw");
    await click("#go");
    await until("welcome page", async () => (await evaluate("location.pathname")) === "/home");
    await until("save bar", bar);
    await clickBar("Save");
    await until("saved", async () => logins().some((i) => i.title === "forum.localhost"));
    const s = JSON.stringify(secretOf("forum.localhost"));
    assert.ok(s.includes("forum-right-pw") && !s.includes("forum-wrong-pw"));
  });

  await scenario("two-step login pairs the username from the first page", async () => {
    await navigate(at("accounts.localhost", "/identifier"));
    await type("#email", "two.step@example.com");
    await click("#next");
    await until("password page", async () => (await evaluate("location.pathname")) === "/challenge");
    await type("#pw", "two-step-pw");
    await click("#go");
    await until("welcome page", async () => (await evaluate("location.pathname")) === "/home");
    const b = await until("save bar", bar);
    assert.match(b.title, /two\.step@example\.com/);
    await clickBar("Save");
    await until("saved", async () => logins().some((i) => i.title === "accounts.localhost"));
    assert.ok(JSON.stringify(secretOf("accounts.localhost")).includes("two.step@example.com"));
  });

  await scenario("a JavaScript-only login with no form shows the bar, and Never is remembered", async () => {
    await navigate(at("app.localhost", "/"));
    await type("#user", "spa-user");
    await type("#pw", "spa-pw");
    await click("#go");
    const b = await until("save bar", bar);
    assert.match(b.title, /spa-user/);
    await clickBar("Never for this site");
    await until("never list", async () => nyx(["browser", "never-save", "list"]).includes("app.localhost"));
    await navigate(at("app.localhost", "/"));
    await type("#user", "spa-user");
    await type("#pw", "another-pw");
    await click("#go");
    await sleep(2000);
    assert.equal(await bar(), null, "never-save sites get no bar");
  });

  await scenario("a password change offers Update and replaces the saved password", async () => {
    await navigate(at("shop.localhost", "/change"));
    await type("#cur", "shop-pw-1");
    await type("#new1", "shop-pw-2");
    await type("#new2", "shop-pw-2");
    await click("#go");
    await until("welcome page", async () => (await evaluate("location.pathname")) === "/home");
    const b = await until("update bar", bar);
    assert.match(b.title, /Update password for “shopper@example.com”/);
    await shot("bar-update");
    await clickBar("Update");
    await until("updated", async () => JSON.stringify(secretOf("shop.localhost")).includes("shop-pw-2"));
    assert.equal(logins().filter((i) => i.title === "shop.localhost").length, 1, "update must not create a duplicate");
  });

  await scenario("logging in again with the saved password shows nothing", async () => {
    await navigate(at("shop.localhost", "/login"));
    await type("#email", "shopper@example.com");
    await type("#pw", "shop-pw-2");
    await click("#go");
    await until("welcome page", async () => (await evaluate("location.pathname")) === "/home");
    await sleep(2000);
    assert.equal(await bar(), null);
  });

  await scenario("typing a password and following a Forgot password link offers nothing", async () => {
    await navigate(at("shop.localhost", "/forgot-start"));
    await type("#email", "forgetful@example.com");
    await type("#pw", "half-typed-pw");
    await click("#forgot");
    await until("reset page", async () => (await evaluate("location.pathname")) === "/forgot");
    await sleep(1500);
    assert.equal(await bar(), null);
  });

  await scenario("a login button that is really a link still offers to save", async () => {
    await navigate(at("forum.localhost", "/link-login"));
    await type("#email", "linker");
    await type("#pw", "link-pw");
    await click("#go");
    await until("welcome page", async () => (await evaluate("location.pathname")) === "/home");
    const b = await until("save bar", bar);
    assert.match(b.title, /linker/);
    await clickBar("Not now");
    await until("bar closes", async () => !(await bar()));
  });

  await scenario("a login form inside a same-site frame is caught, ignoring the failed try", async () => {
    await navigate(at("school.localhost", "/authenticate"));
    await until("login frame", async () => evaluate(`!!document.querySelector("#frame").contentDocument?.querySelector("#pw")`));
    await typeInFrame("#email", "student@example.com");
    await typeInFrame("#pw", "school-wrong-pw");
    await clickInFrame("#go");
    await until("error in frame", async () => evaluate(`!!document.querySelector("#frame").contentDocument?.querySelector("#err")`));
    await sleep(1500);
    assert.equal(await bar(), null);
    await typeInFrame("#email", "student@example.com");
    await typeInFrame("#pw", "school-right-pw");
    await clickInFrame("#go");
    await until("signed in", async () => evaluate(`!!document.querySelector("#home")`));
    const b = await until("save bar", bar);
    assert.match(b.title, /student@example\.com/);
    await clickBar("Save");
    await until("saved", async () => logins().some((i) => i.title === "school.localhost"));
    const s = JSON.stringify(secretOf("school.localhost"));
    assert.ok(s.includes("school-right-pw") && !s.includes("school-wrong-pw"));
  });

  await scenario("a login inside a frame from another origin is ignored", async () => {
    await navigate(at("school.localhost", "/embeds-other-site"));
    await until("other-site frame", async () => {
      const ready = await cdp.send("Page.getFrameTree", {}, session);
      return (ready.frameTree.childFrames || []).length > 0;
    });
    await sleep(800);
    const before = logins().length;
    const { frameTree } = await cdp.send("Page.getFrameTree", {}, session);
    const child = frameTree.childFrames[0].frame.id;
    const { executionContextId } = await cdp.send("Page.createIsolatedWorld", { frameId: child, worldName: "e2e" }, session);
    const inFrame = (expression) => cdp.send("Runtime.evaluate", { expression, contextId: executionContextId, returnByValue: true }, session);
    await inFrame(`document.querySelector("#email").focus()`);
    await cdp.send("Input.insertText", { text: "embedded@example.com" }, session);
    await inFrame(`document.querySelector("#pw").focus()`);
    await cdp.send("Input.insertText", { text: "embedded-pw" }, session);
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 }, session);
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 }, session);
    await sleep(2000);
    assert.equal(await bar(), null);
    assert.equal(logins().length, before);
  });

  await scenario("Not now dismisses without saving", async () => {
    await navigate(at("forum.localhost", "/login"));
    await type("#email", "second@example.com");
    await type("#pw", "forum-right-pw");
    await click("#go");
    await until("welcome page", async () => (await evaluate("location.pathname")) === "/home");
    await until("save bar", bar);
    await clickBar("Not now");
    await until("bar closes", async () => !(await bar()));
    await sleep(500);
    assert.equal(logins().filter((i) => i.title === "forum.localhost").length, 1);
  });

  await scenario("clicking a login field opens the Nyx menu and one pick fills both fields", async () => {
    await navigate(at("shop.localhost", "/login"));
    await click("#email");
    await until("menu", menuItems);
    await shot("menu-open");
    await pickFromMenu(/shopper@example\.com/);
    await until("filled", async () => (await value("#email")) === "shopper@example.com" && (await value("#pw")) === "shop-pw-2");
    await shot("menu-filled");
    await until("menu closes", async () => !(await menuItems()));
  });

  await scenario("the menu works from the keyboard and comes back on click after Escape", async () => {
    await navigate(at("shop.localhost", "/login"));
    await click("#email");
    await until("menu", menuItems);
    await press("Escape", "Escape", 27);
    await until("menu closes", async () => !(await menuItems()));
    await click("#pw");
    await until("menu on password", menuItems);
    await click("#email");
    await until("menu again", menuItems);
    await press("ArrowDown", "ArrowDown", 40);
    await press("Enter", "Enter", 13, "\r");
    await until("filled", async () => (await value("#email")) === "shopper@example.com" && (await value("#pw")) === "shop-pw-2");
  });

  await scenario("a sign-up form gets a strong password in both fields, and saving it works", async () => {
    await navigate(at("gen.localhost", "/signup"));
    await type("#email", "new.user@example.com");
    await click("#new1");
    await until("menu", menuItems);
    await shot("menu-generate");
    await pickFromMenu(/Use a strong password/);
    const pw = await until("generated", async () => {
      const a = await value("#new1");
      return a && a === (await value("#new2")) ? a : null;
    });
    assert.equal(pw.length, 20);
    assert.ok(/[a-z]/.test(pw) && /[A-Z]/.test(pw) && /[0-9]/.test(pw) && /[^A-Za-z0-9]/.test(pw));
    await click("#go");
    await until("welcome page", async () => (await evaluate("location.pathname")) === "/home");
    await clickBar("Save");
    await until("saved", async () => logins().some((i) => i.title === "gen.localhost"));
    assert.ok(JSON.stringify(secretOf("gen.localhost")).includes(pw));
  });

  await scenario("a one-time code field offers the code from a login with TOTP", async () => {
    nyx(["add", "Gen TOTP", "-f", "username=otp-user", "-f", "password=otp-pw", "-f", `url=${at("gen.localhost", "")}`, "-f", "otp=otpauth://totp/Gen:otp-user?secret=JBSWY3DPEHPK3PXP"]);
    await navigate(at("gen.localhost", "/otp"));
    await click("#code");
    await pickFromMenu(/Code from Gen TOTP/);
    await until("code filled", async () => /^\d{6}$/.test(await value("#code")));
  });

  await scenario("a password shown with an eye toggle is still caught", async () => {
    await navigate(at("gen.localhost", "/reveal"));
    await type("#email", "eye@example.com");
    await type("#pw", "eye-pw-1");
    await click("#eye");
    assert.equal(await evaluate(`document.querySelector("#pw").type`), "text");
    await click("#go");
    await until("welcome page", async () => (await evaluate("location.pathname")) === "/home");
    const b = await until("save bar", bar);
    assert.match(b.title, /eye@example\.com/);
    await clickBar("Save");
    await until("saved", async () => JSON.stringify(secretOf("gen.localhost")).includes("eye-pw-1") || logins().filter((i) => i.title === "gen.localhost").length > 1);
  });

  await scenario("a login inside a closed shadow root is caught", async () => {
    await navigate(at("gen.localhost", "/shadow"));
    await evaluate(`window.shadowRootForTest.querySelector("#email").focus()`);
    await cdp.send("Input.insertText", { text: "shadow@example.com" }, session);
    await evaluate(`window.shadowRootForTest.querySelector("#pw").focus()`);
    await cdp.send("Input.insertText", { text: "shadow-pw" }, session);
    const box = await evaluate(`(() => { const r = window.shadowRootForTest.querySelector("#go").getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()`);
    await clickAt(box[0], box[1]);
    const b = await until("save bar", bar);
    assert.match(b.title, /shadow@example\.com/);
    await clickBar("Not now");
    await until("bar closes", async () => !(await bar()));
  });

  await scenario("the save card shows above an open modal dialog and its buttons work", async () => {
    await navigate(at("gen.localhost", "/modal"));
    await type("#email", "modal@example.com");
    await type("#pw", "modal-pw");
    await click("#go");
    await until("signed in", async () => (await evaluate(`document.getElementById("state").textContent`)) === "in");
    const b = await until("save bar", bar);
    assert.match(b.title, /modal@example\.com/);
    await shot("bar-modal");
    await clickBar("Not now");
    await until("bar closes", async () => !(await bar()));
  });

  await scenario("a login that ends on another site never shows the card there", async () => {
    await navigate(at("gen.localhost", "/sso"));
    await type("#email", "sso@example.com");
    await type("#pw", "sso-pw");
    await click("#go");
    await until("other site", async () => (await evaluate("location.hostname")) === "elsewhere.localhost");
    await sleep(2000);
    assert.equal(await bar(), null);
  });

  console.log(`\n${results.length} browser scenarios passed`);
}

let failed = false;
try {
  await main();
} catch (e) {
  failed = true;
  console.error(e);
} finally {
  if (browser) browser.kill("SIGKILL");
  server.close();
  spawnSync(nyxBin, ["stop"], { env });
  rmSync(work, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
