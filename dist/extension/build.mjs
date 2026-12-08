import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync, copyFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const src = join(root, "extensions", "browser");

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const out = resolve(opt("--out") ?? join(root, "target", "extension"));
const chromeKey = opt("--chrome-key");
if (chromeKey && !existsSync(chromeKey)) {
  console.error(`chrome key not found: ${chromeKey}`);
  process.exit(1);
}

const manifest = JSON.parse(readFileSync(join(src, "manifest.json"), "utf8"));
const version = manifest.version;

const targets = {
  chrome(m) {
    delete m.key;
    delete m.browser_specific_settings;
    m.background = { service_worker: m.background.service_worker };
    return m;
  },
  firefox(m) {
    delete m.key;
    delete m.minimum_chrome_version;
    m.background = { scripts: m.background.scripts };
    return m;
  },
};

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

for (const [name, shape] of Object.entries(targets)) {
  const stage = join(out, name);
  cpSync(src, stage, { recursive: true, filter: (p) => !p.startsWith(join(src, "test")) });
  const m = shape(structuredClone(manifest));
  writeFileSync(join(stage, "manifest.json"), JSON.stringify(m, null, 2) + "\n");
  const files = ["."];
  if (name === "chrome" && chromeKey) {
    copyFileSync(chromeKey, join(stage, "key.pem"));
  }
  const zip = join(out, `nyx-${name}-${version}${name === "chrome" && chromeKey ? "-first-upload" : ""}.zip`);
  execFileSync("zip", ["-q", "-r", "-X", zip, ...files], { cwd: stage, stdio: "inherit" });
  rmSync(join(stage, "key.pem"), { force: true });
  console.log(zip);
}
