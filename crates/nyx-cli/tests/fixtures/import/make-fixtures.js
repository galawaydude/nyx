"use strict";

const crypto = require("node:crypto");
const zlib = require("node:zlib");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const OUT = __dirname;
const PASSWORD = "correct horse battery staple";
const UUID = {
  aes: "31c1f2e6bf714350be5805216afc5aff",
  chacha: "d6038a2b8b6f4cb5a524339a31dbb59a",
  aesKdf3: "c9d9f39a628a4460bf740d08c18a4fea",
  aesKdf4: "7c02bb8279a74ac0927d114a00648238",
  argon2d: "ef636ddf8c29444b91f7a9a403e30a0c",
  argon2id: "9e298b1956db4773b23dfc3ec6f0a1e6",
};

const det = (label, n = 32) => {
  let out = Buffer.alloc(0);
  for (let i = 0; out.length < n; i++) out = Buffer.concat([out, sha256(Buffer.from(`nyx-fixture/${label}/${i}`))]);
  return out.subarray(0, n);
};
const sha256 = (...parts) => parts.reduce((h, p) => h.update(p), crypto.createHash("sha256")).digest();
const sha512 = (...parts) => parts.reduce((h, p) => h.update(p), crypto.createHash("sha512")).digest();
const hmac256 = (key, ...parts) => parts.reduce((h, p) => h.update(p), crypto.createHmac("sha256", key)).digest();
const u8 = (v) => Buffer.from([v]);
const u16 = (v) => {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(v);
  return b;
};
const u32 = (v) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(v);
  return b;
};
const u64 = (v) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(v));
  return b;
};
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

function salsa20Stream(key, nonce) {
  const sigma = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
  const st = new Uint32Array(16);
  st[0] = sigma[0];
  st[5] = sigma[1];
  st[10] = sigma[2];
  st[15] = sigma[3];
  for (let i = 0; i < 4; i++) {
    st[1 + i] = key.readUInt32LE(i * 4);
    st[11 + i] = key.readUInt32LE(16 + i * 4);
  }
  st[6] = nonce.readUInt32LE(0);
  st[7] = nonce.readUInt32LE(4);
  let block = Buffer.alloc(0);
  let pos = 0;
  const rotl = (v, c) => ((v << c) | (v >>> (32 - c))) >>> 0;
  const next = () => {
    const x = Uint32Array.from(st);
    const qr = (a, b, c, d) => {
      x[b] ^= rotl((x[a] + x[d]) >>> 0, 7);
      x[c] ^= rotl((x[b] + x[a]) >>> 0, 9);
      x[d] ^= rotl((x[c] + x[b]) >>> 0, 13);
      x[a] ^= rotl((x[d] + x[c]) >>> 0, 18);
    };
    for (let r = 0; r < 10; r++) {
      qr(0, 4, 8, 12); qr(5, 9, 13, 1); qr(10, 14, 2, 6); qr(15, 3, 7, 11);
      qr(0, 1, 2, 3); qr(5, 6, 7, 4); qr(10, 11, 8, 9); qr(15, 12, 13, 14);
    }
    block = Buffer.alloc(64);
    for (let i = 0; i < 16; i++) block.writeUInt32LE((x[i] + st[i]) >>> 0, i * 4);
    st[8] = (st[8] + 1) >>> 0;
    if (st[8] === 0) st[9] = (st[9] + 1) >>> 0;
    pos = 0;
  };
  return (buf) => {
    for (let i = 0; i < buf.length; i++) {
      if (pos === block.length) next();
      buf[i] ^= block[pos++];
    }
  };
}

function chachaStream(key, nonce12) {
  const c = crypto.createCipheriv("chacha20", key, Buffer.concat([u32(0), nonce12]));
  return (buf) => c.update(buf).copy(buf);
}

function passkeyPem() {
  const { privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  return privateKey.export({ type: "pkcs8", format: "pem" });
}

const PEM = passkeyPem();

function buildXml(xor) {
  const P = (v) => {
    const b = Buffer.from(v, "utf8");
    xor(b);
    return b.toString("base64");
  };
  const s = (k, v, prot) =>
    prot
      ? `<String><Key>${esc(k)}</Key><Value Protected="True">${P(v)}</Value></String>`
      : `<String><Key>${esc(k)}</Key><Value>${esc(v)}</Value></String>`;
  const uuid = (l) => det(l, 16).toString("base64");
  const recycle = uuid("recycle");
  return (
    `<?xml version="1.0" encoding="utf-8" standalone="yes"?>\n<KeePassFile>` +
    `<Meta><Generator>nyx-fixture</Generator><DatabaseName>fixture</DatabaseName>` +
    `<RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>${recycle}</RecycleBinUUID></Meta>` +
    `<Root><Group><UUID>${uuid("root")}</UUID><Name>Root</Name>` +
    `<Entry><UUID>${uuid("gh")}</UUID><Tags>dev;work</Tags>` +
    s("Notes", "line one\nline two", false) +
    s("Password", "gh-secret-ü-€", true) +
    s("Title", "GitHub", false) +
    s("URL", "https://github.com", false) +
    s("UserName", "octocat", false) +
    s("Recovery Code", "rc-1234", true) +
    s("Team", "infra", false) +
    s("otp", "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP", true) +
    s("KeePassXC-Browser Settings", '{"Allow":[]}', false) +
    `<History><Entry><UUID>${uuid("gh")}</UUID>` +
    s("Password", "old-password", true) +
    s("Title", "GitHub", false) +
    `</Entry></History></Entry>` +
    `<Group><UUID>${uuid("infra")}</UUID><Name>Infra</Name>` +
    `<Group><UUID>${uuid("db")}</UUID><Name>Databases</Name>` +
    `<Entry><UUID>${uuid("pg")}</UUID>` +
    s("Title", "Prod DB", false) +
    s("UserName", "postgres", false) +
    s("Password", "db-pw", true) +
    `</Entry></Group></Group>` +
    `<Group><UUID>${uuid("personal")}</UUID><Name>Personal</Name>` +
    `<Entry><UUID>${uuid("wifi")}</UUID>` +
    s("Title", "WiFi notes", false) +
    s("Notes", "router in hallway", false) +
    s("SSID", "home-net", false) +
    s("Password", "", true) +
    `</Entry>` +
    `<Entry><UUID>${uuid("untitled")}</UUID>` +
    s("Title", "", false) +
    s("URL", "https://www.example.org/login", false) +
    s("UserName", "u", false) +
    s("Password", "p", true) +
    `</Entry>` +
    `<Entry><UUID>${uuid("pk")}</UUID>` +
    s("Title", "Passkey login", false) +
    s("UserName", "alice", false) +
    s("KPEX_PASSKEY_CREDENTIAL_ID", "Y3JlZC1pZA", false) +
    s("KPEX_PASSKEY_PRIVATE_KEY_PEM", PEM, true) +
    s("KPEX_PASSKEY_RELYING_PARTY", "webauthn.example", false) +
    s("KPEX_PASSKEY_USERNAME", "alice", false) +
    s("KPEX_PASSKEY_USER_HANDLE", "dXNlcg", false) +
    `</Entry></Group>` +
    `<Group><UUID>${recycle}</UUID><Name>Recycle Bin</Name>` +
    `<Entry><UUID>${uuid("trash")}</UUID>` +
    s("Title", "Deleted thing", false) +
    s("Password", "trash", true) +
    `</Entry></Group>` +
    `</Group></Root></KeePassFile>`
  );
}

function compositeKey(keyFileKey) {
  return keyFileKey ? sha256(sha256(Buffer.from(PASSWORD)), keyFileKey) : sha256(sha256(Buffer.from(PASSWORD)));
}

function aesKdf(composite, seed, rounds) {
  const c = crypto.createCipheriv("aes-256-ecb", seed, null);
  c.setAutoPadding(false);
  let b = Buffer.from(composite);
  for (let i = 0; i < rounds; i++) b = c.update(b);
  return sha256(b);
}

function variantDict(entries) {
  const parts = [u16(0x0100)];
  for (const [type, key, val] of entries) {
    const k = Buffer.from(key);
    parts.push(u8(type), u32(k.length), k, u32(val.length), val);
  }
  parts.push(u8(0));
  return Buffer.concat(parts);
}

function encrypt(cipher, key, iv, data) {
  if (cipher === "aes") {
    const c = crypto.createCipheriv("aes-256-cbc", key, iv);
    return Buffer.concat([c.update(data), c.final()]);
  }
  return crypto.createCipheriv("chacha20", key, Buffer.concat([u32(0), iv])).update(data);
}

function kdbx4({ label, cipher, kdf, compress, keyFileKey }) {
  const masterSeed = det(`${label}/master`);
  const iv = det(`${label}/iv`, cipher === "aes" ? 16 : 12);
  const composite = compositeKey(keyFileKey);
  let dict;
  let transformed;
  if (kdf === "aes") {
    const seed = det(`${label}/seed`);
    const rounds = 1000;
    dict = variantDict([
      [0x42, "$UUID", Buffer.from(UUID.aesKdf4, "hex")],
      [0x05, "R", u64(rounds)],
      [0x42, "S", seed],
    ]);
    transformed = aesKdf(composite, seed, rounds);
  } else {
    const salt = det(`${label}/salt`);
    dict = variantDict([
      [0x42, "$UUID", Buffer.from(kdf === "argon2d" ? UUID.argon2d : UUID.argon2id, "hex")],
      [0x05, "I", u64(2)],
      [0x05, "M", u64(1024 * 1024)],
      [0x04, "P", u32(2)],
      [0x42, "S", salt],
      [0x04, "V", u32(0x13)],
    ]);
    transformed = crypto.argon2Sync(kdf, { message: composite, nonce: salt, parallelism: 2, tagLength: 32, memory: 1024, passes: 2 });
  }
  const field = (id, data) => Buffer.concat([u8(id), u32(data.length), data]);
  const header = Buffer.concat([
    u32(0x9aa2d903),
    u32(0xb54bfb67),
    u32(0x00040001),
    field(2, Buffer.from(cipher === "aes" ? UUID.aes : UUID.chacha, "hex")),
    field(3, u32(compress ? 1 : 0)),
    field(4, masterSeed),
    field(7, iv),
    field(11, dict),
    field(0, Buffer.from("\r\n\r\n")),
  ]);
  const hmacBase = sha512(masterSeed, transformed, u8(1));
  const blockKey = (i) => sha512(u64(i), hmacBase);
  const headerHmac = hmac256(blockKey(0xffffffffffffffffn), header);
  const innerKey = det(`${label}/inner`, 64);
  const h = sha512(innerKey);
  const xml = Buffer.from(buildXml(chachaStream(h.subarray(0, 32), h.subarray(32, 44))));
  const inner = Buffer.concat([
    u8(1), u32(4), u32(3),
    u8(2), u32(innerKey.length), innerKey,
    u8(3), u32(4), Buffer.from([1, 0x41, 0x42, 0x43]),
    u8(0), u32(0),
  ]);
  let payload = Buffer.concat([inner, xml]);
  if (compress) payload = zlib.gzipSync(payload);
  const ct = encrypt(cipher, sha256(masterSeed, transformed), iv, payload);
  const blocks = [];
  let i = 0;
  for (let off = 0; off < ct.length; off += 1024, i++) {
    const data = ct.subarray(off, off + 1024);
    blocks.push(hmac256(blockKey(i), u64(i), u32(data.length), data), u32(data.length), data);
  }
  blocks.push(hmac256(blockKey(i), u64(i), u32(0)), u32(0));
  return Buffer.concat([header, sha256(header), headerHmac, ...blocks]);
}

function kdbx31(label) {
  const masterSeed = det(`${label}/master`);
  const seed = det(`${label}/seed`);
  const rounds = 1000;
  const iv = det(`${label}/iv`, 16);
  const psk = det(`${label}/psk`);
  const start = det(`${label}/start`);
  const field = (id, data) => Buffer.concat([u8(id), u16(data.length), data]);
  const header = Buffer.concat([
    u32(0x9aa2d903),
    u32(0xb54bfb67),
    u32(0x00030001),
    field(2, Buffer.from(UUID.aes, "hex")),
    field(3, u32(1)),
    field(4, masterSeed),
    field(5, seed),
    field(6, u64(rounds)),
    field(7, iv),
    field(8, psk),
    field(9, start),
    field(10, u32(2)),
    field(0, Buffer.from("\r\n\r\n")),
  ]);
  const xml = Buffer.from(buildXml(salsa20Stream(sha256(psk), Buffer.from("E830094B97205D2A", "hex"))));
  const gz = zlib.gzipSync(xml);
  const blocks = [];
  let i = 0;
  for (let off = 0; off < gz.length; off += 700, i++) {
    const data = gz.subarray(off, off + 700);
    blocks.push(u32(i), sha256(data), u32(data.length), data);
  }
  blocks.push(u32(i), Buffer.alloc(32), u32(0));
  const transformed = aesKdf(compositeKey(null), seed, rounds);
  const ct = encrypt("aes", sha256(masterSeed, transformed), iv, Buffer.concat([start, ...blocks]));
  return Buffer.concat([header, ct]);
}

function keyFileV2(key) {
  const hex = key.toString("hex").toUpperCase();
  const groups = hex.match(/.{8}/g);
  const lines = [groups.slice(0, 4).join(" "), groups.slice(4).join(" ")];
  const hash = sha256(key).subarray(0, 4).toString("hex").toUpperCase();
  return (
    `<?xml version="1.0" encoding="utf-8"?>\n<KeyFile>\n\t<Meta>\n\t\t<Version>2.0</Version>\n\t</Meta>\n` +
    `\t<Key>\n\t\t<Data Hash="${hash}">\n\t\t\t${lines[0]}\n\t\t\t${lines[1]}\n\t\t</Data>\n\t</Key>\n</KeyFile>\n`
  );
}

function onePux() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nyx-1pux-"));
  const data = {
    accounts: [{
      attrs: { accountName: "Fixture" },
      vaults: [{
        attrs: { name: "Shared Infra" },
        items: [
          {
            uuid: "i1", categoryUuid: "001", state: "active",
            overview: { title: "AWS root", url: "https://console.aws.amazon.com", tags: ["cloud"] },
            details: {
              loginFields: [
                { value: "root@example.com", name: "email", fieldType: "E", designation: "username" },
                { value: "aws-pw-ü", name: "password", fieldType: "P", designation: "password" },
              ],
              sections: [{ title: "", fields: [{ title: "one-time password", id: "TOTP_1", value: { totp: "otpauth://totp/AWS?secret=JBSWY3DPEHPK3PXP" } }] }],
              notesPlain: "break glass only",
            },
          },
          { uuid: "i2", categoryUuid: "002", state: "active", overview: { title: "Visa" }, details: { sections: [{ fields: [{ title: "number", id: "ccnum", value: { creditCardNumber: "4111111111111111" } }, { title: "expiry date", id: "expiry", value: { monthYear: 203001 } }] }] } },
        ],
      }],
    }],
  };
  fs.writeFileSync(path.join(dir, "export.attributes"), JSON.stringify({ version: 3, description: "1Password Unencrypted Export", createdAt: 1700000000 }));
  fs.writeFileSync(path.join(dir, "export.data"), JSON.stringify(data));
  fs.mkdirSync(path.join(dir, "files"));
  fs.writeFileSync(path.join(dir, "files", "attachment.txt"), "not imported");
  const out = path.join(OUT, "sample.1pux");
  fs.rmSync(out, { force: true });
  execFileSync("zip", ["-X", "-q", "-r", out, "export.attributes", "export.data", "files"], { cwd: dir });
  fs.rmSync(dir, { recursive: true });
}

const keyFileKey = det("keyfile");
fs.writeFileSync(path.join(OUT, "keyfile-v2.keyx"), keyFileV2(keyFileKey));
fs.writeFileSync(path.join(OUT, "kdbx4-argon2d-aes-gzip.kdbx"), kdbx4({ label: "a", cipher: "aes", kdf: "argon2d", compress: true }));
fs.writeFileSync(path.join(OUT, "kdbx4-argon2id-chacha20.kdbx"), kdbx4({ label: "b", cipher: "chacha", kdf: "argon2id", compress: false }));
fs.writeFileSync(path.join(OUT, "kdbx4-aeskdf-keyfile.kdbx"), kdbx4({ label: "c", cipher: "aes", kdf: "aes", compress: true, keyFileKey }));
fs.writeFileSync(path.join(OUT, "kdbx31-aeskdf-salsa20.kdbx"), kdbx31("d"));
onePux();
