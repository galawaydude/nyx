(function (root) {
  "use strict";

  const HOST_NAME = "nyx.native_host";
  const SUPPORTED_ALGS = [-7, -8];
  const MAX_TEXT = 256;
  const MAX_IDS = 64;
  const REQ_PREFIX = "nyx-req:";
  const RES_PREFIX = "nyx-res:";
  const B64URL = /^[A-Za-z0-9_-]*$/;
  const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  function b64urlEncode(bytes) {
    let out = "";
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += ALPHABET[(n >> 18) & 63] + ALPHABET[(n >> 12) & 63] + ALPHABET[(n >> 6) & 63] + ALPHABET[n & 63];
    }
    const rest = bytes.length - i;
    if (rest === 1) {
      const n = bytes[i] << 16;
      out += ALPHABET[(n >> 18) & 63] + ALPHABET[(n >> 12) & 63];
    } else if (rest === 2) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out += ALPHABET[(n >> 18) & 63] + ALPHABET[(n >> 12) & 63] + ALPHABET[(n >> 6) & 63];
    }
    return out;
  }

  function b64urlDecode(str) {
    if (typeof str !== "string" || !B64URL.test(str) || str.length % 4 === 1) {
      throw new TypeError("invalid base64url");
    }
    const out = new Uint8Array(Math.floor((str.length * 3) / 4));
    let bits = 0;
    let acc = 0;
    let j = 0;
    for (let i = 0; i < str.length; i++) {
      acc = (acc << 6) | ALPHABET.indexOf(str[i]);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[j++] = (acc >> bits) & 0xff;
      }
    }
    if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) {
      throw new TypeError("invalid base64url padding bits");
    }
    return out.subarray(0, j);
  }

  function isB64url(str, minBytes, maxBytes) {
    try {
      const n = b64urlDecode(str).length;
      return n >= minBytes && n <= maxBytes;
    } catch (_) {
      return false;
    }
  }

  function webOrigin(url) {
    try {
      const u = new URL(url);
      if (u.protocol !== "https:" && u.protocol !== "http:") return null;
      if (!u.hostname) return null;
      return u.origin;
    } catch (_) {
      return null;
    }
  }

  function senderOrigin(sender, runtimeId) {
    if (!sender || sender.id !== runtimeId || !sender.tab || sender.frameId !== 0) return null;
    const fromUrl = typeof sender.url === "string" ? webOrigin(sender.url) : null;
    if (!fromUrl) return null;
    if (typeof sender.origin === "string" && sender.origin !== fromUrl) return null;
    return fromUrl;
  }

  function frameOrigin(sender, runtimeId) {
    if (!sender || sender.id !== runtimeId || !sender.tab || !Number.isInteger(sender.frameId)) return null;
    if (sender.frameId === 0) return senderOrigin(sender, runtimeId);
    const fromUrl = typeof sender.url === "string" ? webOrigin(sender.url) : null;
    if (!fromUrl) return null;
    if (typeof sender.origin === "string" && sender.origin !== fromUrl) return null;
    const top = typeof sender.tab.url === "string" ? webOrigin(sender.tab.url) : null;
    return top === fromUrl ? fromUrl : null;
  }

  function isPopupSender(sender, runtimeId, popupUrl) {
    return !!sender && sender.id === runtimeId && !sender.tab && sender.url === popupUrl;
  }

  function clientDataJSON(type, challenge, origin) {
    if (type !== "webauthn.create" && type !== "webauthn.get") throw new TypeError("bad type");
    if (!isB64url(challenge, 16, 1024)) throw new TypeError("bad challenge");
    if (!webOrigin(origin) || webOrigin(origin) !== origin) throw new TypeError("bad origin");
    return JSON.stringify({ type, challenge, origin, crossOrigin: false });
  }

  function text(v) {
    return typeof v === "string" && v.length > 0 && v.length <= MAX_TEXT ? v : null;
  }

  function idList(list) {
    if (list === undefined || list === null) return [];
    if (!Array.isArray(list) || list.length > MAX_IDS) return null;
    const out = [];
    for (const c of list) {
      if (!c || (c.type !== undefined && c.type !== "public-key")) continue;
      if (!isB64url(c.id, 1, 1023)) return null;
      out.push(c.id);
    }
    return out;
  }

  function rpIdFor(rpId, hostname) {
    if (rpId === undefined || rpId === null) return hostname;
    return text(rpId);
  }

  function fallback(reason) {
    return { ok: false, fallback: true, reason };
  }

  function prepareCreate(opts, hostname) {
    if (!opts || typeof opts !== "object") return fallback("no options");
    const rp = opts.rp || {};
    const user = opts.user || {};
    const rpId = rpIdFor(rp.id, hostname);
    const rpName = text(rp.name) || rpId;
    const userName = text(user.name) || text(user.displayName);
    if (!rpId || !userName) return fallback("unsupported rp or user");
    if (!isB64url(user.id, 1, 64)) return fallback("bad user handle");
    if (!isB64url(opts.challenge, 16, 1024)) return fallback("bad challenge");
    const params = Array.isArray(opts.pubKeyCredParams) ? opts.pubKeyCredParams : [];
    const algs = [];
    for (const p of params.slice(0, 16)) {
      if (p && p.type === "public-key" && SUPPORTED_ALGS.includes(p.alg) && !algs.includes(p.alg)) {
        algs.push(p.alg);
      }
    }
    if (algs.length === 0) return fallback("no supported algorithm");
    const exclude = idList(opts.excludeCredentials);
    if (exclude === null) return fallback("bad exclude list");
    return {
      ok: true,
      challenge: opts.challenge,
      request: {
        rp_id: rpId,
        rp_name: rpName,
        user_handle: user.id,
        user_name: userName,
        algs,
        exclude_ids: exclude,
      },
    };
  }

  function prepareGet(opts, hostname) {
    if (!opts || typeof opts !== "object") return fallback("no options");
    const rpId = rpIdFor(opts.rpId, hostname);
    if (!rpId) return fallback("bad rp id");
    if (!isB64url(opts.challenge, 16, 1024)) return fallback("bad challenge");
    const allow = idList(opts.allowCredentials);
    if (allow === null) return fallback("bad allow list");
    return { ok: true, challenge: opts.challenge, rpId, allow };
  }

  function chooseCredential(candidates, allow) {
    const ids = (candidates || []).map((c) => c.credential_id).filter((id) => typeof id === "string");
    if (allow.length === 0) return ids.length > 0 ? ids[0] : null;
    return ids.find((id) => allow.includes(id)) || null;
  }

  function classifyError(code) {
    switch (code) {
      case "daemon-unavailable":
      case "locked":
      case "not-found":
      case "unsupported":
        return { fallback: true, name: "NotAllowedError" };
      case "already-exists":
        return { fallback: false, name: "InvalidStateError" };
      default:
        return { fallback: false, name: "NotAllowedError" };
    }
  }

  const USER_HINT = /user|login|email|e-mail|account|identifier|phone/i;
  const OTP_HINT = /otp|totp|2fa|mfa|one.?time|verification.?code|auth.?code|security.?code/i;

  function hay(f) {
    return [f.name, f.id, f.placeholder, f.label].filter(Boolean).join(" ");
  }

  function pickLoginFields(fields) {
    const usable = fields.filter((f) => f.visible && !f.disabled && !f.readOnly);
    const passwords = usable.filter((f) => f.type === "password" && f.autocomplete !== "new-password");
    const anyPassword = passwords[0] || usable.find((f) => f.type === "password") || null;
    const otp =
      usable.find((f) => f.autocomplete === "one-time-code") ||
      usable.find(
        (f) => (f.type === "text" || f.type === "tel" || f.type === "number") && OTP_HINT.test(hay(f)) && (!f.maxLength || (f.maxLength >= 6 && f.maxLength <= 8)),
      ) ||
      null;
    let username = null;
    const textual = usable.filter(
      (f) => (f.type === "text" || f.type === "email" || f.type === "tel" || f.type === "") && f !== otp,
    );
    const explicit = textual.find((f) => f.autocomplete === "username" || f.autocomplete === "email");
    if (explicit) {
      username = explicit;
    } else if (anyPassword) {
      const before = textual.filter((f) => f.index < anyPassword.index && (anyPassword.form === undefined || f.form === anyPassword.form));
      username = before.length ? before[before.length - 1] : null;
    } else {
      username = textual.find((f) => f.type === "email" || USER_HINT.test(hay(f))) || null;
    }
    return {
      username: username ? username.index : null,
      password: anyPassword ? anyPassword.index : null,
      otp: otp ? otp.index : null,
    };
  }

  const MAX_PASSWORD = 4096;
  const MAX_USERNAME = 1024;
  const USERNAME_MEMORY_MS = 10 * 60 * 1000;
  const SUBMIT_TEXT =
    /^(log\s*-?\s*in|log\s*on|sign\s*-?\s*in|sign\s*-?\s*on|sign\s*-?\s*up|continue|next|submit|go|enter|register|join|create(\s+(an|your|new))?\s+account|get\s+started|save|update|confirm|change(\s+(your|my))?\s+password|set(\s+(a|new))?\s+password|reset(\s+(your|my))?\s+password)\b/i;
  const NOT_SUBMIT = /\b(show|hide|reveal|view|forgot|cancel|back|close|dismiss|remember|help|resend|skip|not now)\b/i;
  const TEXTUAL = new Set(["text", "email", "tel", ""]);

  function isSubmitLike(button) {
    if (!button) return false;
    const label = String(button.text || "").replace(/\s+/g, " ").trim();
    if (label.length > 48 || NOT_SUBMIT.test(label)) return false;
    if (button.type === "submit" || button.type === "image") return true;
    return SUBMIT_TEXT.test(label);
  }

  function isButtonIntent(button) {
    if (!button) return false;
    const label = String(button.text || "").replace(/\s+/g, " ").trim();
    return label.length <= 48 && !NOT_SUBMIT.test(label);
  }

  function looksLikeOtp(f) {
    return f.autocomplete === "one-time-code" || (OTP_HINT.test(hay(f)) && (!f.maxLength || f.maxLength <= 8));
  }

  function usernameField(fields, beforeIndex, form) {
    const textual = fields.filter(
      (f) => TEXTUAL.has(f.type) && !f.disabled && typeof f.value === "string" && f.value.trim() && !looksLikeOtp(f),
    );
    const explicit = textual.find((f) => f.autocomplete === "username" || f.autocomplete === "email");
    if (explicit) return explicit;
    if (beforeIndex !== null) {
      const before = textual.filter((f) => f.index < beforeIndex && (form === undefined || f.form === form) && f.visible);
      if (before.length) return before[before.length - 1];
    }
    return textual.find((f) => f.visible && (f.type === "email" || USER_HINT.test(hay(f)))) || null;
  }

  function buildCapture(fields) {
    const pw = fields.filter(
      (f) => f.type === "password" && !f.disabled && typeof f.value === "string" && f.value.length > 0 && !looksLikeOtp(f),
    );
    if (pw.length === 0 || pw.length > 3) return null;
    const vals = pw.map((f) => f.value);
    const newFields = pw.filter((f) => f.autocomplete === "new-password");
    const curFields = pw.filter((f) => f.autocomplete === "current-password");
    let password;
    let current = null;
    if (pw.length === 1) {
      password = vals[0];
    } else if (newFields.length) {
      const newVals = newFields.map((f) => f.value);
      if (newVals.some((v) => v !== newVals[0])) return null;
      password = newVals[0];
      current = curFields.length ? curFields[0].value : pw.find((f) => f.autocomplete !== "new-password")?.value || null;
    } else {
      const repeated = vals.find((v, i) => vals.indexOf(v) !== i);
      if (repeated !== undefined) {
        password = repeated;
        current = vals.find((v) => v !== repeated) ?? null;
      } else if (pw.length === 2) {
        current = vals[0];
        password = vals[1];
      } else {
        return null;
      }
    }
    if (!password || password.length > MAX_PASSWORD) return null;
    const kind = pw.length === 1 ? (newFields.length ? "signup" : "login") : current ? "change" : "signup";
    const first = pw[0];
    const user = usernameField(fields, first.index, first.form);
    const username = user ? user.value.trim().slice(0, MAX_USERNAME) : "";
    return { kind, username, password, fieldIndex: (newFields[0] || pw[pw.length === 1 ? 0 : pw.length - 1]).index };
  }

  function usernameStep(fields) {
    if (fields.some((f) => f.type === "password" && f.visible)) return null;
    const user = usernameField(fields, null, undefined);
    if (!user || !user.visible) return null;
    const v = user.value.trim();
    return v && v.length <= MAX_USERNAME ? v : null;
  }

  function mergeUsername(capture, remembered, origin, now) {
    if (!capture || capture.username || !remembered) return capture;
    if (remembered.origin !== origin || now - remembered.at > USERNAME_MEMORY_MS) return capture;
    return Object.assign({}, capture, { username: remembered.username });
  }

  function barDecision(state) {
    if (!state || !state.kind) return "hold";
    if (state.kind !== "login") return "show";
    if (state.samePage) {
      if (state.capturedConnected && state.capturedVisible) return state.capturedValueSame ? "wait" : "hold";
      return "show";
    }
    return state.emptyPasswordVisible ? "hold" : "show";
  }

  function hostOf(origin) {
    try {
      return new URL(origin).host;
    } catch (_) {
      return "";
    }
  }

  function barText(view) {
    const host = hostOf(view.origin);
    const who = view.username ? `“${view.username}”` : "this login";
    switch (view.outcome) {
      case "update":
        return { title: `Update password for ${who}?`, detail: host, action: "Update" };
      case "locked":
        return { title: "Nyx is locked", detail: `Unlock Nyx, then try again to save this login for ${host}.`, action: "Try again" };
      default:
        return { title: `Save ${who} to Nyx?`, detail: host, action: "Save" };
    }
  }

  const api = {
    HOST_NAME,
    SUPPORTED_ALGS,
    REQ_PREFIX,
    RES_PREFIX,
    b64urlEncode,
    b64urlDecode,
    isB64url,
    webOrigin,
    senderOrigin,
    frameOrigin,
    isPopupSender,
    clientDataJSON,
    prepareCreate,
    prepareGet,
    chooseCredential,
    classifyError,
    pickLoginFields,
    isSubmitLike,
    isButtonIntent,
    buildCapture,
    usernameStep,
    mergeUsername,
    barDecision,
    barText,
    hostOf,
    USERNAME_MEMORY_MS,
  };

  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.NyxLib = Object.freeze(api);
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
