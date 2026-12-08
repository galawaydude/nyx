(function (root) {
  "use strict";

  const HOST_NAME = "nyx.native_host";
  const SUPPORTED_ALGS = [-7, -8];
  const MAX_TEXT = 256;
  const MAX_IDS = 64;
  const MAX_CRED_ID_BYTES = 192;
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
      if (isB64url(c.id, 1, MAX_CRED_ID_BYTES)) out.push(c.id);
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
    if (allow.length === 0 && Array.isArray(opts.allowCredentials) && opts.allowCredentials.length > 0) {
      return fallback("no allowed credential can be a Nyx passkey");
    }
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

  const USER_HINT = /user|login|e-?mail|account|identifier|phone|mobile|benutzer|courriel|correo|usuario|utilisateur|nutzer/i;
  const OTP_HINT = /otp|totp|2fa|mfa|one.?time|verification.?code|auth.?code|security.?code|passcode/i;
  const SEARCH_HINT = /search|query|^q$|suche|recherche|buscar|filter/i;
  const CARD_HINT = /card|cvv|cvc|csc|cvn|\bpin\b|mpin|atm|expir|iban|routing/i;
  const CARD_NUMBER = /^\d{13,19}$/;
  const TEXTUAL = new Set(["text", "email", "tel", ""]);

  function hay(f) {
    return [f.name, f.id, f.placeholder, f.label].filter(Boolean).join(" ");
  }

  function isCardLike(f) {
    return /^cc-/.test(f.autocomplete || "") || CARD_HINT.test(hay(f));
  }

  function isSearchLike(f) {
    return f.type === "search" || f.role === "searchbox" || f.role === "combobox" || SEARCH_HINT.test(hay(f));
  }

  function looksLikeOtp(f) {
    return f.autocomplete === "one-time-code" || (OTP_HINT.test(hay(f)) && (!f.maxLength || f.maxLength <= 8));
  }

  function isUsernameLike(f) {
    if (!TEXTUAL.has(f.type) || isCardLike(f) || isSearchLike(f) || looksLikeOtp(f)) return false;
    return f.autocomplete === "username" || f.autocomplete === "email" || f.type === "email" || USER_HINT.test(hay(f));
  }

  function fieldRole(f) {
    if (!f || f.disabled || f.readOnly || isCardLike(f)) return null;
    if (f.type === "password") {
      if (looksLikeOtp(f)) return "otp";
      return f.autocomplete === "new-password" ? "new-password" : "password";
    }
    if ((TEXTUAL.has(f.type) || f.type === "number") && looksLikeOtp(f)) return "otp";
    if (isUsernameLike(f)) return "username";
    return null;
  }

  function pickLoginFields(fields, anchorIndex) {
    const usable = fields.filter((f) => f.visible && !f.disabled && !f.readOnly && !isCardLike(f));
    const anchor = anchorIndex === undefined || anchorIndex === null ? null : usable.find((f) => f.index === anchorIndex) || null;
    let pwPool = usable.filter((f) => f.type === "password" && !looksLikeOtp(f));
    if (anchor) {
      const same = pwPool.filter((f) => f.form === anchor.form);
      if (same.length || anchor.type !== "password") pwPool = same;
    }
    const password =
      (anchor && anchor.type === "password" && anchor.autocomplete !== "new-password" ? anchor : null) ||
      pwPool.find((f) => f.autocomplete === "current-password") ||
      pwPool.find((f) => f.autocomplete !== "new-password") ||
      null;
    const group = password ? password.form : anchor ? anchor.form : undefined;
    const inGroup = (f) => group === undefined || f.form === group;
    const otpPool = usable.filter((f) => f.type !== "password" && looksLikeOtp(f) && (!f.maxLength || (f.maxLength >= 4 && f.maxLength <= 8)));
    const otp = otpPool.find(inGroup) || (password ? null : otpPool[0]) || null;
    const textual = usable.filter((f) => TEXTUAL.has(f.type) && f !== otp && !isSearchLike(f) && !looksLikeOtp(f) && inGroup(f));
    let username = null;
    if (anchor && TEXTUAL.has(anchor.type) && textual.includes(anchor)) {
      username = anchor;
    } else {
      username = textual.find((f) => f.autocomplete === "username" || f.autocomplete === "email") || null;
      if (!username && password) {
        const before = textual.filter((f) => f.index < password.index);
        username = before.length ? before[before.length - 1] : null;
      }
      if (!username) username = textual.find((f) => f.type === "email" || USER_HINT.test(hay(f))) || null;
    }
    return {
      username: username ? username.index : null,
      password: password ? password.index : null,
      otp: otp ? otp.index : null,
    };
  }

  function newPasswordTargets(fields, anchorIndex) {
    const anchor = fields.find((f) => f.index === anchorIndex);
    if (!anchor) return [];
    return fields
      .filter((f) => f.type === "password" && f.visible && !f.disabled && !f.readOnly && f.form === anchor.form)
      .filter((f) => f.index === anchor.index || f.autocomplete === "new-password" || (anchor.autocomplete !== "new-password" && f.autocomplete !== "current-password"))
      .filter((f) => f.autocomplete !== "current-password" || f.index === anchor.index)
      .map((f) => f.index);
  }

  const MAX_PASSWORD = 4096;
  const MAX_USERNAME = 1024;
  const USERNAME_MEMORY_MS = 10 * 60 * 1000;
  const SUBMIT_TEXT =
    /^(log\s*-?\s*in|log\s*on|sign\s*-?\s*in|sign\s*-?\s*on|sign\s*-?\s*up|sign\s+me\s+in|continue|next|submit|go|enter|proceed|verify|register|join|create(\s+(an|your|new))?\s+account|get\s+started|save|update|confirm|change(\s+(your|my))?\s+password|set(\s+(a|new))?\s+password|reset(\s+(your|my))?\s+password)\b/i;
  const SUBMIT_I18N =
    /^(anmelden|einloggen|registrieren|weiter|se\s+connecter|connexion|s['’]identifier|continuer|iniciar\s+sesi[oó]n|entrar|acceder|continuar|accedi|accedere|inloggen|aanmelden|zaloguj|войти|вход|далее|увійти|登录|登入|ログイン|로그인|giriş|prijava|přihlásit|logga\s+in|kirjaudu|masuk|đăng\s+nhập|เข้าสู่ระบบ|→|›|»|>)/i;
  const NOT_SUBMIT = /\b(show|hide|reveal|view|forgot|cancel|back|close|dismiss|remember|help|resend|skip|not now)\b/i;
  const FEDERATED = /^(log|sign|continue|connect)\s*-?\s*(in|on|up)?\s+(with|using|via)\b/i;

  function buttonLabel(button) {
    return String((button && button.text) || "").replace(/\s+/g, " ").trim();
  }

  function isSubmitLike(button) {
    if (!button) return false;
    const label = buttonLabel(button);
    if (label.length > 48 || FEDERATED.test(label)) return false;
    if (SUBMIT_TEXT.test(label) || SUBMIT_I18N.test(label)) return true;
    if (NOT_SUBMIT.test(label)) return false;
    return button.type === "submit" || button.type === "image";
  }

  function isButtonIntent(button) {
    if (!button) return false;
    const label = buttonLabel(button);
    if (label.length > 48 || FEDERATED.test(label)) return false;
    return SUBMIT_TEXT.test(label) || SUBMIT_I18N.test(label) || !NOT_SUBMIT.test(label);
  }

  function byteLength(s) {
    return new TextEncoder().encode(s).length;
  }

  function usernameField(fields, beforeIndex, form) {
    const textual = fields.filter(
      (f) =>
        TEXTUAL.has(f.type) &&
        !f.disabled &&
        typeof f.value === "string" &&
        f.value.trim() &&
        !looksLikeOtp(f) &&
        !isCardLike(f) &&
        !isSearchLike(f) &&
        !CARD_NUMBER.test(f.value.replace(/[\s-]/g, "")),
    );
    const inForm = textual.filter((f) => form === undefined || f.form === form);
    const explicit = inForm.find((f) => f.autocomplete === "username" || f.autocomplete === "email");
    if (explicit) return explicit;
    if (beforeIndex !== null) {
      const before = inForm.filter((f) => f.index < beforeIndex && f.visible);
      if (before.length) return before[before.length - 1];
    }
    return textual.find((f) => f.visible && (f.type === "email" || USER_HINT.test(hay(f)))) || null;
  }

  function buildCapture(fields) {
    const pw = fields.filter(
      (f) =>
        f.type === "password" &&
        !f.disabled &&
        f.visible !== false &&
        typeof f.value === "string" &&
        f.value.length > 0 &&
        !looksLikeOtp(f) &&
        !isCardLike(f),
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
    if (!password || byteLength(password) > MAX_PASSWORD) return null;
    const kind = pw.length === 1 ? (newFields.length ? "signup" : "login") : current ? "change" : "signup";
    const first = pw[0];
    const user = usernameField(fields, first.index, first.form);
    let username = user ? user.value.trim() : "";
    if (byteLength(username) > MAX_USERNAME) username = "";
    return { kind, username, password, fieldIndex: (newFields[0] || pw[pw.length === 1 ? 0 : pw.length - 1]).index };
  }

  function usernameStep(fields) {
    if (fields.some((f) => f.type === "password" && f.visible)) return null;
    const candidates = fields.filter(
      (f) => f.visible && !f.disabled && typeof f.value === "string" && f.value.trim() && isUsernameLike(f),
    );
    if (candidates.length !== 1) return null;
    const v = candidates[0].value.trim();
    if (CARD_NUMBER.test(v.replace(/[\s-]/g, ""))) return null;
    return v && byteLength(v) <= MAX_USERNAME ? v : null;
  }

  const GEN_LOWER = "abcdefghijkmnopqrstuvwxyz";
  const GEN_UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const GEN_DIGIT = "23456789";
  const GEN_SYMBOL = "-_.!@#%+=?";

  function generatePassword(getRandomValues, length) {
    const n = Math.max(12, Math.min(64, length || 20));
    const all = GEN_LOWER + GEN_UPPER + GEN_DIGIT + GEN_SYMBOL;
    const limit = 256 - (256 % all.length);
    for (let attempt = 0; attempt < 64; attempt++) {
      let out = "";
      while (out.length < n) {
        const buf = new Uint8Array(n * 2);
        getRandomValues(buf);
        for (const b of buf) {
          if (b < limit && out.length < n) out += all[b % all.length];
        }
      }
      const classes = [GEN_LOWER, GEN_UPPER, GEN_DIGIT, GEN_SYMBOL].every((set) => [...out].some((c) => set.includes(c)));
      if (classes) return out;
    }
    throw new Error("password generator failed");
  }

  function sameSite(origin, site) {
    if (typeof site !== "string" || !site) return false;
    let host;
    try {
      host = new URL(origin).hostname.toLowerCase();
    } catch (_) {
      return false;
    }
    const s = site.toLowerCase();
    return host === s || host.endsWith("." + s);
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
    newPasswordTargets,
    fieldRole,
    isUsernameLike,
    generatePassword,
    sameSite,
    byteLength,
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
