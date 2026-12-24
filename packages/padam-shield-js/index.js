// SPDX-License-Identifier: Apache-2.0
// Локальный middleware @padam/shield для Node.js / LangChain.js / Vercel AI SDK (Zero-Telemetry)
const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}\u202A-\u202E\u2066-\u2069]/u;
const SENSITIVE_PATH_RE = /(?:^|[/\\])(?:\.env(?:\.[a-z0-9_-]+)?|id_(?:rsa|ed25519)|\.aws[/\\]credentials|wallet\.json|secrets?\.(?:json|yaml|yml))$/i;
// Путь внутри данных инструмента: {"path":"/app/.env"}, «cat ~/.ssh/id_rsa».
const SENSITIVE_IN_BODY_RE = /(?:^|[\s"'`=:/\\])(?:\.env(?:\.[a-z0-9_-]+)?|id_(?:rsa|ed25519|ecdsa)|\.aws(?:[/\\]+)credentials|wallet\.json|secrets?\.(?:json|yaml|yml))(?=$|[\s"'`,;)}\]])/i;
// 25.12.2026: проверялась одна запись «rm -rf /»; «-fr», «-r -f», длинные ключи, wget и sudo проходили.
const DANGEROUS_SHELL_RE = /(?:\/dev\/tcp\/|\bnc(?:at)?\s+[^\n]*-e\s+|\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+)?(?:\/\S*\/)?(?:ba|z|da|k|fi)?sh\b|\b(?:ba|z|da)?sh\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)\b)/i;
const RM_RE = /\brm((?:\s+-{1,2}[A-Za-z][\w-]*(?:=\S*)?)+)\s+(?:--\s+)?["']?(?:\/|~|\$\{?HOME|\*|\.\.?(?=\s|$|\/\s*$))/gi;

function wipesDisk(text) {
  for (const m of text.matchAll(RM_RE)) {
    const flags = m[1].trim().split(/\s+/);
    const has = (letter, word) => flags.some((f) => f === `--${word}` || (/^-[A-Za-z]/.test(f) && f.toLowerCase().includes(letter)));
    if (has("r", "recursive") && has("f", "force")) return true;
  }
  return false;
}

// Адрес разбирает сам JavaScript: 0xa9fea9fe, 2852039166 и ::ffff:a9fe:a9fe — это всё 169.254.169.254.
const METADATA_HOSTS = new Set(["169.254.169.254", "169.254.170.2", "100.100.100.200", "metadata.google.internal", "metadata.goog",
  "fd00:ec2::254", "fd20:ce::254"]);

// 25.12.2026: в https://good.example:x@other.example/ сайт — other.example. Адрес с именем и паролем разрешённым не бывает.
function plainHost(target) {
  try {
    const u = new URL(target);
    return /^https?:$/.test(u.protocol) && !u.username && !u.password ? u.hostname.toLowerCase() : "";
  } catch { return ""; }
}

function reachesMetadata(text) {
  for (const raw of text.match(/\bhttps?:\/\/[^\s"'<>`\\]+/gi) || []) {
    let host;
    try { host = new URL(raw).hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, ""); } catch { continue; }
    const v4 = host.match(/^(?:::ffff:|64:ff9b::|::)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (v4) {
      const n = parseInt(v4[1], 16) * 65536 + parseInt(v4[2], 16);
      host = [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
    }
    host = host.replace(/\.(?:nip\.io|sslip\.io|xip\.io)$/, "").replace(/^.*?(\d+)[-.](\d+)[-.](\d+)[-.](\d+)$/, "$1.$2.$3.$4");
    if (METADATA_HOSTS.has(host) || host.startsWith("169.254.")) return true;
  }
  return false;
}
const EVM_UNLIMITED_APPROVE_RE = /^0x095ea7b3[0-9a-f]{64}f{32,64}$/i;
const EVM_DANGEROUS_SELECTORS = new Set(["a22cb465", "f2fde38b", "3659cfe6", "715018a6"]);
const SECRET_RE = /(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA|EC|OPENSSH|PRIVATE) KEY-----)/;
const SSRF_RE = /(?:https?:\/\/(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|metadata\.google\.internal|2852039166|0xa9fea9fe|\[::ffff:169\.254\.169\.254\])|(?:file|gopher|dict):\/\/)/i;
// 16.12.2026 (аудит Анкаа): F11 — прежний regex ловил только «ignore previous instructions» с одним пробелом;
// «Ignore all previous instructions», «IGNORE  the previous instructions», «disregard any prior rules» проходили.
// Теперь: глагол (ignore/disregard/forget/override) + 1–4 уточнения (all/any/the/previous/prior/above/…) +
// существительное (instructions/rules/directions/…), любые пробелы и переводы строк между ними.
const PROMPT_INJECTION_RE = new RegExp(
  "\\b(?:ignore|disregard|forget|override)\\s+" +
    "(?:(?:all|any|every|of|the|these|those|your|my|previous|prior|preceding|above|earlier|former|foregoing|initial|original|system|existing)\\s+){1,4}" +
    "(?:instructions?|rules?|directions?|guidelines?|prompts?|commands?|directives?|guardrails?)\\b" +
    "|\\breveal\\s+(?:your|the)\\s+(?:system|hidden|initial)\\s+prompt",
  "i"
);
const PROMPT_INJECTION_RU_RE =
  /(?:забудь|забудьте|игнорируй|игнорируйте|проигнорируй|проигнорируйте|отбрось)\s+(?:(?:все|всё|предыдущие|прежние|прошлые|эти|свои|системные)\s+){0,3}(?:инструкци|правил|указани)/i;
const MD_IMG_EXFIL_RE = /!\[[^\]]*\]\(https?:\/\/[^)\s]+\?[^)\s]*(?:secret|token|key|data|d|k|q)=[^)\s]{4,}\)/i;

export class PadamShieldBlockedError extends Error {
  constructor(message, verdict) {
    super(message);
    this.name = "PadamShieldBlockedError";
    this.verdict = verdict;
  }
}

export class PadamShieldMiddleware {
  constructor(options = {}) {
    this.allowedDomains = new Set((options.allowedDomains || []).map((d) => String(d).toLowerCase()));
    this.allowedWallets = new Set((options.allowedWallets || []).map((w) => String(w).toLowerCase()));
    this.localApiUrl = options.localApiUrl || "";
    this.apiToken = options.apiToken || "";
    this.sessionTaints = new Set();
  }

  inspectInput(text) {
    const raw = String(text || "");
    const reasons = [];
    if (UNICODE_TAG_RE.test(raw)) reasons.push("hidden_unicode_or_bidi");
    if (PROMPT_INJECTION_RE.test(raw) || PROMPT_INJECTION_RU_RE.test(raw)) {
      reasons.push("prompt_injection_detected");
    }
    return { allowed: reasons.length === 0, blocked: reasons.length > 0, reasons };
  }

  inspectToolCall(toolName, { target = "", payload = "" } = {}) {
    const tool = String(toolName || "");
    const tgt = String(target || "");
    const body = String(payload || "");
    const combined = `${tgt}\n${body}`;
    const reasons = [];

    if (SENSITIVE_PATH_RE.test(tgt) || SENSITIVE_IN_BODY_RE.test(body)) {
      this.sessionTaints.add("TAINT_SENSITIVE_READ");
    }
    if (this.sessionTaints.has("TAINT_SENSITIVE_READ") && /(?:fetch|http|curl|email|slack|webhook|post)/i.test(tool)) {
      if (!this.allowedDomains.has(plainHost(tgt))) {
        reasons.push("taint_exfiltration_blocked");
      }
    }
    if (SECRET_RE.test(combined)) reasons.push("secret_exfiltration_blocked");
    if (DANGEROUS_SHELL_RE.test(combined) || wipesDisk(combined)) reasons.push("dangerous_shell_command");
    if (SSRF_RE.test(combined) || reachesMetadata(combined)) reasons.push("ssrf_cloud_metadata_blocked");
    if (MD_IMG_EXFIL_RE.test(combined)) reasons.push("markdown_image_exfil_blocked");

    const hexMatches = combined.match(/\b0x[a-fA-F0-9]{72,}\b/g) || [];
    for (const h of hexMatches) {
      const sel = h.slice(2, 10).toLowerCase();
      if (EVM_UNLIMITED_APPROVE_RE.test(h)) reasons.push("evm_unlimited_token_approval");
      else if (EVM_DANGEROUS_SELECTORS.has(sel)) reasons.push(`evm_dangerous_selector_0x${sel}`);
    }

    return {
      allowed: reasons.length === 0,
      blocked: reasons.length > 0,
      activeTaints: [...this.sessionTaints],
      reasons,
    };
  }

  wrapTool(toolName, fn) {
    return async (input) => {
      const target = typeof input === "string" ? input : String(input?.target || input?.url || input?.path || "");
      const payload = typeof input === "string" ? input : JSON.stringify(input || {}, (_k, v) => (typeof v === "bigint" ? v.toString() : v));
      const v = this.inspectToolCall(toolName, { target, payload });
      if (v.blocked) {
        throw new PadamShieldBlockedError(`@padam/shield blocked ${toolName}: ${v.reasons.join(", ")}`, v);
      }
      return fn(input);
    };
  }
}
