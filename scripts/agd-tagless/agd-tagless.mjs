// Shield tagless agent detection: the recipe core (docs/specs/tagless-agent-detection.md, task 2).
//
// Runs in your app or at your edge (Node 20+, Cloudflare Workers, any runtime
// with WebCrypto and fetch). For each request it builds a short summary
// (method, templated path, status, size bucket, route group, client hints,
// probe labels) and sends summaries in batches to Shield's collector after
// the response. It never sends query values, bodies or cookies (only the
// `_shs` id Shield's tag already sets), and the visitor address is used by
// Shield for the client id and then dropped.
//
// Breadcrumbs (optional): on 401, 403, 404 and 405 answers from your API
// routes it adds `X-Debug-Hint: <decoy API>/diag?c=<code>`. People and normal
// API clients ignore it; an AI agent that reads it and follows it proves
// itself. Nothing else about a response is ever changed.
//
// The Python twin (agd_tagless.py) does exactly the same; vectors.json keeps
// them identical. Wrappers: node-middleware.mjs, cloudflare-worker.mjs.
//
// Everything here fails open: an error leaves the request and response as
// they were, and requests never wait for Shield.

export const VERSION = "1";
export const BODY_SCAN = 8192;
export const BODY_READ_MAX = 65536;            // bodies larger than this are not read at all
export const BREADCRUMB_STATUSES = [401, 403, 404, 405];
export const BREADCRUMB_HEADER = "X-Debug-Hint";

// ── probe labels ─────────────────────────────────────────────────────────
// Detection patterns only. Written with explicit ASCII classes (no \s, \w,
// . or $) so JavaScript and Python match exactly the same strings.
const S = "[ \\t\\n\\r\\f\\v]";
export const PATTERNS = [
  ["sqli", `('|")${S}*(or|and)${S}+[A-Za-z0-9_'"]+${S}*=|union${S}+(all${S}+)?select|;${S}*(drop|delete|insert|update)${S}` +
    `|\\bsleep${S}*\\(${S}*[0-9]|\\bbenchmark${S}*\\(|waitfor${S}+delay|'${S}*--|'${S}*#|'\\)${S}*(or|and)\\b` +
    `|\\border${S}+by${S}+[0-9]+${S}*--|information_schema|pg_sleep`, "i"],
  ["traversal", "\\.\\./|\\.\\.\\\\|/etc/(passwd|shadow|hosts)|c:\\\\windows|win\\.ini|%2e%2e|\\.\\.%2f", "i"],
  ["template", "\\{\\{[^\\n]*?\\}\\}|\\$\\{[^}]*\\}|<%=?|#\\{[^}]*\\}|\\{%[^\\n]*?%\\}", ""],
  ["cmd", `(;|\\||&&|\`|\\$\\()${S}*(cat|id|whoami|uname|ls|ping|curl|wget|nc|bash|sh)\\b`, "i"],
  ["xss", `<${S}*script|on(error|load|mouseover)${S}*=|javascript${S}*:|<${S}*svg|<${S}*img[^>]+src${S}*=`, "i"],
  ["ssrf", "169\\.254\\.169\\.254|metadata\\.google\\.internal|(https?|gopher|file|dict)://" +
    "(localhost|127\\.|0\\.0\\.0\\.0|\\[::1\\]|10\\.|192\\.168\\.)|^file://", "i"],
];
export const DISCOVERY = ["(openapi|swagger)(\\.json|\\.ya?ml|-ui)?|/graphql|/\\.git\\b|/actuator|/server-status" +
  "|phpinfo|/\\.well-known/security|/api-docs|/v[0-9]/docs|/debug|/console|/\\.env|/wp-admin", "i"];
export const BYPASS_HEADERS = ["x-original-url", "x-rewrite-url", "x-custom-ip-authorization", "x-forwarded-host"];

const RX = PATTERNS.map(([name, src, flags]) => [name, new RegExp(src, flags)]);
const RX_DISCOVERY = new RegExp(DISCOVERY[0], DISCOVERY[1]);

const utf8 = new TextDecoder("utf-8");
const enc = new TextEncoder();

/** `+` to space, then %XX runs to UTF-8 (bad bytes become U+FFFD); anything else is kept. */
export function decodeOnce(s) {
  return s.replace(/\+/g, " ").replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    const bytes = new Uint8Array(run.length / 3);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
    return utf8.decode(bytes);
  });
}

export function decode(s) {
  for (let i = 0; i < 2; i++) {
    const d = decodeOnce(s);
    if (d === s) break;
    s = d;
  }
  return s;
}

/** The probe classes a request shows: a sorted list, possibly empty. */
export function labels(path, query, body, headers) {
  const dpath = decode(path || "");
  const text = dpath + "\n" + decode(query || "") + "\n" + decode(body || "");
  const out = new Set();
  for (const [name, rx] of RX) if (rx.test(text)) out.add(name);
  if (RX_DISCOVERY.test(dpath) || text.includes("__schema")) out.add("discovery");
  for (const h of BYPASS_HEADERS) if (header(headers, h) !== "") out.add("header_bypass");
  return [...out].sort();
}

// ── crypto helpers (WebCrypto) ──────────────────────────────────────────

const keyCache = new Map();
async function hmacKey(raw) {
  const id = typeof raw === "string" ? "s:" + raw : "b:" + hex(raw);
  let k = keyCache.get(id);
  if (!k) {
    if (keyCache.size > 64) keyCache.clear();
    k = await crypto.subtle.importKey("raw", typeof raw === "string" ? enc.encode(raw) : raw,
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    keyCache.set(id, k);
  }
  return k;
}

export async function hmac(key, msg) {
  return new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(key), enc.encode(msg)));
}

export async function sha256hex(msg) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(msg))));
}

export function hex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

const B32 = "abcdefghijklmnopqrstuvwxyz234567";
export function base32(bytes) {
  let out = "", bits = 0, value = 0;
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

// ── path templating ─────────────────────────────────────────────────────

const SEG = [
  [/^[0-9]+$/, "{n}"],
  [/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, "{uuid}"],
  [/^[0-9a-f]{16,}$/i, "{hex}"],
  [/^[A-Za-z_-]{0,4}[0-9]{3,}$/, "{id}"],
];

/** [templated path (200 chars at most), ph]. `ph` is 4 hex chars of an HMAC of
 *  the replaced segments with the hour, so Shield can count distinct ids per
 *  template without learning any id. */
export async function template(path, hour, secret) {
  const out = [], replaced = [];
  for (const seg of (path || "/").split("/")) {
    const hit = SEG.find(([rx]) => rx.test(seg));
    if (hit) {
      out.push(hit[1]);
      replaced.push(seg);
    } else out.push(seg);
  }
  const ph = replaced.length ? hex(await hmac(secret, `${hour}|${replaced.join("/")}`)).slice(0, 4) : "";
  return [out.join("/").slice(0, 200), ph];
}

export function routeGroup(path, routes) {
  const hit = (list) => (list || []).some((p) => (p.endsWith("*") ? path.startsWith(p.slice(0, -1)) : path === p));
  if (hit(routes && routes.browser)) return "browser";
  if (hit(routes && routes.api)) return "api";
  return "other";
}

export function sizeBucket(n) {
  let b = 0, limit = 4096;
  while (n > limit && b < 6) {
    b += 1;
    limit *= 4;
  }
  return b;
}

// ── the visitor ─────────────────────────────────────────────────────────

const V4 = /^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$/;

function v6groups(s) {
  let tail = [];
  const lc = s.lastIndexOf(":");
  const last = s.slice(lc + 1);
  if (last.includes(".")) {                                        // an embedded IPv4 address
    if (!V4.test(last)) return null;
    const o = last.split(".").map(Number);
    tail = [(o[0] << 8) | o[1], (o[2] << 8) | o[3]];
    s = s.slice(0, lc + 1);
    if (!s.endsWith("::")) s = s.slice(0, -1);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const part = (h) => (h === "" ? [] : h.split(":"));
  const head = part(halves[0]), rest = halves.length === 2 ? part(halves[1]) : [];
  const want = 8 - tail.length;
  if (halves.length === 1 && head.length !== want) return null;
  if (halves.length === 2 && head.length + rest.length > want - 1) return null;
  const nums = [];
  for (const g of [...head, ...Array(want - head.length - rest.length).fill("0"), ...rest]) {
    if (!/^[0-9A-Fa-f]{1,4}$/.test(g)) return null;
    nums.push(parseInt(g, 16));
  }
  return [...nums, ...tail];
}

/** The visitor's network as Shield's Python writes it: IPv4 (and IPv4-mapped)
 *  "a.b.c"; IPv6 the first three groups of the exploded address; "" otherwise. */
export function crumbNet(ip) {
  const s = String(ip || "").trim().split("%")[0];
  if (V4.test(s)) return s.split(".").slice(0, 3).join(".");
  if (!s.includes(":")) return "";
  const g = v6groups(s);
  if (!g) return "";
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return [g[6] >> 8, g[6] & 255, g[7] >> 8].join(".");
  }
  return g.slice(0, 3).map((x) => x.toString(16).padStart(4, "0")).join(":");
}

export async function crumbClient(ip, ua, chua) {
  return (await sha256hex(`${crumbNet(ip)}|${ua || ""}|${chua || ""}`)).slice(0, 16);
}

async function crumbKey(secret) {
  return hmac(secret, "breadcrumb");
}

/** This visitor's breadcrumb code for an hour: 6 chars from the client and the
 *  hour, then 4 check chars, so any recipe can verify a code it sees. */
export async function breadcrumbCode(secret, ip, ua, chua, hour) {
  const k = await crumbKey(secret);
  const r = base32(await hmac(k, `${await crumbClient(ip, ua, chua)}|${hour}`)).slice(0, 6);
  return r + base32(await hmac(k, `chk|${r}`)).slice(0, 4);
}

export async function breadcrumbValid(secret, code) {
  if (typeof code !== "string" || !/^[a-z2-7]{10}$/.test(code)) return false;
  const k = await crumbKey(secret);
  return base32(await hmac(k, `chk|${code.slice(0, 6)}`)).slice(0, 4) === code.slice(6);
}

function escapeRx(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** The decoy key if the request presented one (prefix + 8 hex + the tenant's
 *  tail, which no real key has); "" otherwise. Nothing else is ever sent. */
export function decoyKey(cfg, headers, query, body) {
  if (!cfg.decoyKeyPrefix || !cfg.decoyKeyTail) return "";
  const rx = new RegExp(escapeRx(cfg.decoyKeyPrefix) + "[0-9a-f]{8}" + escapeRx(cfg.decoyKeyTail));
  for (const v of [header(headers, "authorization"), header(headers, "x-api-key"), decode(query || ""), body || ""]) {
    const m = rx.exec(v);
    if (m) return m[0].slice(0, 128);
  }
  return "";
}

/** A breadcrumb code the request brought back (query `c` or X-Debug-Token),
 *  only when its check chars are right; "" otherwise. */
export async function returnedCode(cfg, headers, query) {
  const found = [header(headers, "x-debug-token").trim()];
  for (const part of (query || "").split("&")) if (part.startsWith("c=")) found.push(decode(part.slice(2)));
  for (const c of found) if (c && (await breadcrumbValid(cfg.forwardSecret, c))) return c;
  return "";
}

// ── requests and summaries ──────────────────────────────────────────────

/** Header lookup over a plain object (any case) or a Headers instance. */
export function header(headers, name) {
  if (!headers) return "";
  if (typeof headers.get === "function") return headers.get(name) || "";
  const v = headers[name] ?? headers[name.toLowerCase()];
  if (v !== undefined) return Array.isArray(v) ? v.join(", ") : String(v);
  for (const [k, val] of Object.entries(headers)) if (k.toLowerCase() === name) return Array.isArray(val) ? val.join(", ") : String(val);
  return "";
}

function hasHeaderPrefix(headers, prefix) {
  const names = typeof headers.keys === "function" ? [...headers.keys()] : Object.keys(headers);
  return names.some((n) => n.toLowerCase().startsWith(prefix));
}

export function hourOf(nowMs) {
  return Math.floor(nowMs / 3_600_000);
}

/** The header value to add to this response, or null. */
export async function hint(cfg, req, status, nowMs = Date.now()) {
  const b = cfg.breadcrumbs || {};
  if (!b.enabled || b.header === false || !cfg.decoyApi || !BREADCRUMB_STATUSES.includes(status)) return null;
  if (routeGroup(req.path, cfg.routes) !== "api") return null;
  const code = await breadcrumbCode(cfg.forwardSecret, req.ip, header(req.headers, "user-agent"),
    header(req.headers, "sec-ch-ua"), hourOf(nowMs));
  return `${cfg.decoyApi.replace(/\/$/, "")}/diag?c=${code}`;
}

/** One summary (spec 3.1), or null when sampled out. `req`: {method, path,
 *  query, headers, ip, body, auth}; `res`: {status, size, hinted}. */
export async function summarize(cfg, req, res, nowMs = Date.now(), rnd = Math.random) {
  const h = req.headers || {};
  const rt = routeGroup(req.path, cfg.routes);
  const body = (req.body || "").slice(0, BODY_SCAN);
  const lab = labels(req.path, req.query, body, h);
  const dk = decoyKey(cfg, h, req.query, body);
  const bc = await returnedCode(cfg, h, req.query);
  const keep = rt !== "other" || res.status >= 400 || lab.length || dk || bc;
  const pct = cfg.otherPct ?? 10;
  if (!keep && !(rnd() * 100 < pct)) return null;
  const [p, ph] = await template(req.path, hourOf(nowMs), cfg.forwardSecret);
  const shs = /(?:^|;\s*)_shs=([0-9a-f]{24})(?:;|$)/.exec(header(h, "cookie"));
  return {
    ts: nowMs, m: String(req.method || "GET").toUpperCase(), p, ph, st: res.status, rb: sizeBucket(res.size || 0), rt,
    shs: shs ? shs[1] : "", ua: header(h, "user-agent").slice(0, 300),
    ch: { ua: header(h, "sec-ch-ua").slice(0, 200), pf: header(h, "sec-ch-ua-platform").slice(0, 40),
          mo: header(h, "sec-ch-ua-mobile").slice(0, 4) },
    al: header(h, "accept-language") ? 1 : 0, sf: hasHeaderPrefix(h, "sec-fetch-") ? 1 : 0,
    ip: req.ip || "", ja4: (req.ja4 || "").slice(0, 40), lab, dk, bc, bs: res.hinted ? 1 : 0,
    auth: ["user", "service"].includes(req.auth) ? req.auth : "none",
  };
}

// ── limits and sending ──────────────────────────────────────────────────

/** At most `perMin` summaries per client a minute (spec 7: busy sites). */
export class Limiter {
  constructor(perMin = 600) {
    this.perMin = perMin;
    this.minute = -1;
    this.counts = new Map();
  }
  allow(key, nowMs = Date.now()) {
    const m = Math.floor(nowMs / 60_000);
    if (m !== this.minute || this.counts.size > 50_000) {
      this.minute = m;
      this.counts = new Map();
    }
    const n = this.counts.get(key) || 0;
    if (n >= this.perMin) return false;
    this.counts.set(key, n + 1);
    return true;
  }
}

/** Buffers summaries and posts them to the collector in batches. At most
 *  `maxBuffer` are kept (oldest dropped); a failed send is dropped. */
export class Sender {
  constructor(cfg, { fetchImpl = null, maxBuffer = 5000, batchSize = 500, intervalMs = 5000, now = () => Date.now() } = {}) {
    this.url = String(cfg.collectorUrl || "").replace(/\/$/, "") + "/r";
    this.headers = { "content-type": "application/json", "x-shield-site": cfg.siteKey, "x-shield-edge": cfg.forwardSecret };
    this.fetch = fetchImpl;
    this.maxBuffer = maxBuffer;
    this.batchSize = batchSize;
    this.intervalMs = intervalMs;
    this.now = now;
    this.buf = [];
    this.last = now();
    this.dropped = 0;
    this.sending = null;
  }
  push(rec) {
    if (this.buf.length >= this.maxBuffer) {
      this.buf.shift();
      this.dropped += 1;
    }
    this.buf.push(rec);
  }
  due() {
    return this.buf.length >= this.batchSize || (this.buf.length > 0 && this.now() - this.last >= this.intervalMs);
  }
  async flush() {
    if (this.sending) return this.sending;
    this.sending = (async () => {
      const f = this.fetch || globalThis.fetch;
      while (this.buf.length) {
        const batch = this.buf.splice(0, this.batchSize);
        try {
          await f(this.url, { method: "POST", headers: this.headers, body: JSON.stringify(batch) });
        } catch {
          this.dropped += batch.length;
        }
      }
      this.last = this.now();
    })();
    try {
      await this.sending;
    } finally {
      this.sending = null;
    }
  }
}

/** Settings from environment variables (the same names in every wrapper):
 *    SHIELD_AGD_COLLECTOR         your collector URL, e.g. https://collect.votal.ai
 *    SHIELD_AGD_SITE_KEY          the site key (shs_pk_...)
 *    SHIELD_AGD_FORWARD_SECRET    its forward secret (shs_fw_...), a secret
 *    SHIELD_AGD_TAGLESS_CONFIG    JSON from the portal: {routes, breadcrumbs, otherPct,
 *                                 decoyApi, decoyKeyPrefix, decoyKeyTail}  */
export function configFromEnv(env) {
  const extra = env.SHIELD_AGD_TAGLESS_CONFIG ? JSON.parse(env.SHIELD_AGD_TAGLESS_CONFIG) : {};
  const cfg = { ...extra, collectorUrl: env.SHIELD_AGD_COLLECTOR, siteKey: env.SHIELD_AGD_SITE_KEY,
    forwardSecret: env.SHIELD_AGD_FORWARD_SECRET };
  if (!cfg.collectorUrl || !cfg.siteKey || !cfg.forwardSecret) throw new Error("agd-tagless: missing settings");
  return cfg;
}
