// Shield tagless agent detection in a Node app: Express, Connect, plain
// http, or a Next.js custom server (server.mjs around next's request
// handler). Node 20+.
//
//   import { taglessMiddleware } from "./node-middleware.mjs";
//   import { configFromEnv } from "./agd-tagless.mjs";
//   app.use(express.json());                       // optional: lets it label JSON bodies
//   app.use(taglessMiddleware(configFromEnv(process.env), { ipHeader: "x-forwarded-for" }));
//
// Next.js `middleware.ts` alone can't see the response status, so for a
// Next.js app use a custom server, or the Cloudflare Worker in front of it.
//
// It reads a body only if a body parser already did (`req.body`); it never
// consumes the request stream. Summaries go out from a timer after the
// response; a breadcrumb header is added only to 401/403/404/405 answers of
// your API routes. Any error passes the request and response through.

import { BREADCRUMB_HEADER, BREADCRUMB_STATUSES, Limiter, Sender, header, hint, routeGroup, summarize }
  from "./agd-tagless.mjs";

function clientIp(req, ipHeader, hops) {
  if (ipHeader) {
    const parts = header(req.headers, ipHeader).split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length >= hops) return parts[parts.length - hops];
  }
  return (req.socket && req.socket.remoteAddress) || "";
}

function bodyText(req) {
  const b = req.body;
  if (b === undefined || b === null) return "";
  if (typeof b === "string") return b.slice(0, 8192);
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(b)) return b.subarray(0, 8192).toString("utf8");
  if (typeof b === "object") {
    try {
      return JSON.stringify(b).slice(0, 8192);
    } catch {
      return "";
    }
  }
  return "";
}

export function taglessMiddleware(cfg, { ipHeader = "", hops = 1, authOf = null, sender = null, limiter = null,
  now = () => Date.now(), rnd = Math.random } = {}) {
  const out = sender || new Sender(cfg);
  if (!sender) {
    const timer = setInterval(() => { if (out.due()) out.flush().catch(() => {}); }, 1000);
    if (timer.unref) timer.unref();
  }
  const lim = limiter || new Limiter();

  return async function agdTagless(req, res, next) {
    let info;
    let code = null;
    try {
      const raw = req.originalUrl || req.url || "/";
      const q = raw.indexOf("?");
      info = { method: req.method, path: q < 0 ? raw : raw.slice(0, q), query: q < 0 ? "" : raw.slice(q + 1),
        headers: req.headers, ip: clientIp(req, ipHeader, hops), body: "" };
      // the code is computed before the route runs: writeHead below is synchronous
      if (cfg.breadcrumbs && cfg.breadcrumbs.enabled && routeGroup(info.path, cfg.routes) === "api") {
        code = await hint(cfg, info, 404, now());
      }
    } catch {
      return next();
    }
    const state = { size: 0, hinted: false };
    try {
      const writeHead = res.writeHead;
      res.writeHead = function (status, ...rest) {
        try {
          if (code && BREADCRUMB_STATUSES.includes(Number(status)) && !res.headersSent) {
            res.setHeader(BREADCRUMB_HEADER, code);
            state.hinted = true;
          }
        } catch { /* fail open */ }
        return writeHead.call(this, status, ...rest);
      };
      const write = res.write, end = res.end;
      res.write = function (chunk, ...rest) {
        if (chunk) state.size += typeof chunk === "string" ? Buffer.byteLength(chunk) : chunk.length || 0;
        return write.call(this, chunk, ...rest);
      };
      res.end = function (chunk, ...rest) {
        if (chunk && typeof chunk !== "function") state.size += typeof chunk === "string" ? Buffer.byteLength(chunk) : chunk.length || 0;
        return end.call(this, chunk, ...rest);
      };
      res.on("finish", () => {
        (async () => {
          if (!lim.allow(`${info.ip}|${header(req.headers, "user-agent")}`, now())) return;
          info.body = bodyText(req);
          if (authOf) info.auth = authOf(req);
          const rec = await summarize(cfg, info, { status: res.statusCode, size: state.size, hinted: state.hinted },
            now(), rnd);
          if (rec) out.push(rec);
        })().catch(() => {});
      });
    } catch { /* fail open */ }
    next();
  };
}
