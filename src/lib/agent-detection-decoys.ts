/**
 * Forward one decoy request to the Shield collector (see agentDetectionDecoys
 * in ./agent-detection). Only called for a listed decoy path, never for a
 * page or API route a person uses.
 *
 * - Sends only what the collector reads: user agent and client hints, the
 *   decoy header, Authorization (a decoy key an agent presents), the `_shs`
 *   visitor cookie, and the visitor address. Never the session cookie or
 *   any other cookie.
 * - The visitor address is the LAST X-Forwarded-For entry, the one this
 *   app's own proxy (Railway) appended; earlier entries are client-supplied.
 *   It goes in X-Shield-Visitor, signed with the forward secret, since the
 *   proxy in front of the collector replaces X-Forwarded-For.
 * - Web Bot Auth: an AI agent's Signature, Signature-Input and
 *   Signature-Agent headers pass through unchanged, and X-Shield-Host names
 *   this site's host, the one the agent signed for. Shield's collector then
 *   verifies which operator runs the agent (Know Your Agent, task 1). It
 *   believes X-Shield-Host only with the signed visitor and only for the
 *   site key's own origins.
 * - Any collector error, timeout or unexpected status answers a plain 404,
 *   the same as the path answered before, so a decoy never breaks anything.
 */
import { createHmac } from "node:crypto";
import { decoyPathFor, type AgentDetectionDecoys } from "./agent-detection";

const TIMEOUT_MS = 3000;
const MAX_BODY = 16 * 1024;
const PASS_HEADERS = ["user-agent", "sec-ch-ua", "sec-ch-ua-platform", "sec-ch-ua-mobile", "authorization"];
const SIGNATURE_HEADERS = ["signature", "signature-input", "signature-agent"];
const MAX_SIGNATURE = 4096; // the collector's own cap; a cut signature can't verify
const HOST = /^[a-z0-9.-]{1,253}(?::\d{1,5})?$/;
const PASS_STATUS = new Set([200, 401, 403, 404]);
const SHS = /(?:^|;\s*)_shs=([0-9a-f]{24})(?:;|$)/;

type Req = { method: string; url: string; headers: Headers; arrayBuffer(): Promise<ArrayBuffer> };

function notFound(): Response {
  return new Response("Not Found", {
    status: 404,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
  });
}

export function visitorIp(headers: Headers): string {
  const xff = (headers.get("x-forwarded-for") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  return xff.length ? xff[xff.length - 1] : (headers.get("x-real-ip") ?? "").trim();
}

/** The site's host as the visitor reached it: the Host header (Railway keeps
 *  it), else the request URL's host. Empty when it isn't a plain host name. */
export function siteHost(headers: Headers, url: URL): string {
  const h = (headers.get("host") ?? url.host ?? "").trim().toLowerCase();
  return HOST.test(h) ? h : "";
}

/** Must match core/agent_detection/decoys.visitor_sig in Shield. */
export function visitorSig(secret: string, ts: number, siteKey: string, ip: string, path: string): string {
  return createHmac("sha256", secret).update(`v1|${ts}|${siteKey}|${ip}|${path}`).digest("hex");
}

export async function forwardDecoy(
  req: Req,
  cfg: AgentDetectionDecoys,
  fetchImpl: typeof fetch = fetch,
): Promise<Response> {
  const method = req.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD" && method !== "POST") return notFound();
  const url = new URL(req.url);
  if (url.search.length > 2048) return notFound();
  const path = decoyPathFor(cfg, url.pathname);
  if (!path) return notFound();

  const out = new Headers({ "X-Shield-Site": cfg.siteKey });
  for (const name of [...PASS_HEADERS, ...(cfg.header ? [cfg.header] : [])]) {
    const v = req.headers.get(name);
    if (v) out.set(name, v.slice(0, 512));
  }
  for (const name of SIGNATURE_HEADERS) {
    const v = req.headers.get(name);
    if (v && v.length <= MAX_SIGNATURE) out.set(name, v);
  }
  const host = siteHost(req.headers, url);
  if (host) out.set("X-Shield-Host", host);
  const ip = visitorIp(req.headers);
  if (ip) {
    const ts = Math.floor(Date.now() / 1000);
    out.set("X-Shield-Visitor", ip);
    out.set("X-Shield-Visitor-Sig", `${ts}.${visitorSig(cfg.forwardSecret, ts, cfg.siteKey, ip, path)}`);
  }
  const shs = SHS.exec(req.headers.get("cookie") ?? "");
  if (shs) out.set("Cookie", `_shs=${shs[1]}`);

  let body: ArrayBuffer | undefined;
  if (method === "POST") {
    body = await req.arrayBuffer();
    if (body.byteLength > MAX_BODY) return notFound();
    const type = req.headers.get("content-type");
    if (type) out.set("Content-Type", type.slice(0, 200));
  }

  try {
    const res = await fetchImpl(`${cfg.collector}/decoy${path}${url.search}`, {
      method,
      headers: out,
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!PASS_STATUS.has(res.status)) return notFound();
    const text = method === "HEAD" ? null : (await res.text()).slice(0, 64 * 1024);
    return new Response(text, {
      status: res.status,
      headers: {
        "Content-Type": res.headers.get("content-type") ?? "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return notFound();
  }
}

export function robotsTxt(cfg: AgentDetectionDecoys): Response {
  return new Response(`User-agent: *\n${cfg.robots}\n`, {
    status: 200,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "public, max-age=3600" },
  });
}
