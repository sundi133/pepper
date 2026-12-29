// Shield tagless agent detection in Pepper (scripts/agd-tagless): settings
// are off unless explicitly on and complete; the recipe in front of a Node
// handler adds the breadcrumb only to API errors, never changes 2xx answers,
// sends summaries with the site key and forward secret, and fails open.
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { DEFAULT_ROUTES, pepperConfig } from "../../scripts/agd-tagless/config.mjs";
import { Sender, breadcrumbValid } from "../../scripts/agd-tagless/agd-tagless.mjs";
import { taglessMiddleware } from "../../scripts/agd-tagless/node-middleware.mjs";

const SECRET = "shs_fw_" + "1".repeat(48);
const ENV = {
  SHIELD_AGD_TAGLESS: "on",
  SHIELD_AGD_SITE_KEY: "shs_pk_" + "a".repeat(24),
  SHIELD_AGD_COLLECTOR_URL: "https://collect.example/",
  SHIELD_AGD_FORWARD_SECRET: SECRET,
  SHIELD_AGD_TAGLESS_CONFIG: JSON.stringify({ decoyApi: "/internal/api/v2", breadcrumbs: { enabled: true } }),
};

describe("pepperConfig", () => {
  it("is off unless SHIELD_AGD_TAGLESS=on and complete", () => {
    expect(pepperConfig({})).toBeNull();
    expect(pepperConfig({ ...ENV, SHIELD_AGD_TAGLESS: "off" })).toBeNull();
    expect(pepperConfig({ ...ENV, SHIELD_AGD_SITE_KEY: "nope" })).toBeNull();
    expect(pepperConfig({ ...ENV, SHIELD_AGD_COLLECTOR_URL: "http://collect.example" })).toBeNull();
    expect(pepperConfig({ ...ENV, SHIELD_AGD_FORWARD_SECRET: "" })).toBeNull();
    expect(pepperConfig({ ...ENV, SHIELD_AGD_TAGLESS_CONFIG: "{not json" })).toBeNull();
  });

  it("merges the JSON over safe defaults", () => {
    const cfg = pepperConfig(ENV)!;
    expect(cfg.collectorUrl).toBe("https://collect.example");
    expect(cfg.routes).toEqual(DEFAULT_ROUTES);
    expect(cfg.breadcrumbs.enabled).toBe(true);
    const plain = pepperConfig({ ...ENV, SHIELD_AGD_TAGLESS_CONFIG: "" })!;
    expect(plain.breadcrumbs.enabled).toBe(false);                    // breadcrumbs only when asked for
  });
});

describe("the recipe in front of a Node handler", () => {
  let server: http.Server | null = null;
  afterEach(() => server?.close());

  async function serve(cfg: object, sent: unknown[]) {
    const fetchImpl = async (_url: string, init: { headers: Record<string, string>; body: string }) => {
      sent.push({ headers: init.headers, batch: JSON.parse(init.body) });
      return new Response(null, { status: 204 });
    };
    // the recipe is plain JS: its option defaults infer as null, hence the casts
    const sender = new Sender(cfg, { fetchImpl: fetchImpl as never });
    const mw = taglessMiddleware(cfg, { sender: sender as never, ipHeader: "x-forwarded-for" });
    server = http.createServer((req, res) => {
      mw(req, res, () => {
        const status = req.url!.startsWith("/api/projects/42") ? 403 : req.url!.startsWith("/api/health") ? 200 : 404;
        res.statusCode = status;
        res.end(status === 200 ? "ok" : "no");
      }).catch(() => {});
    });
    await new Promise<void>((r) => server!.listen(0, "127.0.0.1", () => r()));
    return { base: `http://127.0.0.1:${(server!.address() as AddressInfo).port}`, sender };
  }

  it("adds the breadcrumb only to API errors and sends summaries", async () => {
    const sent: { headers: Record<string, string>; batch: { st: number; p: string; ip: string }[] }[] = [];
    const { base, sender } = await serve(pepperConfig(ENV)!, sent);
    const h = { "x-forwarded-for": "198.51.100.1, 8.8.8.8", "user-agent": "python-requests/2.32.3" };
    const forbidden = await fetch(base + "/api/projects/42", { headers: h });
    const hint = forbidden.headers.get("x-debug-hint")!;
    expect(forbidden.status).toBe(403);
    expect(hint.startsWith("/internal/api/v2/diag?c=")).toBe(true);
    expect(await breadcrumbValid(SECRET, hint.split("c=")[1])).toBe(true);
    const ok = await fetch(base + "/api/health", { headers: h });
    expect(ok.status).toBe(200);
    expect(ok.headers.get("x-debug-hint")).toBeNull();               // 2xx never changed
    expect(await ok.text()).toBe("ok");
    const page = await fetch(base + "/no-such-page", { headers: h });
    expect(page.headers.get("x-debug-hint")).toBeNull();             // not an API route
    await new Promise((r) => setTimeout(r, 30));
    await sender.flush();
    const recs = sent.flatMap((s) => s.batch);
    expect(recs.map((r) => r.st)).toEqual([403, 200, 404]);
    expect(recs[0].p).toBe("/api/projects/{n}");
    expect(recs[0].ip).toBe("8.8.8.8");
    expect(sent[0].headers["x-shield-edge"]).toBe(SECRET);
  });

  it("fails open on a broken config", async () => {
    const sent: unknown[] = [];
    const { base, sender } = await serve({ ...pepperConfig(ENV)!, routes: { api: 5 } }, sent);
    const r = await fetch(base + "/api/projects/42");
    expect(r.status).toBe(403);
    expect(r.headers.get("x-debug-hint")).toBeNull();
    await sender.flush();
    expect(sent).toEqual([]);
  });
});
