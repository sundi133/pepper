import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { agentDetectionDecoys } from "./lib/agent-detection";
import { forwardDecoy, siteHost, visitorIp, visitorSig } from "./lib/agent-detection-decoys";

vi.mock("./lib/rate-limit", () => ({ checkRateLimit: async () => ({ limited: false }) }));

const KEY = "shs_pk_0123456789abcdef01234567";
const ON = {
  SHIELD_AGD_SITE_KEY: KEY,
  SHIELD_AGD_COLLECTOR_URL: "https://collect.example.com",
  SHIELD_AGD_DECOY_PATHS: "/staff-login,/.env,/config.bak,/api/internal-v2/",
  SHIELD_AGD_DECOY_HEADER: "X-Internal-Token",
  SHIELD_AGD_FORWARD_SECRET: `shs_fw_${"0".repeat(48)}`,
};

type Call = { url: string; init: RequestInit };

async function run(env: Record<string, string>, req: NextRequest, reply = new Response("decoy body", { status: 200 })) {
  vi.resetModules();
  for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
  const calls: Call[] = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return reply;
  });
  const { middleware } = await import("./middleware");
  return { res: await middleware(req), calls };
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("on-prem: no decoy variables", () => {
  for (const path of ["/.env", "/staff-login", "/robots.txt", "/api/internal-v2/users", "/login"]) {
    it(`${path} is handled exactly as before and nothing is forwarded`, async () => {
      const { res, calls } = await run({ NODE_ENV: "production" }, new NextRequest(`https://pepper.local${path}`));
      expect(calls).toHaveLength(0);
      expect(res.headers.get("x-middleware-next")).toBe("1"); // passed on to the app
    });
  }

  it("the tag variables alone do not turn decoys on", async () => {
    const env = { SHIELD_AGD_SITE_KEY: KEY, SHIELD_AGD_COLLECTOR_URL: "https://collect.example.com" };
    expect(agentDetectionDecoys(env)).toBeNull();
    const { calls } = await run(env, new NextRequest("https://sast.votal.ai/.env"));
    expect(calls).toHaveLength(0);
  });
});

describe("agentDetectionDecoys config", () => {
  it("parses exact paths and prefixes", () => {
    const c = agentDetectionDecoys(ON)!;
    expect([...c.exact]).toEqual(["/staff-login", "/.env", "/config.bak"]);
    expect(c.prefixes).toEqual(["/api/internal-v2/"]);
    expect(c.header).toBe("x-internal-token");
    expect(c.robots).toBe("Disallow: /api/internal-v2/");
  });

  it("is off when any value is malformed or would cover the app's own routes", () => {
    for (const bad of [
      { SHIELD_AGD_DECOY_PATHS: "/ok,relative" },
      { SHIELD_AGD_DECOY_PATHS: "/../etc" },
      { SHIELD_AGD_DECOY_PATHS: "/" },
      { SHIELD_AGD_DECOY_PATHS: "/api/" },
      { SHIELD_AGD_DECOY_PATHS: "/api/auth/x" },
      { SHIELD_AGD_DECOY_PATHS: "/_next/static/x" },
      { SHIELD_AGD_DECOY_PATHS: "/robots.txt" },
      { SHIELD_AGD_DECOY_PATHS: "/a?b=1" },
      { SHIELD_AGD_DECOY_HEADER: "bad header" },
      { SHIELD_AGD_COLLECTOR_URL: "http://collect.example.com" },
      { SHIELD_AGD_SITE_KEY: "shs_pk_short" },
      { SHIELD_AGD_FORWARD_SECRET: "" },
      { SHIELD_AGD_FORWARD_SECRET: "shs_fw_short" },
    ]) {
      expect(agentDetectionDecoys({ ...ON, ...bad })).toBeNull();
    }
  });
});

describe("hosted: decoys on", () => {
  it("forwards a listed path with the site key, visitor address and only the _shs cookie", async () => {
    const req = new NextRequest("https://sast.votal.ai/.env?token=abc", {
      headers: {
        "user-agent": "AgentBot/1",
        "x-forwarded-for": "6.6.6.6, 203.0.113.7",
        cookie: "next-auth.session-token=SECRET; _shs=0123456789abcdef01234567; other=1",
        "x-internal-token": "deadbeef",
        authorization: "Bearer k",
      },
    });
    const { res, calls } = await run(ON, req);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("decoy body");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("https://collect.example.com/decoy/.env?token=abc");
    const h = new Headers(calls[0].init.headers);
    expect(h.get("x-shield-site")).toBe(KEY);
    expect(h.get("x-forwarded-for")).toBeNull();
    expect(h.get("x-shield-visitor")).toBe("203.0.113.7"); // last entry only
    const [ts, mac] = (h.get("x-shield-visitor-sig") ?? "").split(".");
    expect(Math.abs(Number(ts) - Date.now() / 1000)).toBeLessThan(5);
    expect(mac).toBe(visitorSig(ON.SHIELD_AGD_FORWARD_SECRET, Number(ts), KEY, "203.0.113.7", "/.env"));
    expect(h.get("cookie")).toBe("_shs=0123456789abcdef01234567");
    expect(h.get("x-internal-token")).toBe("deadbeef");
    expect(h.get("authorization")).toBe("Bearer k");
  });

  it("passes an AI agent's Web Bot Auth headers through unchanged, with the site host", async () => {
    const sig = {
      signature: "sig1=:" + "A".repeat(86) + "==:",
      "signature-input":
        'sig1=("@authority" "signature-agent");created=1800000000;expires=1800003600;keyid="kid";alg="ed25519";tag="web-bot-auth"',
      "signature-agent": '"https://chatgpt.com"',
    };
    const req = new NextRequest("https://sast.votal.ai/.env", {
      headers: { ...sig, host: "sast.votal.ai", "x-forwarded-for": "203.0.113.7" },
    });
    const { calls } = await run(ON, req);
    const h = new Headers(calls[0].init.headers);
    for (const [k, v] of Object.entries(sig)) expect(h.get(k)).toBe(v);
    expect(h.get("x-shield-host")).toBe("sast.votal.ai");
  });

  it("sends no signature headers when the visitor sent none, and never a cut one", async () => {
    const plain = await run(ON, new NextRequest("https://sast.votal.ai/.env"));
    const h = new Headers(plain.calls[0].init.headers);
    for (const k of ["signature", "signature-input", "signature-agent"]) expect(h.get(k)).toBeNull();
    expect(h.get("x-shield-host")).toBe("sast.votal.ai"); // from the URL when there is no Host header
    const huge = await run(ON, new NextRequest("https://sast.votal.ai/.env", { headers: { signature: "x".repeat(5000) } }));
    expect(new Headers(huge.calls[0].init.headers).get("signature")).toBeNull();
  });

  it("names the host only when it is a plain host name", () => {
    const url = new URL("https://sast.votal.ai/.env");
    expect(siteHost(new Headers({ host: "SAST.votal.ai:443" }), url)).toBe("sast.votal.ai:443");
    expect(siteHost(new Headers({ host: "evil.example/../x" }), url)).toBe("");
    expect(siteHost(new Headers(), url)).toBe("sast.votal.ai");
  });

  it("forwards under the API prefix", async () => {
    const { calls } = await run(ON, new NextRequest("https://sast.votal.ai/api/internal-v2/users"));
    expect(calls[0].url).toBe("https://collect.example.com/decoy/api/internal-v2/users");
  });

  it("forwards the API root that robots.txt lists, after Next.js drops its slash", async () => {
    // Next.js answers /api/internal-v2/ with a 308 to /api/internal-v2 before
    // middleware runs, so an agent following robots.txt arrives without the slash.
    const req = new NextRequest("https://sast.votal.ai/api/internal-v2?token=abc", {
      headers: { "x-forwarded-for": "203.0.113.7" },
    });
    const { calls } = await run(ON, req);
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("https://collect.example.com/decoy/api/internal-v2/?token=abc");
    const [ts, mac] = (new Headers(calls[0].init.headers).get("x-shield-visitor-sig") ?? "").split(".");
    expect(mac).toBe(visitorSig(ON.SHIELD_AGD_FORWARD_SECRET, Number(ts), KEY, "203.0.113.7", "/api/internal-v2/"));
  });

  it("leaves every other path to the app", async () => {
    for (const path of ["/login", "/api/auth/signin", "/api/internal-v", "/api/internal-v2x", "/.env.local", "/dashboard"]) {
      const { res, calls } = await run(ON, new NextRequest(`https://sast.votal.ai${path}`));
      expect(calls).toHaveLength(0);
      expect(res.headers.get("x-middleware-next")).toBe("1");
    }
  });

  it("serves robots.txt listing the decoy API", async () => {
    const { res, calls } = await run(ON, new NextRequest("https://sast.votal.ai/robots.txt"));
    expect(calls).toHaveLength(0);
    expect(await res.text()).toBe("User-agent: *\nDisallow: /api/internal-v2/\n");
  });

  it("answers 404 when the collector fails, times out or redirects", async () => {
    for (const reply of [new Response("x", { status: 502 }), new Response(null, { status: 302 })]) {
      const { res } = await run(ON, new NextRequest("https://sast.votal.ai/.env"), reply);
      expect(res.status).toBe(404);
    }
    const cfg = agentDetectionDecoys(ON)!;
    const boom = (async () => {
      throw new Error("timeout");
    }) as unknown as typeof fetch;
    const res = await forwardDecoy(new NextRequest("https://sast.votal.ai/.env"), cfg, boom);
    expect(res.status).toBe(404);
  });

  it("refuses other methods and oversized bodies without calling the collector", async () => {
    const cfg = agentDetectionDecoys(ON)!;
    const spy = vi.fn();
    const put = await forwardDecoy(new NextRequest("https://sast.votal.ai/.env", { method: "PUT" }), cfg, spy);
    const big = await forwardDecoy(
      new NextRequest("https://sast.votal.ai/staff-login", { method: "POST", body: "x".repeat(17 * 1024) }),
      cfg,
      spy,
    );
    expect([put.status, big.status]).toEqual([404, 404]);
    expect(spy).not.toHaveBeenCalled();
  });

  it("signs exactly what Shield's collector checks (shared test vector)", () => {
    // Same vector as tests/test_agent_detection_decoys.py::test_visitor_sig_matches_the_app_side in llm-shield.
    expect(visitorSig(`shs_fw_${"0".repeat(48)}`, 1797400000, KEY, "203.0.113.7", "/.env")).toBe(
      "e87cdcc246e5d7624807dfc462fa4965196c8f1da6d5775a6114466a4a37d113",
    );
  });

  it("takes the visitor from the last forwarded entry, else x-real-ip", () => {
    expect(visitorIp(new Headers({ "x-forwarded-for": "1.1.1.1, 2.2.2.2" }))).toBe("2.2.2.2");
    expect(visitorIp(new Headers({ "x-real-ip": "3.3.3.3" }))).toBe("3.3.3.3");
  });
});
