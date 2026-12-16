/**
 * Shield AI agent detection tag on the login and register pages
 * (https://docs.shield.votal.ai/agent-detection-quickstart/, "Option A: direct").
 *
 * OFF unless all four variables are set and valid. Only the hosted deployment
 * (sast.votal.ai on Railway) sets them; on-prem installs never do, so their
 * pages and Content-Security-Policy stay exactly as they are. A missing or
 * malformed value turns the tag off rather than emitting a broken policy.
 *
 * Copy the values from the Shield portal: AI Agent Detection, Tag, the site
 * key for this app, "Snippet, direct to the collector":
 *
 *   SHIELD_AGD_SITE_KEY        data-site       shs_pk_ + 24 hex
 *   SHIELD_AGD_COLLECTOR_URL   data-collector  https://... (origin only)
 *   SHIELD_AGD_TAG_URL         src             https://.../shs-<version>.js
 *   SHIELD_AGD_TAG_INTEGRITY   integrity       sha384-...
 *
 * Read at request time (server only, no NEXT_PUBLIC_), so changing them needs
 * a restart, not a rebuild. When Shield releases a new tag version, copy the
 * new src and integrity; until then the old file may stop loading, which only
 * pauses detection and never affects the pages.
 */

export type AgentDetectionTag = {
  src: string;
  integrity: string;
  siteKey: string;
  collector: string;
  /** Origins the CSP must allow for script-src and connect-src. */
  origins: string[];
};

type Env = Record<string, string | undefined>;

const SITE_KEY = /^shs_pk_[0-9a-f]{24}$/;
const SRI_SHA384 = /^sha384-[A-Za-z0-9+/]{64}$/;

/** An https URL without credentials, or null. */
function httpsUrl(raw: string | undefined): URL | null {
  const value = (raw ?? "").trim();
  if (!value) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password) return null;
    return url;
  } catch {
    return null;
  }
}

export function agentDetectionTag(env: Env = process.env): AgentDetectionTag | null {
  const siteKey = (env.SHIELD_AGD_SITE_KEY ?? "").trim();
  const integrity = (env.SHIELD_AGD_TAG_INTEGRITY ?? "").trim();
  const collector = httpsUrl(env.SHIELD_AGD_COLLECTOR_URL);
  const tag = httpsUrl(env.SHIELD_AGD_TAG_URL);
  if (!SITE_KEY.test(siteKey) || !SRI_SHA384.test(integrity) || !collector || !tag) {
    return null;
  }
  return {
    src: tag.href,
    integrity,
    siteKey,
    collector: collector.origin,
    origins: Array.from(new Set([tag.origin, collector.origin])),
  };
}

/**
 * Extra CSP sources for script-src and connect-src: " https://a https://b"
 * when the tag is on, "" when it is off (the policy is then unchanged).
 */
export function agentDetectionCspSources(env: Env = process.env): string {
  const tag = agentDetectionTag(env);
  return tag ? ` ${tag.origins.join(" ")}` : "";
}

/**
 * Shield decoys forwarded by this app (spec agent-detection-real-agents,
 * task 8). Decoys are paths no person ever visits (a staff login, config
 * files, an internal API listed in robots.txt); an AI agent probing them is
 * reported to Shield. sast.votal.ai has no Nginx or CDN in front, so this
 * middleware forwards the paths itself.
 *
 * OFF unless SHIELD_AGD_DECOY_PATHS is set and valid, together with a valid
 * SHIELD_AGD_SITE_KEY and SHIELD_AGD_COLLECTOR_URL. On-prem installs set none
 * of these, so every request is handled exactly as before.
 *
 * Copy the values from the Shield portal: AI Agent Detection, Decoys, "Edge
 * rules", the lines under "if your app forwards the decoys itself", and turn
 * on "Decoys come through your app" for the site key:
 *
 *   SHIELD_AGD_DECOY_PATHS     comma list; an entry ending in "/" is a prefix
 *   SHIELD_AGD_DECOY_HEADER    optional, the header the decoy API reads
 *   SHIELD_AGD_FORWARD_SECRET  shs_fw_..., shown once when "Decoys come
 *                              through your app" is turned on. Required: the
 *                              visitor address is signed with it, because the
 *                              proxy in front of the collector replaces
 *                              X-Forwarded-For. A secret, so set it on the
 *                              service only, never in code.
 */
export type AgentDetectionDecoys = {
  siteKey: string;
  collector: string;
  exact: Set<string>;
  prefixes: string[];
  header: string | null;
  forwardSecret: string;
  /** "Disallow: <prefix>" lines for robots.txt, one per prefix. */
  robots: string;
};

const DECOY_PATH = /^\/[A-Za-z0-9._~\-/]{1,199}$/;
const HEADER_NAME = /^[A-Za-z0-9-]{1,64}$/;
const FORWARD_SECRET = /^shs_fw_[0-9a-f]{48}$/;
// Never forward the app's own routes, whatever the variable says.
const RESERVED = ["/_next/", "/api/auth/", "/robots.txt"];

function decoyPathOk(p: string): boolean {
  if (!DECOY_PATH.test(p) || p.includes("..") || p.includes("//")) return false;
  return !RESERVED.some((r) => p === r || p.startsWith(r) || r.startsWith(p));
}

export function agentDetectionDecoys(env: Env = process.env): AgentDetectionDecoys | null {
  const siteKey = (env.SHIELD_AGD_SITE_KEY ?? "").trim();
  const collector = httpsUrl(env.SHIELD_AGD_COLLECTOR_URL);
  const raw = (env.SHIELD_AGD_DECOY_PATHS ?? "").trim();
  const headerRaw = (env.SHIELD_AGD_DECOY_HEADER ?? "").trim();
  const forwardSecret = (env.SHIELD_AGD_FORWARD_SECRET ?? "").trim();
  if (!SITE_KEY.test(siteKey) || !collector || !raw || !FORWARD_SECRET.test(forwardSecret)) return null;
  if (headerRaw && !HEADER_NAME.test(headerRaw)) return null;
  const paths = raw.split(",").map((p) => p.trim()).filter(Boolean);
  if (!paths.length || paths.length > 50 || !paths.every(decoyPathOk)) return null;
  const prefixes = paths.filter((p) => p.endsWith("/"));
  return {
    siteKey,
    collector: collector.origin,
    exact: new Set(paths.filter((p) => !p.endsWith("/"))),
    prefixes,
    header: headerRaw ? headerRaw.toLowerCase() : null,
    forwardSecret,
    robots: prefixes.map((p) => `Disallow: ${p}`).join("\n"),
  };
}

/**
 * The decoy path to forward for a request path, or null when it is not one.
 * Next.js answers "/prefix/" with a 308 to "/prefix" before middleware runs,
 * so the bare prefix (the robots.txt entry an agent follows) is the prefix's
 * root: it is forwarded with its slash, which the collector expects.
 */
export function decoyPathFor(cfg: AgentDetectionDecoys, pathname: string): string | null {
  if (cfg.exact.has(pathname) || cfg.prefixes.some((p) => pathname.startsWith(p))) return pathname;
  return cfg.prefixes.find((p) => pathname === p.slice(0, -1)) ?? null;
}

export function isDecoyPath(cfg: AgentDetectionDecoys, pathname: string): boolean {
  return decoyPathFor(cfg, pathname) !== null;
}
