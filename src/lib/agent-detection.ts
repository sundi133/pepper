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
