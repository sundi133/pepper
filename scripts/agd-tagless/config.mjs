// Shield tagless agent detection settings for Pepper.
//
// OFF unless SHIELD_AGD_TAGLESS=on and the Shield variables Pepper already
// uses for the tag and decoys are set (hosted only; on-prem sets none):
//   SHIELD_AGD_SITE_KEY         shs_pk_ + 24 hex
//   SHIELD_AGD_COLLECTOR_URL    https://... (origin)
//   SHIELD_AGD_FORWARD_SECRET   the site key's forward secret (decoys via app)
//   SHIELD_AGD_TAGLESS_CONFIG   optional JSON, merged over the defaults below:
//                               {routes, breadcrumbs, otherPct, decoyApi,
//                                decoyKeyPrefix, decoyKeyTail}
// Shield's decoy edge variables (Portal or GET /v1/agent-detection/decoys/edge,
// "app") give decoyApi, decoyKeyPrefix and decoyKeyTail.

export const DEFAULT_ROUTES = {
  // sign-in and sign-up as a browser posts them: H1 (no tag) applies here only
  browser: ["/login", "/register", "/api/auth/callback/*", "/api/auth/register*", "/api/auth/saml*"],
  api: ["/api/*"],
};

const SITE_KEY = /^shs_pk_[0-9a-f]{24}$/;

function httpsOrigin(v) {
  try {
    const u = new URL(String(v || "").trim());
    return u.protocol === "https:" ? u.origin : null;
  } catch {
    return null;
  }
}

/** The recipe config, or null when tagless detection is off or misconfigured. */
export function pepperConfig(env) {
  if (String(env.SHIELD_AGD_TAGLESS || "").trim().toLowerCase() !== "on") return null;
  const siteKey = String(env.SHIELD_AGD_SITE_KEY || "").trim();
  const collectorUrl = httpsOrigin(env.SHIELD_AGD_COLLECTOR_URL);
  const forwardSecret = String(env.SHIELD_AGD_FORWARD_SECRET || "").trim();
  if (!SITE_KEY.test(siteKey) || !collectorUrl || !forwardSecret.startsWith("shs_fw_")) return null;
  let extra = {};
  if (env.SHIELD_AGD_TAGLESS_CONFIG) {
    try {
      extra = JSON.parse(env.SHIELD_AGD_TAGLESS_CONFIG);
    } catch {
      return null;
    }
    if (!extra || typeof extra !== "object" || Array.isArray(extra)) return null;
  }
  const routes = extra.routes && typeof extra.routes === "object" ? extra.routes : DEFAULT_ROUTES;
  return {
    otherPct: 10,
    breadcrumbs: { enabled: false, header: true },
    ...extra,
    routes,
    collectorUrl,
    siteKey,
    forwardSecret,
  };
}
