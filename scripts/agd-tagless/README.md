# Shield tagless agent detection in Pepper

Catches AI agents that send raw HTTP to Pepper's sign-in and API routes and
never load a page with the Shield tag (Shield spec
`docs/specs/tagless-agent-detection.md`, task 6).

- `agd-tagless.mjs`, `node-middleware.mjs`: copied unchanged from Shield's
  `examples/agd-tagless/`. Update them together from there; don't edit here.
- `config.mjs`: Pepper's settings (off unless `SHIELD_AGD_TAGLESS=on`).
- `server.mjs`: Next's own request handler behind the recipe. A Next.js
  middleware can't see the response status, which the recipe needs.

## Turning it on (hosted)

1. In Shield, on Pepper's site key, turn on **Request summaries**
   (`PATCH /v1/agent-detection/sitekeys/<key>` with `{"summaries": true}`).
   Pepper's forward secret already exists (decoys via app), so no new secret.
2. In Shield, turn on tagless detection for the tenant
   (`agd:<tenant>:tagless` `enabled`; the portal section comes later).
3. On the Pepper web service set:
   - `SHIELD_AGD_TAGLESS=on`
   - `SHIELD_AGD_TAGLESS_CONFIG`: the `SHIELD_AGD_TAGLESS_CONFIG` object from
     Shield's decoy edge variables, plus breadcrumbs, for example
     `{"decoyApi":"/…","decoyKeyPrefix":"…","decoyKeyTail":"…","breadcrumbs":{"enabled":true}}`
4. Redeploy. The log says `[agd-tagless] request summaries on`.

To turn it off, remove `SHIELD_AGD_TAGLESS` (or set it to anything but `on`)
and redeploy: Pepper starts with `next start` again.

## What it does

- After each response, a summary (method, templated path, status, route
  group, user agent, probe labels) goes to Shield in batches. Never query
  values, bodies or cookies other than `_shs`.
- With breadcrumbs on, 401/403/404/405 answers of `/api/*` get an
  `X-Debug-Hint` header pointing at Pepper's decoy API. An agent that follows
  it, or uses the decoy key on a real route, is caught by proof.
- Any error in the recipe leaves the request and response unchanged.
