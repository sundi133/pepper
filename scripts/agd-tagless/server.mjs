// Pepper's web server with Shield tagless agent detection.
//
// Started by docker-entrypoint-api.sh instead of `next start` only when
// SHIELD_AGD_TAGLESS=on. It is Next's own request handler (src/middleware.ts
// and every route run exactly as under `next start`) behind the Shield
// recipe, which needs the response status that a Next.js middleware can't
// see: it sends request summaries after each response and adds the
// breadcrumb header to 401/403/404/405 answers of API routes.
//
// If the settings are incomplete it serves without the recipe and says so.

import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import next from "next";
import { pepperConfig } from "./config.mjs";
import { taglessMiddleware } from "./node-middleware.mjs";

const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const port = Number(process.env.PORT || 3000);

const app = next({ dev: false, dir });
const handle = app.getRequestHandler();
await app.prepare();

const cfg = pepperConfig(process.env);
// Railway's edge sets X-Forwarded-For to the visitor: the last entry (as agent-detection-decoys.ts).
const recipe = cfg ? taglessMiddleware(cfg, { ipHeader: "x-forwarded-for", hops: 1 }) : null;
console.log(recipe ? "[agd-tagless] request summaries on" : "[agd-tagless] settings incomplete: serving without the recipe");

const server = http.createServer((req, res) => {
  if (!recipe) {
    handle(req, res);
    return;
  }
  recipe(req, res, () => handle(req, res)).catch(() => {});
});

server.listen(port, () => console.log(`[agd-tagless] Pepper listening on ${port}`));

for (const sig of ["SIGTERM", "SIGINT"]) {
  process.on(sig, () => server.close(() => process.exit(0)));
}
