# Tasks: Votal SAST on AWS Marketplace (SaaS listing)

**Spec:** ./spec.md · **Plan:** ./plan.md

Each task is small, independently verifiable, and ordered by dependency. One task is one commit.
Mark `[x]` when complete. `[-]` = dropped, with the reason. `[ ]` with **Waiting** = blocked on a person.

Every task ends with `npm test` and `npm run lint`. A task that changes the schema also runs
`npx prisma generate`, and its SQL goes to the hosted database before the code that needs it.

Tests sit beside the code as `<name>.test.ts` and never call AWS or a hosted database.

## Tasks

### Part 1. Records

- [x] T1. Add the `AwsSubscription` and `AwsUsageRecord` models and `OrgSettings.requireOwnLlmKey`,
  with one SQL file that is safe to run twice. — _files:_ `prisma/schema.prisma`,
  `prisma/migrations/20261229_aws_marketplace/migration.sql` — _verify:_ `npx prisma validate`,
  `npx prisma generate`, and the SQL applied twice to the local database without error. Passed on
  29 Dec 2026 on a throwaway local Postgres 16: the schema from `main`, then the SQL twice, then
  `prisma migrate diff` against the new schema reported no difference.

### Part 2. Sign-up from AWS

- [x] T2. Add the settings reader and `registerPendingSubscription`: resolve the token with AWS,
  refuse another product, keep one `pending` row per license. Add the AWS metering SDK. — _files:_
  `src/lib/aws-marketplace/config.ts`, `src/lib/aws-marketplace/register.ts` and its test,
  `package.json` — _verify:_ tests for: our product, another product, AWS refusing, a second visit.
- [x] T3. Add the signed cookie that carries the pending subscription. — _files:_
  `src/lib/aws-marketplace/pending-cookie.ts` and its test — _verify:_ tests for: round trip,
  altered value, expired value, missing secret.
- [x] T4. Add `POST /api/aws-marketplace/register` and let it through the cross-site check. Off
  unless the switch is on. Document the settings. — _files:_
  `src/app/api/aws-marketplace/register/route.ts` and its test, `src/middleware.ts`,
  `.env.example` — _verify:_ tests for: switch off is 404, no token is 400, refused token is 400,
  good token is a 303 to `/register?aws=1` with the cookie; a middleware test that a signed-in
  browser posting from another site reaches this route and no other.

### Part 3. Linking

- [x] T5. Add `linkSubscription`: an unlinked `pending` row becomes `active` for one organization,
  the organization is marked `requireOwnLlmKey`, and a saved AI key equal to the instance's is
  removed. Two links at once cannot both win. — _files:_ `src/lib/aws-marketplace/link.ts` and its
  test — _verify:_ tests for: links, already linked here, linked elsewhere, ended, instance key
  removed, buyer's own key kept.
- [x] T6. Link at registration, and add `POST /api/aws-marketplace/link` for an administrator who
  already has an account. — _files:_ `src/app/api/auth/register/route.ts`,
  `src/app/api/aws-marketplace/link/route.ts` and its test — _verify:_ tests for: registration with
  the cookie links and clears it, registration without it is unchanged, link refused for a
  non-administrator.
- [x] T7. Show the buyer where they are: a line on the sign-up page when they arrive from AWS, and
  a prompt to link after sign-in when the cookie is present. — _files:_ the register page, the
  dashboard layout, one small component — _verify:_ seen in the browser on the local app.

### Part 4. Access

- [x] T8. Add `scanAccess`: no rows allowed, any active row allowed, otherwise refused with one
  fixed message that names the listing. — _files:_ `src/lib/aws-marketplace/scan-access.ts` and its
  test — _verify:_ tests for: switch off, no rows, one active, all ended, pending only.
- [x] T9. Call `scanAccess` in the eight places that create a scan, before the scan row is made.
  — _files:_ `src/lib/scan-create.ts`, `src/lib/scan-rescan.ts`, `src/lib/queue-project-scan.ts`,
  `src/lib/github-webhook-scan.ts`, `src/lib/bitbucket-webhook-scan.ts`,
  `src/lib/azure-devops-webhook-scan.ts`, `src/app/api/webhooks/gitlab/route.ts`,
  `src/worker/scheduler.ts` — _verify:_ a test per path that an ended subscription creates no scan
  row; existing tests unchanged.

### Part 5. AI key

- [x] T10. Make `getLlmConfig` return no key for a `requireOwnLlmKey` organization unless it has
  saved its own, and check the callers that pass no settings. — _files:_ `src/lib/llm-gateway.ts`
  and a test — _verify:_ tests for: direct customer unchanged, AWS organization with no key gets
  none, with the instance's key gets none, with its own key gets it.

### Part 6. Usage and billing

- [x] T11. Add `recordScanUsage` and call it where a completed scan's line count is stored.
  — _files:_ `src/lib/aws-marketplace/usage.ts` and its test, `src/worker/scan-processor.ts`
  — _verify:_ tests for: active subscription records once, same scan twice records once, no
  subscription records nothing, zero lines records nothing.
- [x] T12. Add `reportDueUsage`: one sum per subscription, unit and finished hour; duplicate is
  success; older than 24 hours is `expired`; "not subscribed" ends the subscription. Run it on the
  worker's timer. — _files:_ `src/lib/aws-marketplace/usage.ts` and its test,
  `src/worker/scheduler.ts` — _verify:_ tests for each of those cases, for an unfinished hour held
  back, and for an ended subscription's open hour sent.
- [ ] T13. Measure the line count on three real repositories and decide whether lock files and
  data files should be left out of the billed number. — _verify:_ the numbers written here.
  _Not done. Read in the code so far:_ a pull request scan counts the changed files plus every
  dependency manifest and lock file in the repository (`scaFileList`), and the rest of any IaC
  stack a changed file belongs to. So it is more than "only the lines in changed files".

### Part 7. Subscription changes

- [x] T14. Add `applyMarketplaceEvent` and the queue reader, and run it on the worker's timer.
  — _files:_ `src/lib/aws-marketplace/subscription-events.ts` and its test,
  `src/worker/scheduler.ts`, `package.json` — _verify:_ tests for: deprovisioned ends, same event
  twice, another product ignored, unknown license, a failed event stays in the queue.

### Part 8. What the buyer sees

- [x] T15. Add a billing card for administrators: billed through AWS, active or ended, lines
  scanned this month. — _files:_ `src/app/api/aws-marketplace/subscription/route.ts`,
  `src/components/aws-marketplace/notice.tsx` (one component for T7 and T15, shown by the dashboard
  layout) — _verify:_ seen in the browser on the local app; a direct customer sees no card.

### Part 9. Live test

- [ ] T16. **Waiting on Aayush.** Listing in Limited state with the agreed unit, the test buyer
  account allowlisted, a $0 private offer, and the product code sent to Sai.
- [ ] T17. **Sai.** SQL on the hosted database, settings and AWS credentials on the instance, the
  queue and the EventBridge rule in the seller account. The steps are in `go-live.md`.
- [ ] T18. **Sai.** Subscribe with the test buyer, register, run one scan, wait for the hour to
  close. Confirm ResolveCustomer and BatchMeterUsage in CloudTrail with status Success. Cancel and
  confirm the subscription ends in the app.

### Dropped

- [-] Reading what was bought from AWS (GetEntitlements). A pay-as-you-go listing sells no
  quantity. Comes back if the listing is a contract (open question 3).
- [-] Region page and hand-over between instances. There is one instance.
- [-] Proof that the buyer owns what they scan. They can only scan what they upload or connect.
