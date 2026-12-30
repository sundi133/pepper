# Plan: Votal SAST on AWS Marketplace (SaaS listing)

**Spec:** ./spec.md · **Status:** Draft · **Written:** 2026-12-29

> **Answered by Aayush on 2026-12-30.** Unit: 1,000 lines at $0.06, `thousand_lines_scanned`.
> Stopped scans: free. Listing: Limited, pay as you go, usage through BatchMeterUsage, no
> entitlement read. Product code `copupaikbxn06giylma4ltfdq`, product ID `prod-5hoiexidcduss`.
> No $0 private offer: the test buyer pays the real price.

## Approach

Everything is additive: two new tables and one new column, server-only modules under
`src/lib/aws-marketplace/`, three routes under `src/app/api/aws-marketplace/`, two jobs on the
worker's existing timer, and small edits where a scan is created, where it completes and where the
AI key is chosen. An organization with no subscription row gets "yes" before any new logic runs,
which is how direct customers and on-premise installs stay untouched.

The design is the DAST one (repo `strike`, `src/lib/aws-marketplace/`) with three differences:
Prisma on plain Postgres in place of Supabase, no contract so nothing to read about what was bought,
and no second instance.

Every module takes its AWS call and its database as arguments with real defaults, so each can be
tested with stand-ins. No test touches AWS or a hosted database.

## What the code looks like today

Read on 28 and 29 Dec 2026 at `94786b8`. Nothing here was run.

- **Stack.** Next.js app router, Prisma 7 on Postgres (`src/lib/prisma.ts`), NextAuth with JWT
  sessions (`src/lib/auth.ts`), a separate worker on BullMQ (`src/worker/`). Tests are vitest,
  `src/**/*.test.ts`, with `vi.mock("@/lib/prisma")`.
- **Organizations.** A user belongs to organizations through `OrgMember` with a role (`ADMIN`,
  `SECURITY`, `DEVELOPER`, `VIEWER`). The session carries the list of memberships.
- **Sign-up.** `POST /api/auth/register` calls `registerNewUser` (`src/lib/register-user.ts`),
  which creates the organization, its settings, the user and an `ADMIN` membership in one transaction.
- **The instance's AI key is copied into every new organization.** `defaultOrgSettings` in
  `register-user.ts` saves `LLM_API_KEY` or `OPENROUTER_API_KEY`, encrypted, as the new
  organization's own `llmApiKey`. And `getLlmConfig` (`src/lib/llm-gateway.ts:40`) falls back to
  the same environment keys when an organization has none. It is synchronous, takes the
  organization's settings, and has 21 call sites.
- **Eight places create a scan.** `queueNewScan` (`src/lib/scan-create.ts`), `rescanScan`
  (`src/lib/scan-rescan.ts`), `queueProjectScan` (`src/lib/queue-project-scan.ts`), the GitHub,
  Bitbucket and Azure DevOps webhook helpers (`src/lib/*-webhook-scan.ts`), the GitLab webhook
  route (`src/app/api/webhooks/gitlab/route.ts`) and the scheduler (`src/worker/scheduler.ts`).
  None checks anything about the organization's plan. Pre-commit and IDE scans create no scan row.
- **Lines scanned are already counted.** When a scan completes, the worker stores
  `{ linesScanned }` in the scan's progress record (`src/worker/scan-processor.ts:1395`). The count
  is every line of every file scanned (`src/scanners/shared/line-count.ts`), after folders such as
  `node_modules`, `vendor`, `dist` and `build` are left out. A pull request scan lists only the
  changed files. A stopped or cancelled scan returns 0 lines and never reaches that code.
- **The timer.** `startScheduler` (`src/worker/scheduler.ts`) ticks every 60 seconds inside the
  worker. There is one worker deployment per instance.
- **Cross-site requests.** `src/middleware.ts` refuses a POST from another site when the browser
  holds a session cookie. AWS posts the sign-up form from its own site.
- **AWS.** There is no AWS SDK in `package.json`. The only AWS credential use is the container
  scanner handing an organization's own registry keys to one child process
  (`src/scanners/container/index.ts:128`), which does not touch the server's own environment.
- **Schema changes.** `prisma/migrations/<date>_<name>/migration.sql`, written to be safe to run
  twice. The API container runs `prisma migrate deploy` and then
  `prisma db push --accept-data-loss` at every start (`scripts/docker-entrypoint-api.sh`), so a
  table that exists in the database but not in `schema.prisma` would be dropped.

## Data

```
AwsSubscription                      one row per subscription made on AWS
  id              cuid
  awsAccountId    12 digits          the buyer's AWS account
  licenseArn      unique             AWS's identifier for this subscription
  productCode                        which listing it came from
  organizationId  null until linked
  status          pending | active | ended
  contactEmail                       for follow-up when sign-up is abandoned
  createdAt, linkedAt, endedAt

AwsUsageRecord                       one row per completed scan
  id              cuid
  subscriptionId
  dimension                          the unit's name on the listing
  quantity        integer            lines scanned
  usedAt
  sourceRef       unique             the scan id, so a scan is never counted twice
  outcome         null | reported | not-subscribed | expired
  reportedAt

OrgSettings.requireOwnLlmKey         true once an AWS subscription is linked
```

`requireOwnLlmKey` lives on the settings row because `getLlmConfig` already receives that row at
every call site. One check there covers all 21 without making any of them look anything up.

## Flow

1. **Sign-up.** AWS posts the token to `POST /api/aws-marketplace/register`. The route resolves it
   with AWS, refuses another product's token, makes sure a `pending` row exists for the license,
   sets the signed cookie and redirects to `/register?aws=1`.
2. **Linking.** `POST /api/auth/register` links the cookie's subscription to the organization it
   has just created. A buyer with an existing account signs in and links from a prompt, through
   `POST /api/aws-marketplace/link`. Linking sets the row `active`, sets `requireOwnLlmKey`, and
   removes a saved AI key that is the instance's own.
3. **Scanning.** Each of the eight creation paths calls one function, `scanAccess(organizationId)`.
   No rows: allowed. Any active row: allowed. Otherwise refused with one fixed message.
4. **AI.** `getLlmConfig` returns no key for a `requireOwnLlmKey` organization unless the
   organization has saved one that differs from the instance's.
5. **Usage.** Where the worker stores `linesScanned` for a completed scan, it also records one
   usage row when the organization has an active subscription.
6. **Report.** Every tick, the worker reports each finished hour to AWS as one sum per
   subscription, five minutes after the hour ends.
7. **Events.** Every tick, the worker reads the queue and ends subscriptions AWS has ended.

## Settings

```
AWS_MARKETPLACE_ENABLED=true        the switch for everything here
AWS_MARKETPLACE_PRODUCT_CODE=       our listing's product code
AWS_MARKETPLACE_REGION=us-east-1    where AWS is called
AWS_MARKETPLACE_LISTING_URL=        the listing's public page, for "subscribe again" links
AWS_MARKETPLACE_EVENTS_QUEUE_URL=   the queue of subscription events. Unset: none are read
```

AWS keys go in `AWS_MARKETPLACE_ACCESS_KEY_ID` and `AWS_MARKETPLACE_SECRET_ACCESS_KEY`, not the standard
AWS names, so no other code on the server picks them up. Sai sets them; they are never
written in this repo.

## Decisions

- **The unit is stored in lines.** The report converts lines to the listing's unit at the last
  moment, in one function. Whichever way open question 1 goes, nothing stored changes.
- **Rounding favours the buyer.** A sum is rounded down to whole units. At $0.06 a unit, the most
  an hour can lose is under six cents.
- **A scan is counted when it completes**, at the same place the app already stores its line count,
  so the number billed is the number shown on the scan page.
- **A scan that completes after the subscription ended is still recorded.** The report sends an
  ended subscription's open hour straight away, as DAST does, because AWS stops taking its usage
  soon after.
- **The cookie is signed with `NEXTAUTH_SECRET`**, with its own prefix so it cannot be confused
  with anything else signed by it.
- **No entitlement read.** A pay-as-you-go listing sells no quantity. If the listing turns out to
  be a contract, it is added then.
- **No temporary lower cap for the billing test.** There is no included amount, so the first
  completed scan is billable.

## Risks

- **Lock files and data files inflate the line count.** The count takes every scanned file. To be
  measured on real repositories before the listing goes public (task T13).
- **A buyer stops a scan just before it finishes** and keeps the findings for free. Accepted for
  launch.
- **The worker is down across an hour boundary for more than 24 hours.** That usage can no longer
  be billed. It is marked `expired` and logged.
- **Two workers read the same queue.** Reading deletes a message, so each instance needs its own
  queue. There is one instance and one worker deployment.

## Testing

- Each module has a vitest file that passes in stand-ins for AWS and the database.
- `npm test` and `npm run lint` after every task; `npm run build` after tasks that touch routes.
- The live test needs the real listing in Limited state, and the test buyer account allowlisted
  (both done 2026-12-30). There is no $0 offer, so the test costs real money. Sai runs every AWS step.

## What needs people

- **Aayush:** the listing, its unit, the private offer, the allowlist, the review.
- **Sai:** the SQL on the hosted database, the settings and AWS credentials on the instance, the
  queue and the EventBridge rule in the seller account (452975373095), the live test with the test
  buyer account (110106167239).
