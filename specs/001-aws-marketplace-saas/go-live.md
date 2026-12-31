# Go-live steps: Votal SAST on AWS Marketplace

For Sai. One step at a time, in this order. Nothing here has been run against AWS or the hosted
database; the code was checked with stand-ins and on a throwaway local database only.

Until step 5, the switch is off and the app behaves exactly as it does today.

## 1. Run the SQL on the hosted database

The hosted database is a Supabase Postgres (the app and worker run on Railway, project
`votal-ai-sast`). In the Supabase dashboard, open that project's SQL Editor, paste the whole of
`prisma/migrations/20261229_aws_marketplace/migration.sql` and run it. It is safe to run twice. It adds two tables (`AwsSubscription`, `AwsUsageRecord`) and
one column (`OrgSettings.requireOwnLlmKey`, default false). Nothing existing is changed.

Check: `SELECT count(*) FROM "AwsSubscription";` answers 0.

Timing: run it right before merging, and once more when the deploy is live. The app's start script
makes the database match the code's schema, so a restart of the old code between the SQL and the
deploy removes the new empty tables and column again (existing data is untouched), and the new
code then puts them back without the value checks and the access lock, which only this SQL adds.
The second run restores those. Tested on a throwaway copy, 2026-12-30.

## 2. Deploy the branch

Merge and deploy `feat/aws-marketplace` as usual, API and worker. With the switch off, the only
visible difference is none.

## 3. In the seller account (452975373095), region us-east-1

a. An SQS queue, standard type, for example `votal-sast-marketplace-events`.

b. An EventBridge rule on the default bus, target that queue, with this pattern:

```json
{ "source": ["aws.agreement-marketplace"] }
```

The queue's access policy must let `events.amazonaws.com` send to it (the console offers to add
this when you pick the queue as the target).

c. An IAM user or role for the app with only these permissions:

- `aws-marketplace:ResolveCustomer`
- `aws-marketplace:BatchMeterUsage`
- `sqs:ReceiveMessage` and `sqs:DeleteMessage` on that one queue

## 4. Settings on the instance (API and worker both)

| Name | Value |
| --- | --- |
| `AWS_MARKETPLACE_PRODUCT_CODE` | `copupaikbxn06giylma4ltfdq` |
| `AWS_MARKETPLACE_REGION` | `us-east-1` |
| `AWS_MARKETPLACE_LISTING_URL` | the listing's public page, once it has one |
| `AWS_MARKETPLACE_EVENTS_QUEUE_URL` | the queue's URL from step 3a |
| `AWS_MARKETPLACE_DIMENSION` | the unit's API name on the listing (default `thousand_lines_scanned`) |
| `AWS_MARKETPLACE_LINES_PER_UNIT` | lines in one unit (default `1000`) |
| `AWS_MARKETPLACE_ACCESS_KEY_ID` | the key from step 3c |
| `AWS_MARKETPLACE_SECRET_ACCESS_KEY` | its secret |

Use these two key names, not `AWS_ACCESS_KEY_ID`. Under the standard names the container scanner
would also pick the keys up when a customer scans an image.

The last two must match what Aayush puts on the listing. If the listing's unit ends up as one
million lines, set `AWS_MARKETPLACE_LINES_PER_UNIT=1000000` and the unit's name; no code changes.

## 5. Turn it on

Set `AWS_MARKETPLACE_ENABLED=true` on API and worker and restart both.

Check: `POST https://sast.votal.ai/api/aws-marketplace/register` with no body answers 400, not 404.

## 6. Live test with the test buyer (110106167239)

The Limited listing and the allowlist are in place (2026-12-30). There is no $0 offer: the test
buyer pays the real price, $0.06 per 1,000 lines, so a 10,000-line scan costs $0.60. Use a small
repository. When this passes, tell Aayush, who runs AWS's two tests with us: buyer onboarding and
metering.

1. Subscribe as the test buyer and choose "Set up your account". You land on the sign-up page with
   a line saying you came from AWS Marketplace. Create an account.
2. On the dashboard: "Billed through AWS Marketplace · Active", and a notice to add an AI key.
   Try a scan now: it is refused, asking for a key. Add a test AI key under Settings → LLM Config.
3. Run one scan to completion. `SELECT quantity, outcome FROM "AwsUsageRecord";` shows its lines,
   outcome empty.
4. Wait until five minutes past the next full hour, plus a minute or two. The outcome becomes
   `reported` (or `too-small` if the hour came to less than one unit).
5. CloudTrail in the seller account: `ResolveCustomer` and `BatchMeterUsage`, no error.
6. Cancel the subscription as the buyer. Within about an hour AWS sends "License Deprovisioned";
   within a minute or two of that the dashboard says the subscription ended and a new scan is refused.

## If something goes wrong

Set `AWS_MARKETPLACE_ENABLED` back to anything but `true` and restart. Every AWS path goes quiet;
the tables stay and nothing else is affected.
