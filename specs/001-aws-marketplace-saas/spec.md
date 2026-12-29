# Spec: Votal SAST on AWS Marketplace (SaaS listing)

**Status:** Draft · **Created:** 2026-12-29 · **Slug:** aws-marketplace-saas

> **Decisions already made.**
> (a) A **SaaS listing**: we host the app at `sast.votal.ai`, the buyer signs in. One instance, so
> there is no region choice. (Sai, 28 Dec 2026)
> (b) **Pay as you go only**, no annual plan to start: **$60 per 1 million lines of code scanned**.
> (Aayush, 28 Dec 2026)
> (c) Only **completed** scans are billed, never failed or cancelled ones. Manual, pull request and
> scheduled scans count. A pull request scan counts only the lines in the changed files. Pre-commit
> and IDE scans are free for now. (Aayush, 28 Dec 2026)
> (d) AWS buyers **bring their own AI key**. Votal's keys are never used for them. (Sai, 28 Dec 2026)
> (e) No proof of ownership is asked: a buyer can only scan code they upload or repositories they
> connect with their own token.
>
> The same work was done for the DAST product (repo `strike`, spec 045). This spec reuses its design
> and its lessons.

## Problem

A company that buys software through AWS Marketplace cannot buy Votal SAST today, and we cannot be
paid by AWS for their use. The product already runs as a hosted app with one organization per
customer. What is missing is everything that connects a Marketplace subscription to an organization:

- Nowhere records that an organization came from AWS, or which AWS subscription it holds.
- Nothing stops a buyer who cancelled from scanning for free.
- Nothing is reported to AWS, so AWS cannot bill.
- A new organization is given Votal's own AI key at sign-up, which an AWS buyer must not use.

## Goals

- A buyer finds Votal SAST on AWS Marketplace, subscribes, creates an account and runs a first scan
  without help from us.
- The app always knows which AWS subscription belongs to which organization, and whether it is active.
- New scans are allowed only while the subscription is active. When it ends, past results stay readable.
- AWS bills the buyer for the lines scanned, once, and never for a scan that did not complete.
- Direct customers and on-premise installs see no change at all.

## Non-goals

- An annual plan or any included allowance. Nothing is read from AWS about what was bought.
- A second instance or a region choice.
- Amazon Bedrock as an AI provider.
- Billing for part of a stopped scan (see open question 2).

## Requirements

### The switch

1. Everything here MUST sit behind `AWS_MARKETPLACE_ENABLED`. Off, the sign-up address answers 404,
   no new table is read and no AWS call is made.
2. An organization with no subscription row MUST behave exactly as today, with the switch on or off.

### Sign-up from AWS

3. The app MUST accept the form AWS posts (`x-amzn-marketplace-token`) and trust nothing else in it.
4. The app MUST ask AWS who the token belongs to (ResolveCustomer) and refuse a token for any
   product code other than ours.
5. The app MUST keep one row per subscription, identified by its license (LicenseArn). A second
   visit with the same subscription MUST NOT reset it.
6. The buyer MUST be sent on to create an account or sign in, carrying the subscription in a signed
   cookie the browser cannot alter.

### Linking

7. A subscription MUST be linked to exactly one organization, and only by an administrator of it.
8. A buyer who creates a new account right after arriving from AWS MUST have the subscription
   linked to the new organization without a further step.
9. A buyer who already has an account MUST be able to link after signing in.
10. A subscription that is linked or ended MUST NOT be linked again.

### Access

11. An organization whose subscriptions have all ended MUST NOT start a new scan, by any path:
    manual, rescan, webhook, schedule. A scan already running finishes.
12. The refusal MUST say why and where to subscribe again. The listing's address is a setting.

### AI key

13. For an organization with an AWS subscription, the app MUST NOT call an AI provider with a key
    from the instance's own settings, including the copy saved into a new organization at sign-up.
14. Such an organization with no key of its own MUST be told to add one, wherever AI is used, and
    MUST NOT be able to start a scan until it has (a local model needs no key). Same as DAST.

### Usage and billing

15. When a billable scan completes for an organization with an active subscription, the app MUST
    record the lines scanned, once per scan.
16. Usage MUST be reported to AWS (BatchMeterUsage) as one sum per subscription, unit and clock
    hour, after the hour is over. Each record carries the license and no product code.
17. A retry MUST NOT bill twice. AWS answering "DuplicateRecord" counts as success.
18. Usage AWS can no longer accept (older than 24 hours) MUST be marked and logged, not retried forever.
19. When AWS answers that the buyer is not subscribed, the subscription MUST be ended.

### Subscription changes

20. The app MUST read subscription events from a queue (EventBridge rule in the seller account,
    forwarded to SQS) and end a subscription on "License Deprovisioned".
21. Events for other products on the same seller account MUST be ignored.

### What the buyer sees

22. An administrator MUST see that the organization is billed through AWS, whether the subscription
    is active, and the lines scanned this month.

## Acceptance criteria

- [ ] With the switch off, the sign-up address answers 404 and every existing test passes unchanged.
- [ ] Given a token for our product, a pending row exists and the buyer lands on the sign-up page.
- [ ] Given a token for another product, nothing is saved and the buyer sees a plain message.
- [ ] Given a new buyer who registers, their organization holds an active subscription.
- [ ] Given an ended subscription, each of the eight places that create a scan refuses.
- [ ] Given an AWS organization with no key of its own, an AI call is refused and Votal's key is not used.
- [ ] Given a completed scan of 250,000 lines, one usage row of 250,000 lines exists; a failed,
      cancelled or stopped scan leaves none.
- [ ] Given a finished hour, one record per subscription is sent; sending it again changes nothing.
- [ ] Given a "License Deprovisioned" event for our product, the subscription is ended; for another
      product, nothing changes.
- [ ] On the real listing in Limited state: ResolveCustomer and BatchMeterUsage each succeed for the
      product, confirmed in CloudTrail.

## Open questions

1. **Unit size.** Aayush suggested reporting fractions of a million lines. The AWS SDK version DAST
   uses has no field for that. Proposed: the unit is 1,000 lines at $0.06, sent as whole numbers.
   Until answered, usage is stored in lines, so only the last step changes.
2. **Stopped scans.** The app does not know how far a stopped scan got. Proposed: free at launch.
3. **Listing type.** With no annual plan this may not be a contract listing like DAST. Aayush is
   confirming, and with it which checks AWS needs before the listing can go public.
4. **How schema changes reach the hosted database.** The API container applies them itself at
   start-up. The SQL here is written so that running it by hand first is also safe.
