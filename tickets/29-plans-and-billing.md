# 29 — Plans and billing (the old 17b)

**Status:** designed 2026-12-20, not built. Owner choice (Imran, 2026-12-20, decision card): tiered plans per Organization, charged through an Indonesian payment gateway (Midtrans or Xendit). Jev's view: tiered plans, confidence 0.32 (low), so the owner decided; PRD §17 question 4 is answered.

**Open for the owner before code:** (1) which gateway, Midtrans or Xendit, and an account (sandbox keys first, never in chat or in the repository); (2) the plans: names, monthly price in IDR, and the included amounts of the four things 17a meters (protected requests, Apps, monthly active Guard devices, Prove assessment runs) plus the overage rate for requests and runs; (3) what happens at a limit (soft: warn and bill the overage; hard: refuse new Apps or runs).

**Design**
- A plan is data, not code: a `plans` table (key, name, price, included amounts, overage rates), seeded by a migration; an Organization has one `subscription` row (plan, status, period start and end, gateway customer reference).
- Limits are enforced where the cost arises: creating an App, starting an Assessment or Campaign (they cost model money), and the Event ingest only counts (never refuses: Shield must not fail a customer's traffic because of a bill).
- Billing reads 17a's counters; it adds none. A monthly job closes a period: usage, overage, an invoice record. The Billing role (FR-CON-01) sees plan, usage against limits and invoices in the Console.
- The gateway sits behind an adapter (`PaymentGateway`: create checkout, read payment status, verify webhook signature). Webhooks are verified, idempotent and audited. No card data touches this system.
- Free plan: no card; a downgrade at period end; a failed payment moves the Organization to a grace period, then to Free limits. Nothing is deleted for non-payment.

**Slices:** 29a plans, subscription and limits (no gateway; the owner can set a plan by hand), with the Console Billing page; 29b the gateway adapter, checkout and webhooks against the gateway's sandbox; 29c period close, overage, invoices, grace and downgrade; 29d documents (terms, price page, OPERATION).

## 29a1 built (2026-12-20): API side

Migration 0067 (`plans`: global, three placeholder plans with `figures_confirmed = false`; `subscriptions`: tenant-scoped, read-only for the request role; an Organization without a row is on Free). `GET /v1/billing` (admin key): the plan, the plans on offer, this month's usage against the included amounts (it measures what 17a meters: requests, Apps, monthly active Guard devices, sandbox minutes; the sandbox minute replaces "assessment runs" of the first sketch). `POST /v1/apps` answers 402 `plan-limit` only where the plan's figures are confirmed; placeholders gate nobody. Event ingest is never refused. Not yet: gating of Assessments and Campaigns at a limit (29c, with overage), the operator's or payment path's way to set a plan (29b).

## 29a2 built (2026-12-20): the Console page

Settings → Billing (`/settings/billing`, nav entry before Data controls): the plan (Free without a subscription), whether the figures are placeholders or final, four meters against what the plan includes (the excess in words), the plans on offer. Read-only. The stand-in API of the Console's development scripts does not answer `/v1/billing` yet.
