# Sales module implementation

Source: UGCAD.io Sales Module Feature Spec, draft v1 dated December 11, 2026,
plus the business decisions confirmed in this chat. Chat decisions take precedence.

## Where to use it

- Use the existing admin login. Sales users land at `/dashboard/admin/sales`.
- Super Admin creates Sales Executive and Sales Manager accounts in Team & Roles.
- In Sales → Team & targets, Super Admin assigns executives to managers.
- Executives can copy their referral link/code from Sales → Overview.
- Managers and Super Admin can import a CSV; active executives receive rows in
  round-robin order. The import dialog provides a template and a row-level report.
- The module is implemented in the local frontend/backend repositories. No production
  deployment, real payment, email broadcast, or live-data migration was performed.

## Confirmed behavior

- One global recharge commission, initially 5%. Only Super Admin can change it.
  Changes affect future successful recharges from all referred brands. Existing
  earnings keep their recorded rate. Commission continues while a brand remains
  assigned to the salesperson, without a time limit.
- Signup through a salesperson's referral link/code wins over an existing lead
  belonging to someone else. Logging into an existing brand never changes its owner.
- Successful, wallet-credited recharge payments create automatically approved
  commissions. Pending/failed payments and promotional bonus credits do not create
  an earning. The basis is the amount actually paid for the wallet recharge.
- Payment callbacks are idempotent. An hourly recovery pass repairs interrupted
  commission inserts using the ownership and rate effective at the payment time.
- Earnings are immutable ledger records. External-payment receipts and corrections
  are separate records; the original earning is retained. Super Admin may record a
  correction with a reason, producing an adjustment rather than editing history.
  A negative adjustment can be marked as an externally applied offset with the
  associated payout reference; it is not an automatic transfer or refund.
- After 60 days without a sales follow-up, Manager and Super Admin receive an alert.
  Ownership stays unchanged until one of them chooses a replacement. Any logged
  follow-up restarts the timer. Future recharge commission goes to the new owner;
  earlier earnings stay with the original salesperson.
- Managers can reassign within their team and resolve their team's ownership
  disputes. Super Admin can reassign across teams. Reassignment needs a reason and
  records the actor, time, previous owner and new owner.
- Departing staff's brands can be reassigned through the same controls. Their
  historical earnings are preserved. Disable/revoke the departing login using the
  existing staff controls; reassign brands before removing team membership where
  the manager needs access to those accounts.
- Duplicate website/domain/phone/email matches produce warnings, not rejection.
- Executives see only their own leads/brands/earnings; managers see their team.
  They cannot open creator payouts, platform margins or other administrative APIs.
- Assigned contacts' full phone numbers are visible in the UI. CSV exports are
  scoped and mask contact names, designation, email, phone, website, notes and budget.
  Brand name, industry, source and stage remain available. Formula-like spreadsheet
  values are escaped.
- Lead submission includes all specified contact, budget, source, note and follow-up
  fields. Pre-signup stages are manual; signup, approval and recharge stages derive
  from actual platform data. Lost status requires a reason.
- No Hot/Warm/Cold priority system is included, per the final business decision.
- Discounts reduce UGCAD's brand-side platform commission by a percentage. All
  discounts need Super Admin approval. For example, 10% off a 20% platform fee makes
  the effective fee 18%. Creator payout commission and sales recharge commission
  are unchanged. Approved discounts apply to future brand-side deal charges.
- Sales staff can request priority brand review. The request alerts the review team
  and lifts the pending brand above ordinary entries in the application queue.
- Payouts remain external. Managers and Super Admin can mark earnings paid with the
  actual payment date/reference; doing this never transfers money.
- Individual monthly targets use total wallet recharge value in INR. Managers and
  Super Admin can set them. Executives see their own progress.
- Only Managers and Super Admin see the recharge-value leaderboard, with calendar
  week/month/quarter filters using India time. Managers see their own team only.
- Funnel, source conversion and lead-to-first-recharge time are available to managers
  and Super Admin. Super Admin additionally sees sales commission cost metrics.
  Acquisition cost is explicitly commission-only; external marketing spend is not
  assumed to be available.
- Managers and Super Admin manage the shared asset library. Executives have read
  access. Assets support uploads, links and text templates.
- One shared sandbox brand in the Sales workspace supports simulated recharges,
  sample campaigns and resetting the demo. It uses a separate collection and never
  writes live brand wallets, payment transactions or commission entries.
- In-app alerts cover follow-ups, inactivity, approaching inactivity limits, dormant
  brands, low wallet balances, approval changes and new creator bids. Dormant alerts
  default to 30 days and can be configured by Super Admin. The background sweep runs
  at startup and hourly; workspace follow-up lists compute due state immediately.
- Sales views, edits, exports, team changes, assignments, disputes, settings,
  discount decisions and external-payment records have an audit trail.

## Deferred / excluded points

1. **Attribution without a referral link/code**: automatic matching of non-referral
   signups to old leads and assignment of existing unassigned brands were explicitly
   deferred. Those brands receive no sales commission until a future approved flow
   establishes ownership; no historical commission is manufactured.
2. **Calling / WhatsApp integration**: click-to-call and click-to-WhatsApp actions,
   call recording, automated WhatsApp messaging and integrations were deferred.
   Manual activity notes/logs remain available for follow-up tracking.
3. **Badges and streaks**: deferred until business rules are supplied.
4. **Creator supply visibility**: excluded by the user; no live creator inventory by
   niche/city is exposed to Sales.
5. **Unapproved optional features from the document**: anti-fraud detection,
   manager override commissions, additional leaderboard types, and a written sales
   employment/confidentiality agreement are not implemented or invented.
6. **Refund/clawback automation**: excluded because the user confirmed there are no
   platform refunds. Audited commission corrections are available for data mistakes.
7. **Automated payouts, invoices/TDS workflow, team-level targets, and a training
   hub** remain outside the document's scope. The shared sandbox is accessed from
   the sales login rather than distributing a live brand-account password.

## Defaults chosen without further questions

- Low-wallet alert threshold: INR 2,500, adjustable by Super Admin.
- Inactivity-window warning: 7 days before expiry.
- Lost reasons: no budget, not interested, timing, another provider, unreachable,
  other. The selected reason is recorded.
- Periods: calendar week (Monday start), calendar month and calendar quarter in
  Asia/Kolkata. A target's achieved recharge value follows the ledger's salesperson
  attribution at the time of each recharge, not today's brand owner.
- CSV uploads: up to 1,000 rows / 2 MB; sales asset uploads: up to 25 MB.

## Validation and operational notes

- Backend integration tests exercise the verified payment credit function, referral
  signup, returning login, row privacy, managers' team boundaries, duplicate warnings,
  CSV imports/exports, inactivity resets, rates, reassignments, approvals, immutable
  earnings, payment receipts, corrections, targets, priority review and demo isolation.
- Frontend tests cover the sales screen, role selection, referral signup, auth,
  application review and existing phone flows.
- Browser review covers Executive desktop/phone, Manager desktop and Super Admin
  phone, including opening leads, full assigned contact visibility, adding leads,
  protected routes, performance access and horizontal overflow.
- The production build succeeds with existing CSS-order / dependency source-map
  warnings. CI configured to fail on all warnings still rejects those warnings.
- The targeted sales/support/brand/notification backend regression run passes 70
  tests. The frontend sales/roles/auth/review/navigation/notification run covers 33
  tests. Browser checks pass at 1440px and 390px.
- The broader private-deal regression run exposed two existing failures:
  `test_brand_pays_only_the_difference_from_the_reserved_budget` and
  `test_lower_counter_refunds_the_surplus`. Both also fail with the unmodified
  `HEAD:server.py` loaded in an isolated process; they are not caused by Sales.
  Baseline evidence is in `sales-baseline-tests.log`. An additional temporary-folder
  permission error in that old suite was an environment limitation. The targeted
  checks use an explicit writable workspace temporary directory.
- Mongo indexes are installed by the existing startup index task. Run the application
  normally to start the sales reminder/recovery loop. Existing sales staff do not
  need a migration: their referral code is created on first opening the workspace.

## Connected Sales validation — December 12, 2026

- `tests/test_sales_http_flow.py` exercises the actual FastAPI app with JWT logins, referral signup, approval, wallet order creation, genuine Razorpay SDK HMAC verification, repeat verification, 5% earnings, future rate changes, ownership transfer, and external payout recording. Storage, gateway order creation and outbound notifications are isolated; no money moves.
- A ₹10,000 recharge creates ₹500 earnings. A later ₹5,000 recharge at 8% adds ₹400. After reassignment, a ₹2,500 recharge earns the new salesperson ₹200. Old earnings stay with the original salesperson; recording an external ₹500 payment leaves ₹400 unpaid. Bonus credits never earn commission.
- Invalid signatures create no credit or earnings. Found that the unfinished Cashfree client-verification and webhook handlers accepted unverified claims. Both now reject with 503 until authenticated gateway verification is implemented, preventing false wallet credits and commissions. Cashfree remains unsupported; this does not constitute a completed Cashfree integration.
- 32 backend cases passed across Sales, connected HTTP flow and isolated wallet regressions. Five Sales component tests passed. Browser checks passed Executive desktop/phone, Manager desktop and Super Admin phone; web and app-mode referral links autofill the neutral “Referral code (optional)” field below the password.
- These latest fixes are local and have not been deployed. Live gateway settlement, external transfers, and physical mobile devices were not tested.
