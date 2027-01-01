# Changelog

All notable changes to `dexie-paymos` will be documented in this file.

## [Unreleased]

## [1.0.2] - 2027-01-01

- fix(plugins): enforce fail-closed auth, refund/lock guards, and invoice ownership across 23 plugins

## [1.0.1] - 2027-01-01

- fix(plugins): add missing CIs, restore 4 PyPI auto-triggers, harden 21 lockfile-less JS/TS workflows

## [1.0.0] - 2026-12-20

### Added

- Browser-safe Dexie.js v3/v4 addon (`paymosAddon`, `createPaymosDexieAddon`, `PAYMOS_DEXIE_SCHEMA`) defining `paymosInvoices`, `paymosOutbox`, and `paymosPaymentChannels` tables with `[is_test+status]`, `external_order_id`, `updated_at`, and `expires_at` indexes.
- `PaymosIndexedDbLedger` (`createPaymosDexieStore`) with monotonic 9-state wire `InvoiceStatus` reconciliation, immutable `is_test` live/sandbox partition protection, `invoice.paid_late` terminal timestamp preservation, idempotent offline POS outbox queue (`enqueueInvoice`, `flushOutbox`, `syncInvoices`, `syncPaymentChannels`), fixed-decimal string amount validation across 45 fiats / 4 stablecoins / gold-backed `XAUT` / 13 deposit networks, and strict Hosted Checkout URL allowlist verification.
- Server-side `dexie-paymos/server` entrypoint (`createPaymosDexieSyncHandler`, `signPaymosRequest`, `verifyPaymosWebhook`, `verifyWebhookHttpRequest`) with canonical HMAC-SHA256 signing, `sk_live_*` / `sk_test_*` enforcement, browser header stripping, `1 MiB` streaming caps, `redirect: "manual"`, strict RFC 8259 JSON parsing, constant-time dual-secret webhook verification, and RFC 9457 `ProblemDetails` responses.
- Bounded linear-time `O(N)` secret redactor and full 20/20 `sdk-conformance` contract vector verification.
