# dexie-paymos

Zero-runtime-dependency TypeScript **Dexie.js v3/v4 offline-first IndexedDB invoice queue, settlement reconciliation addon**, and **Node.js / Web Fetch BFF HMAC-SHA256 sync proxy** for [Paymos](https://paymos.io/) — a custodial crypto payment processor with unified double-entry merchant balances per asset.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Why `dexie-paymos`?

Offline-capable POS terminals, PWAs, and browser dashboards built on [Dexie.js](https://dexie.org/) need local invoice persistence that survives intermittent connectivity without ever embedding Paymos signing secrets (`sk_live_*` / `sk_test_*`) in client bundles.

`dexie-paymos` ships two strictly separated entrypoints in one zero-dependency package:

1. **`dexie-paymos` (Browser-Safe Default Entrypoint):**
   - Contains **zero** `node:*`, `Buffer`, `process`, or runtime `dexie` imports — works cleanly in Vite, Webpack, esbuild, Rollup, browsers, and WebWorkers alongside real Dexie.js v3 and v4.
   - Idiomatic Dexie addon (`new Dexie("pos", { addons: [paymosAddon] })`) + versioned schema (`PAYMOS_DEXIE_SCHEMA`) registering `paymosInvoices`, `paymosOutbox`, and `paymosPaymentChannels` tables with `[is_test+status]`, `external_order_id`, `updated_at`, and `expires_at` indexes.
   - **Monotonic 9-State Invoice Reconciliation:** Enforces monotonic transitions across the 9 canonical wire `InvoiceStatus` states (`awaiting_client` -> `awaiting_payment` -> `confirming` / `underpaid_waiting` -> `paid` / `paid_over` / `underpaid` / `expired` / `cancelled`). Settled `paid`/`paid_over` records never regress, `invoice.paid_late` preserves terminal `expired`/`underpaid` with `paid_late_at`, and flipping immutable `is_test` throws `PaymosPartitionConflictError`.
   - **Idempotent Offline POS Outbox (`enqueueInvoice`, `flushOutbox`, `syncInvoices`):** Persists pending invoices locally with strict `external_order_id` idempotency, fixed-decimal string amounts (zero floats), strict Hosted Checkout URL allowlist checks (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), and `O(N)` redacted RFC 9457 `ProblemDetails` error handling.
   - **Browser Security Guard:** Throws `PaymosBrowserCredentialError` if `apiKey` or `apiSecret` is ever passed in browser code or if `proxyBaseUrl` targets `api.paymos.io`, `checkout.paymos.io`, `pay.paymos.io`, or `app.paymos.io` directly.
2. **`dexie-paymos/server` (Node.js / Web Fetch Sync Proxy, Signer & Webhook Verifier):**
   - Requires a mandatory fail-closed `authenticate(req)` callback at construction (throws `RangeError` if omitted) and defaults to read-only mode (`allowMutations: false`, returning RFC 9457 `405 mutations_disabled` until explicitly opted in with `allowMutations: true`).
   - Signs upstream `/v1/invoices` and `/v1/payment-channels` requests to `https://api.paymos.io` using canonical `Authorization: HMAC-SHA256 {api_key}:{base64_hmac}` and `X-Request-Timestamp` (`pk_live_*`/`pk_test_*` + `sk_live_*`/`sk_test_*` only).
   - Strips browser `Authorization`, `Cookie`, and `Host` headers, enforces `1 MiB` streaming body caps, disables redirects (`redirect: "manual"`), validates strict RFC 8259 JSON, and returns hardened RFC 9457 `ProblemDetails` envelopes (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
   - Built-in constant-time dual-secret `X-Webhook-Signature` verification (`webhookSecret` + optional `secondaryWebhookSecret`).

## Paymos Capabilities Supported

- **Assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals).
- **Networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal and Payment Channel networks (`NEAR` and `SUI` are deposit-only).
- **Pricing Currencies:** 5 crypto assets + 45 ISO 4217 fiat currencies (`0`/`2`/`3` minor-unit decimals).
- **Pricing & Onboarding:** Standard **1.0%** incoming processing fee (down to **0.3%** on request for high-volume merchants; configurable `0–100%` payer pass-through), **0% Paymos withdrawal commission** (disclosed subsidised network fee only), and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. See [Paymos Pricing](https://paymos.io/pricing) and [Supported Currencies](https://paymos.io/docs/supported-currencies).
- **Single Shared API Host:** Production and Sandbox share `https://api.paymos.io` on the same `/v1/...` routes. Key prefixes (`pk_live_*` vs `pk_test_*`) select the environment, and signing secrets always use `sk_live_*` or `sk_test_*`. Only sandbox simulation endpoints live under `/v1/sandbox/...`.

## Installation

```bash
npm install dexie dexie-paymos
```

`dexie` (`>=3.0.0 <5.0.0`) is an optional peer dependency; `dexie-paymos` installs zero third-party runtime dependencies.

## Quick Start

### 1. Mount the Server-Side BFF Sync & Webhook Handler (`dexie-paymos/server`)

#### Web Fetch (Next.js App Router, Remix, SvelteKit, Astro, Hono)

```ts
import { createPaymosDexieSyncHandler } from "dexie-paymos/server";

const syncHandler = createPaymosDexieSyncHandler({
  apiKey: process.env.PAYMOS_PAYMENT_KEY!, // pk_live_* or pk_test_*
  apiSecret: process.env.PAYMOS_PAYMENT_SECRET!, // sk_live_* or sk_test_*
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET, // whsec_*
  secondaryWebhookSecret: process.env.PAYMOS_WEBHOOK_SECONDARY_SECRET, // optional rotation secret
  basePath: "/api/paymos",
  // Opt-in for POST mutations (defaults to false -> 405 mutations_disabled):
  allowMutations: true,
  // Mandatory fail-closed auth hook (must return strict true; throws RangeError if omitted):
  async authenticate(req) {
    // Verify your POS cashier / merchant session before proxying
    return verifyTerminalSession(req.headers);
  },
  async onWebhookEvent(event) {
    // Broadcast verified webhook event to connected POS tabs or persist server-side
    await publishInvoiceUpdate(event);
  },
});

export const GET = (request: Request) => syncHandler.handleWebRequest(request);
export const POST = (request: Request) => syncHandler.handleWebRequest(request);
```

#### Node.js `http` / Express

```ts
import http from "node:http";
import { createPaymosDexieSyncHandler } from "dexie-paymos/server";

const syncHandler = createPaymosDexieSyncHandler({
  apiKey: process.env.PAYMOS_PAYMENT_KEY!,
  apiSecret: process.env.PAYMOS_PAYMENT_SECRET!,
  webhookSecret: process.env.PAYMOS_WEBHOOK_SECRET,
  basePath: "/api/paymos",
  // Opt-in to allow POST mutations such as flushing the offline POS outbox (defaults to false):
  allowMutations: true,
  // Mandatory fail-closed auth hook (throws RangeError if omitted):
  async authenticate(req) {
    return verifyTerminalSession(req.headers);
  },
});

http.createServer((req, res) => {
  if (req.url?.startsWith("/api/paymos/")) {
    void syncHandler.handleNodeRequest(req, res);
    return;
  }
  res.writeHead(404).end();
}).listen(3001);
```

### 2. Attach `paymosAddon` in the Browser (`dexie-paymos`)

```ts
import { Dexie } from "dexie";
import {
  attachPaymosToDexie,
  paymosAddon,
  PAYMOS_IS_TEST_LIVE,
} from "dexie-paymos";

const rawDb = new Dexie("paymos-pos", { addons: [paymosAddon] });
const db = attachPaymosToDexie(rawDb, {
  proxyBaseUrl: "/api/paymos",
  credentials: "same-origin",
});

// 1. Queue an invoice while offline (validated string decimal amount + idempotent external_order_id)
await db.paymos.enqueueInvoice({
  external_order_id: "pos-register-4-order-1042",
  project_id: "prj_storefront",
  amount: "49.90",
  currency: "USD",
  products: [
    { title: "Espresso Beans 1kg", quantity: 2, unit_amount: "24.95" },
  ],
});

// 2. Flush pending POS outbox items when connectivity returns
const flushed = await db.paymos.flushOutbox();
console.log(flushed.synced, flushed.items);

// 3. Reconcile remote invoice snapshots or verified webhook events monotonically
await db.paymos.syncInvoices({ project_id: "prj_storefront" });
await db.paymos.reconcileWebhookEvent(verifiedWebhookEvent);

// 4. Query IndexedDB via the compound [is_test+status] index
const settledLive = await db.paymos.listInvoices({ isTest: false, status: "paid" });
// Or query the underlying Dexie Table directly (0 = live, 1 = sandbox; hydrated to boolean on read)
const rawSettled = await db
  .table("paymosInvoices")
  .where("[is_test+status]")
  .equals([PAYMOS_IS_TEST_LIVE, "paid"])
  .toArray();
```

## IndexedDB Schema (`PAYMOS_DEXIE_SCHEMA`)

| Table | Primary Key | Indexes |
| --- | --- | --- |
| `paymosInvoices` | `invoice_id` | `external_order_id`, `project_id`, `status`, `[is_test+status]`, `updated_at`, `expires_at`, `created_at` |
| `paymosOutbox` | `outbox_id` | `&external_order_id`, `status`, `[is_test+status]`, `updated_at`, `created_at` |
| `paymosPaymentChannels` | `channel_id` | `external_id`, `project_id`, `status`, `[is_test+status]`, `updated_at`, `created_at` |

> **Why `0 | 1` in `[is_test+status]`?** W3C IndexedDB does not allow `boolean` values as index keys. `dexie-paymos` automatically encodes `is_test` as `0` (`PAYMOS_IS_TEST_LIVE`) or `1` (`PAYMOS_IS_TEST_SANDBOX`) inside IndexedDB and hydrates every returned record back to a strict JavaScript `boolean`.

## Documentation & Resources

- [Paymos Homepage](https://paymos.io/)
- [Paymos API Overview](https://paymos.io/docs/overview)
- [Server SDKs & Integrations](https://paymos.io/docs/server-sdks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Webhooks Guide](https://paymos.io/docs/webhooks) & [Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Error Codes Reference (RFC 9457)](https://paymos.io/docs/errors/codes)

## License

MIT © [Paymos Labs](https://paymos.io/)
