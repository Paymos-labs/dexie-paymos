# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Architecture

`dexie-paymos` is built with zero third-party runtime dependencies and strict fail-closed invariants across both browser and server entrypoints:

- **Strict browser/server credential boundary:** The default `dexie-paymos` entrypoint contains zero `node:*`, `Buffer`, or `process` imports and refuses any `apiKey`, `apiSecret`, or Paymos HMAC header with `PaymosBrowserCredentialError`. Browser POS and PWA clients connect strictly to a merchant-controlled BFF sync proxy (`proxyBaseUrl`) and refuse direct calls to `api.paymos.io`, `checkout.paymos.io`, `pay.paymos.io`, or `app.paymos.io`.
- **Monotonic IndexedDB ledger & partition isolation:** `PaymosIndexedDbLedger` enforces monotonic transitions across the 9 canonical wire `InvoiceStatus` states (settled `paid`/`paid_over` invoices never regress to open states), preserves terminal `expired`/`underpaid` statuses with `paid_late_at` on `invoice.paid_late`, and fails closed if any update attempts to flip an invoice's immutable `is_test` live/sandbox partition.
- **Strict Hosted Checkout URL allowlist & fixed-decimal amounts:** Offline POS outbox items validate canonical string decimal amounts (never JavaScript floats) against Paymos minor units (45 ISO 4217 fiats, 4 stablecoins at 2dp, gold-backed `XAUT` at 6dp) and validate returned `hosted_checkout_url` / `payment_url` strictly against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
- **Server-side HMAC-SHA256 signing & sync proxy:** `dexie-paymos/server` locks upstream requests to `https://api.paymos.io` by default (loopback `http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]` requires strict boolean `allowLoopbackHttp: true`), accepts only `sk_live_*` / `sk_test_*` signing secrets (rejecting `rs_*` and `wgt_*`), strips browser `Authorization`, `Cookie`, and `Host` headers, disables HTTP redirects (`redirect: "manual"`), and caps request/response bodies at `1 MiB`.
- **Constant-time dual-secret webhook verification:** `verifyWebhookHttpRequest` and `createPaymosDexieSyncHandler` enforce strict HTTP framing precedence (`405` -> `413` -> `415 Content-Encoding` -> `400` -> `415 Content-Type` -> `401` -> `400` strict JSON) and branchless `crypto.timingSafeEqual` across all `(secret, v1)` pairs for primary + secondary webhook secrets.
- **Linear-time `O(N)` secret redaction:** Every `PaymosHttpError`, outbox failure summary, and proxy RFC 9457 `ProblemDetails` response scrubs Paymos keys, signing secrets, webhook secrets, authorization tokens, and ECMA-48 ANSI/C1 control sequences via the bounded `O(N)` redactor.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io** (do not open public GitHub issues for undisclosed vulnerabilities). Include reproduction steps, affected version, and impact details.

For official Paymos integration documentation, see [https://paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify) and [https://paymos.io/docs/overview](https://paymos.io/docs/overview).
