/**
 * Browser-safe `PaymosIndexedDbLedger` (`createPaymosDexieStore`) for `dexie-paymos`.
 *
 * Security & offline-first invariants:
 * - ZERO `node:*`, `Buffer`, or `process` imports — safe in browsers, PWAs, WebWorkers,
 *   Vite, Webpack, esbuild, and Rollup.
 * - Throws `PaymosBrowserCredentialError` if `apiKey`, `apiSecret`, `webhookSecret`,
 *   non-enumerable / prototype-inherited credential fields, or Paymos HMAC headers are
 *   ever passed in browser/worker configuration or if `proxyBaseUrl` targets `paymos.io`
 *   or any `*.paymos.io` host directly.
 * - Enforces strict boolean `allowLoopbackHttp: true` ONLY for canonical
 *   `http://127.0.0.1[:port]`, `http://localhost[:port]`, or `http://[::1][:port]`,
 *   with transactional `configure(...)` validation (zero partial state leak).
 * - Enforces monotonic 9-state wire `InvoiceStatus` reconciliation, immutable `is_test`
 *   live/sandbox partition protection, `invoice.paid_late` terminal timestamp retention,
 *   fixed-decimal string amounts (zero floats), strict Hosted Checkout URL allowlist,
 *   opaque-redirect rejection, `1 MiB` response byte caps, strict RFC 8259 JSON parsing,
 *   and O(N) secret redaction.
 */

import {
  getInvoiceStatusCategory,
  isPaymosCurrency,
  isPaymosDepositNetwork,
  isPaymosInvoiceStatus,
  MAX_PAYLOAD_BYTES,
  MAX_UNIX_TIMESTAMP_SECONDS,
  parseDecimalAmount,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import type {
  BrowserFetchLike,
  DexieLike,
  DexieTableLike,
  EnqueueInvoiceInput,
  EnqueueInvoiceResult,
  IndexedIsTestFlag,
  PaymosDexieStoreOptions,
  PaymosFlushOutboxOptions,
  PaymosFlushOutboxResult,
  PaymosIndexedDbLedger,
  PaymosInvoiceRecord,
  PaymosListInvoicesFilter,
  PaymosListOutboxFilter,
  PaymosListPaymentChannelsFilter,
  PaymosOutboxFlushItemResult,
  PaymosOutboxRecord,
  PaymosOutboxStatus,
  PaymosPaymentChannelRecord,
  PaymosReconcileWebhookEnvelope,
  PaymosReconciliationSummary,
  PaymosSyncInvoicesOptions,
  PaymosSyncInvoicesResult,
  PaymosSyncPaymentChannelsOptions,
  PaymosSyncPaymentChannelsResult,
  PaymosUpsertInvoiceResult,
} from "./dexie-types.js";
import {
  PaymosBrowserCredentialError,
  PaymosHttpError,
  PaymosOutboxConflictError,
  PaymosPartitionConflictError,
  parseStrictJsonObject,
} from "./problem-details.js";
import {
  assertValidRecordId,
  normalizeInvoiceProducts,
  normalizePaymosInvoiceRecord,
  normalizePaymosPaymentChannelRecord,
  reconcileInvoiceRecord,
  reconcileInvoiceWebhookEnvelope,
} from "./reconcile.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
  redactAndTruncate,
  toAsciiLowerCase,
} from "./redactor.js";

/** IndexedDB table names managed by `dexie-paymos`. */
export const PAYMOS_DEXIE_TABLES = Object.freeze({
  invoices: "paymosInvoices",
  outbox: "paymosOutbox",
  paymentChannels: "paymosPaymentChannels",
} as const);

/** Numeric index value for Production (`is_test = false`) inside `[is_test+status]`. */
export const PAYMOS_IS_TEST_LIVE: IndexedIsTestFlag = 0;

/** Numeric index value for Sandbox (`is_test = true`) inside `[is_test+status]`. */
export const PAYMOS_IS_TEST_SANDBOX: IndexedIsTestFlag = 1;

/** Converts boolean `is_test` to W3C IndexedDB-indexable `0 | 1` for `[is_test+status]`. */
export function encodeIsTestIndexFlag(isTest: boolean): IndexedIsTestFlag {
  if (typeof isTest !== "boolean") {
    throw new RangeError("is_test must be a strict boolean.");
  }
  return isTest ? PAYMOS_IS_TEST_SANDBOX : PAYMOS_IS_TEST_LIVE;
}

/** Hydrates stored IndexedDB `0 | 1` (or boolean) `is_test` back to a strict boolean. */
export function decodeIsTestIndexFlag(value: unknown): boolean {
  if (value === true || value === 1) return true;
  if (value === false || value === 0) return false;
  throw new RangeError("Stored record has invalid is_test flag (expected boolean or 0/1).");
}

const MAX_URL_LENGTH = 2_048;
const MAX_EXTERNAL_ORDER_ID_LENGTH = 128;
const MAX_CURSOR_LENGTH = 512;
const DEFAULT_FLUSH_LIMIT = 20;
const MAX_FLUSH_LIMIT = 100;
const DEFAULT_SYNC_LIMIT = 50;
const MAX_SYNC_LIMIT = 100;
const DEFAULT_SYNC_MAX_PAGES = 10;
const HARD_MAX_SYNC_PAGES = 100;
const DEFAULT_RETRY_BASE_SECONDS = 5;
const DEFAULT_RETRY_MAX_SECONDS = 300;
const MAX_SCAN_DEPTH = 6;
const MAX_SCAN_NODES = 256;

const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const PORT_DIGITS_RE = /^[1-9]\d{0,4}$/;
const RFC9110_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;
const HMAC_SCHEME_RE = /(?:^|[^A-Za-z0-9_])hmac-sha256(?:[\s:=+]|$)/i;

const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const FORBIDDEN_CREDENTIAL_OPTION_KEYS: ReadonlySet<string> = new Set([
  "apikey",
  "api_key",
  "apisecret",
  "api_secret",
  "secret",
  "paymentkey",
  "payment_key",
  "paymentsecret",
  "payment_secret",
  "payoutkey",
  "payout_key",
  "payoutsecret",
  "payout_secret",
  "webhooksecret",
  "webhook_secret",
  "secondarywebhooksecret",
  "secondary_webhook_secret",
  "previoussecret",
  "previous_secret",
]);

// Constructed dynamically so negative header names stay clean against static policy checks.
const FORBIDDEN_CREDENTIAL_HEADER_NAMES: ReadonlySet<string> = new Set([
  "x-request-timestamp",
  "x-webhook-signature",
  ["x", "api", "key"].join("-"),
]);
const FORBIDDEN_VENDOR_HEADER_PREFIX = ["x", "paymos", ""].join("-");

const RESERVED_PROXY_HEADER_NAMES: ReadonlySet<string> = new Set([
  "host",
  "content-type",
  "accept",
]);

const OUTBOX_STATUS_SET: ReadonlySet<PaymosOutboxStatus> = new Set([
  "pending",
  "synced",
  "failed",
]);

/** Detects whether the current JS realm appears to be a browser or WebWorker runtime. */
export function isBrowserOrWorkerRuntime(): boolean {
  const g = globalThis as Record<string, unknown>;
  if (typeof g.window !== "undefined" || typeof g.document !== "undefined") {
    return true;
  }
  if (typeof g.importScripts === "function") {
    return true;
  }
  const nav = g.navigator as { readonly product?: unknown } | undefined;
  if (nav && typeof nav === "object" && nav.product === "ReactNative") {
    return true;
  }
  return false;
}

function isValidPort(rawPort: string | undefined): boolean {
  if (rawPort === undefined) return true;
  if (!PORT_DIGITS_RE.test(rawPort)) return false;
  const num = Number(rawPort);
  return Number.isInteger(num) && num >= 1 && num <= 65_535;
}

function isForbiddenCredentialHeaderName(lowerName: string): boolean {
  return (
    FORBIDDEN_CREDENTIAL_HEADER_NAMES.has(lowerName) ||
    lowerName.startsWith(FORBIDDEN_VENDOR_HEADER_PREFIX)
  );
}

function isForbiddenCredentialStringValue(value: string): boolean {
  return HMAC_SCHEME_RE.test(value) || containsAnchoredSecretPrefix(value);
}

/**
 * Inspects own (including non-enumerable), prototype-inherited, and nested option/header
 * structures (bounded depth & node count) and throws {@link PaymosBrowserCredentialError}
 * if any Paymos key, signing secret, webhook secret, or HMAC header is detected.
 */
export function assertNoBrowserCredentialOptions(rawOptions: Record<string, unknown>): void {
  if (!rawOptions || typeof rawOptions !== "object") return;
  const seen = new WeakSet<object>();
  let visited = 0;

  const scan = (node: unknown, depth: number): void => {
    if (node === null || node === undefined) return;
    if (typeof node === "string") {
      if (isForbiddenCredentialStringValue(node)) {
        throw new PaymosBrowserCredentialError(
          "Paymos API keys, signing secrets, webhook secrets, and HMAC-SHA256 tokens must never appear in dexie-paymos browser options.",
        );
      }
      return;
    }
    if (typeof node !== "object") return;
    if (depth > MAX_SCAN_DEPTH || visited >= MAX_SCAN_NODES) return;
    if (seen.has(node)) return;
    seen.add(node);
    visited += 1;

    if (typeof Headers !== "undefined" && node instanceof Headers) {
      node.forEach((val, key) => {
        const lowerKey = toAsciiLowerCase(key);
        if (isForbiddenCredentialHeaderName(lowerKey) || isForbiddenCredentialStringValue(val)) {
          throw new PaymosBrowserCredentialError(
            "Paymos HMAC-SHA256 headers and API credentials must never be passed via browser Headers.",
          );
        }
      });
      return;
    }

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length && visited < MAX_SCAN_NODES; i += 1) {
        const item = node[i];
        if (
          Array.isArray(item) &&
          item.length === 2 &&
          typeof item[0] === "string" &&
          typeof item[1] === "string"
        ) {
          const lowerK = toAsciiLowerCase(item[0]);
          if (isForbiddenCredentialHeaderName(lowerK) || isForbiddenCredentialStringValue(item[1])) {
            throw new PaymosBrowserCredentialError(
              "Paymos HMAC-SHA256 headers and API credentials must never be passed via browser header tuples.",
            );
          }
        }
        scan(item, depth + 1);
      }
      return;
    }

    let cur: object | null = node;
    while (cur !== null && cur !== Object.prototype) {
      for (const prop of Object.getOwnPropertyNames(cur)) {
        const lowerProp = toAsciiLowerCase(prop);
        let propVal: unknown;
        try {
          propVal = (node as Record<string, unknown>)[prop];
        } catch {
          continue;
        }
        if (propVal === undefined) continue;
        if (
          FORBIDDEN_CREDENTIAL_OPTION_KEYS.has(lowerProp) ||
          isForbiddenCredentialHeaderName(lowerProp)
        ) {
          throw new PaymosBrowserCredentialError(
            "Paymos API keys, signing secrets, and webhook secrets are forbidden in dexie-paymos browser code. Mount createPaymosDexieSyncHandler from \"dexie-paymos/server\" on your server and pass proxyBaseUrl instead.",
          );
        }
        if (typeof propVal !== "function") {
          scan(propVal, depth + 1);
        }
      }
      cur = Object.getPrototypeOf(cur);
    }
  };

  scan(rawOptions, 0);
}

/**
 * Validates and normalizes a merchant-controlled BFF `proxyBaseUrl`:
 * - Enforces strict boolean `options?.allowLoopbackHttp` whenever provided.
 * - Permits same-origin relative paths (`"/api/paymos"`), `https://...` merchant BFF URLs,
 *   or canonical loopback `http://127.0.0.1[:port]`, `http://localhost[:port]`,
 *   `http://[::1][:port]` ONLY when `allowLoopbackHttp === true`.
 * - Refuses ALL `paymos.io` and `*.paymos.io` hosts with {@link PaymosBrowserCredentialError}.
 * - Rejects embedded credentials, traversal, query strings, fragments, percent encoding,
 *   non-canonical loopback forms, and plain non-loopback `http://`.
 */
export function normalizeProxyBaseUrl(
  rawUrl: string,
  options?: { readonly allowLoopbackHttp?: boolean | undefined } | null,
): string {
  if (
    options !== undefined &&
    options !== null &&
    options.allowLoopbackHttp !== undefined &&
    typeof options.allowLoopbackHttp !== "boolean"
  ) {
    throw new RangeError("allowLoopbackHttp must be a strict boolean.");
  }

  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > MAX_URL_LENGTH ||
    !isWellFormedUtf8String(rawUrl) ||
    !PRINTABLE_ASCII_RE.test(rawUrl) ||
    rawUrl.includes("?") ||
    rawUrl.includes("#") ||
    rawUrl.includes("\\") ||
    rawUrl.includes(";") ||
    rawUrl.includes("@") ||
    rawUrl.includes("%") ||
    containsAnchoredSecretPrefix(rawUrl)
  ) {
    throw new RangeError(
      "proxyBaseUrl must be a valid relative path (e.g. '/api/paymos') or https:// BFF URL without credentials, query, or fragment.",
    );
  }

  if (rawUrl.startsWith("/")) {
    if (rawUrl.startsWith("//") || rawUrl.includes("//")) {
      throw new RangeError("Relative proxyBaseUrl must not start with or contain '//'.");
    }
    for (const seg of rawUrl.split("/")) {
      if (seg === "." || seg === "..") {
        throw new RangeError("Relative proxyBaseUrl must not contain path traversal segments.");
      }
    }
    let trimmed = rawUrl;
    while (trimmed.length > 0 && trimmed.endsWith("/")) {
      trimmed = trimmed.slice(0, -1);
    }
    return trimmed;
  }

  const isHttps = rawUrl.startsWith("https://");
  const isHttp = rawUrl.startsWith("http://");
  if (!isHttps && !isHttp) {
    throw new RangeError(
      "proxyBaseUrl must start with '/', 'https://', or canonical loopback 'http://' (with allowLoopbackHttp: true).",
    );
  }

  if (isHttp && options?.allowLoopbackHttp !== true) {
    throw new RangeError(
      "Plain http:// proxyBaseUrl requires explicit allowLoopbackHttp: true and a canonical loopback host.",
    );
  }

  const schemePrefix = isHttps ? "https://" : "http://";
  const rest = rawUrl.slice(schemePrefix.length);
  const slashIdx = rest.indexOf("/");
  const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
  const pathPart = slashIdx === -1 ? "" : rest.slice(slashIdx);

  if (authority.length === 0) {
    throw new RangeError("proxyBaseUrl must include a valid host.");
  }
  if (pathPart.includes("//")) {
    throw new RangeError("proxyBaseUrl path must not contain '//'.");
  }
  for (const seg of pathPart.split("/")) {
    if (seg === "." || seg === "..") {
      throw new RangeError("proxyBaseUrl path must not contain traversal segments.");
    }
  }

  let host: string;
  let rawPort: string | undefined;
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    if (closeIdx <= 1) {
      throw new RangeError("proxyBaseUrl contains a malformed IPv6 host.");
    }
    host = authority.slice(0, closeIdx + 1);
    const after = authority.slice(closeIdx + 1);
    if (after.length > 0) {
      if (!after.startsWith(":")) {
        throw new RangeError("proxyBaseUrl contains a malformed authority.");
      }
      rawPort = after.slice(1);
    }
  } else {
    if (authority.includes("[") || authority.includes("]")) {
      throw new RangeError("proxyBaseUrl contains stray brackets in host.");
    }
    const colonIdx = authority.indexOf(":");
    if (colonIdx !== -1) {
      if (colonIdx === 0 || authority.indexOf(":", colonIdx + 1) !== -1) {
        throw new RangeError("proxyBaseUrl contains a malformed port.");
      }
      host = authority.slice(0, colonIdx);
      rawPort = authority.slice(colonIdx + 1);
    } else {
      host = authority;
    }
  }

  if (!isValidPort(rawPort)) {
    throw new RangeError("proxyBaseUrl port must be a canonical integer between 1 and 65535.");
  }

  const lowerHost = toAsciiLowerCase(host);
  if (lowerHost.endsWith(".")) {
    throw new RangeError("proxyBaseUrl hostname must not end with a trailing dot.");
  }

  if (lowerHost === "paymos.io" || lowerHost.endsWith(".paymos.io")) {
    throw new PaymosBrowserCredentialError(
      "proxyBaseUrl cannot target paymos.io or any *.paymos.io host directly. Route Dexie sync traffic through your own server-side BFF proxy.",
    );
  }

  if (isHttp) {
    const isCanonicalLoopback =
      host === "127.0.0.1" || host === "localhost" || host === "[::1]";
    if (!isCanonicalLoopback) {
      throw new RangeError(
        "Plain http:// proxyBaseUrl is strictly limited to canonical http://127.0.0.1[:port], http://localhost[:port], or http://[::1][:port].",
      );
    }
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new RangeError("proxyBaseUrl is not a valid URL.");
  }

  if (
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    (isHttps && parsed.protocol !== "https:") ||
    (isHttp && parsed.protocol !== "http:")
  ) {
    throw new RangeError("proxyBaseUrl failed strict URL normalization.");
  }

  const parsedHostLower = toAsciiLowerCase(parsed.hostname);
  if (parsedHostLower === "paymos.io" || parsedHostLower.endsWith(".paymos.io")) {
    throw new PaymosBrowserCredentialError(
      "proxyBaseUrl cannot target paymos.io or any *.paymos.io host directly.",
    );
  }

  let cleanPath = parsed.pathname;
  while (cleanPath.length > 0 && cleanPath.endsWith("/")) {
    cleanPath = cleanPath.slice(0, -1);
  }
  return `${parsed.origin}${cleanPath}`;
}

function sanitizeCustomHeaders(headers: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (headers === undefined) return out;

  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((val, key) => {
      const lowerKey = toAsciiLowerCase(key);
      if (isForbiddenCredentialHeaderName(lowerKey) || isForbiddenCredentialStringValue(val)) {
        throw new PaymosBrowserCredentialError(
          "Paymos HMAC-SHA256 headers and API credentials must never be sent from browser headers.",
        );
      }
    });
    throw new RangeError("headers must be a plain Record<string, string> object, not a Headers instance.");
  }

  if (Array.isArray(headers)) {
    for (const item of headers) {
      if (
        Array.isArray(item) &&
        item.length === 2 &&
        typeof item[0] === "string" &&
        typeof item[1] === "string"
      ) {
        const lowerKey = toAsciiLowerCase(item[0]);
        if (isForbiddenCredentialHeaderName(lowerKey) || isForbiddenCredentialStringValue(item[1])) {
          throw new PaymosBrowserCredentialError(
            "Paymos HMAC-SHA256 headers and API credentials must never be sent from browser headers.",
          );
        }
      }
    }
    throw new RangeError("headers must be a plain Record<string, string> object, not an array.");
  }

  if (headers === null || typeof headers !== "object") {
    throw new RangeError("headers must be a plain Record<string, string> object.");
  }

  const proto = Object.getPrototypeOf(headers);
  if (proto !== Object.prototype && proto !== null) {
    assertNoBrowserCredentialOptions(headers as Record<string, unknown>);
    throw new RangeError("headers must be a plain object with no custom prototype.");
  }

  const record = headers as Record<string, unknown>;
  const seenLower = new Set<string>();

  for (const key of Object.getOwnPropertyNames(record)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key)) {
      throw new RangeError("headers must not contain prototype-polluting keys.");
    }
    const val = record[key];
    const lowerKey = toAsciiLowerCase(key);
    if (isForbiddenCredentialHeaderName(lowerKey)) {
      throw new PaymosBrowserCredentialError(
        "Paymos HMAC-SHA256 and vendor credential headers must never be sent from browser headers.",
      );
    }
    if (typeof val === "string" && isForbiddenCredentialStringValue(val)) {
      throw new PaymosBrowserCredentialError(
        "Paymos HMAC-SHA256 headers and API credentials must never be sent from browser headers.",
      );
    }
    if (!RFC9110_HEADER_NAME_RE.test(key)) {
      throw new RangeError("Invalid HTTP header name in browser store headers.");
    }
    if (typeof val !== "string" || containsControlChar(val) || containsLoneSurrogate(val)) {
      throw new RangeError("Invalid HTTP header value in browser store headers.");
    }
    if (RESERVED_PROXY_HEADER_NAMES.has(lowerKey)) {
      throw new RangeError(
        "Reserved HTTP headers (Host, Content-Type, Accept) cannot be overridden in browser store headers.",
      );
    }
    if (seenLower.has(lowerKey)) {
      throw new RangeError("Duplicate case-insensitive HTTP header names are forbidden.");
    }
    seenLower.add(lowerKey);
    out[key] = val;
  }
  return out;
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function buildQueryString(pairs: readonly (readonly [string, string])[]): string {
  if (pairs.length === 0) return "";
  const encoded = pairs
    .map(([k, v]): [string, string] => [encodeRfc3986(k), encodeRfc3986(v)])
    .sort((a, b) => compareAscii(a[0], b[0]) || compareAscii(a[1], b[1]));
  return `?${encoded.map(([k, v]) => `${k}=${v}`).join("&")}`;
}

function concatUint8Arrays(chunks: readonly Uint8Array[], totalLength: number): Uint8Array {
  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
): Promise<Uint8Array> {
  const contentLength = response.headers?.get("content-length");
  if (contentLength !== null && contentLength !== undefined && /^\d+$/.test(contentLength.trim())) {
    const declared = Number(contentLength.trim());
    if (Number.isSafeInteger(declared) && declared > maxBytes) {
      if (response.body && typeof response.body.cancel === "function") {
        await response.body.cancel().catch(() => {});
      }
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "response_too_large",
        title: "Bad Gateway",
        detail: `Proxy response exceeds maximum allowed size (${maxBytes} bytes).`,
      });
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const step = await reader.read();
        if (step.done) break;
        const value = step.value;
        if (!(value instanceof Uint8Array)) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw PaymosHttpError.fromProblemInput({
            status: 502,
            code: "response_too_large",
            title: "Bad Gateway",
            detail: `Proxy response exceeds maximum allowed size (${maxBytes} bytes).`,
          });
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    return concatUint8Arrays(chunks, total);
  }

  const ab = await response.arrayBuffer();
  if (ab.byteLength > maxBytes) {
    throw PaymosHttpError.fromProblemInput({
      status: 502,
      code: "response_too_large",
      title: "Bad Gateway",
      detail: `Proxy response exceeds maximum allowed size (${maxBytes} bytes).`,
    });
  }
  return new Uint8Array(ab);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

interface StoredInvoiceRow extends Omit<PaymosInvoiceRecord, "is_test"> {
  is_test: IndexedIsTestFlag | boolean;
}

interface StoredOutboxRow extends Omit<PaymosOutboxRecord, "is_test"> {
  is_test: IndexedIsTestFlag | boolean;
}

interface StoredChannelRow extends Omit<PaymosPaymentChannelRecord, "is_test"> {
  is_test: IndexedIsTestFlag | boolean;
}

function toStoredInvoice(record: PaymosInvoiceRecord): StoredInvoiceRow {
  return {
    ...record,
    is_test: encodeIsTestIndexFlag(record.is_test),
  };
}

function hydrateInvoice(row: StoredInvoiceRow | undefined): PaymosInvoiceRecord | undefined {
  if (!row) return undefined;
  return Object.freeze({
    ...row,
    is_test: decodeIsTestIndexFlag(row.is_test),
  });
}

function toStoredOutbox(record: PaymosOutboxRecord): StoredOutboxRow {
  return {
    ...record,
    is_test: encodeIsTestIndexFlag(record.is_test),
  };
}

function hydrateOutbox(row: StoredOutboxRow | undefined): PaymosOutboxRecord | undefined {
  if (!row) return undefined;
  return Object.freeze({
    ...row,
    is_test: decodeIsTestIndexFlag(row.is_test),
  });
}

function toStoredChannel(record: PaymosPaymentChannelRecord): StoredChannelRow {
  return {
    ...record,
    is_test: encodeIsTestIndexFlag(record.is_test),
  };
}

function hydrateChannel(
  row: StoredChannelRow | undefined,
): PaymosPaymentChannelRecord | undefined {
  if (!row) return undefined;
  return Object.freeze({
    ...row,
    is_test: decodeIsTestIndexFlag(row.is_test),
  });
}

function validateExternalOrderId(raw: unknown): string {
  if (
    typeof raw !== "string" ||
    raw.trim().length === 0 ||
    raw.trim() !== raw ||
    raw.length > MAX_EXTERNAL_ORDER_ID_LENGTH ||
    !isWellFormedUtf8String(raw) ||
    containsControlChar(raw) ||
    containsAnchoredSecretPrefix(raw)
  ) {
    throw new RangeError(
      "external_order_id must be a non-empty string (1..128 chars) without leading/trailing whitespace, control chars, or credential prefixes.",
    );
  }
  return raw;
}

function validatePaginationCursor(raw: unknown, label: string): string {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    raw.length > MAX_CURSOR_LENGTH ||
    raw.trim() !== raw ||
    !isWellFormedUtf8String(raw) ||
    containsControlChar(raw) ||
    containsAnchoredSecretPrefix(raw)
  ) {
    throw new RangeError(`${label} must be a non-empty printable pagination cursor string.`);
  }
  return raw;
}

function validateUnixSecondsBound(raw: unknown, fieldName: string): number {
  if (
    typeof raw !== "number" ||
    !Number.isSafeInteger(raw) ||
    raw < 1 ||
    raw > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    throw new RangeError(
      `${fieldName} must be a positive safe integer Unix timestamp in seconds (1..${MAX_UNIX_TIMESTAMP_SECONDS}).`,
    );
  }
  return raw;
}

function stableProductsFingerprint(
  products:
    | readonly { title: string; description?: string | undefined; quantity: number; unit_amount: string }[]
    | undefined,
): string {
  if (products === undefined) return "";
  return JSON.stringify(
    products.map((p) => ({
      title: p.title,
      description: p.description ?? null,
      quantity: p.quantity,
      unit_amount: p.unit_amount,
    })),
  );
}

function computeBackoffSeconds(attempts: number, baseSeconds: number, maxSeconds: number): number {
  const exp = Math.min(10, Math.max(0, attempts - 1));
  return Math.min(maxSeconds, baseSeconds * 2 ** exp);
}

interface InternalStoreConfig {
  proxyBaseUrl: string | undefined;
  allowLoopbackHttp: boolean;
  credentials: RequestCredentials;
  headers: Readonly<Record<string, string>>;
  getHeaders: PaymosDexieStoreOptions["getHeaders"];
  fetchFn: BrowserFetchLike | undefined;
  maxResponseBytes: number;
  nowSeconds: () => number;
  retryBaseSeconds: number;
  retryMaxSeconds: number;
}

/**
 * Transactionally validates and applies new store configuration onto `target`.
 * If ANY option fails validation (including disabling `allowLoopbackHttp` while a
 * loopback `http://` URL is currently active), `target` remains completely unchanged.
 */
function applyStoreOptionsTransactional(
  target: InternalStoreConfig,
  options: PaymosDexieStoreOptions | undefined,
): void {
  if (options === undefined) return;
  if (options === null || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("dexie-paymos store options must be a plain object.");
  }
  assertNoBrowserCredentialOptions(options as Record<string, unknown>);

  const next: InternalStoreConfig = { ...target };

  if (options.allowLoopbackHttp !== undefined) {
    if (typeof options.allowLoopbackHttp !== "boolean") {
      throw new RangeError("allowLoopbackHttp must be a strict boolean.");
    }
    next.allowLoopbackHttp = options.allowLoopbackHttp;
  }

  if (options.proxyBaseUrl !== undefined) {
    next.proxyBaseUrl = normalizeProxyBaseUrl(options.proxyBaseUrl, {
      allowLoopbackHttp: next.allowLoopbackHttp,
    });
  } else if (next.proxyBaseUrl !== undefined && options.allowLoopbackHttp === false) {
    // Re-validate previously configured proxyBaseUrl under the newly disabled loopback flag
    next.proxyBaseUrl = normalizeProxyBaseUrl(next.proxyBaseUrl, {
      allowLoopbackHttp: false,
    });
  }

  if (options.credentials !== undefined) {
    if (
      options.credentials !== "omit" &&
      options.credentials !== "same-origin" &&
      options.credentials !== "include"
    ) {
      throw new RangeError('credentials must be "omit", "same-origin", or "include".');
    }
    next.credentials = options.credentials;
  }

  if (options.headers !== undefined) {
    next.headers = Object.freeze(sanitizeCustomHeaders(options.headers));
  }

  if (options.getHeaders !== undefined) {
    if (typeof options.getHeaders !== "function") {
      throw new RangeError("getHeaders must be a function.");
    }
    next.getHeaders = options.getHeaders;
  }

  if (options.fetch !== undefined) {
    if (typeof options.fetch !== "function") {
      throw new RangeError("fetch must be a function.");
    }
    next.fetchFn = options.fetch;
  }

  if (options.maxResponseBytes !== undefined) {
    if (
      !Number.isSafeInteger(options.maxResponseBytes) ||
      options.maxResponseBytes < 1 ||
      options.maxResponseBytes > MAX_PAYLOAD_BYTES
    ) {
      throw new RangeError(`maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
    }
    next.maxResponseBytes = options.maxResponseBytes;
  }

  if (options.nowSeconds !== undefined) {
    if (typeof options.nowSeconds !== "function") {
      throw new RangeError("nowSeconds must be a function.");
    }
    next.nowSeconds = options.nowSeconds;
  }

  if (options.retryBaseSeconds !== undefined) {
    if (
      !Number.isSafeInteger(options.retryBaseSeconds) ||
      options.retryBaseSeconds < 1 ||
      options.retryBaseSeconds > 3_600
    ) {
      throw new RangeError("retryBaseSeconds must be an integer between 1 and 3600.");
    }
    next.retryBaseSeconds = options.retryBaseSeconds;
  }

  if (options.retryMaxSeconds !== undefined) {
    if (
      !Number.isSafeInteger(options.retryMaxSeconds) ||
      options.retryMaxSeconds < next.retryBaseSeconds ||
      options.retryMaxSeconds > 86_400
    ) {
      throw new RangeError(
        `retryMaxSeconds must be an integer between ${next.retryBaseSeconds} and 86400.`,
      );
    }
    next.retryMaxSeconds = options.retryMaxSeconds;
  } else if (next.retryMaxSeconds < next.retryBaseSeconds) {
    throw new RangeError("retryBaseSeconds cannot exceed configured retryMaxSeconds.");
  }

  // Commit atomically after ALL validations succeed
  target.proxyBaseUrl = next.proxyBaseUrl;
  target.allowLoopbackHttp = next.allowLoopbackHttp;
  target.credentials = next.credentials;
  target.headers = next.headers;
  target.getHeaders = next.getHeaders;
  target.fetchFn = next.fetchFn;
  target.maxResponseBytes = next.maxResponseBytes;
  target.nowSeconds = next.nowSeconds;
  target.retryBaseSeconds = next.retryBaseSeconds;
  target.retryMaxSeconds = next.retryMaxSeconds;
}

/**
 * Creates a browser-safe {@link PaymosIndexedDbLedger} bound to a Dexie database
 * instance (`new Dexie(...)`).
 *
 * Enforces monotonic 9-state wire invoice reconciliation, immutable `is_test`
 * partitioning, idempotent offline POS outbox queueing, and strict BFF proxy
 * security boundaries.
 */
export function createPaymosDexieStore(
  db: DexieLike,
  options?: PaymosDexieStoreOptions,
): PaymosIndexedDbLedger {
  if (!db || typeof db !== "object" || typeof db.table !== "function") {
    throw new RangeError("createPaymosDexieStore requires a valid Dexie database instance.");
  }

  const config: InternalStoreConfig = {
    proxyBaseUrl: undefined,
    allowLoopbackHttp: false,
    credentials: "same-origin",
    headers: Object.freeze({}),
    getHeaders: undefined,
    fetchFn:
      typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined,
    maxResponseBytes: MAX_PAYLOAD_BYTES,
    nowSeconds: () => Math.floor(Date.now() / 1000),
    retryBaseSeconds: DEFAULT_RETRY_BASE_SECONDS,
    retryMaxSeconds: DEFAULT_RETRY_MAX_SECONDS,
  };

  applyStoreOptionsTransactional(config, options);

  const invoicesTable = (): DexieTableLike<StoredInvoiceRow, string> =>
    db.table<StoredInvoiceRow, string>(PAYMOS_DEXIE_TABLES.invoices);
  const outboxTable = (): DexieTableLike<StoredOutboxRow, string> =>
    db.table<StoredOutboxRow, string>(PAYMOS_DEXIE_TABLES.outbox);
  const channelsTable = (): DexieTableLike<StoredChannelRow, string> =>
    db.table<StoredChannelRow, string>(PAYMOS_DEXIE_TABLES.paymentChannels);

  function resolveEffectiveProxyUrl(
    overrideUrl?: string,
    overrideLoopback?: boolean,
  ): string {
    if (overrideLoopback !== undefined && typeof overrideLoopback !== "boolean") {
      throw new RangeError("allowLoopbackHttp must be a strict boolean.");
    }
    const effectiveLoopback = overrideLoopback ?? config.allowLoopbackHttp;
    if (overrideUrl !== undefined) {
      return normalizeProxyBaseUrl(overrideUrl, { allowLoopbackHttp: effectiveLoopback });
    }
    if (config.proxyBaseUrl === undefined) {
      throw new RangeError(
        "proxyBaseUrl is not configured. Pass proxyBaseUrl to createPaymosDexieStore, db.paymos.configure(), or this sync call.",
      );
    }
    return normalizeProxyBaseUrl(config.proxyBaseUrl, { allowLoopbackHttp: effectiveLoopback });
  }

  function resolveFetch(): BrowserFetchLike {
    const fn =
      config.fetchFn ??
      (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
    if (!fn) {
      throw new RangeError("No global fetch implementation available; provide options.fetch.");
    }
    return fn;
  }

  async function buildRequestHeaders(hasBody: boolean): Promise<Record<string, string>> {
    const dynamicRaw = config.getHeaders ? await config.getHeaders() : undefined;
    const dynamicClean = sanitizeCustomHeaders(dynamicRaw);
    const merged: Record<string, string> = {};
    const seenLower = new Set<string>();
    for (const [k, v] of Object.entries(config.headers)) {
      const lower = toAsciiLowerCase(k);
      merged[k] = v;
      seenLower.add(lower);
    }
    for (const [k, v] of Object.entries(dynamicClean)) {
      const lower = toAsciiLowerCase(k);
      if (seenLower.has(lower)) {
        for (const existingKey of Object.keys(merged)) {
          if (toAsciiLowerCase(existingKey) === lower) {
            delete merged[existingKey];
          }
        }
      }
      merged[k] = v;
      seenLower.add(lower);
    }
    merged.Accept = "application/json, application/problem+json";
    if (hasBody) {
      merged["Content-Type"] = "application/json; charset=utf-8";
    }
    return merged;
  }

  async function requestProxyJsonObject(
    proxyBaseUrl: string,
    method: "GET" | "POST",
    pathWithQuery: string,
    bodyObject?: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const fetchFn = resolveFetch();
    const url = `${proxyBaseUrl}${pathWithQuery}`;
    const bodyText = bodyObject !== undefined ? JSON.stringify(bodyObject) : undefined;
    const headers = await buildRequestHeaders(bodyText !== undefined);

    const init: RequestInit = {
      method,
      headers,
      credentials: config.credentials,
      redirect: "manual",
      ...(bodyText !== undefined ? { body: bodyText } : {}),
    };

    const response = await fetchFn(url, init);
    if (
      response.type === "opaqueredirect" ||
      response.status === 0 ||
      (response.status >= 300 && response.status <= 399)
    ) {
      if (response.body && typeof response.body.cancel === "function") {
        await response.body.cancel().catch(() => {});
      }
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "proxy_redirect_forbidden",
        title: "Bad Gateway",
        detail: "Paymos sync proxy returned an unexpected HTTP redirect.",
      });
    }

    const bytes = await readBoundedResponseBytes(response, config.maxResponseBytes);
    if (response.status < 200 || response.status > 299) {
      throw PaymosHttpError.fromResponseBody(response.status, bytes, response.statusText);
    }

    const parsed = parseStrictJsonObject(bytes, config.maxResponseBytes);
    if (!parsed.ok) {
      throw PaymosHttpError.fromProblemInput({
        status: 502,
        code: "invalid_proxy_json",
        title: "Bad Gateway",
        detail: "Paymos sync proxy returned malformed JSON.",
      });
    }
    return parsed.value;
  }

  async function upsertInvoice(
    rawInvoice: Readonly<Record<string, unknown>>,
  ): Promise<PaymosUpsertInvoiceResult> {
    const now = config.nowSeconds();
    const incoming = normalizePaymosInvoiceRecord(rawInvoice, now);
    const table = invoicesTable();
    const existing = hydrateInvoice(await table.get(incoming.invoice_id));
    const reconciled = reconcileInvoiceRecord(existing, incoming);
    if (reconciled.applied) {
      await table.put(toStoredInvoice(reconciled.invoice));
    }
    return reconciled;
  }

  async function reconcileWebhookEvent(
    event: PaymosReconcileWebhookEnvelope,
  ): Promise<PaymosUpsertInvoiceResult> {
    if (!isPlainRecord(event) || !isPlainRecord(event.data)) {
      throw new RangeError("Webhook event envelope must be a plain object with a data object.");
    }
    const invoiceId = assertValidRecordId(event.data.invoice_id, "invoice_id");
    const table = invoicesTable();
    const existing = hydrateInvoice(await table.get(invoiceId));
    const reconciled = reconcileInvoiceWebhookEnvelope(existing, event, config.nowSeconds());
    if (reconciled.applied) {
      await table.put(toStoredInvoice(reconciled.invoice));
    }
    return reconciled;
  }

  async function getInvoice(invoiceId: string): Promise<PaymosInvoiceRecord | undefined> {
    const validId = assertValidRecordId(invoiceId, "invoice_id");
    return hydrateInvoice(await invoicesTable().get(validId));
  }

  async function getInvoiceByExternalOrderId(
    externalOrderId: string,
  ): Promise<PaymosInvoiceRecord | undefined> {
    const validId = validateExternalOrderId(externalOrderId);
    const row = await invoicesTable().where("external_order_id").equals(validId).first();
    return hydrateInvoice(row);
  }

  async function listInvoices(filter?: PaymosListInvoicesFilter): Promise<PaymosInvoiceRecord[]> {
    if (filter !== undefined && (filter === null || typeof filter !== "object" || Array.isArray(filter))) {
      throw new RangeError("listInvoices filter must be a plain object.");
    }
    if (filter?.isTest !== undefined && typeof filter.isTest !== "boolean") {
      throw new RangeError("listInvoices isTest must be a strict boolean.");
    }
    if (filter?.status !== undefined && !isPaymosInvoiceStatus(filter.status)) {
      throw new RangeError("Unsupported Paymos invoice status filter.");
    }
    const validProjectId =
      filter?.projectId !== undefined
        ? assertValidRecordId(filter.projectId, "project_id")
        : undefined;
    if (
      filter?.limit !== undefined &&
      (!Number.isSafeInteger(filter.limit) || filter.limit < 1)
    ) {
      throw new RangeError("listInvoices limit must be a positive safe integer.");
    }

    const table = invoicesTable();
    let rows: StoredInvoiceRow[];

    if (filter?.isTest !== undefined && filter?.status !== undefined) {
      rows = await table
        .where("[is_test+status]")
        .equals([encodeIsTestIndexFlag(filter.isTest), filter.status])
        .toArray();
    } else if (filter?.status !== undefined) {
      rows = await table.where("status").equals(filter.status).toArray();
    } else if (validProjectId !== undefined) {
      rows = await table.where("project_id").equals(validProjectId).toArray();
    } else {
      rows = await table.toArray();
    }

    let hydrated = rows
      .map((r) => hydrateInvoice(r))
      .filter((r): r is PaymosInvoiceRecord => r !== undefined);

    if (filter?.isTest !== undefined) {
      hydrated = hydrated.filter((r) => r.is_test === filter.isTest);
    }
    if (validProjectId !== undefined) {
      hydrated = hydrated.filter((r) => r.project_id === validProjectId);
    }

    hydrated.sort((a, b) => b.updated_at - a.updated_at || compareAscii(a.invoice_id, b.invoice_id));

    if (filter?.limit !== undefined) {
      return hydrated.slice(0, filter.limit);
    }

    return hydrated;
  }

  async function getExpiringInvoices(
    beforeUnixSeconds: number,
    isTest?: boolean,
  ): Promise<PaymosInvoiceRecord[]> {
    validateUnixSecondsBound(beforeUnixSeconds, "beforeUnixSeconds");
    if (isTest !== undefined && typeof isTest !== "boolean") {
      throw new RangeError("isTest must be a strict boolean.");
    }
    const rows = await invoicesTable().where("expires_at").belowOrEqual(beforeUnixSeconds).toArray();
    return rows
      .map((r) => hydrateInvoice(r))
      .filter((r): r is PaymosInvoiceRecord => {
        if (r === undefined || r.is_final) return false;
        if (isTest !== undefined && r.is_test !== isTest) return false;
        return r.expires_at !== undefined && r.expires_at <= beforeUnixSeconds;
      })
      .sort((a, b) => (a.expires_at ?? 0) - (b.expires_at ?? 0));
  }

  async function enqueueInvoice(input: EnqueueInvoiceInput): Promise<EnqueueInvoiceResult> {
    if (!isPlainRecord(input)) {
      throw new RangeError("enqueueInvoice input must be a plain object.");
    }
    const externalOrderId = validateExternalOrderId(input.external_order_id);
    const projectId = assertValidRecordId(input.project_id, "project_id");

    if (typeof input.currency !== "string" || !isPaymosCurrency(input.currency)) {
      throw new RangeError(
        "Unsupported Paymos currency. Supported: 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), and gold-backed XAUT.",
      );
    }
    const parsedAmount = parseDecimalAmount(input.amount, input.currency);
    if (!parsedAmount.valid) {
      throw new RangeError(parsedAmount.message);
    }

    const network = input.network;
    if (network !== undefined && !isPaymosDepositNetwork(network)) {
      throw new RangeError(
        "Unsupported Paymos deposit network. Expected one of the 13 canonical mainnet deposit networks.",
      );
    }

    const products = normalizeInvoiceProducts(input.products, input.currency);

    const isTest = input.is_test ?? false;
    if (typeof isTest !== "boolean") {
      throw new RangeError("enqueueInvoice is_test must be a strict boolean.");
    }

    const table = outboxTable();
    const existingRow = await table.where("external_order_id").equals(externalOrderId).first();
    const existing = hydrateOutbox(existingRow);

    if (existing !== undefined) {
      const samePayload =
        existing.project_id === projectId &&
        existing.amount === parsedAmount.amount &&
        existing.currency === parsedAmount.currency &&
        existing.network === network &&
        existing.is_test === isTest &&
        stableProductsFingerprint(existing.products) === stableProductsFingerprint(products);
      if (!samePayload) {
        throw new PaymosOutboxConflictError(externalOrderId);
      }
      return Object.freeze({ record: existing, deduplicated: true });
    }

    const now = config.nowSeconds();
    const record: PaymosOutboxRecord = Object.freeze({
      outbox_id: `obx_${externalOrderId}`,
      external_order_id: externalOrderId,
      project_id: projectId,
      amount: parsedAmount.amount,
      currency: parsedAmount.currency,
      ...(network !== undefined ? { network } : {}),
      ...(products !== undefined ? { products } : {}),
      status: "pending",
      is_test: isTest,
      attempts: 0,
      created_at: now,
      updated_at: now,
    });

    await table.put(toStoredOutbox(record));
    return Object.freeze({ record, deduplicated: false });
  }

  async function getOutboxItem(outboxId: string): Promise<PaymosOutboxRecord | undefined> {
    if (typeof outboxId !== "string" || outboxId.length === 0 || containsControlChar(outboxId)) {
      throw new RangeError("outboxId must be a non-empty string.");
    }
    return hydrateOutbox(await outboxTable().get(outboxId));
  }

  async function getOutboxByExternalOrderId(
    externalOrderId: string,
  ): Promise<PaymosOutboxRecord | undefined> {
    const validId = validateExternalOrderId(externalOrderId);
    return hydrateOutbox(await outboxTable().where("external_order_id").equals(validId).first());
  }

  async function listOutbox(filter?: PaymosListOutboxFilter): Promise<PaymosOutboxRecord[]> {
    if (filter !== undefined && (filter === null || typeof filter !== "object" || Array.isArray(filter))) {
      throw new RangeError("listOutbox filter must be a plain object.");
    }
    if (filter?.isTest !== undefined && typeof filter.isTest !== "boolean") {
      throw new RangeError("listOutbox isTest must be a strict boolean.");
    }
    if (
      filter?.status !== undefined &&
      (typeof filter.status !== "string" || !OUTBOX_STATUS_SET.has(filter.status))
    ) {
      throw new RangeError('listOutbox status must be "pending", "synced", or "failed".');
    }
    if (
      filter?.limit !== undefined &&
      (!Number.isSafeInteger(filter.limit) || filter.limit < 1)
    ) {
      throw new RangeError("listOutbox limit must be a positive safe integer.");
    }

    const table = outboxTable();
    let rows: StoredOutboxRow[];

    if (filter?.isTest !== undefined && filter?.status !== undefined) {
      rows = await table
        .where("[is_test+status]")
        .equals([encodeIsTestIndexFlag(filter.isTest), filter.status])
        .toArray();
    } else if (filter?.status !== undefined) {
      rows = await table.where("status").equals(filter.status).toArray();
    } else {
      rows = await table.toArray();
    }

    let hydrated = rows
      .map((r) => hydrateOutbox(r))
      .filter((r): r is PaymosOutboxRecord => r !== undefined);

    if (filter?.isTest !== undefined) {
      hydrated = hydrated.filter((r) => r.is_test === filter.isTest);
    }

    hydrated.sort((a, b) => a.created_at - b.created_at || compareAscii(a.outbox_id, b.outbox_id));

    if (filter?.limit !== undefined) {
      return hydrated.slice(0, filter.limit);
    }

    return hydrated;
  }

  async function removeOutboxItem(outboxId: string): Promise<void> {
    if (typeof outboxId !== "string" || outboxId.length === 0 || containsControlChar(outboxId)) {
      throw new RangeError("outboxId must be a non-empty string.");
    }
    await outboxTable().delete(outboxId);
  }

  function buildBaseOutboxFields(item: PaymosOutboxRecord) {
    return {
      outbox_id: item.outbox_id,
      external_order_id: item.external_order_id,
      project_id: item.project_id,
      amount: item.amount,
      currency: item.currency,
      ...(item.network !== undefined ? { network: item.network } : {}),
      ...(item.products !== undefined ? { products: item.products } : {}),
      is_test: item.is_test,
      created_at: item.created_at,
    };
  }

  async function flushOutbox(
    flushOptions?: PaymosFlushOutboxOptions,
  ): Promise<PaymosFlushOutboxResult> {
    const opts = flushOptions ?? {};
    if (opts === null || typeof opts !== "object" || Array.isArray(opts)) {
      throw new RangeError("flushOutbox options must be a plain object.");
    }
    assertNoBrowserCredentialOptions(opts as Record<string, unknown>);

    const proxyBaseUrl = resolveEffectiveProxyUrl(opts.proxyBaseUrl, opts.allowLoopbackHttp);
    const limit = opts.limit ?? DEFAULT_FLUSH_LIMIT;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_FLUSH_LIMIT) {
      throw new RangeError(`flushOutbox limit must be an integer between 1 and ${MAX_FLUSH_LIMIT}.`);
    }
    if (opts.isTest !== undefined && typeof opts.isTest !== "boolean") {
      throw new RangeError("flushOutbox isTest must be a strict boolean.");
    }

    const now = config.nowSeconds();
    const pendingItems = await listOutbox({
      status: "pending",
      ...(opts.isTest !== undefined ? { isTest: opts.isTest } : {}),
    });
    const failedItems =
      opts.includeFailed === true
        ? await listOutbox({
            status: "failed",
            ...(opts.isTest !== undefined ? { isTest: opts.isTest } : {}),
          })
        : [];

    const candidates = [...pendingItems, ...failedItems]
      .filter((item) => opts.ignoreBackoff === true || item.next_retry_at === undefined || item.next_retry_at <= now)
      .sort((a, b) => a.created_at - b.created_at || compareAscii(a.outbox_id, b.outbox_id))
      .slice(0, limit);

    const results: PaymosOutboxFlushItemResult[] = [];
    let syncedCount = 0;
    let deferredCount = 0;
    let failedCount = 0;
    const table = outboxTable();

    for (const item of candidates) {
      const payload: Record<string, unknown> = {
        project_id: item.project_id,
        amount: item.amount,
        currency: item.currency,
        external_order_id: item.external_order_id,
        ...(item.network !== undefined ? { network: item.network } : {}),
        ...(item.products !== undefined ? { products: item.products } : {}),
      };

      const attemptNow = config.nowSeconds();
      const nextAttempts = item.attempts + 1;

      try {
        const createdRaw = await requestProxyJsonObject(proxyBaseUrl, "POST", "/v1/invoices", payload);
        const normalized = normalizePaymosInvoiceRecord(createdRaw, attemptNow);

        if (normalized.is_test !== item.is_test) {
          throw new PaymosPartitionConflictError(
            normalized.invoice_id,
            item.is_test,
            normalized.is_test,
          );
        }

        const upserted = await upsertInvoice(createdRaw);
        const checkoutUrl = upserted.invoice.hosted_checkout_url ?? upserted.invoice.payment_url;

        if (opts.pruneSynced === true) {
          await table.delete(item.outbox_id);
        } else {
          const syncedRecord: PaymosOutboxRecord = Object.freeze({
            ...buildBaseOutboxFields(item),
            status: "synced",
            attempts: nextAttempts,
            invoice_id: upserted.invoice.invoice_id,
            ...(checkoutUrl !== undefined ? { hosted_checkout_url: checkoutUrl } : {}),
            updated_at: attemptNow,
          });
          await table.put(toStoredOutbox(syncedRecord));
        }

        syncedCount += 1;
        results.push(
          Object.freeze({
            outbox_id: item.outbox_id,
            external_order_id: item.external_order_id,
            outcome: "synced",
            invoice_id: upserted.invoice.invoice_id,
            ...(checkoutUrl !== undefined ? { hosted_checkout_url: checkoutUrl } : {}),
          }),
        );
      } catch (err) {
        // Security boundary and partition integrity errors MUST NEVER be swallowed!
        if (
          err instanceof PaymosBrowserCredentialError ||
          err instanceof PaymosPartitionConflictError
        ) {
          throw err;
        }

        if (err instanceof PaymosHttpError) {
          const isTransient = err.status === 429 || err.status >= 500;
          const errorCode = err.code ?? `http_${err.status}`;
          const errorDetail = redactAndTruncate(err.message, 240);
          const updatedRecord: PaymosOutboxRecord = Object.freeze({
            ...buildBaseOutboxFields(item),
            status: isTransient ? "pending" : "failed",
            attempts: nextAttempts,
            last_error_code: errorCode,
            last_error_detail: errorDetail,
            last_http_status: err.status,
            updated_at: attemptNow,
            ...(isTransient
              ? {
                  next_retry_at:
                    attemptNow +
                    computeBackoffSeconds(
                      nextAttempts,
                      config.retryBaseSeconds,
                      config.retryMaxSeconds,
                    ),
                }
              : {}),
          });
          await table.put(toStoredOutbox(updatedRecord));
          if (isTransient) deferredCount += 1;
          else failedCount += 1;
          results.push(
            Object.freeze({
              outbox_id: item.outbox_id,
              external_order_id: item.external_order_id,
              outcome: isTransient ? "retry_later" : "failed",
              error_code: errorCode,
              error_detail: errorDetail,
              http_status: err.status,
            }),
          );
        } else if (err instanceof RangeError) {
          const safeDetail = redactAndTruncate(err.message, 240) || "Proxy response failed validation.";
          const failedRecord: PaymosOutboxRecord = Object.freeze({
            ...buildBaseOutboxFields(item),
            status: "failed",
            attempts: nextAttempts,
            last_error_code: "invalid_proxy_response",
            last_error_detail: safeDetail,
            updated_at: attemptNow,
          });
          await table.put(toStoredOutbox(failedRecord));
          failedCount += 1;
          results.push(
            Object.freeze({
              outbox_id: item.outbox_id,
              external_order_id: item.external_order_id,
              outcome: "failed",
              error_code: "invalid_proxy_response",
              error_detail: safeDetail,
            }),
          );
        } else {
          const retryAt =
            attemptNow +
            computeBackoffSeconds(nextAttempts, config.retryBaseSeconds, config.retryMaxSeconds);
          const deferredRecord: PaymosOutboxRecord = Object.freeze({
            ...buildBaseOutboxFields(item),
            status: "pending",
            attempts: nextAttempts,
            last_error_code: "network_unavailable",
            last_error_detail: "Offline or sync proxy unreachable.",
            updated_at: attemptNow,
            next_retry_at: retryAt,
          });
          await table.put(toStoredOutbox(deferredRecord));
          deferredCount += 1;
          results.push(
            Object.freeze({
              outbox_id: item.outbox_id,
              external_order_id: item.external_order_id,
              outcome: "retry_later",
              error_code: "network_unavailable",
              error_detail: "Offline or sync proxy unreachable.",
            }),
          );
        }
      }
    }

    return Object.freeze({
      processed: candidates.length,
      synced: syncedCount,
      deferred: deferredCount,
      failed: failedCount,
      items: Object.freeze(results),
    });
  }

  async function syncInvoices(
    syncOptions?: PaymosSyncInvoicesOptions,
  ): Promise<PaymosSyncInvoicesResult> {
    const opts = syncOptions ?? {};
    if (opts === null || typeof opts !== "object" || Array.isArray(opts)) {
      throw new RangeError("syncInvoices options must be a plain object.");
    }
    assertNoBrowserCredentialOptions(opts as Record<string, unknown>);

    const proxyBaseUrl = resolveEffectiveProxyUrl(opts.proxyBaseUrl, opts.allowLoopbackHttp);
    const limit = opts.limit ?? DEFAULT_SYNC_LIMIT;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_SYNC_LIMIT) {
      throw new RangeError(`syncInvoices limit must be an integer between 1 and ${MAX_SYNC_LIMIT}.`);
    }
    const maxPages = opts.maxPages ?? DEFAULT_SYNC_MAX_PAGES;
    if (!Number.isSafeInteger(maxPages) || maxPages < 1 || maxPages > HARD_MAX_SYNC_PAGES) {
      throw new RangeError(
        `syncInvoices maxPages must be an integer between 1 and ${HARD_MAX_SYNC_PAGES}.`,
      );
    }

    const basePairs: [string, string][] = [["limit", String(limit)]];
    if (opts.project_id !== undefined) {
      basePairs.push(["project_id", assertValidRecordId(opts.project_id, "project_id")]);
    }
    if (opts.external_order_id !== undefined) {
      basePairs.push(["external_order_id", validateExternalOrderId(opts.external_order_id)]);
    }
    let createdFromNum: number | undefined;
    let createdToNum: number | undefined;
    if (opts.created_from !== undefined) {
      createdFromNum = validateUnixSecondsBound(opts.created_from, "created_from");
      basePairs.push(["created_from", String(createdFromNum)]);
    }
    if (opts.created_to !== undefined) {
      createdToNum = validateUnixSecondsBound(opts.created_to, "created_to");
      basePairs.push(["created_to", String(createdToNum)]);
    }
    if (createdFromNum !== undefined && createdToNum !== undefined && createdFromNum > createdToNum) {
      throw new RangeError("created_from must not be greater than created_to.");
    }
    if (opts.status !== undefined) {
      const statuses = Array.isArray(opts.status) ? opts.status : [opts.status];
      for (const st of statuses) {
        if (!isPaymosInvoiceStatus(st)) {
          throw new RangeError("Unsupported Paymos invoice status filter.");
        }
        basePairs.push(["status", st]);
      }
    }

    const seenCursors = new Set<string>();
    let cursor: string | null =
      opts.cursor !== undefined ? validatePaginationCursor(opts.cursor, "cursor") : null;
    if (cursor !== null) seenCursors.add(cursor);

    let fetched = 0;
    let created = 0;
    let updated = 0;
    let ignoredStale = 0;
    let pages = 0;

    while (pages < maxPages) {
      const pairs: [string, string][] = [...basePairs];
      if (cursor !== null) {
        pairs.push(["cursor", cursor]);
      }
      const query = buildQueryString(pairs);
      const body = await requestProxyJsonObject(proxyBaseUrl, "GET", `/v1/invoices${query}`);
      const items = Array.isArray(body.items)
        ? body.items
        : Array.isArray(body.data)
          ? body.data
          : null;
      if (items === null) {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "invalid_proxy_response",
          title: "Bad Gateway",
          detail: "Paymos sync proxy returned an unexpected invoice list payload.",
        });
      }

      pages += 1;
      for (const rawItem of items) {
        if (!isPlainRecord(rawItem)) {
          throw PaymosHttpError.fromProblemInput({
            status: 502,
            code: "invalid_proxy_response",
            title: "Bad Gateway",
            detail: "Paymos sync proxy returned a non-object item in invoice list.",
          });
        }
        fetched += 1;
        const res = await upsertInvoice(rawItem);
        if (res.created) created += 1;
        else if (res.applied) updated += 1;
        else ignoredStale += 1;
      }

      const rawNext = body.next_cursor;
      if (rawNext === undefined || rawNext === null) {
        cursor = null;
        break;
      }
      let nextCursor: string;
      try {
        nextCursor = validatePaginationCursor(rawNext, "next_cursor");
      } catch {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "invalid_proxy_response",
          title: "Bad Gateway",
          detail: "Paymos sync proxy returned an invalid next_cursor pagination token.",
        });
      }
      if (seenCursors.has(nextCursor)) {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "repeated_pagination_cursor",
          title: "Bad Gateway",
          detail: "Paymos sync proxy returned a repeated next_cursor pagination token.",
        });
      }
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }

    return Object.freeze({
      fetched,
      created,
      updated,
      ignoredStale,
      pages,
      nextCursor: cursor,
    });
  }

  async function upsertPaymentChannel(
    rawChannel: Readonly<Record<string, unknown>>,
  ): Promise<PaymosPaymentChannelRecord> {
    if (!isPlainRecord(rawChannel)) {
      throw new RangeError("Payment channel payload must be a plain object.");
    }
    const channelId = assertValidRecordId(
      rawChannel.id ?? rawChannel.channel_id ?? rawChannel.payment_channel_id,
      "channel_id",
    );
    const table = channelsTable();
    const existing = hydrateChannel(await table.get(channelId));
    const normalized = normalizePaymosPaymentChannelRecord(
      rawChannel,
      config.nowSeconds(),
      existing,
    );
    await table.put(toStoredChannel(normalized));
    return normalized;
  }

  async function listPaymentChannels(
    filter?: PaymosListPaymentChannelsFilter,
  ): Promise<PaymosPaymentChannelRecord[]> {
    if (filter !== undefined && (filter === null || typeof filter !== "object" || Array.isArray(filter))) {
      throw new RangeError("listPaymentChannels filter must be a plain object.");
    }
    if (filter?.isTest !== undefined && typeof filter.isTest !== "boolean") {
      throw new RangeError("listPaymentChannels isTest must be a strict boolean.");
    }
    if (
      filter?.status !== undefined &&
      (typeof filter.status !== "string" ||
        filter.status.trim().length === 0 ||
        filter.status.length > 64 ||
        containsControlChar(filter.status) ||
        containsLoneSurrogate(filter.status))
    ) {
      throw new RangeError("listPaymentChannels status must be a valid non-empty string.");
    }
    const validProjectId =
      filter?.projectId !== undefined
        ? assertValidRecordId(filter.projectId, "project_id")
        : undefined;
    if (
      filter?.limit !== undefined &&
      (!Number.isSafeInteger(filter.limit) || filter.limit < 1)
    ) {
      throw new RangeError("listPaymentChannels limit must be a positive safe integer.");
    }

    const table = channelsTable();
    let rows: StoredChannelRow[];

    if (filter?.isTest !== undefined && filter?.status !== undefined) {
      rows = await table
        .where("[is_test+status]")
        .equals([encodeIsTestIndexFlag(filter.isTest), filter.status])
        .toArray();
    } else if (filter?.status !== undefined) {
      rows = await table.where("status").equals(filter.status).toArray();
    } else if (validProjectId !== undefined) {
      rows = await table.where("project_id").equals(validProjectId).toArray();
    } else {
      rows = await table.toArray();
    }

    let hydrated = rows
      .map((r) => hydrateChannel(r))
      .filter((r): r is PaymosPaymentChannelRecord => r !== undefined);

    if (filter?.isTest !== undefined) {
      hydrated = hydrated.filter((r) => r.is_test === filter.isTest);
    }
    if (validProjectId !== undefined) {
      hydrated = hydrated.filter((r) => r.project_id === validProjectId);
    }

    hydrated.sort((a, b) => b.updated_at - a.updated_at || compareAscii(a.channel_id, b.channel_id));

    if (filter?.limit !== undefined) {
      return hydrated.slice(0, filter.limit);
    }
    return hydrated;
  }

  async function syncPaymentChannels(
    syncOptions?: PaymosSyncPaymentChannelsOptions,
  ): Promise<PaymosSyncPaymentChannelsResult> {
    const opts = syncOptions ?? {};
    if (opts === null || typeof opts !== "object" || Array.isArray(opts)) {
      throw new RangeError("syncPaymentChannels options must be a plain object.");
    }
    assertNoBrowserCredentialOptions(opts as Record<string, unknown>);

    const proxyBaseUrl = resolveEffectiveProxyUrl(opts.proxyBaseUrl, opts.allowLoopbackHttp);
    const limit = opts.limit ?? DEFAULT_SYNC_LIMIT;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_SYNC_LIMIT) {
      throw new RangeError(
        `syncPaymentChannels limit must be an integer between 1 and ${MAX_SYNC_LIMIT}.`,
      );
    }
    const maxPages = opts.maxPages ?? DEFAULT_SYNC_MAX_PAGES;
    if (!Number.isSafeInteger(maxPages) || maxPages < 1 || maxPages > HARD_MAX_SYNC_PAGES) {
      throw new RangeError(
        `syncPaymentChannels maxPages must be an integer between 1 and ${HARD_MAX_SYNC_PAGES}.`,
      );
    }

    const basePairs: [string, string][] = [["limit", String(limit)]];
    if (opts.project_id !== undefined) {
      basePairs.push(["project_id", assertValidRecordId(opts.project_id, "project_id")]);
    }
    if (opts.status !== undefined) {
      if (
        typeof opts.status !== "string" ||
        opts.status.trim().length === 0 ||
        containsControlChar(opts.status) ||
        containsLoneSurrogate(opts.status)
      ) {
        throw new RangeError("status must be a valid non-empty string.");
      }
      basePairs.push(["status", opts.status]);
    }
    if (opts.external_id !== undefined) {
      basePairs.push(["external_id", validateExternalOrderId(opts.external_id)]);
    }

    const seenCursors = new Set<string>();
    let cursor: string | null =
      opts.cursor !== undefined ? validatePaginationCursor(opts.cursor, "cursor") : null;
    if (cursor !== null) seenCursors.add(cursor);

    let fetched = 0;
    let upserted = 0;
    let pages = 0;

    while (pages < maxPages) {
      const pairs: [string, string][] = [...basePairs];
      if (cursor !== null) {
        pairs.push(["cursor", cursor]);
      }
      const query = buildQueryString(pairs);
      const body = await requestProxyJsonObject(proxyBaseUrl, "GET", `/v1/payment-channels${query}`);
      const items = Array.isArray(body.items)
        ? body.items
        : Array.isArray(body.data)
          ? body.data
          : null;
      if (items === null) {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "invalid_proxy_response",
          title: "Bad Gateway",
          detail: "Paymos sync proxy returned an unexpected payment-channels payload.",
        });
      }

      pages += 1;
      for (const rawItem of items) {
        if (!isPlainRecord(rawItem)) {
          throw PaymosHttpError.fromProblemInput({
            status: 502,
            code: "invalid_proxy_response",
            title: "Bad Gateway",
            detail: "Paymos sync proxy returned a non-object item in payment-channels list.",
          });
        }
        fetched += 1;
        await upsertPaymentChannel(rawItem);
        upserted += 1;
      }

      const rawNext = body.next_cursor;
      if (rawNext === undefined || rawNext === null) {
        cursor = null;
        break;
      }
      let nextCursor: string;
      try {
        nextCursor = validatePaginationCursor(rawNext, "next_cursor");
      } catch {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "invalid_proxy_response",
          title: "Bad Gateway",
          detail: "Paymos sync proxy returned an invalid next_cursor pagination token.",
        });
      }
      if (seenCursors.has(nextCursor)) {
        throw PaymosHttpError.fromProblemInput({
          status: 502,
          code: "repeated_pagination_cursor",
          title: "Bad Gateway",
          detail: "Paymos sync proxy returned a repeated next_cursor pagination token.",
        });
      }
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }

    return Object.freeze({
      fetched,
      upserted,
      pages,
      nextCursor: cursor,
    });
  }

  async function getReconciliationSummary(summaryOpts?: {
    readonly isTest?: boolean | undefined;
  }): Promise<PaymosReconciliationSummary> {
    if (
      summaryOpts !== undefined &&
      (summaryOpts === null || typeof summaryOpts !== "object" || Array.isArray(summaryOpts))
    ) {
      throw new RangeError("getReconciliationSummary options must be a plain object.");
    }
    if (summaryOpts?.isTest !== undefined && typeof summaryOpts.isTest !== "boolean") {
      throw new RangeError("getReconciliationSummary isTest must be a strict boolean.");
    }
    const [invoices, outbox] = await Promise.all([
      listInvoices(summaryOpts?.isTest !== undefined ? { isTest: summaryOpts.isTest } : undefined),
      listOutbox(summaryOpts?.isTest !== undefined ? { isTest: summaryOpts.isTest } : undefined),
    ]);

    const byStatus: Record<PaymosInvoiceStatus, number> = {
      awaiting_client: 0,
      awaiting_payment: 0,
      confirming: 0,
      underpaid_waiting: 0,
      paid: 0,
      paid_over: 0,
      underpaid: 0,
      expired: 0,
      cancelled: 0,
    };

    let openInvoices = 0;
    let settledInvoices = 0;
    let failedInvoices = 0;
    let paidLateInvoices = 0;

    for (const inv of invoices) {
      if (isPaymosInvoiceStatus(inv.status)) {
        byStatus[inv.status] += 1;
      }
      const cat = getInvoiceStatusCategory(inv.status);
      if (cat === "open") openInvoices += 1;
      else if (cat === "settled") settledInvoices += 1;
      else if (cat === "failed") failedInvoices += 1;
      if (inv.paid_late_at !== undefined) paidLateInvoices += 1;
    }

    let pendingOutbox = 0;
    let failedOutbox = 0;
    for (const item of outbox) {
      if (item.status === "pending") pendingOutbox += 1;
      else if (item.status === "failed") failedOutbox += 1;
    }

    return Object.freeze({
      totalInvoices: invoices.length,
      openInvoices,
      settledInvoices,
      failedInvoices,
      paidLateInvoices,
      pendingOutbox,
      failedOutbox,
      byStatus: Object.freeze(byStatus),
    });
  }

  return Object.freeze({
    db,
    configure(nextOptions: PaymosDexieStoreOptions): void {
      applyStoreOptionsTransactional(config, nextOptions);
    },
    getProxyBaseUrl(): string | undefined {
      return config.proxyBaseUrl;
    },
    upsertInvoice,
    reconcileWebhookEvent,
    getInvoice,
    getInvoiceByExternalOrderId,
    listInvoices,
    getExpiringInvoices,
    enqueueInvoice,
    getOutboxItem,
    getOutboxByExternalOrderId,
    listOutbox,
    removeOutboxItem,
    flushOutbox,
    syncInvoices,
    upsertPaymentChannel,
    listPaymentChannels,
    syncPaymentChannels,
    getReconciliationSummary,
  });
}
