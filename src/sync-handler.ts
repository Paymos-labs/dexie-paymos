/**
 * Zero-dependency Node.js & Web Fetch BFF Sync Proxy & Webhook Handler for
 * `dexie-paymos/server`.
 *
 * Security invariants:
 * - Snapshots all configuration options at construction time (zero post-init TOCTOU).
 * - Accepts ONLY Payment API keys (`pk_live_*` / `pk_test_*`) paired with
 *   `sk_live_*` / `sk_test_*` signing secrets (NEVER `rs_*`, NEVER `wgt_*`, NEVER `rk_*`).
 * - Locks upstream API calls to `https://api.paymos.io` by default (loopback
 *   `http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]`
 *   requires strict boolean `allowLoopbackHttp: true`).
 * - Production & Sandbox share the SAME `/v1/invoices` and `/v1/payment-channels` routes.
 * - Validates raw request target BEFORE `new URL()` (rejects `.`, `..`, `\`, `//`, `;`,
 *   `#`, `@`, `%2e`, `%2f`, `%5c`; origin-form `/` only in Node `http` adapter).
 * - Runs method/header/framing preflight BEFORE reading request bodies (`405` -> `413` ->
 *   `415` -> `400`), preserves duplicate headers via `req.rawHeaders`, attaches `error`
 *   listeners even on `GET`/`HEAD`, cleans up all stream listeners, sends `Connection: close`
 *   on `413`, and guards `res.writableEnded || res.destroyed`.
 * - Rejects lone UTF-16 surrogates and oversized bodies BEFORE `Buffer.from`, strips all
 *   browser headers (`Authorization`, `Cookie`, `Host`, etc.), caps streams at `1 MiB`,
 *   disables redirects (`redirect: "manual"`), preserves upstream HTTP status codes, and
 *   emits canonical RFC 9457 `ProblemDetails` (`nosniff`, `no-store`).
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  isPaymosPaymentChannelNetwork,
  MAX_PAYLOAD_BYTES,
  PAYMOS_API_BASE_URL,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
} from "./catalog.js";
import {
  buildProblemDetailsHttpResponse,
  HARDENED_JSON_HEADERS,
  mergeProtectedHttpHeaders,
  parseProblemDetails,
  parseStrictJsonObject,
  parseStrictJsonValue,
  type ProblemDetailsHttpResponse,
} from "./problem-details.js";
import { containsControlChar, containsLoneSurrogate, toAsciiLowerCase } from "./redactor.js";
import {
  assertSafeApiPath,
  canonicalizeQuery,
  normalizeApiBaseUrl,
  signPaymosRequest,
  validateApiKeyPair,
  type PaymosKeyEnvironment,
} from "./signer.js";
import {
  isIdentityContentEncoding,
  isJsonWebhookContentType,
  isValidHttpHeaderName,
  trimAsciiOws,
  verifyWebhookHttpRequest,
  type PaymosWebhookEvent,
  type WebhookHeadersInput,
} from "./webhook.js";

export type SyncFetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface SyncRequestInput {
  readonly method: string;
  readonly url: string;
  readonly headers: WebhookHeadersInput;
  readonly body?: string | Uint8Array | null | undefined;
}

export interface SyncResponseOutput {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

export interface PaymosWebhookDispatchMeta {
  readonly payloadSha256: string;
  readonly matchedSecretIndex: number;
  readonly timestamp: number;
  readonly skewSeconds: number;
}

export interface PaymosDexieSyncHandlerOptions {
  /** Paymos Payment API key (`pk_live_*` or `pk_test_*`). */
  readonly apiKey: string;
  /** Paymos signing secret (`sk_live_*` or `sk_test_*`, NEVER `rs_*`). */
  readonly apiSecret: string;
  /** Primary Paymos webhook secret (`whsec_*`) for `X-Webhook-Signature` verification. */
  readonly webhookSecret?: string | readonly string[] | null | undefined;
  /** Optional rotated secondary webhook secret (`whsec_*`) accepted alongside `webhookSecret`. */
  readonly secondaryWebhookSecret?: string | null | undefined;
  /** Webhook timestamp skew tolerance in seconds (`0..86400`, default: `300`). */
  readonly webhookToleranceSeconds?: number | undefined;
  /** Mounted webhook route relative to `basePath` (default: `"/webhooks/paymos"`). */
  readonly webhookPath?: string | undefined;
  /** Optional server-side callback invoked after constant-time webhook verification succeeds. */
  readonly onWebhookEvent?:
    | ((event: PaymosWebhookEvent, meta: PaymosWebhookDispatchMeta) => void | Promise<void>)
    | undefined;
  /** Upstream Paymos API origin (default & locked: `"https://api.paymos.io"`). */
  readonly baseUrl?: string | undefined;
  /**
   * Explicitly permits canonical loopback `http://127.0.0.1[:port]`,
   * `http://localhost[:port]`, or `http://[::1][:port]` ONLY for local dev/tests.
   * Must be strict boolean `true`. Defaults to `false`.
   */
  readonly allowLoopbackHttp?: boolean | undefined;
  /**
   * Optional mount path prefix stripped from incoming proxy URLs
   * (for example `"/api/paymos"` maps `/api/paymos/v1/invoices` -> `/v1/invoices`).
   */
  readonly basePath?: string | undefined;
  /** Whether `POST` mutations (create/cancel/block/unblock) are permitted (default: `false` — read-only fail-closed). */
  readonly allowMutations?: boolean | undefined;
  /**
   * Explicitly permits `/v1/sandbox/...` simulation routes when test credentials are configured.
   * Defaults to `false`.
   */
  readonly allowSandboxSimulation?: boolean | undefined;
  /**
   * Mandatory merchant authentication/authorization hook invoked BEFORE proxying
   * `/v1/invoices` or `/v1/payment-channels` browser sync requests.
   * Return `true` (strict `=== true`) to allow; returning any other value or throwing
   * fails closed with RFC 9457 `401 Unauthorized`.
   * Mounted webhook deliveries authenticate strictly via `X-Webhook-Signature`.
   */
  readonly authenticate: (request: SyncRequestInput) => boolean | Promise<boolean>;
  /** Maximum incoming request body bytes (default & cap: 1 MiB). */
  readonly maxRequestBytes?: number | undefined;
  /** Maximum upstream response body bytes (default & cap: 1 MiB). */
  readonly maxResponseBytes?: number | undefined;
  /** Upstream request timeout in milliseconds (default: 15000, range: 1000..60000). */
  readonly timeoutMs?: number | undefined;
  /** Optional Unix timestamp supplier in seconds (useful for deterministic testing). */
  readonly nowSeconds?: (() => number) | undefined;
  /** Optional custom Fetch implementation (defaults to global `fetch`). */
  readonly fetch?: SyncFetchLike | undefined;
}

export interface PaymosDexieSyncHandler {
  readonly baseUrl: string;
  readonly environment: PaymosKeyEnvironment;
  readonly webhookPath: string;
  handleSyncRequest: (input: SyncRequestInput) => Promise<SyncResponseOutput>;
  handleWebhookRequest: (input: SyncRequestInput) => Promise<SyncResponseOutput>;
  handleWebRequest: (request: Request) => Promise<Response>;
  handleWebhookWebRequest: (request: Request) => Promise<Response>;
  handleNodeRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  handleWebhookNodeRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
}

interface MatchedSyncRoute {
  readonly kind:
    | "invoices_collection"
    | "invoice_item"
    | "payment_channels_collection"
    | "payment_channel_item"
    | "payment_channel_deposits";
  readonly allowedMethods: readonly ("GET" | "POST")[];
  readonly isSandboxSimulation: boolean;
  readonly allowEmptyPostBody: boolean;
}

const DEFAULT_WEBHOOK_PATH = "/webhooks/paymos";
const DEFAULT_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 60_000;
const MAX_QUERY_DECODE_PASSES = 6;
const CONTENT_LENGTH_DIGITS_RE = /^(?:0|[1-9]\d{0,15})$/;
const PRINTABLE_ASCII_RE = /^[\x21-\x7e]+$/;
const PROJECT_ID_RE = /^prj_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const INVOICE_ID_SEGMENT = "inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}";
const GENERIC_ID_SEGMENT = "[A-Za-z0-9][A-Za-z0-9_-]{0,127}";
const FORBIDDEN_RAW_ENCODED_PATH_RE = /%(?:2e|2f|5c|0[0-9a-f]|1[0-9a-f]|7f)/i;
const METHOD_OVERRIDE_HEADERS: ReadonlySet<string> = new Set([
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
]);

const utf8LenientDecoder = new TextDecoder("utf-8", { fatal: false });
const utf8Encoder = new TextEncoder();

const SYNC_ROUTE_SPECS: readonly {
  readonly pattern: RegExp;
  readonly route: MatchedSyncRoute;
}[] = Object.freeze([
  // Invoices (canonical inv_* IDs enforced on item routes)
  {
    pattern: /^\/v1\/invoices$/,
    route: {
      kind: "invoices_collection",
      allowedMethods: ["GET", "POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: new RegExp(`^\\/v1\\/invoices\\/${INVOICE_ID_SEGMENT}$`),
    route: {
      kind: "invoice_item",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: new RegExp(`^\\/v1\\/invoices\\/${INVOICE_ID_SEGMENT}\\/cancel$`),
    route: {
      kind: "invoice_item",
      allowedMethods: ["POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: true,
    },
  },
  {
    pattern: new RegExp(`^\\/v1\\/invoices\\/${INVOICE_ID_SEGMENT}\\/confirm-payment$`),
    route: {
      kind: "invoice_item",
      allowedMethods: ["POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: new RegExp(`^\\/v1\\/sandbox\\/invoices\\/${INVOICE_ID_SEGMENT}\\/simulate-payment$`),
    route: {
      kind: "invoice_item",
      allowedMethods: ["POST"],
      isSandboxSimulation: true,
      allowEmptyPostBody: false,
    },
  },
  // Payment channels
  {
    pattern: /^\/v1\/payment-channels$/,
    route: {
      kind: "payment_channels_collection",
      allowedMethods: ["GET", "POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: new RegExp(`^\\/v1\\/payment-channels\\/${GENERIC_ID_SEGMENT}$`),
    route: {
      kind: "payment_channel_item",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: new RegExp(`^\\/v1\\/payment-channels\\/${GENERIC_ID_SEGMENT}\\/(?:block|unblock)$`),
    route: {
      kind: "payment_channel_item",
      allowedMethods: ["POST"],
      isSandboxSimulation: false,
      allowEmptyPostBody: true,
    },
  },
  {
    pattern: new RegExp(`^\\/v1\\/sandbox\\/payment-channels\\/${GENERIC_ID_SEGMENT}\\/simulate-deposit$`),
    route: {
      kind: "payment_channel_item",
      allowedMethods: ["POST"],
      isSandboxSimulation: true,
      allowEmptyPostBody: false,
    },
  },
  // Payment channel deposits (read-only)
  {
    pattern: /^\/v1\/payment-channel-deposits$/,
    route: {
      kind: "payment_channel_deposits",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
  {
    pattern: new RegExp(`^\\/v1\\/payment-channel-deposits\\/${GENERIC_ID_SEGMENT}$`),
    route: {
      kind: "payment_channel_deposits",
      allowedMethods: ["GET"],
      isSandboxSimulation: false,
      allowEmptyPostBody: false,
    },
  },
]);

function toProblemOutput(problemRes: ProblemDetailsHttpResponse): SyncResponseOutput {
  return Object.freeze({
    status: problemRes.status,
    headers: problemRes.headers,
    body: problemRes.body,
  });
}

function normalizePathPrefix(
  rawPath: string | undefined,
  defaultValue: string,
  label: string,
  allowEmpty: boolean,
): string {
  const chosen = rawPath === undefined ? defaultValue : rawPath;
  if (typeof chosen !== "string") {
    throw new RangeError(`${label} must be a string path starting with "/".`);
  }
  if (chosen === "" || chosen === "/") {
    if (allowEmpty) return "";
    throw new RangeError(`${label} must be a non-root path starting with "/" (e.g. "/webhooks/paymos").`);
  }
  if (
    chosen.length > 256 ||
    !chosen.startsWith("/") ||
    !PRINTABLE_ASCII_RE.test(chosen) ||
    chosen.includes("?") ||
    chosen.includes("#") ||
    chosen.includes("\\") ||
    chosen.includes(";") ||
    chosen.includes("@") ||
    chosen.includes("%") ||
    chosen.includes("//") ||
    containsControlChar(chosen)
  ) {
    throw new RangeError(`${label} must be a clean ASCII path starting with "/".`);
  }
  for (const seg of chosen.split("/")) {
    if (seg === "." || seg === "..") {
      throw new RangeError(`${label} must not contain dot segments.`);
    }
  }
  let out = chosen;
  while (out.length > 1 && out.endsWith("/")) {
    out = out.slice(0, -1);
  }
  return out;
}

function collectNodeRawHeaders(req: IncomingMessage): WebhookHeadersInput {
  if (Array.isArray(req.rawHeaders) && req.rawHeaders.length >= 2) {
    const pairs: [string, string][] = [];
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      pairs.push([req.rawHeaders[i]!, req.rawHeaders[i + 1]!]);
    }
    return pairs;
  }
  return req.headers;
}

function extractHeaderEntries(
  headers: WebhookHeadersInput,
): { readonly ok: true; readonly entries: readonly (readonly [string, string])[] } | { readonly ok: false } {
  if (headers === null || typeof headers !== "object") {
    return { ok: false };
  }
  const entries: [string, string][] = [];
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((v, k) => {
      entries.push([k, v]);
    });
  } else if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== "string" || typeof pair[1] !== "string") {
        return { ok: false };
      }
      entries.push([pair[0], pair[1]]);
    }
  } else {
    const rec = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
    for (const k of Object.keys(rec)) {
      const val = rec[k];
      if (val === undefined) continue;
      if (Array.isArray(val)) {
        for (const item of val) {
          if (typeof item !== "string") return { ok: false };
          entries.push([k, item]);
        }
      } else if (typeof val === "string") {
        entries.push([k, val]);
      } else {
        return { ok: false };
      }
    }
  }
  return { ok: true, entries };
}

function hasForbiddenHeaderChar(value: string): boolean {
  if (containsLoneSurrogate(value)) return true;
  for (let i = 0; i < value.length; i += 1) {
    const c = value.charCodeAt(i);
    if (c <= 0x08 || (c >= 0x0a && c <= 0x1f) || c >= 0x7f) return true;
  }
  return false;
}

function isValidTransferEncodingHeader(values: readonly string[]): boolean {
  if (values.length === 0) return true;
  if (values.length > 1) return false;
  const raw = values[0]!;
  if (hasForbiddenHeaderChar(raw) || raw.includes(",")) return false;
  return toAsciiLowerCase(trimAsciiOws(raw)) === "chunked";
}

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

function decodePercentOnceUtf8(input: string): { readonly value: string; readonly changed: boolean } {
  if (!input.includes("%")) return { value: input, changed: false };
  const n = input.length;
  const bytes: number[] = [];
  let changed = false;

  for (let i = 0; i < n; ) {
    const ch = input.charCodeAt(i);
    if (ch === 0x25 && i + 2 < n) {
      const hi = hexNibble(input.charCodeAt(i + 1));
      const lo = hexNibble(input.charCodeAt(i + 2));
      if (hi >= 0 && lo >= 0) {
        bytes.push((hi << 4) | lo);
        changed = true;
        i += 3;
        continue;
      }
    }
    if (ch < 0x80) {
      bytes.push(ch);
      i += 1;
    } else {
      const nextIdx =
        ch >= 0xd800 &&
        ch <= 0xdbff &&
        i + 1 < n &&
        input.charCodeAt(i + 1) >= 0xdc00 &&
        input.charCodeAt(i + 1) <= 0xdfff
          ? i + 2
          : i + 1;
      const encoded = utf8Encoder.encode(input.slice(i, nextIdx));
      for (let k = 0; k < encoded.length; k += 1) {
        bytes.push(encoded[k]!);
      }
      i = nextIdx;
    }
  }

  if (!changed) return { value: input, changed: false };
  return { value: utf8LenientDecoder.decode(Uint8Array.from(bytes)), changed: true };
}

function hasMethodOverrideQuery(rawQuery: string): boolean {
  if (rawQuery.length === 0) return false;
  const body = rawQuery.startsWith("?") ? rawQuery.slice(1) : rawQuery;
  for (const seg of body.split(/[&;]/)) {
    if (seg === "") continue;
    const eqIdx = seg.indexOf("=");
    const rawKey = eqIdx >= 0 ? seg.slice(0, eqIdx) : seg;
    if (toAsciiLowerCase(rawKey) === "_method") return true;
    if (!rawKey.includes("%")) continue;

    let current = rawKey;
    let stillChanging = false;
    for (let pass = 0; pass < MAX_QUERY_DECODE_PASSES; pass += 1) {
      const step = decodePercentOnceUtf8(current);
      if (!step.changed || step.value === current) {
        stillChanging = false;
        break;
      }
      current = step.value;
      if (toAsciiLowerCase(current) === "_method") return true;
      stillChanging = true;
    }

    if (stillChanging) {
      let probe = current.replace(/%(?:25)+/gi, "%");
      for (let pass = 0; pass < MAX_QUERY_DECODE_PASSES; pass += 1) {
        if (toAsciiLowerCase(probe) === "_method") return true;
        const step = decodePercentOnceUtf8(probe);
        if (!step.changed || step.value === probe) break;
        probe = step.value;
        if (toAsciiLowerCase(probe) === "_method") return true;
      }
      const finalCheck = decodePercentOnceUtf8(probe);
      if (
        finalCheck.changed &&
        finalCheck.value !== probe &&
        /^[%0-9a-fA-F_mMeEtThHoOdD]+$/.test(probe)
      ) {
        return true;
      }
    }
  }
  return false;
}

type TargetParseResult =
  | { readonly ok: true; readonly path: string; readonly rawQuery: string }
  | { readonly ok: false; readonly status: 400 | 404; readonly code: string; readonly detail: string };

function hasRawPathTraversalOrAnomaly(rawPath: string): boolean {
  if (
    rawPath.length === 0 ||
    !rawPath.startsWith("/") ||
    !PRINTABLE_ASCII_RE.test(rawPath) ||
    rawPath.includes("\\") ||
    rawPath.includes("//") ||
    rawPath.includes(";") ||
    rawPath.includes("#") ||
    rawPath.includes("@") ||
    FORBIDDEN_RAW_ENCODED_PATH_RE.test(rawPath)
  ) {
    return true;
  }
  for (const seg of rawPath.split("/")) {
    if (seg === "." || seg === ".." || seg.includes("..")) {
      return true;
    }
  }
  return false;
}

/**
 * Strictly validates the raw incoming request target BEFORE `new URL()` runs so
 * dot-segments, backslashes, fragments, userinfo, and percent-encoded traversals
 * are NEVER silently collapsed or bypassed.
 */
function parseIncomingTarget(
  rawUrl: string,
  basePath: string,
  allowAbsoluteUrl: boolean,
): TargetParseResult {
  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > 4_096 ||
    containsControlChar(rawUrl) ||
    containsLoneSurrogate(rawUrl) ||
    !PRINTABLE_ASCII_RE.test(rawUrl)
  ) {
    return {
      ok: false,
      status: 400,
      code: "invalid_request_target",
      detail: "Request target must be a valid printable ASCII URI.",
    };
  }

  if (rawUrl.includes("#") || rawUrl.includes("\\")) {
    return {
      ok: false,
      status: 400,
      code: "invalid_request_target",
      detail: "Request target must not contain fragments or backslashes.",
    };
  }

  let rawPathPart: string;
  let rawQuery: string;

  if (rawUrl.startsWith("/")) {
    if (rawUrl.startsWith("//")) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request_target",
        detail: "Protocol-relative request targets are not permitted.",
      };
    }
    const qIdx = rawUrl.indexOf("?");
    rawPathPart = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    rawQuery = qIdx >= 0 ? rawUrl.slice(qIdx) : "";
    if (hasRawPathTraversalOrAnomaly(rawPathPart)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_path",
        detail: "Request path failed strict canonical path validation.",
      };
    }
    let normalizedCheck: URL;
    try {
      normalizedCheck = new URL(rawUrl, "https://origin.invalid");
    } catch {
      return {
        ok: false,
        status: 400,
        code: "invalid_request_target",
        detail: "Request target could not be parsed.",
      };
    }
    if (normalizedCheck.pathname !== rawPathPart) {
      return {
        ok: false,
        status: 400,
        code: "invalid_path",
        detail: "Request path did not survive canonical normalization.",
      };
    }
  } else if (allowAbsoluteUrl && (rawUrl.startsWith("http://") || rawUrl.startsWith("https://"))) {
    const schemeLen = rawUrl.startsWith("https://") ? 8 : 7;
    const afterScheme = rawUrl.slice(schemeLen);
    const slashIdx = afterScheme.indexOf("/");
    const authority = slashIdx === -1 ? afterScheme : afterScheme.slice(0, slashIdx);
    if (authority.length === 0 || authority.includes("@") || authority.includes("?")) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request_target",
        detail: "Absolute request URL contains invalid authority or userinfo.",
      };
    }
    const rest = slashIdx === -1 ? "/" : afterScheme.slice(slashIdx);
    const qIdx = rest.indexOf("?");
    rawPathPart = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
    rawQuery = qIdx >= 0 ? rest.slice(qIdx) : "";

    if (hasRawPathTraversalOrAnomaly(rawPathPart)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_path",
        detail: "Request path failed strict canonical path validation.",
      };
    }

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return {
        ok: false,
        status: 400,
        code: "invalid_request_target",
        detail: "Absolute request URL could not be parsed.",
      };
    }
    if (parsed.username !== "" || parsed.password !== "" || parsed.pathname !== rawPathPart) {
      return {
        ok: false,
        status: 400,
        code: "invalid_path",
        detail: "Absolute request URL did not survive canonical normalization.",
      };
    }
  } else {
    return {
      ok: false,
      status: 400,
      code: "invalid_request_target",
      detail: "Request target must be in origin-form starting with '/'.",
    };
  }

  let effectivePath = rawPathPart;
  if (basePath.length > 0) {
    if (effectivePath === basePath) {
      effectivePath = "/";
    } else if (effectivePath.startsWith(`${basePath}/`)) {
      effectivePath = effectivePath.slice(basePath.length);
    } else {
      return {
        ok: false,
        status: 404,
        code: "route_not_found",
        detail: "Requested path is not under the configured Paymos sync basePath.",
      };
    }
  }

  if (effectivePath.length > 1 && effectivePath.endsWith("/") && !effectivePath.endsWith("//")) {
    effectivePath = effectivePath.slice(0, -1);
  }

  return { ok: true, path: effectivePath, rawQuery };
}

function matchSyncRoute(safePath: string): MatchedSyncRoute | null {
  for (const spec of SYNC_ROUTE_SPECS) {
    if (spec.pattern.test(safePath)) {
      return spec.route;
    }
  }
  return null;
}

type BoundedBodyEncodeResult =
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly status: 400 | 413; readonly code: string; readonly detail: string };

function encodeBoundedBody(
  body: string | Uint8Array | null | undefined,
  maxBytes: number,
): BoundedBodyEncodeResult {
  if (body === undefined || body === null) {
    return { ok: true, bytes: Buffer.alloc(0) };
  }
  if (typeof body === "string") {
    if (body.length > maxBytes) {
      return {
        ok: false,
        status: 413,
        code: "payload_too_large",
        detail: `Request payload exceeds maximum allowed size (${maxBytes} bytes).`,
      };
    }
    if (containsLoneSurrogate(body)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_utf8",
        detail: "Request body contains unpaired UTF-16 surrogate code units.",
      };
    }
    const byteLen = Buffer.byteLength(body, "utf8");
    if (byteLen > maxBytes) {
      return {
        ok: false,
        status: 413,
        code: "payload_too_large",
        detail: `Request payload exceeds maximum allowed size (${maxBytes} bytes).`,
      };
    }
    return { ok: true, bytes: byteLen === 0 ? Buffer.alloc(0) : Buffer.from(body, "utf8") };
  }
  if (body instanceof Uint8Array) {
    if (body.byteLength > maxBytes) {
      return {
        ok: false,
        status: 413,
        code: "payload_too_large",
        detail: `Request payload exceeds maximum allowed size (${maxBytes} bytes).`,
      };
    }
    const buf = Buffer.isBuffer(body)
      ? body
      : Buffer.from(body.buffer, body.byteOffset, body.byteLength);
    return { ok: true, bytes: buf };
  }
  return {
    ok: false,
    status: 400,
    code: "invalid_body",
    detail: "Request body must be a string, Uint8Array, or omitted.",
  };
}

async function readBoundedStream(
  response: Response,
  maxBytes: number,
): Promise<{ readonly ok: true; readonly bytes: Buffer } | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" }> {
  try {
    const cl = response.headers?.get("content-length");
    if (cl !== null && cl !== undefined && CONTENT_LENGTH_DIGITS_RE.test(trimAsciiOws(cl))) {
      const declared = Number(trimAsciiOws(cl));
      if (Number.isSafeInteger(declared) && declared > maxBytes) {
        if (response.body && typeof response.body.cancel === "function") {
          await response.body.cancel().catch(() => {});
        }
        return { ok: false, reason: "payload_too_large" };
      }
    }

    if (response.body && typeof response.body.getReader === "function") {
      const reader = response.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const next = await reader.read();
          if (next.done) break;
          const val = next.value;
          if (!(val instanceof Uint8Array)) continue;
          total += val.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            return { ok: false, reason: "payload_too_large" };
          }
          chunks.push(val);
        }
      } finally {
        reader.releaseLock();
      }
      return { ok: true, bytes: Buffer.concat(chunks, total) };
    }

    const ab = await response.arrayBuffer();
    if (ab.byteLength > maxBytes) return { ok: false, reason: "payload_too_large" };
    return { ok: true, bytes: Buffer.from(ab) };
  } catch {
    return { ok: false, reason: "stream_error" };
  }
}

async function readNodeRequestBody(
  req: IncomingMessage,
  maxBytes: number,
): Promise<
  | { readonly ok: true; readonly bytes: Buffer }
  | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" }
> {
  return new Promise((resolvePromise) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let ended = false;
    let settled = false;

    const cleanup = (): void => {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("aborted", onAborted);
      req.off("close", onClose);
    };

    const finish = (
      res:
        | { readonly ok: true; readonly bytes: Buffer }
        | { readonly ok: false; readonly reason: "payload_too_large" | "stream_error" },
    ): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise(res);
    };

    const onData = (chunk: Buffer | string): void => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      total += buf.byteLength;
      if (total > maxBytes) {
        req.pause();
        finish({ ok: false, reason: "payload_too_large" });
        return;
      }
      chunks.push(buf);
    };

    const onEnd = (): void => {
      ended = true;
      finish({ ok: true, bytes: Buffer.concat(chunks, total) });
    };

    const onError = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onAborted = (): void => {
      finish({ ok: false, reason: "stream_error" });
    };

    const onClose = (): void => {
      if (!ended && !req.complete) {
        finish({ ok: false, reason: "stream_error" });
      }
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });
}

function attachGetHeadErrorGuard(req: IncomingMessage): () => void {
  const noopError = (): void => {};
  req.on("error", noopError);
  const cleanup = (): void => {
    req.off("error", noopError);
    req.off("end", cleanup);
    req.off("close", cleanup);
  };
  req.on("end", cleanup);
  req.on("close", cleanup);
  return cleanup;
}

function writeSafeNodeResponse(
  res: ServerResponse,
  status: number,
  headers: Readonly<Record<string, string>>,
  body: string,
): void {
  if (res.writableEnded || res.destroyed) return;
  const finalHeaders =
    status === 413 || status === 408
      ? mergeProtectedHttpHeaders(headers, { Connection: "close" })
      : headers;
  res.writeHead(status, finalHeaders);
  res.end(body);
}

/**
 * Creates a server-side Paymos BFF sync proxy & webhook handler for `dexie-paymos`.
 *
 * Signs upstream `/v1/invoices` and `/v1/payment-channels` requests with canonical
 * HMAC-SHA256 (`pk_live_*`/`pk_test_*` + `sk_live_*`/`sk_test_*`), strips all browser
 * credentials/headers (`Authorization`, `Cookie`, `Host`), and verifies incoming
 * `X-Webhook-Signature` deliveries in constant time with dual-secret rotation support.
 */
export function createPaymosDexieSyncHandler(
  options: PaymosDexieSyncHandlerOptions,
): PaymosDexieSyncHandler {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new RangeError("createPaymosDexieSyncHandler options must be an object.");
  }

  // Snapshot ALL option fields into immutable locals at construction time (zero post-init TOCTOU).
  const apiKey = options.apiKey;
  const apiSecret = options.apiSecret;
  const pair = validateApiKeyPair(apiKey, apiSecret);
  if (pair.scope !== "payment") {
    throw new RangeError(
      "createPaymosDexieSyncHandler requires a Payment key (pk_live_* or pk_test_*); payout keys (rk_*) are not permitted on the Dexie sync proxy.",
    );
  }
  if (typeof options.authenticate !== "function") {
    throw new RangeError(
      "createPaymosDexieSyncHandler requires an authenticate(request) callback function (fail-closed).",
    );
  }

  if (options.allowLoopbackHttp !== undefined && typeof options.allowLoopbackHttp !== "boolean") {
    throw new RangeError("allowLoopbackHttp must be a strict boolean.");
  }
  if (options.allowMutations !== undefined && typeof options.allowMutations !== "boolean") {
    throw new RangeError("allowMutations must be a strict boolean.");
  }
  if (
    options.allowSandboxSimulation !== undefined &&
    typeof options.allowSandboxSimulation !== "boolean"
  ) {
    throw new RangeError("allowSandboxSimulation must be a strict boolean.");
  }

  const upstreamBaseUrl = normalizeApiBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
    allowLoopbackHttp: options.allowLoopbackHttp,
  });
  const basePath = normalizePathPrefix(options.basePath, "", "basePath", true);
  const webhookPath = normalizePathPrefix(options.webhookPath, DEFAULT_WEBHOOK_PATH, "webhookPath", false);
  if (webhookPath === "/v1" || webhookPath.startsWith("/v1/")) {
    throw new RangeError('webhookPath must not collide with the Paymos "/v1/..." API namespace.');
  }

  const allowMutations = options.allowMutations === true;
  const allowSandboxSimulation = options.allowSandboxSimulation === true;

  const maxRequestBytes = options.maxRequestBytes ?? MAX_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(maxRequestBytes) || maxRequestBytes < 1 || maxRequestBytes > MAX_PAYLOAD_BYTES) {
    throw new RangeError(`maxRequestBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }

  const maxResponseBytes = options.maxResponseBytes ?? MAX_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1 || maxResponseBytes > MAX_PAYLOAD_BYTES) {
    throw new RangeError(`maxResponseBytes must be an integer between 1 and ${MAX_PAYLOAD_BYTES}.`);
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
    throw new RangeError(`timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`);
  }

  const fetchFn: SyncFetchLike | undefined =
    options.fetch ?? (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
  if (!fetchFn) {
    throw new RangeError("No global fetch implementation available; provide options.fetch.");
  }

  const webhookSecretSnapshot: string | readonly string[] | null | undefined = Array.isArray(
    options.webhookSecret,
  )
    ? Object.freeze([...options.webhookSecret])
    : options.webhookSecret;
  const secondaryWebhookSecretSnapshot: string | null | undefined = options.secondaryWebhookSecret;
  const webhookToleranceSeconds = options.webhookToleranceSeconds;
  const authenticate = options.authenticate;
  const onWebhookEvent = options.onWebhookEvent;
  const nowSecondsFn = options.nowSeconds;

  const redactionSecrets: (string | null | undefined)[] = [apiKey, apiSecret];
  if (typeof webhookSecretSnapshot === "string") {
    redactionSecrets.push(webhookSecretSnapshot);
  } else if (Array.isArray(webhookSecretSnapshot)) {
    for (const s of webhookSecretSnapshot) redactionSecrets.push(s);
  }
  if (typeof secondaryWebhookSecretSnapshot === "string") {
    redactionSecrets.push(secondaryWebhookSecretSnapshot);
  }
  const frozenRedactionSecrets = Object.freeze(redactionSecrets);

  /**
   * Preflight checks executed BEFORE reading any HTTP body stream so method/header/framing
   * errors (`405`, `413` declared CL, `415` CE, `400` CL+TE / bogus TE / GET with body)
   * return immediately without buffering untrusted payloads.
   */
  function preflightFraming(
    method: string,
    url: string,
    headers: WebhookHeadersInput,
    isWebhookRoute: boolean,
  ): SyncResponseOutput | null {
    const headerRes = extractHeaderEntries(headers);

    // 1. Method checks FIRST (405 beats 413!)
    if (isWebhookRoute) {
      if (method !== "POST") {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 405,
            code: "method_not_allowed",
            title: "Method Not Allowed",
            detail: "Paymos webhook endpoints accept HTTP POST requests only.",
            extraHeaders: { Allow: "POST" },
          }),
        );
      }
    } else if (method !== "GET" && method !== "POST") {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "Paymos sync proxy supports HTTP GET and POST requests only.",
          extraHeaders: { Allow: allowMutations ? "GET, POST" : "GET" },
        }),
      );
    }

    const qIdx = typeof url === "string" ? url.indexOf("?") : -1;
    if (qIdx >= 0 && hasMethodOverrideQuery(url.slice(qIdx))) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "HTTP method override query parameters are not permitted.",
          extraHeaders: { Allow: isWebhookRoute ? "POST" : allowMutations ? "GET, POST" : "GET" },
        }),
      );
    }

    if (headerRes.ok) {
      const contentLengths: string[] = [];
      const transferEncodings: string[] = [];
      const contentEncodings: string[] = [];

      for (const [name, value] of headerRes.entries) {
        const lower = toAsciiLowerCase(name);
        if (METHOD_OVERRIDE_HEADERS.has(lower)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 405,
              code: "method_not_allowed",
              title: "Method Not Allowed",
              detail: "HTTP method override headers are not permitted.",
              extraHeaders: { Allow: isWebhookRoute ? "POST" : allowMutations ? "GET, POST" : "GET" },
            }),
          );
        }
        if (lower === "content-length") contentLengths.push(value);
        else if (lower === "transfer-encoding") transferEncodings.push(value);
        else if (lower === "content-encoding") contentEncodings.push(value);
      }

      // 2. 413 declared Content-Length cap BEFORE 415 Content-Encoding
      if (transferEncodings.length === 0 && contentLengths.length === 1) {
        const rawCl = contentLengths[0]!;
        if (!hasForbiddenHeaderChar(rawCl) && !rawCl.includes(",")) {
          const clStr = trimAsciiOws(rawCl);
          if (CONTENT_LENGTH_DIGITS_RE.test(clStr)) {
            const declared = Number(clStr);
            if (Number.isSafeInteger(declared) && declared > maxRequestBytes) {
              return toProblemOutput(
                buildProblemDetailsHttpResponse({
                  status: 413,
                  code: "payload_too_large",
                  title: "Payload Too Large",
                  detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
                  extraHeaders: { Connection: "close" },
                }),
              );
            }
          }
        }
      }

      // 3. 415 Content-Encoding BEFORE 400 framing checks
      if (contentEncodings.length > 0 && !isIdentityContentEncoding(contentEncodings)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 415,
            code: "unsupported_content_encoding",
            title: "Unsupported Media Type",
            detail: "Non-identity Content-Encoding is not supported.",
          }),
        );
      }

      // 4. 400 framing checks (CL+TE, TE, GET+TE/CL, invalid/duplicate CL)
      if (contentLengths.length > 0 && transferEncodings.length > 0) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "conflicting_framing_headers",
            title: "Bad Request",
            detail: "Content-Length and Transfer-Encoding headers must not coexist.",
          }),
        );
      }

      if (transferEncodings.length > 0) {
        if (method === "GET") {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "unexpected_request_body",
              title: "Bad Request",
              detail: "GET requests must not include Transfer-Encoding.",
            }),
          );
        }
        if (!isValidTransferEncodingHeader(transferEncodings)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_transfer_encoding",
              title: "Bad Request",
              detail: "Unsupported or malformed Transfer-Encoding header.",
            }),
          );
        }
      }

      if (contentLengths.length > 1) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_content_length",
            title: "Bad Request",
            detail: "Duplicate Content-Length headers are forbidden.",
          }),
        );
      }

      if (contentLengths.length === 1) {
        const rawCl = contentLengths[0]!;
        if (hasForbiddenHeaderChar(rawCl) || rawCl.includes(",")) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_content_length",
              title: "Bad Request",
              detail: "Invalid Content-Length header.",
            }),
          );
        }
        const clStr = trimAsciiOws(rawCl);
        if (!CONTENT_LENGTH_DIGITS_RE.test(clStr)) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_content_length",
              title: "Bad Request",
              detail: "Invalid Content-Length header.",
            }),
          );
        }
        const declared = Number(clStr);
        if (method === "GET" && declared > 0) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "unexpected_request_body",
              title: "Bad Request",
              detail: "GET requests must not include a request body.",
            }),
          );
        }
      }
    }

    return null;
  }

  async function handleWebhookRequestInternal(
    input: SyncRequestInput,
  ): Promise<SyncResponseOutput> {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_request",
          title: "Bad Request",
          detail: "Webhook request input must be a plain object.",
        }),
      );
    }

    // Method precedence BEFORE body encoding/sizing!
    if (input.method !== "POST") {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "Paymos webhook endpoints accept HTTP POST requests only.",
          extraHeaders: { Allow: "POST" },
        }),
      );
    }

    const qIdx = typeof input.url === "string" ? input.url.indexOf("?") : -1;
    if (qIdx >= 0 && hasMethodOverrideQuery(input.url.slice(qIdx))) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "HTTP method override query parameters are not permitted.",
          extraHeaders: { Allow: "POST" },
        }),
      );
    }

    const whHeaderRes = extractHeaderEntries(input.headers);
    if (whHeaderRes.ok) {
      for (const [name] of whHeaderRes.entries) {
        if (METHOD_OVERRIDE_HEADERS.has(toAsciiLowerCase(name))) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 405,
              code: "method_not_allowed",
              title: "Method Not Allowed",
              detail: "HTTP method override headers are not permitted.",
              extraHeaders: { Allow: "POST" },
            }),
          );
        }
      }
    }

    const encodedBody = encodeBoundedBody(input.body, maxRequestBytes);
    if (!encodedBody.ok) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: encodedBody.status,
          code: encodedBody.code,
          title: encodedBody.status === 413 ? "Payload Too Large" : "Bad Request",
          detail: encodedBody.detail,
          ...(encodedBody.status === 413 ? { extraHeaders: { Connection: "close" } } : {}),
        }),
      );
    }

    const verified = verifyWebhookHttpRequest({
      method: input.method,
      url: input.url,
      headers: input.headers,
      rawBody: encodedBody.bytes,
      secret: webhookSecretSnapshot,
      secondarySecret: secondaryWebhookSecretSnapshot,
      nowSeconds: nowSecondsFn ? nowSecondsFn() : undefined,
      toleranceSeconds: webhookToleranceSeconds,
      maxBodyBytes: maxRequestBytes,
    });

    if (!verified.ok) {
      return toProblemOutput(verified.response);
    }

    if (onWebhookEvent) {
      try {
        await onWebhookEvent(verified.event, {
          payloadSha256: verified.payloadSha256,
          matchedSecretIndex: verified.verification.matchedSecretIndex,
          timestamp: verified.verification.timestamp,
          skewSeconds: verified.verification.skewSeconds,
        });
      } catch {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 500,
            code: "webhook_handler_failed",
            title: "Internal Server Error",
            detail: "Webhook event processing failed.",
          }),
        );
      }
    }

    const ackPayload: Record<string, unknown> = {
      received: true,
      event_id: verified.event.event_id,
      event_type: verified.event.event_type,
      occurred_at: verified.event.occurred_at,
    };

    return Object.freeze({
      status: 200,
      headers: HARDENED_JSON_HEADERS,
      body: JSON.stringify(ackPayload),
    });
  }

  async function handleSyncRequestInternal(
    input: SyncRequestInput,
    allowAbsoluteUrl: boolean,
  ): Promise<SyncResponseOutput> {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_request",
          title: "Bad Request",
          detail: "Sync proxy request input must be a plain object.",
        }),
      );
    }

    const target = parseIncomingTarget(input.url, basePath, allowAbsoluteUrl);
    if (target.ok && target.path === webhookPath) {
      return handleWebhookRequestInternal(input);
    }

    // 1. Mandatory fail-closed merchant session / POS terminal authentication gate
    let authorized = false;
    try {
      authorized = typeof authenticate === "function" && (await authenticate(input)) === true;
    } catch {
      authorized = false;
    }
    if (!authorized) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 401,
          code: "unauthorized",
          title: "Unauthorized",
          detail: "Authentication is required to access the Paymos Dexie sync proxy.",
        }),
      );
    }

    // 2. Method whitelist & header syntax / framing validation
    if (input.method !== "GET" && input.method !== "POST") {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "Paymos sync proxy supports HTTP GET and POST requests only.",
          extraHeaders: { Allow: allowMutations ? "GET, POST" : "GET" },
        }),
      );
    }

    const headerResult = extractHeaderEntries(input.headers);
    if (!headerResult.ok) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "malformed_header",
          title: "Bad Request",
          detail: "Incoming HTTP headers are invalid.",
        }),
      );
    }

    const contentEncodings: string[] = [];
    const contentTypes: string[] = [];
    const contentLengths: string[] = [];
    const transferEncodings: string[] = [];

    for (const [name, value] of headerResult.entries) {
      if (!isValidHttpHeaderName(name)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_header_name",
            title: "Bad Request",
            detail: "HTTP header name violates RFC 9110 token syntax.",
          }),
        );
      }
      if (hasForbiddenHeaderChar(value)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "malformed_header",
            title: "Bad Request",
            detail: "HTTP header value contains disallowed characters.",
          }),
        );
      }
      const lower = toAsciiLowerCase(name);
      if (METHOD_OVERRIDE_HEADERS.has(lower)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 405,
            code: "method_not_allowed",
            title: "Method Not Allowed",
            detail: "HTTP method override headers are not permitted.",
            extraHeaders: { Allow: allowMutations ? "GET, POST" : "GET" },
          }),
        );
      }
      if (lower === "content-encoding") contentEncodings.push(value);
      else if (lower === "content-type") contentTypes.push(value);
      else if (lower === "content-length") contentLengths.push(value);
      else if (lower === "transfer-encoding") transferEncodings.push(value);
    }

    // 3. Target URL, multi-pass path safety, and route matching
    if (!target.ok) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: target.status,
          code: target.code,
          title: target.status === 404 ? "Not Found" : "Bad Request",
          detail: target.detail,
        }),
      );
    }

    if (hasMethodOverrideQuery(target.rawQuery)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: "HTTP method override query parameters are not permitted.",
          extraHeaders: { Allow: allowMutations ? "GET, POST" : "GET" },
        }),
      );
    }

    let safePath: string;
    try {
      safePath = assertSafeApiPath(target.path);
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_path",
          title: "Bad Request",
          detail: "Request path failed Paymos canonical path validation.",
        }),
      );
    }

    const matchedRoute = matchSyncRoute(safePath);
    if (matchedRoute === null) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 404,
          code: "route_not_found",
          title: "Not Found",
          detail: "Requested Paymos Merchant API route is not exposed by this Dexie sync proxy.",
        }),
      );
    }

    if (matchedRoute.isSandboxSimulation) {
      if (!allowSandboxSimulation || pair.environment !== "test") {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 403,
            code: "sandbox_simulation_disabled",
            title: "Forbidden",
            detail: "Sandbox simulation routes require test credentials and allowSandboxSimulation: true.",
          }),
        );
      }
    }

    if (!matchedRoute.allowedMethods.includes(input.method)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "method_not_allowed",
          title: "Method Not Allowed",
          detail: `HTTP ${input.method} is not allowed on this Paymos route.`,
          extraHeaders: { Allow: matchedRoute.allowedMethods.join(", ") },
        }),
      );
    }

    if (input.method === "POST" && !allowMutations) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 405,
          code: "mutations_disabled",
          title: "Method Not Allowed",
          detail: "This Paymos Dexie sync proxy is configured in read-only mode.",
          extraHeaders: { Allow: "GET" },
        }),
      );
    }

    // 4. Bounded body encoding (lone-surrogate & size check BEFORE Buffer.from), CE, CL/TE framing
    const encodedBody = encodeBoundedBody(input.body, maxRequestBytes);
    if (!encodedBody.ok) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: encodedBody.status,
          code: encodedBody.code,
          title: encodedBody.status === 413 ? "Payload Too Large" : "Bad Request",
          detail: encodedBody.detail,
          ...(encodedBody.status === 413 ? { extraHeaders: { Connection: "close" } } : {}),
        }),
      );
    }
    const bodyBuf = encodedBody.bytes;

    if (contentEncodings.length > 0 && !isIdentityContentEncoding(contentEncodings)) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 415,
          code: "unsupported_content_encoding",
          title: "Unsupported Media Type",
          detail: "Non-identity Content-Encoding is not supported.",
        }),
      );
    }

    if (contentLengths.length > 0 && transferEncodings.length > 0) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "conflicting_framing_headers",
          title: "Bad Request",
          detail: "Content-Length and Transfer-Encoding headers must not coexist.",
        }),
      );
    }

    if (transferEncodings.length > 0) {
      if (input.method === "GET") {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "unexpected_request_body",
            title: "Bad Request",
            detail: "GET requests must not include Transfer-Encoding.",
          }),
        );
      }
      if (!isValidTransferEncodingHeader(transferEncodings)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_transfer_encoding",
            title: "Bad Request",
            detail: "Unsupported or malformed Transfer-Encoding header.",
          }),
        );
      }
    }

    if (contentLengths.length > 1) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_content_length",
          title: "Bad Request",
          detail: "Duplicate Content-Length headers are forbidden.",
        }),
      );
    }

    if (contentLengths.length === 1) {
      const rawCl = contentLengths[0]!;
      if (rawCl.includes(",")) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_content_length",
            title: "Bad Request",
            detail: "Invalid Content-Length header.",
          }),
        );
      }
      const clStr = trimAsciiOws(rawCl);
      if (!CONTENT_LENGTH_DIGITS_RE.test(clStr)) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "invalid_content_length",
            title: "Bad Request",
            detail: "Invalid Content-Length header.",
          }),
        );
      }
      const declared = Number(clStr);
      if (declared > maxRequestBytes) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 413,
            code: "payload_too_large",
            title: "Payload Too Large",
            detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
            extraHeaders: { Connection: "close" },
          }),
        );
      }
      if (declared !== bodyBuf.byteLength) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 400,
            code: "content_length_mismatch",
            title: "Bad Request",
            detail: "Request body byte length does not match Content-Length header.",
          }),
        );
      }
    }

    if (input.method === "GET" && bodyBuf.byteLength > 0) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "unexpected_request_body",
          title: "Bad Request",
          detail: "GET requests must not include a request body.",
        }),
      );
    }

    let normalizedQuery: string;
    try {
      normalizedQuery = canonicalizeQuery(target.rawQuery);
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_query_string",
          title: "Bad Request",
          detail: "Query string failed canonical Paymos validation.",
        }),
      );
    }

    let outboundBody: Buffer | undefined;
    if (input.method === "POST") {
      if (bodyBuf.byteLength === 0) {
        if (!matchedRoute.allowEmptyPostBody) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: "invalid_json",
              title: "Bad Request",
              detail: "POST request requires a JSON object body.",
            }),
          );
        }
      } else {
        if (contentTypes.length !== 1 || !isJsonWebhookContentType(contentTypes[0])) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 415,
              code: "unsupported_media_type",
              title: "Unsupported Media Type",
              detail: "POST requests with a body must send Content-Type: application/json.",
            }),
          );
        }
        const parsedBody = parseStrictJsonObject(bodyBuf, maxRequestBytes);
        if (!parsedBody.ok) {
          return toProblemOutput(
            buildProblemDetailsHttpResponse({
              status: 400,
              code: parsedBody.reason,
              title: "Bad Request",
              detail: parsedBody.message,
            }),
          );
        }

        // Canonical wire fidelity checks on POST /v1/invoices & POST /v1/payment-channels
        if (matchedRoute.kind === "invoices_collection") {
          const pid = parsedBody.value.project_id;
          if (typeof pid !== "string" || !PROJECT_ID_RE.test(pid)) {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 400,
                code: "validation_failed",
                title: "Bad Request",
                detail: "Invoice creation requires a valid project_id (prj_*).",
                field: "project_id",
              }),
            );
          }
        } else if (matchedRoute.kind === "payment_channels_collection") {
          const rawNet = parsedBody.value.network;
          if (rawNet !== undefined && !isPaymosPaymentChannelNetwork(rawNet)) {
            return toProblemOutput(
              buildProblemDetailsHttpResponse({
                status: 400,
                code: "validation_failed",
                title: "Bad Request",
                detail:
                  "Payment Channels support 11 mainnet networks only (deposit-only NEAR and SUI are excluded).",
                field: "network",
              }),
            );
          }
        }

        outboundBody = bodyBuf;
      }
    }

    // 5. Sign canonical Paymos HMAC-SHA256 request & strip ALL browser headers (Authorization, Cookie, Host, etc.)
    let signed: ReturnType<typeof signPaymosRequest>;
    try {
      signed = signPaymosRequest({
        apiKey,
        apiSecret,
        timestamp: nowSecondsFn ? nowSecondsFn() : undefined,
        method: input.method,
        path: safePath,
        query: normalizedQuery,
        body: outboundBody,
      });
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 400,
          code: "invalid_request",
          title: "Bad Request",
          detail: "Request parameters could not be signed for the Paymos Merchant API.",
        }),
      );
    }

    const upstreamUrl = `${upstreamBaseUrl}${signed.path}${signed.query}`;
    const upstreamHeaders: Record<string, string> = {
      Authorization: signed.headers.Authorization,
      [PAYMOS_REQUEST_TIMESTAMP_HEADER]: signed.headers[PAYMOS_REQUEST_TIMESTAMP_HEADER],
      Accept: "application/json, application/problem+json",
      "User-Agent": PAYMOS_USER_AGENT,
    };
    if (outboundBody !== undefined) {
      upstreamHeaders["Content-Type"] = "application/json; charset=utf-8";
    }

    // 6. Execute upstream call with manual redirects & timeout
    let upstreamRes: Response;
    try {
      const fetchInit: RequestInit = {
        method: signed.method,
        headers: upstreamHeaders,
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
        ...(outboundBody !== undefined ? { body: new Uint8Array(outboundBody) } : {}),
      };
      upstreamRes = await fetchFn!(upstreamUrl, fetchInit);
    } catch {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 502,
          code: "upstream_unreachable",
          title: "Bad Gateway",
          detail: "Upstream Paymos API request failed or timed out.",
        }),
      );
    }

    if (upstreamRes.status >= 300 && upstreamRes.status <= 399) {
      if (upstreamRes.body && typeof upstreamRes.body.cancel === "function") {
        await upstreamRes.body.cancel().catch(() => {});
      }
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 502,
          code: "upstream_redirect_forbidden",
          title: "Bad Gateway",
          detail: "Upstream Paymos API returned an unexpected HTTP redirect.",
        }),
      );
    }

    const bounded = await readBoundedStream(upstreamRes, maxResponseBytes);
    if (!bounded.ok) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: 502,
          code:
            bounded.reason === "payload_too_large" ? "response_too_large" : "upstream_unreachable",
          title: "Bad Gateway",
          detail:
            bounded.reason === "payload_too_large"
              ? `Upstream Paymos response exceeded maximum allowed size (${maxResponseBytes} bytes).`
              : "Upstream Paymos API response stream terminated unexpectedly.",
        }),
      );
    }

    if (upstreamRes.status >= 200 && upstreamRes.status <= 299) {
      const strictParsed = parseStrictJsonValue(bounded.bytes, maxResponseBytes);
      if (!strictParsed.ok) {
        return toProblemOutput(
          buildProblemDetailsHttpResponse({
            status: 502,
            code: "invalid_upstream_json",
            title: "Bad Gateway",
            detail: "Upstream Paymos API returned invalid JSON.",
          }),
        );
      }
      return Object.freeze({
        status: upstreamRes.status,
        headers: HARDENED_JSON_HEADERS,
        body: strictParsed.jsonText,
      });
    }

    // 7. Map upstream error to sanitized RFC 9457 ProblemDetails preserving wire upstreamRes.status
    const safeWireStatus =
      upstreamRes.status >= 400 && upstreamRes.status <= 599 ? upstreamRes.status : 502;
    const upstreamProblem = parseProblemDetails(bounded.bytes, frozenRedactionSecrets, {
      maxBytes: maxResponseBytes,
    });
    if (upstreamProblem !== null) {
      return toProblemOutput(
        buildProblemDetailsHttpResponse({
          status: safeWireStatus,
          code: upstreamProblem.code ?? "upstream_error",
          title: upstreamProblem.title,
          detail: upstreamProblem.detail,
          type: upstreamProblem.type,
          field: upstreamProblem.field,
          errors: upstreamProblem.errors,
          instance: upstreamProblem.instance,
          traceId: upstreamProblem.trace_id,
          secrets: frozenRedactionSecrets,
        }),
      );
    }

    return toProblemOutput(
      buildProblemDetailsHttpResponse({
        status: safeWireStatus,
        code: "upstream_error",
        title: safeWireStatus >= 500 ? "Bad Gateway" : "Upstream Request Failed",
        detail: `Upstream Paymos API returned HTTP ${safeWireStatus}.`,
        secrets: frozenRedactionSecrets,
      }),
    );
  }

  async function runWebAdapter(
    request: Request,
    forceWebhook: boolean,
  ): Promise<Response> {
    try {
      const target = parseIncomingTarget(request.url, basePath, true);
      const isWebhookRoute = forceWebhook || (target.ok && target.path === webhookPath);

      const preflightError = preflightFraming(
        request.method,
        request.url,
        request.headers,
        isWebhookRoute,
      );
      if (preflightError !== null) {
        return new Response(preflightError.body, {
          status: preflightError.status,
          headers: preflightError.headers,
        });
      }

      let bodyBytes: Uint8Array | undefined;
      if (request.method !== "GET" && request.method !== "HEAD") {
        const bounded = await readBoundedStream(request as unknown as Response, maxRequestBytes);
        if (!bounded.ok) {
          const problem = buildProblemDetailsHttpResponse(
            bounded.reason === "payload_too_large"
              ? {
                  status: 413,
                  code: "payload_too_large",
                  title: "Payload Too Large",
                  detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
                  extraHeaders: { Connection: "close" },
                }
              : {
                  status: 400,
                  code: "invalid_body",
                  title: "Bad Request",
                  detail: "Unable to read request body stream.",
                },
          );
          return new Response(problem.body, {
            status: problem.status,
            headers: problem.headers,
          });
        }
        if (bounded.bytes.byteLength > 0) {
          bodyBytes = bounded.bytes;
        }
      }

      const input: SyncRequestInput = {
        method: request.method,
        url: request.url,
        headers: request.headers,
        body: bodyBytes,
      };
      const out = forceWebhook
        ? await handleWebhookRequestInternal(input)
        : await handleSyncRequestInternal(input, true);
      return new Response(out.body, {
        status: out.status,
        headers: out.headers,
      });
    } catch {
      const problem = buildProblemDetailsHttpResponse({
        status: 500,
        code: "internal_error",
        title: "Internal Server Error",
        detail: "Unexpected error while handling Paymos sync request.",
      });
      return new Response(problem.body, {
        status: problem.status,
        headers: problem.headers,
      });
    }
  }

  async function runNodeAdapter(
    req: IncomingMessage,
    res: ServerResponse,
    forceWebhook: boolean,
  ): Promise<void> {
    const cleanupErrorGuard = attachGetHeadErrorGuard(req);
    try {
      const method = req.method ?? "GET";
      const url = req.url ?? "/";
      const rawHeaders = collectNodeRawHeaders(req);

      const target = parseIncomingTarget(url, basePath, false);
      const isWebhookRoute = forceWebhook || (target.ok && target.path === webhookPath);

      const preflightError = preflightFraming(method, url, rawHeaders, isWebhookRoute);
      if (preflightError !== null) {
        writeSafeNodeResponse(res, preflightError.status, preflightError.headers, preflightError.body);
        return;
      }

      if (!forceWebhook && !target.ok) {
        const problem = buildProblemDetailsHttpResponse({
          status: target.status,
          code: target.code,
          title: target.status === 404 ? "Not Found" : "Bad Request",
          detail: target.detail,
        });
        writeSafeNodeResponse(res, problem.status, problem.headers, problem.body);
        return;
      }

      let bodyBytes: Buffer | undefined;
      if (method !== "GET" && method !== "HEAD") {
        const readRes = await readNodeRequestBody(req, maxRequestBytes);
        if (!readRes.ok) {
          const problem = buildProblemDetailsHttpResponse(
            readRes.reason === "payload_too_large"
              ? {
                  status: 413,
                  code: "payload_too_large",
                  title: "Payload Too Large",
                  detail: `Request payload exceeds maximum allowed size (${maxRequestBytes} bytes).`,
                  extraHeaders: { Connection: "close" },
                }
              : {
                  status: 400,
                  code: "invalid_body",
                  title: "Bad Request",
                  detail: "Unable to read request body stream.",
                },
          );
          writeSafeNodeResponse(res, problem.status, problem.headers, problem.body);
          return;
        }
        if (readRes.bytes.byteLength > 0) {
          bodyBytes = readRes.bytes;
        }
      }

      const input: SyncRequestInput = {
        method,
        url,
        headers: rawHeaders,
        body: bodyBytes,
      };
      const out = forceWebhook
        ? await handleWebhookRequestInternal(input)
        : await handleSyncRequestInternal(input, false);
      writeSafeNodeResponse(res, out.status, out.headers, out.body);
    } catch {
      const problem = buildProblemDetailsHttpResponse({
        status: 500,
        code: "internal_error",
        title: "Internal Server Error",
        detail: "Unexpected error while handling Paymos sync request.",
      });
      writeSafeNodeResponse(res, problem.status, problem.headers, problem.body);
    } finally {
      if (req.complete || req.destroyed) {
        cleanupErrorGuard();
      }
    }
  }

  return Object.freeze({
    baseUrl: upstreamBaseUrl,
    environment: pair.environment,
    webhookPath,
    handleSyncRequest: (input: SyncRequestInput) => handleSyncRequestInternal(input, true),
    handleWebhookRequest: handleWebhookRequestInternal,
    handleWebRequest: (request: Request) => runWebAdapter(request, false),
    handleWebhookWebRequest: (request: Request) => runWebAdapter(request, true),
    handleNodeRequest: (req: IncomingMessage, res: ServerResponse) =>
      runNodeAdapter(req, res, false),
    handleWebhookNodeRequest: (req: IncomingMessage, res: ServerResponse) =>
      runNodeAdapter(req, res, true),
  });
}
