/**
 * Pure, browser-safe & server-safe monotonic invoice reconciliation,
 * wire-record normalization, immutable `is_test` partition enforcement,
 * and `invoice.paid_late` terminal timestamp preservation.
 *
 * Zero DOM globals, zero Node built-ins.
 */

import {
  assertCheckoutUrl,
  canTransitionInvoiceStatus,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosTerminalInvoiceStatus,
  MAX_UNIX_TIMESTAMP_SECONDS,
  parseDecimalAmount,
  type PaymosInvoiceStatus,
} from "./catalog.js";
import type {
  PaymosInvoiceOrderInfo,
  PaymosInvoicePaymentInfo,
  PaymosInvoiceProductItem,
  PaymosInvoiceRecord,
  PaymosPaymentChannelRecord,
  PaymosReconcileWebhookEnvelope,
  PaymosUpsertInvoiceResult,
} from "./dexie-types.js";
import { PaymosPartitionConflictError } from "./problem-details.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
} from "./redactor.js";

const MAX_ID_LEN = 128;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const INVOICE_ID_RE = /^inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const PROJECT_ID_RE = /^prj_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;

const WEBHOOK_EVENT_TO_STATUS: Readonly<Record<string, PaymosInvoiceStatus>> = Object.freeze(
  Object.assign(Object.create(null) as Record<string, PaymosInvoiceStatus>, {
    "invoice.awaiting_payment": "awaiting_payment",
    "invoice.confirming": "confirming",
    "invoice.underpaid_waiting": "underpaid_waiting",
    "invoice.paid": "paid",
    "invoice.paid_over": "paid_over",
    "invoice.underpaid": "underpaid",
    "invoice.expired": "expired",
    "invoice.cancelled": "cancelled",
  }),
);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isValidUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= MAX_UNIX_TIMESTAMP_SECONDS
  );
}

function normalizeOptionalSafeString(value: unknown, maxLen = 256): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isWellFormedUtf8String(trimmed) ||
    containsControlChar(trimmed) ||
    containsAnchoredSecretPrefix(trimmed)
  ) {
    return undefined;
  }
  return trimmed;
}

/**
 * Validates an invoice (`inv_*`), project (`prj_*`), or payment-channel identifier safely,
 * rejecting embedded `".."`, controls, lone surrogates, and credential prefixes.
 */
export function assertValidRecordId(rawId: unknown, fieldName: string): string {
  if (
    typeof rawId !== "string" ||
    rawId.length === 0 ||
    rawId.length > MAX_ID_LEN ||
    rawId === "." ||
    rawId === ".." ||
    rawId.includes("..") ||
    containsControlChar(rawId) ||
    containsLoneSurrogate(rawId) ||
    containsAnchoredSecretPrefix(rawId)
  ) {
    throw new RangeError(`Invalid Paymos identifier for "${fieldName}".`);
  }
  if (fieldName === "invoice_id") {
    if (!INVOICE_ID_RE.test(rawId)) {
      throw new RangeError('Invalid Paymos invoice_id (must match canonical "inv_*" format).');
    }
    return rawId;
  }
  if (fieldName === "project_id" || fieldName === "projectId") {
    if (!PROJECT_ID_RE.test(rawId)) {
      throw new RangeError('Invalid Paymos project_id (must match canonical "prj_*" format).');
    }
    return rawId;
  }
  if (!SAFE_ID_RE.test(rawId)) {
    throw new RangeError(`Invalid Paymos identifier for "${fieldName}".`);
  }
  return rawId;
}

function assertStrictOptionalCurrency(
  rawCurrency: unknown,
  fieldName: string,
  cryptoOnly = false,
): string | undefined {
  if (rawCurrency === undefined || rawCurrency === null) return undefined;
  if (typeof rawCurrency !== "string") {
    throw new RangeError(`Invalid currency for "${fieldName}": expected canonical uppercase code.`);
  }
  if (cryptoOnly) {
    if (!isPaymosCryptoAsset(rawCurrency)) {
      throw new RangeError(
        `Unsupported Paymos crypto asset for "${fieldName}" (expected USDT, USDC, USD1, DAI, or gold-backed XAUT).`,
      );
    }
    return rawCurrency;
  }
  if (!isPaymosCurrency(rawCurrency)) {
    throw new RangeError(
      `Unsupported or non-canonical currency for "${fieldName}" (must be an exact uppercase Paymos currency code).`,
    );
  }
  return rawCurrency;
}

/** Validates invoice line items strictly per `contract.json` (`products_wire`). */
export function normalizeInvoiceProducts(
  rawProducts: unknown,
  currency?: string,
): readonly PaymosInvoiceProductItem[] | undefined {
  if (rawProducts === undefined || rawProducts === null) return undefined;
  if (!Array.isArray(rawProducts)) {
    throw new RangeError("products must be an array of line items when provided.");
  }
  if (rawProducts.length < 1 || rawProducts.length > 50) {
    throw new RangeError("products must contain between 1 and 50 items.");
  }

  if (currency !== undefined && !isPaymosCurrency(currency)) {
    throw new RangeError("products currency must be a canonical uppercase Paymos currency code.");
  }

  const items: PaymosInvoiceProductItem[] = [];
  for (const rawItem of rawProducts) {
    if (!isPlainRecord(rawItem)) {
      throw new RangeError("Each product item must be a plain object.");
    }
    if (
      typeof rawItem.title !== "string" ||
      rawItem.title.trim().length === 0 ||
      rawItem.title.length > 256 ||
      containsControlChar(rawItem.title) ||
      containsLoneSurrogate(rawItem.title)
    ) {
      throw new RangeError("Product item title must be a non-empty valid UTF-8 string.");
    }
    if (
      typeof rawItem.quantity !== "number" ||
      !Number.isSafeInteger(rawItem.quantity) ||
      rawItem.quantity < 1 ||
      rawItem.quantity > 1_000_000
    ) {
      throw new RangeError("Product item quantity must be a positive safe integer.");
    }
    if (
      typeof rawItem.unit_amount !== "string" ||
      rawItem.unit_amount.length > 39 ||
      !/^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/.test(rawItem.unit_amount)
    ) {
      throw new RangeError(
        "Product item unit_amount must be a canonical non-negative decimal string.",
      );
    }

    let description: string | undefined;
    if (rawItem.description !== undefined && rawItem.description !== null) {
      if (
        typeof rawItem.description !== "string" ||
        rawItem.description.length > 2_000 ||
        containsControlChar(rawItem.description) ||
        containsLoneSurrogate(rawItem.description)
      ) {
        throw new RangeError("Product item description must be a valid UTF-8 string.");
      }
      const trimmedDesc = rawItem.description.trim();
      if (trimmedDesc.length > 0) {
        description = trimmedDesc;
      }
    }

    items.push(
      Object.freeze({
        title: rawItem.title.trim(),
        ...(description !== undefined ? { description } : {}),
        quantity: rawItem.quantity,
        unit_amount: rawItem.unit_amount,
      }),
    );
  }
  return Object.freeze(items);
}

function normalizeOrderInfo(
  rawOrder: unknown,
  fallbackCurrency?: string,
): PaymosInvoiceOrderInfo | undefined {
  if (rawOrder === undefined || rawOrder === null) return undefined;
  if (!isPlainRecord(rawOrder)) {
    throw new RangeError("Invoice order must be a plain object.");
  }
  const externalId = normalizeOptionalSafeString(rawOrder.external_id, 128);
  const currency = assertStrictOptionalCurrency(rawOrder.currency, "order.currency");
  const resolvedCurrency = currency ?? fallbackCurrency;

  let amount: string | undefined;
  if (rawOrder.amount !== undefined && rawOrder.amount !== null) {
    if (typeof rawOrder.amount !== "string") {
      throw new RangeError("Invoice order.amount must be a decimal string, never a JS number.");
    }
    if (resolvedCurrency !== undefined) {
      const check = parseDecimalAmount(rawOrder.amount, resolvedCurrency);
      if (!check.valid) {
        throw new RangeError(`Invalid invoice order.amount: ${check.message}`);
      }
      amount = check.amount;
    } else if (/^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/.test(rawOrder.amount)) {
      amount = rawOrder.amount;
    } else {
      throw new RangeError("Invoice order.amount must be a canonical positive decimal string.");
    }
  }

  const products =
    rawOrder.products !== undefined && rawOrder.products !== null
      ? normalizeInvoiceProducts(rawOrder.products, resolvedCurrency)
      : undefined;

  if (
    externalId === undefined &&
    amount === undefined &&
    currency === undefined &&
    products === undefined
  ) {
    return undefined;
  }

  return Object.freeze({
    ...(externalId !== undefined ? { external_id: externalId } : {}),
    ...(amount !== undefined ? { amount } : {}),
    ...(currency !== undefined ? { currency } : {}),
    ...(products !== undefined ? { products } : {}),
  });
}

function normalizePaymentInfo(rawPayment: unknown): PaymosInvoicePaymentInfo | undefined {
  if (rawPayment === undefined || rawPayment === null) return undefined;
  if (!isPlainRecord(rawPayment)) {
    throw new RangeError("Invoice payment must be a plain object.");
  }
  const network = normalizeOptionalSafeString(rawPayment.network, 32);
  const currency = assertStrictOptionalCurrency(rawPayment.currency, "payment.currency", true);
  const address = normalizeOptionalSafeString(rawPayment.address, 256);
  const contractAddress = normalizeOptionalSafeString(rawPayment.contract_address, 256);
  const txHash = normalizeOptionalSafeString(rawPayment.tx_hash, 256);

  let expected: string | undefined;
  if (rawPayment.expected !== undefined && rawPayment.expected !== null) {
    if (typeof rawPayment.expected !== "string") {
      throw new RangeError("Invoice payment.expected must be a decimal string, never a JS number.");
    }
    if (currency !== undefined) {
      const check = parseDecimalAmount(rawPayment.expected, currency);
      if (!check.valid) {
        throw new RangeError(`Invalid invoice payment.expected: ${check.message}`);
      }
      expected = check.amount;
    } else if (/^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/.test(rawPayment.expected)) {
      expected = rawPayment.expected;
    } else {
      throw new RangeError("Invoice payment.expected must be a canonical decimal string.");
    }
  }

  let received: string | undefined;
  if (rawPayment.received !== undefined && rawPayment.received !== null) {
    if (typeof rawPayment.received !== "string") {
      throw new RangeError("Invoice payment.received must be a decimal string, never a JS number.");
    }
    if (currency !== undefined) {
      const check = parseDecimalAmount(rawPayment.received, currency);
      if (!check.valid) {
        throw new RangeError(`Invalid invoice payment.received: ${check.message}`);
      }
      received = check.amount;
    } else if (/^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/.test(rawPayment.received)) {
      received = rawPayment.received;
    } else {
      throw new RangeError("Invoice payment.received must be a canonical decimal string.");
    }
  }

  if (
    network === undefined &&
    currency === undefined &&
    address === undefined &&
    contractAddress === undefined &&
    expected === undefined &&
    received === undefined &&
    txHash === undefined
  ) {
    return undefined;
  }

  return Object.freeze({
    ...(network !== undefined ? { network } : {}),
    ...(currency !== undefined ? { currency } : {}),
    ...(address !== undefined ? { address } : {}),
    ...(contractAddress !== undefined ? { contract_address: contractAddress } : {}),
    ...(expected !== undefined ? { expected } : {}),
    ...(received !== undefined ? { received } : {}),
    ...(txHash !== undefined ? { tx_hash: txHash } : {}),
  });
}

/**
 * Normalizes and strictly validates a raw Paymos invoice payload into a canonical
 * {@link PaymosInvoiceRecord}.
 *
 * Enforces:
 * - Valid `inv_*` `invoice_id`, optional `prj_*` `project_id`, canonical 9-state wire
 *   `status`, strict boolean `is_test`.
 * - Canonical uppercase currencies and fixed-decimal string amounts only (zero floats).
 * - Strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}`
 *   and `https://pay.paymos.io/i/{id}`) bound to `invoice_id`.
 * - `paid_late_at` permitted strictly on terminal `"expired"` or `"underpaid"` invoices.
 */
export function normalizePaymosInvoiceRecord(
  raw: Readonly<Record<string, unknown>>,
  nowUnixSeconds: number,
  options?: { readonly lastEventId?: string | undefined } | null,
): PaymosInvoiceRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Invoice payload must be a plain object.");
  }

  const invoiceId = assertValidRecordId(raw.invoice_id, "invoice_id");
  if (!isPaymosInvoiceStatus(raw.status)) {
    throw new RangeError("Unsupported Paymos invoice status.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Invoice payload must include strict boolean field is_test.");
  }

  const projectId =
    raw.project_id !== undefined && raw.project_id !== null
      ? assertValidRecordId(raw.project_id, "project_id")
      : undefined;

  const topCurrency = assertStrictOptionalCurrency(raw.currency, "currency");
  const order = normalizeOrderInfo(raw.order, topCurrency);
  const payment = normalizePaymentInfo(raw.payment);

  const externalOrderId =
    normalizeOptionalSafeString(raw.external_order_id, 128) ?? order?.external_id;

  const currency = topCurrency ?? order?.currency ?? payment?.currency;

  let amount: string | undefined;
  if (raw.amount !== undefined && raw.amount !== null) {
    if (typeof raw.amount !== "string") {
      throw new RangeError("Invoice amount must be a canonical decimal string, never a JS float.");
    }
    if (currency !== undefined) {
      const check = parseDecimalAmount(raw.amount, currency);
      if (!check.valid) {
        throw new RangeError(`Invalid invoice amount: ${check.message}`);
      }
      amount = check.amount;
    } else if (/^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/.test(raw.amount)) {
      amount = raw.amount;
    } else {
      throw new RangeError("Invoice amount must be a canonical decimal string.");
    }
  } else {
    amount = order?.amount ?? payment?.expected;
  }

  let validatedPaymentUrl: string | undefined;
  let validatedCheckoutUrl: string | undefined;

  if (raw.payment_url !== undefined && raw.payment_url !== null) {
    const checked = assertCheckoutUrl(raw.payment_url, invoiceId);
    validatedPaymentUrl = checked.url;
  }
  if (raw.hosted_checkout_url !== undefined && raw.hosted_checkout_url !== null) {
    const checked = assertCheckoutUrl(raw.hosted_checkout_url, invoiceId);
    validatedCheckoutUrl = checked.url;
  }

  if (validatedCheckoutUrl === undefined && validatedPaymentUrl !== undefined) {
    validatedCheckoutUrl = validatedPaymentUrl;
  }
  if (validatedPaymentUrl === undefined && validatedCheckoutUrl !== undefined) {
    validatedPaymentUrl = validatedCheckoutUrl;
  }

  const createdAt = isValidUnixSeconds(raw.created_at) ? raw.created_at : nowUnixSeconds;
  const updatedAt = isValidUnixSeconds(raw.updated_at) ? raw.updated_at : createdAt;
  const expiresAt = isValidUnixSeconds(raw.expires_at) ? raw.expires_at : undefined;

  let paidLateAt: number | undefined;
  if (raw.paid_late_at !== undefined && raw.paid_late_at !== null) {
    if (!isValidUnixSeconds(raw.paid_late_at)) {
      throw new RangeError("Invoice paid_late_at must be a positive Unix timestamp in seconds.");
    }
    if (raw.status !== "expired" && raw.status !== "underpaid") {
      throw new RangeError(
        'Invoice paid_late_at is only valid on terminal "expired" or "underpaid" invoices.',
      );
    }
    paidLateAt = raw.paid_late_at;
  }

  const lastEventId =
    normalizeOptionalSafeString(options?.lastEventId ?? raw.last_event_id, 256);

  const isFinal =
    typeof raw.is_final === "boolean" ? raw.is_final : isPaymosTerminalInvoiceStatus(raw.status);

  return Object.freeze({
    invoice_id: invoiceId,
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(externalOrderId !== undefined ? { external_order_id: externalOrderId } : {}),
    status: raw.status,
    is_final: isFinal || isPaymosTerminalInvoiceStatus(raw.status),
    is_test: raw.is_test,
    ...(amount !== undefined ? { amount } : {}),
    ...(currency !== undefined ? { currency } : {}),
    ...(validatedPaymentUrl !== undefined ? { payment_url: validatedPaymentUrl } : {}),
    ...(validatedCheckoutUrl !== undefined ? { hosted_checkout_url: validatedCheckoutUrl } : {}),
    ...(order !== undefined ? { order } : {}),
    ...(payment !== undefined ? { payment } : {}),
    created_at: createdAt,
    updated_at: Math.max(createdAt, updatedAt),
    ...(expiresAt !== undefined ? { expires_at: expiresAt } : {}),
    ...(paidLateAt !== undefined ? { paid_late_at: paidLateAt } : {}),
    ...(lastEventId !== undefined ? { last_event_id: lastEventId } : {}),
    synced_at: nowUnixSeconds,
  });
}

function mergePaymentInfo(
  existing: PaymosInvoicePaymentInfo | undefined,
  incoming: PaymosInvoicePaymentInfo | undefined,
): PaymosInvoicePaymentInfo | undefined {
  if (existing === undefined) return incoming;
  if (incoming === undefined) return existing;
  return Object.freeze({
    ...(existing.network !== undefined ? { network: existing.network } : {}),
    ...(incoming.network !== undefined ? { network: incoming.network } : {}),
    ...(existing.currency !== undefined ? { currency: existing.currency } : {}),
    ...(incoming.currency !== undefined ? { currency: incoming.currency } : {}),
    ...(existing.address !== undefined ? { address: existing.address } : {}),
    ...(incoming.address !== undefined ? { address: incoming.address } : {}),
    ...(existing.contract_address !== undefined
      ? { contract_address: existing.contract_address }
      : {}),
    ...(incoming.contract_address !== undefined
      ? { contract_address: incoming.contract_address }
      : {}),
    ...(existing.expected !== undefined ? { expected: existing.expected } : {}),
    ...(incoming.expected !== undefined ? { expected: incoming.expected } : {}),
    ...(existing.received !== undefined ? { received: existing.received } : {}),
    ...(incoming.received !== undefined ? { received: incoming.received } : {}),
    ...(existing.tx_hash !== undefined ? { tx_hash: existing.tx_hash } : {}),
    ...(incoming.tx_hash !== undefined ? { tx_hash: incoming.tx_hash } : {}),
  });
}

function mergeOrderInfo(
  existing: PaymosInvoiceOrderInfo | undefined,
  incoming: PaymosInvoiceOrderInfo | undefined,
): PaymosInvoiceOrderInfo | undefined {
  if (existing === undefined) return incoming;
  if (incoming === undefined) return existing;
  return Object.freeze({
    ...(existing.external_id !== undefined ? { external_id: existing.external_id } : {}),
    ...(incoming.external_id !== undefined ? { external_id: incoming.external_id } : {}),
    ...(existing.amount !== undefined ? { amount: existing.amount } : {}),
    ...(incoming.amount !== undefined ? { amount: incoming.amount } : {}),
    ...(existing.currency !== undefined ? { currency: existing.currency } : {}),
    ...(incoming.currency !== undefined ? { currency: incoming.currency } : {}),
    ...(existing.products !== undefined ? { products: existing.products } : {}),
    ...(incoming.products !== undefined ? { products: incoming.products } : {}),
  });
}

function orderInfoEquals(
  a: PaymosInvoiceOrderInfo | undefined,
  b: PaymosInvoiceOrderInfo | undefined,
): boolean {
  if (a === b) return true;
  if (a === undefined || b === undefined) return false;
  return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * Reconciles an incoming normalized invoice snapshot against an existing local
 * IndexedDB invoice record using strict Paymos monotonic state rules:
 * - Throws {@link PaymosPartitionConflictError} if `is_test` flips.
 * - Never downgrades settled (`paid`/`paid_over`) or terminal (`underpaid`/`expired`/`cancelled`)
 *   statuses back to open states, and never rolls `confirming` back to `awaiting_payment`.
 * - Preserves `paid_late_at` monotonically once recorded.
 */
export function reconcileInvoiceRecord(
  existing: PaymosInvoiceRecord | undefined,
  incoming: PaymosInvoiceRecord,
): PaymosUpsertInvoiceResult {
  if (existing === undefined) {
    return Object.freeze({
      applied: true,
      created: true,
      reason: "created",
      invoice: incoming,
    });
  }

  if (existing.is_test !== incoming.is_test) {
    throw new PaymosPartitionConflictError(
      existing.invoice_id,
      existing.is_test,
      incoming.is_test,
    );
  }

  if (
    incoming.last_event_id !== undefined &&
    existing.last_event_id !== undefined &&
    incoming.last_event_id === existing.last_event_id
  ) {
    return Object.freeze({
      applied: false,
      created: false,
      reason: "duplicate_event",
      invoice: existing,
    });
  }

  if (!canTransitionInvoiceStatus(existing.status, incoming.status)) {
    return Object.freeze({
      applied: false,
      created: false,
      reason: "monotonic_status_preserved",
      invoice: existing,
    });
  }

  const mergedOrder = mergeOrderInfo(existing.order, incoming.order);
  const mergedPayment = mergePaymentInfo(existing.payment, incoming.payment);
  const mergedPaidLateAt =
    existing.paid_late_at !== undefined && incoming.paid_late_at !== undefined
      ? Math.min(existing.paid_late_at, incoming.paid_late_at)
      : incoming.paid_late_at ?? existing.paid_late_at;

  const projectId = incoming.project_id ?? existing.project_id;
  const externalOrderId = incoming.external_order_id ?? existing.external_order_id;
  const amount = incoming.amount ?? existing.amount;
  const currency = incoming.currency ?? existing.currency;
  const paymentUrl = incoming.payment_url ?? existing.payment_url;
  const hostedCheckoutUrl = incoming.hosted_checkout_url ?? existing.hosted_checkout_url;
  const expiresAt = incoming.expires_at ?? existing.expires_at;
  const lastEventId = incoming.last_event_id ?? existing.last_event_id;

  const merged: PaymosInvoiceRecord = Object.freeze({
    invoice_id: existing.invoice_id,
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(externalOrderId !== undefined ? { external_order_id: externalOrderId } : {}),
    status: incoming.status,
    is_final: existing.is_final || incoming.is_final || isPaymosTerminalInvoiceStatus(incoming.status),
    is_test: existing.is_test,
    ...(amount !== undefined ? { amount } : {}),
    ...(currency !== undefined ? { currency } : {}),
    ...(paymentUrl !== undefined ? { payment_url: paymentUrl } : {}),
    ...(hostedCheckoutUrl !== undefined ? { hosted_checkout_url: hostedCheckoutUrl } : {}),
    ...(mergedOrder !== undefined ? { order: mergedOrder } : {}),
    ...(mergedPayment !== undefined ? { payment: mergedPayment } : {}),
    created_at: Math.min(existing.created_at, incoming.created_at),
    updated_at: Math.max(existing.updated_at, incoming.updated_at),
    ...(expiresAt !== undefined ? { expires_at: expiresAt } : {}),
    ...(mergedPaidLateAt !== undefined ? { paid_late_at: mergedPaidLateAt } : {}),
    ...(lastEventId !== undefined ? { last_event_id: lastEventId } : {}),
    synced_at: Math.max(existing.synced_at, incoming.synced_at),
  });

  const changed =
    merged.status !== existing.status ||
    merged.is_final !== existing.is_final ||
    merged.project_id !== existing.project_id ||
    merged.external_order_id !== existing.external_order_id ||
    merged.amount !== existing.amount ||
    merged.currency !== existing.currency ||
    merged.updated_at !== existing.updated_at ||
    merged.expires_at !== existing.expires_at ||
    merged.paid_late_at !== existing.paid_late_at ||
    merged.last_event_id !== existing.last_event_id ||
    merged.payment_url !== existing.payment_url ||
    merged.hosted_checkout_url !== existing.hosted_checkout_url ||
    !orderInfoEquals(merged.order, existing.order) ||
    merged.payment?.network !== existing.payment?.network ||
    merged.payment?.currency !== existing.payment?.currency ||
    merged.payment?.address !== existing.payment?.address ||
    merged.payment?.contract_address !== existing.payment?.contract_address ||
    merged.payment?.expected !== existing.payment?.expected ||
    merged.payment?.received !== existing.payment?.received ||
    merged.payment?.tx_hash !== existing.payment?.tx_hash;

  return Object.freeze({
    applied: changed,
    created: false,
    reason: changed ? "updated" : "unchanged",
    invoice: changed ? merged : existing,
  });
}

/**
 * Reconciles a verified Paymos `invoice.*` webhook event envelope against an
 * existing local invoice record.
 *
 * Special Paymos `invoice.paid_late` invariants:
 * - Rejects corrupt `invoice.paid_late` carrying `data.status` other than `"expired"` or `"underpaid"`.
 * - Preserves terminal `"expired"` or `"underpaid"` status unchanged and records `paid_late_at`.
 * - Monotonically advances open invoices (`awaiting_client`, `awaiting_payment`, `confirming`,
 *   `underpaid_waiting`) to terminal `"expired"` or `"underpaid"` with `paid_late_at`.
 * - Refuses to alter already-settled (`"paid"`, `"paid_over"`) or `"cancelled"` invoices.
 * - Enforces immutable `is_test` partition protection.
 */
export function reconcileInvoiceWebhookEnvelope(
  existing: PaymosInvoiceRecord | undefined,
  event: PaymosReconcileWebhookEnvelope,
  nowUnixSeconds: number,
): PaymosUpsertInvoiceResult {
  if (!isPlainRecord(event) || !isPlainRecord(event.data)) {
    throw new RangeError("Webhook event envelope must be a plain object with a data object.");
  }
  const eventId = normalizeOptionalSafeString(event.event_id, 256);
  if (eventId === undefined) {
    throw new RangeError("Webhook event envelope is missing a valid event_id.");
  }
  if (!isValidUnixSeconds(event.occurred_at)) {
    throw new RangeError("Webhook event envelope is missing a valid occurred_at Unix timestamp.");
  }

  const data = event.data;
  const invoiceId = assertValidRecordId(data.invoice_id, "invoice_id");
  const isTest = typeof data.is_test === "boolean" ? data.is_test : existing?.is_test;
  if (typeof isTest !== "boolean") {
    throw new RangeError("Invoice webhook payload must include strict boolean field is_test.");
  }

  if (existing !== undefined && existing.is_test !== isTest) {
    throw new PaymosPartitionConflictError(invoiceId, existing.is_test, isTest);
  }

  if (existing !== undefined && existing.last_event_id === eventId) {
    return Object.freeze({
      applied: false,
      created: false,
      reason: "duplicate_event",
      invoice: existing,
    });
  }

  if (event.event_type === "invoice.paid_late") {
    if (
      data.status !== undefined &&
      data.status !== null &&
      data.status !== "expired" &&
      data.status !== "underpaid"
    ) {
      throw new RangeError(
        'invoice.paid_late payload cannot carry a status other than "expired" or "underpaid".',
      );
    }

    const paidLateAt = isValidUnixSeconds(data.paid_late_at) ? data.paid_late_at : event.occurred_at;
    const incomingPayment = normalizePaymentInfo(data.payment);

    if (existing !== undefined) {
      if (
        existing.status === "paid" ||
        existing.status === "paid_over" ||
        existing.status === "cancelled"
      ) {
        return Object.freeze({
          applied: false,
          created: false,
          reason: "monotonic_status_preserved",
          invoice: existing,
        });
      }

      const resolvedStatus: "expired" | "underpaid" =
        existing.status === "expired" || existing.status === "underpaid"
          ? existing.status
          : data.status === "expired" || data.status === "underpaid"
            ? data.status
            : existing.status === "underpaid_waiting"
              ? "underpaid"
              : "expired";

      const mergedPayment = mergePaymentInfo(existing.payment, incomingPayment);
      const updated: PaymosInvoiceRecord = Object.freeze({
        ...existing,
        status: resolvedStatus,
        is_final: true,
        paid_late_at:
          existing.paid_late_at !== undefined
            ? Math.min(existing.paid_late_at, paidLateAt)
            : paidLateAt,
        updated_at: Math.max(existing.updated_at, event.occurred_at),
        last_event_id: eventId,
        synced_at: nowUnixSeconds,
        ...(mergedPayment !== undefined ? { payment: mergedPayment } : {}),
      });

      return Object.freeze({
        applied: true,
        created: false,
        reason: "paid_late_recorded",
        invoice: updated,
      });
    }

    const lateStatus =
      data.status === "expired" || data.status === "underpaid" ? data.status : undefined;
    if (lateStatus === undefined) {
      throw new RangeError(
        'invoice.paid_late requires an existing open/expired/underpaid invoice or explicit data.status of "expired" or "underpaid".',
      );
    }

    const created = normalizePaymosInvoiceRecord(
      {
        ...data,
        invoice_id: invoiceId,
        status: lateStatus,
        is_final: true,
        is_test: isTest,
        paid_late_at: paidLateAt,
        updated_at: isValidUnixSeconds(data.updated_at) ? data.updated_at : event.occurred_at,
        created_at: isValidUnixSeconds(data.created_at) ? data.created_at : event.occurred_at,
      },
      nowUnixSeconds,
      { lastEventId: eventId },
    );

    return Object.freeze({
      applied: true,
      created: true,
      reason: "paid_late_recorded",
      invoice: created,
    });
  }

  const hasMapped =
    typeof event.event_type === "string" &&
    Object.prototype.hasOwnProperty.call(WEBHOOK_EVENT_TO_STATUS, event.event_type);
  const mappedStatus = hasMapped ? WEBHOOK_EVENT_TO_STATUS[event.event_type] : undefined;
  if (mappedStatus === undefined) {
    throw new RangeError("Unsupported invoice webhook event_type for invoice ledger reconciliation.");
  }

  if (data.status !== undefined && data.status !== mappedStatus) {
    throw new RangeError("Webhook data.status conflicts with event_type.");
  }

  const normalizedIncoming = normalizePaymosInvoiceRecord(
    {
      ...data,
      invoice_id: invoiceId,
      status: mappedStatus,
      is_test: isTest,
      updated_at: isValidUnixSeconds(data.updated_at) ? data.updated_at : event.occurred_at,
      created_at: isValidUnixSeconds(data.created_at) ? data.created_at : event.occurred_at,
    },
    nowUnixSeconds,
    { lastEventId: eventId },
  );

  return reconcileInvoiceRecord(existing, normalizedIncoming);
}

/**
 * Normalizes and validates a Paymos payment channel payload, enforcing canonical
 * 11 Payment Channel networks (rejecting deposit-only `NEAR` and `SUI`) and immutable
 * `is_test` partition protection when updating an existing local record.
 */
export function normalizePaymosPaymentChannelRecord(
  raw: Readonly<Record<string, unknown>>,
  nowUnixSeconds: number,
  existing?: PaymosPaymentChannelRecord,
): PaymosPaymentChannelRecord {
  if (!isPlainRecord(raw)) {
    throw new RangeError("Payment channel payload must be a plain object.");
  }

  const channelId = assertValidRecordId(raw.id ?? raw.channel_id ?? raw.payment_channel_id, "channel_id");
  const status = normalizeOptionalSafeString(raw.status, 64);
  if (status === undefined) {
    throw new RangeError("Payment channel payload must include a valid status.");
  }
  if (typeof raw.is_test !== "boolean") {
    throw new RangeError("Payment channel payload must include strict boolean field is_test.");
  }

  if (existing !== undefined && existing.is_test !== raw.is_test) {
    throw new PaymosPartitionConflictError(channelId, existing.is_test, raw.is_test);
  }

  const projectId =
    raw.project_id !== undefined && raw.project_id !== null
      ? assertValidRecordId(raw.project_id, "project_id")
      : existing?.project_id;
  const externalId = normalizeOptionalSafeString(raw.external_id, 128) ?? existing?.external_id;
  const currency =
    assertStrictOptionalCurrency(raw.currency, "payment_channel.currency", true) ??
    existing?.currency;
  const rawNetwork = raw.network;
  let network: string | undefined = existing?.network;
  if (rawNetwork !== undefined && rawNetwork !== null) {
    if (!isPaymosPaymentChannelNetwork(rawNetwork)) {
      throw new RangeError(
        "Unsupported Paymos Payment Channel network (11 mainnet networks only; deposit-only NEAR and SUI are excluded).",
      );
    }
    network = rawNetwork;
  }
  const address = normalizeOptionalSafeString(raw.address, 256) ?? existing?.address;
  const memo = normalizeOptionalSafeString(raw.memo, 256) ?? existing?.memo;

  const createdAt = isValidUnixSeconds(raw.created_at)
    ? raw.created_at
    : existing?.created_at ?? nowUnixSeconds;
  const updatedAt = isValidUnixSeconds(raw.updated_at)
    ? raw.updated_at
    : Math.max(createdAt, existing?.updated_at ?? nowUnixSeconds);

  return Object.freeze({
    channel_id: channelId,
    ...(projectId !== undefined ? { project_id: projectId } : {}),
    ...(externalId !== undefined ? { external_id: externalId } : {}),
    status,
    is_test: raw.is_test,
    ...(currency !== undefined ? { currency } : {}),
    ...(network !== undefined ? { network } : {}),
    ...(address !== undefined ? { address } : {}),
    ...(memo !== undefined ? { memo } : {}),
    created_at: existing !== undefined ? Math.min(existing.created_at, createdAt) : createdAt,
    updated_at: existing !== undefined ? Math.max(existing.updated_at, updatedAt) : updatedAt,
    synced_at: nowUnixSeconds,
  });
}
