/**
 * Zero-dependency structural TypeScript definitions for Dexie.js v3/v4
 * compatibility and Paymos IndexedDB ledger/outbox/channel records.
 *
 * Emits ZERO `dexie`, `node:*`, `Buffer`, or `process` imports so browser
 * consumers compile cleanly under `--strict --exactOptionalPropertyTypes --skipLibCheck false`
 * with or without `dexie` installed.
 */

import type {
  PaymosCurrency,
  PaymosCryptoAsset,
  PaymosDepositNetwork,
  PaymosInvoiceStatus,
  PaymosPaymentChannelNetwork,
} from "./catalog.js";

/** IndexedDB key value compatible with Dexie v3/v4 `IndexableType`. */
export type DexieIndexKey = string | number | (string | number)[];

/** Structural Dexie `Collection<T>` subset used by `dexie-paymos`. */
export interface DexieCollectionLike<T = unknown> {
  toArray(): PromiseLike<T[]>;
  first(): PromiseLike<T | undefined>;
  count(): PromiseLike<number>;
  limit(n: number): DexieCollectionLike<T>;
  reverse(): DexieCollectionLike<T>;
}

/** Structural Dexie `WhereClause<T>` subset used by `dexie-paymos`. */
export interface DexieWhereClauseLike<T = unknown> {
  equals(key: DexieIndexKey): DexieCollectionLike<T>;
  below(upperBound: string | number): DexieCollectionLike<T>;
  belowOrEqual(upperBound: string | number): DexieCollectionLike<T>;
  above(lowerBound: string | number): DexieCollectionLike<T>;
  aboveOrEqual(lowerBound: string | number): DexieCollectionLike<T>;
}

/** Structural Dexie `Table<T, TKey>` subset compatible with Dexie v3 and v4. */
export interface DexieTableLike<T = unknown, TKey = string> {
  readonly name: string;
  get(key: TKey): PromiseLike<T | undefined>;
  put(item: T, key?: TKey): PromiseLike<TKey>;
  delete(key: TKey): PromiseLike<void>;
  toArray(): PromiseLike<T[]>;
  count(): PromiseLike<number>;
  where(index: string): DexieWhereClauseLike<T>;
  orderBy?(index: string): DexieCollectionLike<T>;
  hook?: unknown;
}

/** Structural Dexie `Version` subset used for schema declaration. */
export interface DexieVersionLike {
  stores(schema: Record<string, string | null>): unknown;
}

/** Structural Dexie database interface compatible with real `Dexie` v3 and v4 instances. */
export interface DexieLike {
  readonly name: string;
  version(versionNumber: number): DexieVersionLike;
  table<T = unknown, TKey = string>(tableName: string): DexieTableLike<T, TKey>;
  isOpen?(): boolean;
  open?(): PromiseLike<unknown>;
  close?(): void;
}

/** Standard Dexie.js addon callback accepted by `new Dexie(name, { addons: [addon] })`. */
export type DexieAddonFunction = (db: DexieLike) => void;

/** Numeric representation of `is_test` inside IndexedDB compound keys (`[is_test+status]`). */
export type IndexedIsTestFlag = 0 | 1;

/** Browser-safe Fetch signature used for merchant BFF proxy communication. */
export type BrowserFetchLike = (input: string, init?: RequestInit) => Promise<Response>;

/** Canonical Paymos invoice line item (`contract.json` `products_wire`). */
export interface PaymosInvoiceProductItem {
  readonly title: string;
  readonly description?: string | undefined;
  readonly quantity: number;
  readonly unit_amount: string;
}

/** Canonical Paymos invoice order metadata. */
export interface PaymosInvoiceOrderInfo {
  readonly external_id?: string | undefined;
  readonly amount?: string | undefined;
  readonly currency?: string | undefined;
  readonly products?: readonly PaymosInvoiceProductItem[] | undefined;
}

/** Canonical Paymos invoice on-chain payment metadata. */
export interface PaymosInvoicePaymentInfo {
  readonly network?: PaymosDepositNetwork | string | undefined;
  readonly currency?: PaymosCryptoAsset | string | undefined;
  readonly address?: string | undefined;
  readonly contract_address?: string | undefined;
  readonly expected?: string | undefined;
  readonly received?: string | undefined;
  readonly tx_hash?: string | undefined;
}

/** Stored Paymos invoice record in IndexedDB (`paymosInvoices` table). */
export interface PaymosInvoiceRecord {
  readonly invoice_id: string;
  readonly project_id?: string | undefined;
  readonly external_order_id?: string | undefined;
  readonly status: PaymosInvoiceStatus;
  readonly is_final: boolean;
  readonly is_test: boolean;
  readonly amount?: string | undefined;
  readonly currency?: PaymosCurrency | string | undefined;
  readonly payment_url?: string | undefined;
  readonly hosted_checkout_url?: string | undefined;
  readonly order?: PaymosInvoiceOrderInfo | undefined;
  readonly payment?: PaymosInvoicePaymentInfo | undefined;
  readonly created_at: number;
  readonly updated_at: number;
  readonly expires_at?: number | undefined;
  readonly paid_late_at?: number | undefined;
  readonly last_event_id?: string | undefined;
  readonly synced_at: number;
}

/** Offline POS outbox item lifecycle status. */
export type PaymosOutboxStatus = "pending" | "synced" | "failed";

/** Stored offline POS invoice outbox record in IndexedDB (`paymosOutbox` table). */
export interface PaymosOutboxRecord {
  readonly outbox_id: string;
  readonly external_order_id: string;
  readonly project_id: string;
  readonly amount: string;
  readonly currency: PaymosCurrency;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly products?: readonly PaymosInvoiceProductItem[] | undefined;
  readonly status: PaymosOutboxStatus;
  readonly is_test: boolean;
  readonly attempts: number;
  readonly last_error_code?: string | undefined;
  readonly last_error_detail?: string | undefined;
  readonly last_http_status?: number | undefined;
  readonly invoice_id?: string | undefined;
  readonly hosted_checkout_url?: string | undefined;
  readonly created_at: number;
  readonly updated_at: number;
  readonly next_retry_at?: number | undefined;
}

/** Stored Paymos payment channel record in IndexedDB (`paymosPaymentChannels` table). */
export interface PaymosPaymentChannelRecord {
  readonly channel_id: string;
  readonly project_id?: string | undefined;
  readonly external_id?: string | undefined;
  readonly status: string;
  readonly is_test: boolean;
  readonly currency?: PaymosCryptoAsset | string | undefined;
  readonly network?: PaymosPaymentChannelNetwork | string | undefined;
  readonly address?: string | undefined;
  readonly memo?: string | undefined;
  readonly created_at: number;
  readonly updated_at: number;
  readonly synced_at: number;
}

/** Input to enqueue a new offline POS invoice creation request in `paymosOutbox`. */
export interface EnqueueInvoiceInput {
  readonly external_order_id: string;
  readonly project_id: string;
  readonly amount: string;
  readonly currency: PaymosCurrency;
  readonly network?: PaymosDepositNetwork | undefined;
  readonly products?: readonly PaymosInvoiceProductItem[] | null | undefined;
  readonly is_test?: boolean | undefined;
}

/** Result returned by `enqueueInvoice`. */
export interface EnqueueInvoiceResult {
  readonly record: PaymosOutboxRecord;
  readonly deduplicated: boolean;
}

/** Result returned by `upsertInvoice` and `reconcileWebhookEvent`. */
export interface PaymosUpsertInvoiceResult {
  readonly applied: boolean;
  readonly created: boolean;
  readonly reason:
    | "created"
    | "updated"
    | "paid_late_recorded"
    | "unchanged"
    | "monotonic_status_preserved"
    | "duplicate_event";
  readonly invoice: PaymosInvoiceRecord;
}

/** Browser-safe configuration for `PaymosIndexedDbLedger` and `createPaymosDexieAddon`. */
export interface PaymosDexieStoreOptions {
  /**
   * Merchant-controlled BFF sync proxy base URL or same-origin path prefix
   * (for example `"/api/paymos"` or `"https://pos-api.merchant.example/paymos"`).
   *
   * Must NEVER point directly to `api.paymos.io`, `checkout.paymos.io`,
   * `pay.paymos.io`, or `app.paymos.io`.
   */
  readonly proxyBaseUrl?: string | undefined;
  /**
   * Explicitly permits canonical loopback `http://127.0.0.1[:port]`,
   * `http://localhost[:port]`, or `http://[::1][:port]` ONLY for local dev/tests.
   * Must be strict boolean `true`. Defaults to `false`.
   */
  readonly allowLoopbackHttp?: boolean | undefined;
  /** Fetch `credentials` mode passed to proxy requests (default: `"same-origin"`). */
  readonly credentials?: RequestCredentials | undefined;
  /** Static extra headers sent to your merchant BFF proxy (e.g. CSRF or POS terminal ID). */
  readonly headers?: Readonly<Record<string, string>> | undefined;
  /** Dynamic per-request headers sent to your merchant BFF proxy (e.g. session token). */
  readonly getHeaders?:
    | (() => Readonly<Record<string, string>> | Promise<Readonly<Record<string, string>>>)
    | undefined;
  /** Optional custom Fetch implementation (defaults to global `fetch`). */
  readonly fetch?: BrowserFetchLike | undefined;
  /** Maximum response payload bytes accepted from proxy (default & cap: 1 MiB). */
  readonly maxResponseBytes?: number | undefined;
  /** Optional Unix timestamp supplier in seconds (defaults to `Math.floor(Date.now() / 1000)`). */
  readonly nowSeconds?: (() => number) | undefined;
  /** Base backoff delay in seconds for transient outbox flush failures (default: 5). */
  readonly retryBaseSeconds?: number | undefined;
  /** Maximum backoff delay in seconds for transient outbox flush failures (default: 300). */
  readonly retryMaxSeconds?: number | undefined;
}

/** Options for `createPaymosDexieAddon`. */
export interface PaymosDexieAddonOptions extends PaymosDexieStoreOptions {
  /** Dexie schema version number to register `PAYMOS_DEXIE_SCHEMA` on (default: `1`). */
  readonly schemaVersion?: number | undefined;
  /** Automatically call `db.version(schemaVersion).stores(PAYMOS_DEXIE_SCHEMA)` (default: `true`). */
  readonly autoSchema?: boolean | undefined;
}

/** Per-call options for `flushOutbox`. */
export interface PaymosFlushOutboxOptions {
  readonly proxyBaseUrl?: string | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly isTest?: boolean | undefined;
  readonly limit?: number | undefined;
  readonly includeFailed?: boolean | undefined;
  readonly ignoreBackoff?: boolean | undefined;
  readonly pruneSynced?: boolean | undefined;
}

/** Per-item report entry from `flushOutbox`. */
export interface PaymosOutboxFlushItemResult {
  readonly outbox_id: string;
  readonly external_order_id: string;
  readonly outcome: "synced" | "retry_later" | "failed";
  readonly invoice_id?: string | undefined;
  readonly hosted_checkout_url?: string | undefined;
  readonly error_code?: string | undefined;
  readonly error_detail?: string | undefined;
  readonly http_status?: number | undefined;
}

/** Summary result returned by `flushOutbox`. */
export interface PaymosFlushOutboxResult {
  readonly processed: number;
  readonly synced: number;
  readonly deferred: number;
  readonly failed: number;
  readonly items: readonly PaymosOutboxFlushItemResult[];
}

/** Options for `syncInvoices`. */
export interface PaymosSyncInvoicesOptions {
  readonly proxyBaseUrl?: string | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly project_id?: string | undefined;
  readonly status?: PaymosInvoiceStatus | readonly PaymosInvoiceStatus[] | undefined;
  readonly external_order_id?: string | undefined;
  readonly created_from?: number | undefined;
  readonly created_to?: number | undefined;
  readonly limit?: number | undefined;
  readonly maxPages?: number | undefined;
  readonly cursor?: string | undefined;
}

/** Summary result returned by `syncInvoices`. */
export interface PaymosSyncInvoicesResult {
  readonly fetched: number;
  readonly created: number;
  readonly updated: number;
  readonly ignoredStale: number;
  readonly pages: number;
  readonly nextCursor: string | null;
}

/** Options for `syncPaymentChannels`. */
export interface PaymosSyncPaymentChannelsOptions {
  readonly proxyBaseUrl?: string | undefined;
  readonly allowLoopbackHttp?: boolean | undefined;
  readonly project_id?: string | undefined;
  readonly status?: string | undefined;
  readonly external_id?: string | undefined;
  readonly limit?: number | undefined;
  readonly maxPages?: number | undefined;
  readonly cursor?: string | undefined;
}

/** Summary result returned by `syncPaymentChannels`. */
export interface PaymosSyncPaymentChannelsResult {
  readonly fetched: number;
  readonly upserted: number;
  readonly pages: number;
  readonly nextCursor: string | null;
}

/** Filter options for local IndexedDB invoice queries (`listInvoices`). */
export interface PaymosListInvoicesFilter {
  readonly isTest?: boolean | undefined;
  readonly status?: PaymosInvoiceStatus | undefined;
  readonly projectId?: string | undefined;
  readonly limit?: number | undefined;
}

/** Filter options for local IndexedDB outbox queries (`listOutbox`). */
export interface PaymosListOutboxFilter {
  readonly isTest?: boolean | undefined;
  readonly status?: PaymosOutboxStatus | undefined;
  readonly limit?: number | undefined;
}

/** Filter options for local IndexedDB payment channel queries (`listPaymentChannels`). */
export interface PaymosListPaymentChannelsFilter {
  readonly isTest?: boolean | undefined;
  readonly status?: string | undefined;
  readonly projectId?: string | undefined;
  readonly limit?: number | undefined;
}

/** Verified Paymos webhook event shape accepted by `reconcileWebhookEvent`. */
export interface PaymosReconcileWebhookEnvelope {
  readonly event_id: string;
  readonly event_type: string;
  readonly version: number;
  readonly occurred_at: number;
  readonly data: Readonly<Record<string, unknown>>;
}

/** Aggregated local settlement reconciliation counters for POS/merchant dashboards. */
export interface PaymosReconciliationSummary {
  readonly totalInvoices: number;
  readonly openInvoices: number;
  readonly settledInvoices: number;
  readonly failedInvoices: number;
  readonly paidLateInvoices: number;
  readonly pendingOutbox: number;
  readonly failedOutbox: number;
  readonly byStatus: Readonly<Record<PaymosInvoiceStatus, number>>;
}

/** Interface of the Paymos IndexedDB ledger attached as `db.paymos` or returned by `createPaymosDexieStore`. */
export interface PaymosIndexedDbLedger {
  readonly db: DexieLike;
  configure(options: PaymosDexieStoreOptions): void;
  getProxyBaseUrl(): string | undefined;

  // Monotonic invoice persistence & webhook reconciliation
  upsertInvoice(rawInvoice: Readonly<Record<string, unknown>>): Promise<PaymosUpsertInvoiceResult>;
  reconcileWebhookEvent(
    event: PaymosReconcileWebhookEnvelope,
  ): Promise<PaymosUpsertInvoiceResult>;
  getInvoice(invoiceId: string): Promise<PaymosInvoiceRecord | undefined>;
  getInvoiceByExternalOrderId(externalOrderId: string): Promise<PaymosInvoiceRecord | undefined>;
  listInvoices(filter?: PaymosListInvoicesFilter): Promise<PaymosInvoiceRecord[]>;
  getExpiringInvoices(beforeUnixSeconds: number, isTest?: boolean): Promise<PaymosInvoiceRecord[]>;

  // Offline POS outbox queue
  enqueueInvoice(input: EnqueueInvoiceInput): Promise<EnqueueInvoiceResult>;
  getOutboxItem(outboxId: string): Promise<PaymosOutboxRecord | undefined>;
  getOutboxByExternalOrderId(externalOrderId: string): Promise<PaymosOutboxRecord | undefined>;
  listOutbox(filter?: PaymosListOutboxFilter): Promise<PaymosOutboxRecord[]>;
  removeOutboxItem(outboxId: string): Promise<void>;
  flushOutbox(options?: PaymosFlushOutboxOptions): Promise<PaymosFlushOutboxResult>;

  // Remote invoice & payment-channel synchronization
  syncInvoices(options?: PaymosSyncInvoicesOptions): Promise<PaymosSyncInvoicesResult>;
  upsertPaymentChannel(
    rawChannel: Readonly<Record<string, unknown>>,
  ): Promise<PaymosPaymentChannelRecord>;
  listPaymentChannels(
    filter?: PaymosListPaymentChannelsFilter,
  ): Promise<PaymosPaymentChannelRecord[]>;
  syncPaymentChannels(
    options?: PaymosSyncPaymentChannelsOptions,
  ): Promise<PaymosSyncPaymentChannelsResult>;

  // Reconciliation metrics
  getReconciliationSummary(options?: { readonly isTest?: boolean | undefined }): Promise<PaymosReconciliationSummary>;
}

/** Dexie database instance augmented by `paymosAddon` / `createPaymosDexieAddon`. */
export type PaymosDexieDatabase<TDb extends DexieLike = DexieLike> = TDb & {
  paymos: PaymosIndexedDbLedger;
};
