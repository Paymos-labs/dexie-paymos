/**
 * Idiomatic Dexie.js v3/v4 addon (`paymosAddon`, `createPaymosDexieAddon`) and
 * versioned IndexedDB schema (`PAYMOS_DEXIE_SCHEMA`) for `dexie-paymos`.
 *
 * Browser-safe and Node.js-safe (zero runtime Dexie, `node:*`, `Buffer`, or `process` imports).
 *
 * Pass `paymosAddon` directly in `new Dexie("paymos-pos", { addons: [paymosAddon] })`
 * and configure your merchant BFF sync proxy with `db.paymos.configure({ proxyBaseUrl: "/api/paymos" })`.
 */

import type {
  DexieAddonFunction,
  DexieLike,
  PaymosDexieAddonOptions,
  PaymosDexieDatabase,
  PaymosDexieStoreOptions,
} from "./dexie-types.js";
import { PaymosPartitionConflictError } from "./problem-details.js";
import {
  assertNoBrowserCredentialOptions,
  createPaymosDexieStore,
  decodeIsTestIndexFlag,
  encodeIsTestIndexFlag,
  normalizeProxyBaseUrl,
  PAYMOS_DEXIE_TABLES,
} from "./store.js";

/** Default Dexie schema version used when registering `PAYMOS_DEXIE_SCHEMA`. */
export const PAYMOS_DEXIE_SCHEMA_VERSION = 1 as const;

/**
 * Canonical versioned Dexie.js IndexedDB store schema for Paymos offline-first
 * invoice settlement reconciliation, POS outbox queueing, and payment channels.
 *
 * Compound `[is_test+status]` indexes store `is_test` as W3C IndexedDB-compatible
 * `0` (live) / `1` (sandbox), hydrated automatically to strict booleans on read.
 */
export const PAYMOS_DEXIE_SCHEMA = Object.freeze({
  paymosInvoices:
    "invoice_id, external_order_id, project_id, status, [is_test+status], updated_at, expires_at, created_at",
  paymosOutbox:
    "outbox_id, &external_order_id, status, [is_test+status], updated_at, created_at",
  paymosPaymentChannels:
    "channel_id, external_id, project_id, status, [is_test+status], updated_at, created_at",
} as const);

const PAYMOS_TABLE_NAME_SET: ReadonlySet<string> = new Set([
  PAYMOS_DEXIE_TABLES.invoices,
  PAYMOS_DEXIE_TABLES.outbox,
  PAYMOS_DEXIE_TABLES.paymentChannels,
]);

interface DexieHookCallable {
  (
    this: unknown,
    eventName: "creating",
    subscriber: (primKey: unknown, obj: Record<string, unknown>) => void,
  ): void;
  (
    this: unknown,
    eventName: "updating",
    subscriber: (
      modifications: Record<string, unknown>,
      primKey: unknown,
      obj: Record<string, unknown>,
    ) => Record<string, unknown> | undefined,
  ): void;
  (
    this: unknown,
    eventName: "reading",
    subscriber: (obj: Record<string, unknown>) => Record<string, unknown>,
  ): void;
}

interface DbCoreMutateRequestLike {
  readonly type?: string;
  readonly values?: readonly unknown[];
}

interface DbCoreTableLike {
  mutate(req: DbCoreMutateRequestLike): unknown;
}

interface DbCoreDatabaseLike {
  table(tableName: string): DbCoreTableLike;
}

interface DexieMiddlewareHostLike {
  use?(middleware: {
    stack: "dbcore";
    name: string;
    create(downlevelDatabase: DbCoreDatabaseLike): DbCoreDatabaseLike;
  }): unknown;
}

const HOOKED_TABLES = new WeakSet<object>();
const MIDDLEWARE_DBS = new WeakSet<object>();

function isStrictIsTestInput(val: unknown): val is boolean | 0 | 1 {
  return typeof val === "boolean" || val === 0 || val === 1;
}

function canMutateIsTestInPlace(obj: Record<string, unknown>): boolean {
  if (!Object.isExtensible(obj)) return false;
  const desc = Object.getOwnPropertyDescriptor(obj, "is_test");
  if (!desc) return true;
  return desc.writable === true;
}

/**
 * Installs DBCore middleware on real Dexie v3/v4 databases so even `Object.freeze(...)`
 * records passed directly to `table.put(frozenObj)` or `table.add(frozenObj)` are cloned
 * cleanly with numeric `is_test: 0 | 1` before IndexedDB writes them (never mutating the
 * caller's frozen object and never tripping IndexedDB boolean-key DataError).
 */
function installDbCoreFrozenCloneMiddleware(db: DexieLike): void {
  if (MIDDLEWARE_DBS.has(db)) return;
  const host = db as DexieLike & DexieMiddlewareHostLike;
  if (typeof host.use !== "function") return;
  MIDDLEWARE_DBS.add(db);
  host.use({
    stack: "dbcore",
    name: "paymosIsTestNormalize",
    create(downlevelDatabase: DbCoreDatabaseLike): DbCoreDatabaseLike {
      return {
        ...downlevelDatabase,
        table(tableName: string): DbCoreTableLike {
          const downlevelTable = downlevelDatabase.table(tableName);
          if (!PAYMOS_TABLE_NAME_SET.has(tableName)) {
            return downlevelTable;
          }
          return {
            ...downlevelTable,
            mutate(req: DbCoreMutateRequestLike): unknown {
              if ((req.type === "add" || req.type === "put") && Array.isArray(req.values)) {
                let clonedAny = false;
                const nextValues = req.values.map((item) => {
                  if (item !== null && typeof item === "object" && !Array.isArray(item)) {
                    const rec = item as Record<string, unknown>;
                    if (!isStrictIsTestInput(rec.is_test)) {
                      throw new RangeError(
                        "Paymos IndexedDB record requires strict boolean or 0|1 field is_test.",
                      );
                    }
                    if (typeof rec.is_test === "boolean") {
                      clonedAny = true;
                      return {
                        ...rec,
                        is_test: encodeIsTestIndexFlag(rec.is_test),
                      };
                    }
                  }
                  return item;
                });
                if (clonedAny) {
                  return downlevelTable.mutate({ ...req, values: nextValues });
                }
              }
              return downlevelTable.mutate(req);
            },
          };
        },
      };
    },
  });
}

function installIsTestNormalizationHooks(db: DexieLike): void {
  installDbCoreFrozenCloneMiddleware(db);

  const tableNames = [
    PAYMOS_DEXIE_TABLES.invoices,
    PAYMOS_DEXIE_TABLES.outbox,
    PAYMOS_DEXIE_TABLES.paymentChannels,
  ];
  for (const name of tableNames) {
    let table: unknown;
    try {
      table = db.table(name);
    } catch {
      continue;
    }
    if (!table || typeof table !== "object") continue;
    if (HOOKED_TABLES.has(table)) continue;
    const hookFn = (table as { readonly hook?: unknown }).hook;
    if (typeof hookFn !== "function") continue;
    HOOKED_TABLES.add(table);

    const hookable = table as { hook: DexieHookCallable };
    hookable.hook("creating", (_primKey, obj) => {
      if (!obj || typeof obj !== "object") return;
      if (!isStrictIsTestInput(obj.is_test)) {
        throw new RangeError(
          "Paymos IndexedDB record requires strict boolean or 0|1 field is_test.",
        );
      }
      if (typeof obj.is_test === "boolean" && canMutateIsTestInPlace(obj)) {
        obj.is_test = encodeIsTestIndexFlag(obj.is_test);
      }
    });
    hookable.hook("updating", (modifications, primKey, obj) => {
      if (!modifications || typeof modifications !== "object") return undefined;
      if (!Object.prototype.hasOwnProperty.call(modifications, "is_test")) {
        return undefined;
      }
      const nextRaw = modifications.is_test;
      if (!isStrictIsTestInput(nextRaw)) {
        throw new RangeError(
          "Paymos IndexedDB record update requires strict boolean or 0|1 field is_test.",
        );
      }
      const nextBool = decodeIsTestIndexFlag(nextRaw);
      if (obj && typeof obj === "object" && isStrictIsTestInput(obj.is_test)) {
        const existingBool = decodeIsTestIndexFlag(obj.is_test);
        if (existingBool !== nextBool) {
          throw new PaymosPartitionConflictError(String(primKey ?? ""), existingBool, nextBool);
        }
      }
      return { is_test: encodeIsTestIndexFlag(nextBool) };
    });
    hookable.hook("reading", (obj) => {
      if (obj && typeof obj === "object" && isStrictIsTestInput(obj.is_test)) {
        return {
          ...obj,
          is_test: decodeIsTestIndexFlag(obj.is_test),
        };
      }
      return obj;
    });
  }
}

function attachPaymosLedgerInternal(db: DexieLike, options?: PaymosDexieAddonOptions): void {
  if (!db || typeof db !== "object" || typeof db.version !== "function" || typeof db.table !== "function") {
    throw new RangeError("paymosAddon must be applied to a valid Dexie database instance.");
  }

  if (options !== undefined) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new RangeError("createPaymosDexieAddon options must be a plain object.");
    }
    assertNoBrowserCredentialOptions(options as Record<string, unknown>);
  }

  const autoSchema = options?.autoSchema !== false;
  const schemaVersion = options?.schemaVersion ?? PAYMOS_DEXIE_SCHEMA_VERSION;
  if (!Number.isSafeInteger(schemaVersion) || schemaVersion < 1 || schemaVersion > 1_000_000) {
    throw new RangeError("schemaVersion must be a positive safe integer.");
  }

  installDbCoreFrozenCloneMiddleware(db);

  // Idempotent attachment: preserve existing `db.paymos` (and any prior `configure()` state)
  const existing = (db as Partial<PaymosDexieDatabase>).paymos;
  if (existing !== undefined) {
    if (options !== undefined) {
      existing.configure(options);
    }
    installIsTestNormalizationHooks(db);
    return;
  }

  if (autoSchema) {
    db.version(schemaVersion).stores({ ...PAYMOS_DEXIE_SCHEMA });
    installIsTestNormalizationHooks(db);
  }

  const ledger = createPaymosDexieStore(db, options);
  Object.defineProperty(db, "paymos", {
    value: ledger,
    writable: false,
    enumerable: true,
    configurable: true,
  });
}

/**
 * Standard Dexie.js addon function usable directly in `new Dexie("pos", { addons: [paymosAddon] })`.
 *
 * Registers {@link PAYMOS_DEXIE_SCHEMA} on schema version `1`, installs IndexedDB
 * `is_test` index hooks (`0 | 1` in IDB, strict `boolean` on read), and attaches
 * `db.paymos` (`PaymosIndexedDbLedger`). Safe and idempotent if called repeatedly.
 */
export function paymosAddon(db: DexieLike): void {
  attachPaymosLedgerInternal(db);
}

/**
 * Creates a configured Dexie.js addon function with pre-bound `proxyBaseUrl`,
 * headers, fetch adapter, or custom `schemaVersion` / `autoSchema` settings.
 */
export function createPaymosDexieAddon(options?: PaymosDexieAddonOptions): DexieAddonFunction {
  if (options !== undefined) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new RangeError("createPaymosDexieAddon options must be a plain object.");
    }
    assertNoBrowserCredentialOptions(options as Record<string, unknown>);
    if (options.allowLoopbackHttp !== undefined && typeof options.allowLoopbackHttp !== "boolean") {
      throw new RangeError("allowLoopbackHttp must be a strict boolean.");
    }
    if (options.proxyBaseUrl !== undefined) {
      normalizeProxyBaseUrl(options.proxyBaseUrl, {
        allowLoopbackHttp: options.allowLoopbackHttp === true,
      });
    }
    if (
      options.schemaVersion !== undefined &&
      (!Number.isSafeInteger(options.schemaVersion) ||
        options.schemaVersion < 1 ||
        options.schemaVersion > 1_000_000)
    ) {
      throw new RangeError("schemaVersion must be a positive safe integer.");
    }
  }
  return function configuredPaymosAddon(db: DexieLike): void {
    attachPaymosLedgerInternal(db, options);
  };
}

/**
 * Type-safe helper that attaches (or returns existing) `db.paymos` ledger on a
 * Dexie instance without requiring an `as` cast in TypeScript consumers.
 * Always installs `is_test` hooks onto newly declared tables (including after
 * `createPaymosDexieAddon({ autoSchema: false })` + custom `db.version(1).stores(...)`).
 */
export function attachPaymosToDexie<TDb extends DexieLike>(
  db: TDb,
  options?: PaymosDexieStoreOptions,
): PaymosDexieDatabase<TDb> {
  const augmented = db as PaymosDexieDatabase<TDb>;
  installIsTestNormalizationHooks(db);
  if (augmented.paymos === undefined) {
    const ledger = createPaymosDexieStore(db, options);
    Object.defineProperty(db, "paymos", {
      value: ledger,
      writable: false,
      enumerable: true,
      configurable: true,
    });
  } else if (options !== undefined) {
    augmented.paymos.configure(options);
  }
  return augmented;
}
