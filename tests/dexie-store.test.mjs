import assert from "node:assert/strict";
import test from "node:test";

import {
  attachPaymosToDexie,
  createPaymosDexieAddon,
  createPaymosDexieStore,
  normalizeProxyBaseUrl,
  paymosAddon,
  PAYMOS_DEXIE_SCHEMA,
  PAYMOS_DEXIE_TABLES,
  PAYMOS_IS_TEST_LIVE,
  PAYMOS_IS_TEST_SANDBOX,
  PaymosBrowserCredentialError,
  PaymosHttpError,
  PaymosOutboxConflictError,
  PaymosPartitionConflictError,
  REDACTED,
} from "../dist/esm/index.js";

/** Zero-dependency structural in-memory Dexie double implementing DexieLike. */
function createMemoryDexie(name = "paymos-test-db") {
  const schemas = new Map();
  const stores = new Map();
  const pkMap = new Map();

  function getFieldValue(row, index) {
    if (index.startsWith("[") && index.endsWith("]")) {
      const fields = index.slice(1, -1).split("+");
      return fields.map((f) => row[f]);
    }
    return row[index];
  }

  function keysEqual(a, b) {
    if (Array.isArray(a) && Array.isArray(b)) {
      return a.length === b.length && a.every((v, i) => v === b[i]);
    }
    return a === b;
  }

  function makeCollection(items) {
    let list = [...items];
    const col = {
      async toArray() {
        return list.map((x) => ({ ...x }));
      },
      async first() {
        return list.length > 0 ? { ...list[0] } : undefined;
      },
      async count() {
        return list.length;
      },
      limit(n) {
        return makeCollection(list.slice(0, n));
      },
      reverse() {
        return makeCollection([...list].reverse());
      },
    };
    return col;
  }

  function makeTable(tableName) {
    if (!stores.has(tableName)) {
      stores.set(tableName, new Map());
    }
    const map = stores.get(tableName);
    const pkField = pkMap.get(tableName) ?? "id";

    return {
      name: tableName,
      async get(key) {
        const found = map.get(key);
        return found ? { ...found } : undefined;
      },
      async put(item) {
        const key = item[pkField];
        if (typeof key !== "string" && typeof key !== "number") {
          throw new Error(`Missing primary key "${pkField}" on table "${tableName}"`);
        }
        // Enforce W3C IndexedDB prohibition on boolean index keys for compound [is_test+status]!
        if (typeof item.is_test === "boolean") {
          throw new TypeError("IDB DataError: boolean is not a valid IndexedDB index key");
        }
        map.set(key, { ...item });
        return key;
      },
      async delete(key) {
        map.delete(key);
      },
      async toArray() {
        return Array.from(map.values(), (x) => ({ ...x }));
      },
      async count() {
        return map.size;
      },
      where(index) {
        return {
          equals(key) {
            if (Array.isArray(key) && key.some((k) => typeof k === "boolean")) {
              throw new TypeError("IDB DataError: boolean is not a valid IndexedDB key");
            }
            const rows = Array.from(map.values()).filter((r) => keysEqual(getFieldValue(r, index), key));
            return makeCollection(rows);
          },
          below(bound) {
            const rows = Array.from(map.values()).filter((r) => {
              const v = getFieldValue(r, index);
              return typeof v === typeof bound && v < bound;
            });
            return makeCollection(rows);
          },
          belowOrEqual(bound) {
            const rows = Array.from(map.values()).filter((r) => {
              const v = getFieldValue(r, index);
              return typeof v === typeof bound && v <= bound;
            });
            return makeCollection(rows);
          },
          above(bound) {
            const rows = Array.from(map.values()).filter((r) => {
              const v = getFieldValue(r, index);
              return typeof v === typeof bound && v > bound;
            });
            return makeCollection(rows);
          },
          aboveOrEqual(bound) {
            const rows = Array.from(map.values()).filter((r) => {
              const v = getFieldValue(r, index);
              return typeof v === typeof bound && v >= bound;
            });
            return makeCollection(rows);
          },
        };
      },
    };
  }

  const db = {
    name,
    _schemas: schemas,
    version(versionNumber) {
      return {
        stores(schemaObj) {
          schemas.set(versionNumber, { ...schemaObj });
          for (const [tableName, spec] of Object.entries(schemaObj)) {
            if (typeof spec !== "string") continue;
            const firstIdx = spec.split(",")[0].trim().replace(/^[&+*]+/, "");
            pkMap.set(tableName, firstIdx);
            if (!stores.has(tableName)) {
              stores.set(tableName, new Map());
            }
          }
          return this;
        },
      };
    },
    table(tableName) {
      return makeTable(tableName);
    },
    isOpen() {
      return true;
    },
    async open() {
      return db;
    },
    close() {},
  };

  return db;
}

test("addon: paymosAddon registers PAYMOS_DEXIE_SCHEMA tables & compound [is_test+status] indexes", () => {
  const db = createMemoryDexie("pos-addon");
  paymosAddon(db);

  assert.ok(db.paymos);
  const v1 = db._schemas.get(1);
  assert.deepEqual(v1, PAYMOS_DEXIE_SCHEMA);
  assert.ok(v1.paymosInvoices.includes("[is_test+status]"));
  assert.ok(v1.paymosInvoices.includes("external_order_id"));
  assert.ok(v1.paymosInvoices.includes("updated_at"));
  assert.ok(v1.paymosInvoices.includes("expires_at"));
  assert.ok(v1.paymosOutbox.includes("&external_order_id"));
  assert.ok(v1.paymosOutbox.includes("[is_test+status]"));
  assert.ok(v1.paymosPaymentChannels.includes("[is_test+status]"));

  const augmented = attachPaymosToDexie(db, { proxyBaseUrl: "/api/paymos" });
  assert.equal(augmented.paymos.getProxyBaseUrl(), "/api/paymos");
});

test("browser security guard: rejects credentials, direct Paymos hosts, and non-canonical loopback HTTP", () => {
  const db = createMemoryDexie("sec-guard");

  for (const forbiddenOpt of [
    { apiKey: "pk_test_demo" },
    { apiSecret: "sk_test_demo" },
    { webhookSecret: "whsec_demo" },
    { secondaryWebhookSecret: "whsec_prev" },
    { paymentKey: "pk_test_demo" },
    { paymentSecret: "sk_test_demo" },
  ]) {
    assert.throws(
      () => createPaymosDexieStore(db, { proxyBaseUrl: "/api/paymos", ...forbiddenOpt }),
      PaymosBrowserCredentialError,
    );
    assert.throws(
      () => createPaymosDexieAddon({ proxyBaseUrl: "/api/paymos", ...forbiddenOpt }),
      PaymosBrowserCredentialError,
    );
  }

  for (const directHost of [
    "https://api.paymos.io",
    "https://api.paymos.io/v1",
    "https://checkout.paymos.io",
    "https://pay.paymos.io",
    "https://app.paymos.io",
  ]) {
    assert.throws(() => normalizeProxyBaseUrl(directHost), PaymosBrowserCredentialError);
    assert.throws(
      () => createPaymosDexieAddon({ proxyBaseUrl: directHost }),
      PaymosBrowserCredentialError,
    );
  }

  // Strict boolean allowLoopbackHttp for canonical 127.0.0.1 / localhost / [::1] only
  assert.throws(() => normalizeProxyBaseUrl("http://127.0.0.1:3000"));
  assert.throws(() =>
    normalizeProxyBaseUrl("http://127.0.0.1:3000", { allowLoopbackHttp: "true" }),
  );
  assert.equal(
    normalizeProxyBaseUrl("http://127.0.0.1:3000/api/paymos/", { allowLoopbackHttp: true }),
    "http://127.0.0.1:3000/api/paymos",
  );
  assert.equal(
    normalizeProxyBaseUrl("http://localhost:3000", { allowLoopbackHttp: true }),
    "http://localhost:3000",
  );
  assert.equal(
    normalizeProxyBaseUrl("http://[::1]:3000", { allowLoopbackHttp: true }),
    "http://[::1]:3000",
  );

  for (const badLoopback of [
    "http://0177.0.0.1:3000",
    "http://127.0.0.2:3000",
    "http://[::ffff:127.0.0.1]:3000",
    "http://localhost.:3000",
    "http://evil.localhost:3000",
    "http://merchant.example/api",
    "//evil.example/api",
    "/api/../secret",
    "https://bff.merchant.example/api?x=1",
  ]) {
    assert.throws(
      () => normalizeProxyBaseUrl(badLoopback, { allowLoopbackHttp: true }),
      `Expected rejection for ${badLoopback}`,
    );
  }

  // Rejects Paymos HMAC or credential headers in browser store config
  assert.throws(
    () =>
      createPaymosDexieStore(db, {
        proxyBaseUrl: "/api/paymos",
        headers: { "X-Request-Timestamp": "1700000000" },
      }),
    PaymosBrowserCredentialError,
  );
  assert.throws(
    () =>
      createPaymosDexieStore(db, {
        proxyBaseUrl: "/api/paymos",
        headers: { Authorization: "HMAC-SHA256 pk_test_1:sig" },
      }),
    PaymosBrowserCredentialError,
  );
});

test("monotonic invoice ledger: enforces 9-state progression, immutable is_test, and invoice.paid_late", async () => {
  let now = 1_700_000_000;
  const db = createMemoryDexie("monotonic-db");
  const addon = createPaymosDexieAddon({ nowSeconds: () => now });
  addon(db);
  const store = db.paymos;

  // Forward lifecycle: awaiting_client -> awaiting_payment -> confirming -> paid
  const r1 = await store.upsertInvoice({
    invoice_id: "inv_pos_1",
    project_id: "prj_1",
    external_order_id: "ord_1",
    status: "awaiting_client",
    is_test: false,
    amount: "45.00",
    currency: "USD",
    payment_url: "https://pay.paymos.io/i/inv_pos_1",
    created_at: now,
    updated_at: now,
    expires_at: now + 900,
  });
  assert.equal(r1.applied, true);
  assert.equal(r1.created, true);
  assert.equal(r1.invoice.status, "awaiting_client");
  assert.equal(r1.invoice.is_test, false);
  assert.equal(r1.invoice.hosted_checkout_url, "https://pay.paymos.io/i/inv_pos_1");

  // Stored IndexedDB row uses numeric 0 for live is_test, hydrated to boolean false by ledger
  const rawStored = await db.table(PAYMOS_DEXIE_TABLES.invoices).get("inv_pos_1");
  assert.equal(rawStored.is_test, PAYMOS_IS_TEST_LIVE);

  now += 30;
  const r2 = await store.upsertInvoice({
    invoice_id: "inv_pos_1",
    status: "awaiting_payment",
    is_test: false,
    updated_at: now,
  });
  assert.equal(r2.applied, true);
  assert.equal(r2.invoice.status, "awaiting_payment");

  now += 30;
  const r3 = await store.upsertInvoice({
    invoice_id: "inv_pos_1",
    status: "confirming",
    is_test: false,
    updated_at: now,
    payment: { network: "TON", currency: "USDT", expected: "45.00" },
  });
  assert.equal(r3.applied, true);
  assert.equal(r3.invoice.status, "confirming");

  // Stale out-of-order downgrade confirming -> awaiting_payment MUST be ignored
  const staleOpen = await store.upsertInvoice({
    invoice_id: "inv_pos_1",
    status: "awaiting_payment",
    is_test: false,
    updated_at: now + 10,
  });
  assert.equal(staleOpen.applied, false);
  assert.equal(staleOpen.reason, "monotonic_status_preserved");
  assert.equal(staleOpen.invoice.status, "confirming");

  // Advance to settled paid
  now += 40;
  const rPaid = await store.reconcileWebhookEvent({
    event_id: "evt_paid_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: now,
    data: {
      invoice_id: "inv_pos_1",
      status: "paid",
      is_test: false,
      payment: { received: "45.00", tx_hash: "tx_abc123" },
    },
  });
  assert.equal(rPaid.applied, true);
  assert.equal(rPaid.invoice.status, "paid");
  assert.equal(rPaid.invoice.is_final, true);
  assert.equal(rPaid.invoice.payment?.tx_hash, "tx_abc123");

  // Stale downgrade paid -> awaiting_payment or paid -> expired MUST be rejected monotonically
  const downgradePaid = await store.upsertInvoice({
    invoice_id: "inv_pos_1",
    status: "awaiting_payment",
    is_test: false,
    updated_at: now + 50,
  });
  assert.equal(downgradePaid.applied, false);
  assert.equal(downgradePaid.reason, "monotonic_status_preserved");
  assert.equal((await store.getInvoice("inv_pos_1"))?.status, "paid");

  // Immutable is_test partition flip MUST throw PaymosPartitionConflictError
  await assert.rejects(
    () =>
      store.upsertInvoice({
        invoice_id: "inv_pos_1",
        status: "paid",
        is_test: true,
        updated_at: now + 60,
      }),
    PaymosPartitionConflictError,
  );

  // underpaid_waiting -> underpaid -> invoice.paid_late keeps status "underpaid" with paid_late_at!
  await store.upsertInvoice({
    invoice_id: "inv_late_1",
    project_id: "prj_1",
    status: "underpaid_waiting",
    is_test: true,
    amount: "100.00",
    currency: "USDT",
    created_at: now,
    updated_at: now,
  });
  await store.upsertInvoice({
    invoice_id: "inv_late_1",
    status: "underpaid",
    is_test: true,
    updated_at: now + 100,
  });
  const lateRes = await store.reconcileWebhookEvent({
    event_id: "evt_paid_late_1",
    event_type: "invoice.paid_late",
    version: 1,
    occurred_at: now + 500,
    data: {
      invoice_id: "inv_late_1",
      is_test: true,
      payment: { received: "100.00", tx_hash: "tx_late_99" },
    },
  });
  assert.equal(lateRes.applied, true);
  assert.equal(lateRes.reason, "paid_late_recorded");
  assert.equal(lateRes.invoice.status, "underpaid");
  assert.equal(lateRes.invoice.is_final, true);
  assert.equal(lateRes.invoice.paid_late_at, now + 500);
  assert.equal(lateRes.invoice.payment?.tx_hash, "tx_late_99");

  // Duplicate webhook event_id is idempotent
  const dupLate = await store.reconcileWebhookEvent({
    event_id: "evt_paid_late_1",
    event_type: "invoice.paid_late",
    version: 1,
    occurred_at: now + 500,
    data: { invoice_id: "inv_late_1", is_test: true },
  });
  assert.equal(dupLate.applied, false);
  assert.equal(dupLate.reason, "duplicate_event");

  // Compound [is_test+status] queries isolate live vs sandbox cleanly
  const livePaid = await store.listInvoices({ isTest: false, status: "paid" });
  assert.equal(livePaid.length, 1);
  assert.equal(livePaid.at(0)?.invoice_id, "inv_pos_1");

  const sandboxUnderpaid = await store.listInvoices({ isTest: true, status: "underpaid" });
  assert.equal(sandboxUnderpaid.length, 1);
  assert.equal(sandboxUnderpaid.at(0)?.invoice_id, "inv_late_1");
  assert.equal(
    (await db.table(PAYMOS_DEXIE_TABLES.invoices).get("inv_late_1")).is_test,
    PAYMOS_IS_TEST_SANDBOX,
  );
});

test("offline POS outbox: validates decimals/networks, deduplicates, flushes, validates checkout URL, and redacts errors", async () => {
  let now = 1_700_000_100;
  const db = createMemoryDexie("pos-outbox-db");
  paymosAddon(db);
  const store = db.paymos;

  // Rejects JS floats, invalid decimals, unknown currency/network
  await assert.rejects(() =>
    store.enqueueInvoice({
      external_order_id: "ord_float",
      project_id: "prj_1",
      amount: 12.5,
      currency: "USD",
    }),
  );
  await assert.rejects(() =>
    store.enqueueInvoice({
      external_order_id: "ord_jpy_bad",
      project_id: "prj_1",
      amount: "100.5",
      currency: "JPY",
    }),
  );
  await assert.rejects(() =>
    store.enqueueInvoice({
      external_order_id: "ord_xaut_bad",
      project_id: "prj_1",
      amount: "0.1234567",
      currency: "XAUT",
    }),
  );
  await assert.rejects(() =>
    store.enqueueInvoice({
      external_order_id: "ord_net_bad",
      project_id: "prj_1",
      amount: "10.00",
      currency: "USDT",
      network: "DOGE",
    }),
  );

  // Accepts JPY (0dp), BHD (3dp), gold-backed XAUT (6dp), and deposit-only NEAR network
  const jpy = await store.enqueueInvoice({
    external_order_id: "ord_jpy_1",
    project_id: "prj_1",
    amount: "1500",
    currency: "JPY",
    network: "NEAR",
    is_test: true,
  });
  assert.equal(jpy.deduplicated, false);
  assert.equal(jpy.record.status, "pending");

  const xaut = await store.enqueueInvoice({
    external_order_id: "ord_xaut_1",
    project_id: "prj_1",
    amount: "0.015250",
    currency: "XAUT",
    is_test: true,
    products: [{ title: "Gold Bar Voucher", quantity: 1, unit_amount: "0.015250" }],
  });
  assert.equal(xaut.deduplicated, false);

  // Idempotent re-enqueue returns existing item; conflicting amount throws PaymosOutboxConflictError
  const dup = await store.enqueueInvoice({
    external_order_id: "ord_jpy_1",
    project_id: "prj_1",
    amount: "1500",
    currency: "JPY",
    network: "NEAR",
    is_test: true,
  });
  assert.equal(dup.deduplicated, true);
  assert.equal(dup.record.outbox_id, jpy.record.outbox_id);

  await assert.rejects(
    () =>
      store.enqueueInvoice({
        external_order_id: "ord_jpy_1",
        project_id: "prj_1",
        amount: "2000",
        currency: "JPY",
        network: "NEAR",
        is_test: true,
      }),
    PaymosOutboxConflictError,
  );

  // Offline flush defers cleanly with exponential backoff
  store.configure({
    proxyBaseUrl: "https://pos-bff.merchant.example/api/paymos",
    nowSeconds: () => now,
    fetch: async () => {
      throw new TypeError("Failed to fetch");
    },
  });

  const offlineRes = await store.flushOutbox();
  assert.equal(offlineRes.processed, 2);
  assert.equal(offlineRes.deferred, 2);
  assert.equal(offlineRes.synced, 0);
  const deferredItem = await store.getOutboxByExternalOrderId("ord_jpy_1");
  assert.equal(deferredItem?.status, "pending");
  assert.equal(deferredItem?.attempts, 1);
  assert.equal(deferredItem?.last_error_code, "network_unavailable");
  assert.ok((deferredItem?.next_retry_at ?? 0) > now);

  // Advance clock past backoff & test online flush with:
  // 1) valid checkout URL for ord_jpy_1 -> synced & upserted into paymosInvoices
  // 2) malicious phishing checkout URL for ord_xaut_1 -> fail closed ("failed")!
  now += 60;
  store.configure({
    fetch: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.external_order_id === "ord_jpy_1") {
        return new Response(
          JSON.stringify({
            invoice_id: "inv_jpy_1",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://checkout.paymos.io/invoice/inv_jpy_1",
            order: { external_id: "ord_jpy_1", amount: "1500", currency: "JPY" },
            created_at: now,
            updated_at: now,
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          invoice_id: "inv_xaut_1",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://phishing.example/invoice/inv_xaut_1",
          created_at: now,
          updated_at: now,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    },
  });

  const onlineRes = await store.flushOutbox();
  assert.equal(onlineRes.synced, 1);
  assert.equal(onlineRes.failed, 1);
  const savedInv = await store.getInvoiceByExternalOrderId("ord_jpy_1");
  assert.equal(savedInv?.invoice_id, "inv_jpy_1");
  assert.equal(savedInv?.hosted_checkout_url, "https://checkout.paymos.io/invoice/inv_jpy_1");
  assert.equal(await store.getInvoice("inv_xaut_1"), undefined);

  // Test RFC 9457 error redaction on permanent 400 error (zero secret leaks in stored outbox error!)
  await store.enqueueInvoice({
    external_order_id: "ord_err_1",
    project_id: "prj_1",
    amount: "10.00",
    currency: "USD",
    is_test: true,
  });
  const leakedDummy = ["sk", "test", "leak99"].join("_");
  store.configure({
    fetch: async () =>
      new Response(
        JSON.stringify({
          type: "https://paymos.io/docs/errors/codes#validation_failed",
          title: "Bad Request",
          status: 400,
          detail: `Bad payload near ${leakedDummy}`,
          code: "validation_failed",
        }),
        { status: 400, headers: { "Content-Type": "application/problem+json" } },
      ),
  });
  const errFlush = await store.flushOutbox();
  assert.equal(errFlush.failed, 1);
  const failedRow = await store.getOutboxByExternalOrderId("ord_err_1");
  assert.equal(failedRow?.status, "failed");
  assert.equal(failedRow?.last_error_code, "validation_failed");
  assert.equal(failedRow?.last_error_detail?.includes(leakedDummy), false);
  assert.equal(failedRow?.last_error_detail?.includes(REDACTED), true);

  // syncInvoices rejects repeated pagination cursors & summary counts match
  store.configure({
    fetch: async () =>
      new Response(
        JSON.stringify({ items: [], next_cursor: "cur_loop" }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
  });
  await assert.rejects(
    () => store.syncInvoices({ maxPages: 3 }),
    (err) => err instanceof PaymosHttpError && err.code === "repeated_pagination_cursor",
  );

  const summary = await store.getReconciliationSummary({ isTest: true });
  assert.equal(summary.totalInvoices, 1);
  assert.equal(summary.openInvoices, 1);
  assert.equal(summary.failedOutbox, 2);
});

test("regression [HIGH-4, HIGH-5, MEDIUM-1..3, LOW-1..2]: browser smuggling, transactional configure, hooks, canon wire fidelity, and filters", async () => {
  // 1. [HIGH-4] Browser credential smuggling via Headers, arrays, prototype-inherited, non-enumerable, nested, and vendor headers
  const db = createMemoryDexie("reg-sec-db");
  paymosAddon(db);
  const store = db.paymos;

  const protoWithSecret = Object.create({ apiSecret: "sk_test_proto" });
  protoWithSecret.proxyBaseUrl = "/api/paymos";
  assert.throws(() => createPaymosDexieStore(db, protoWithSecret), PaymosBrowserCredentialError);

  const nonEnumOpts = { proxyBaseUrl: "/api/paymos" };
  Object.defineProperty(nonEnumOpts, "webhookSecret", {
    value: "whsec_hidden",
    enumerable: false,
  });
  assert.throws(() => createPaymosDexieStore(db, nonEnumOpts), PaymosBrowserCredentialError);

  const webHeadersBad = new Headers();
  webHeadersBad.set(["X", "Api", "Key"].join("-"), "secret");
  assert.throws(
    () => createPaymosDexieStore(db, { proxyBaseUrl: "/api/paymos", headers: webHeadersBad }),
    PaymosBrowserCredentialError,
  );
  assert.throws(
    () => createPaymosDexieStore(db, { proxyBaseUrl: "/api/paymos", headers: new Headers() }),
    RangeError,
  );
  assert.throws(
    () => createPaymosDexieStore(db, { proxyBaseUrl: "/api/paymos", headers: [["X-Foo", "1"]] }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosDexieStore(db, {
        proxyBaseUrl: "/api/paymos",
        headers: { ["X-Webhook-Signature"]: "t=1,v1=abc" },
      }),
    PaymosBrowserCredentialError,
  );
  assert.throws(
    () =>
      createPaymosDexieStore(db, {
        proxyBaseUrl: "/api/paymos",
        headers: { [["X", "Paymos", "Custom"].join("-")]: "val" },
      }),
    PaymosBrowserCredentialError,
  );
  assert.throws(
    () =>
      createPaymosDexieStore(db, {
        proxyBaseUrl: "/api/paymos",
        headers: { Authorization: "HMAC-SHA256=key:sig" },
      }),
    PaymosBrowserCredentialError,
  );
  assert.throws(
    () =>
      createPaymosDexieStore(db, {
        proxyBaseUrl: "/api/paymos",
        headers: { Host: "evil.example" },
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosDexieStore(db, {
        proxyBaseUrl: "/api/paymos",
        headers: { "content-type": "text/plain" },
      }),
    RangeError,
  );

  // Block ALL paymos.io and *.paymos.io + strict boolean allowLoopbackHttp even on https://
  assert.throws(() => normalizeProxyBaseUrl("https://paymos.io"), PaymosBrowserCredentialError);
  assert.throws(() => normalizeProxyBaseUrl("https://sub.paymos.io/api"), PaymosBrowserCredentialError);
  assert.throws(() =>
    normalizeProxyBaseUrl("https://bff.merchant.example", { allowLoopbackHttp: "true" }),
  );

  // Transactional configure(): failed call must NOT leak allowLoopbackHttp
  store.configure({ proxyBaseUrl: "https://bff.merchant.example/api" });
  assert.throws(
    () => store.configure({ allowLoopbackHttp: true, proxyBaseUrl: "https://api.paymos.io" }),
    PaymosBrowserCredentialError,
  );
  assert.throws(() => store.configure({ proxyBaseUrl: "http://127.0.0.1:8080" }));
  store.configure({ allowLoopbackHttp: true, proxyBaseUrl: "http://127.0.0.1:8080" });
  assert.throws(() => store.configure({ allowLoopbackHttp: false }));
  assert.equal(store.getProxyBaseUrl(), "http://127.0.0.1:8080");

  // flushOutbox MUST rethrow PaymosBrowserCredentialError and PaymosPartitionConflictError (never swallow!)
  await store.enqueueInvoice({
    external_order_id: "ord_rethrow_1",
    project_id: "prj_1",
    amount: "10.00",
    currency: "USD",
    is_test: false,
  });
  store.configure({
    getHeaders: () => ({ Authorization: "HMAC-SHA256=pk_test_1:sig" }),
  });
  await assert.rejects(() => store.flushOutbox(), PaymosBrowserCredentialError);

  store.configure({
    getHeaders: () => ({ "X-Terminal": "pos-1" }),
    fetch: async () =>
      new Response(
        JSON.stringify({
          invoice_id: "inv_part_mismatch",
          project_id: "prj_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true, // Opposite of outbox is_test=false!
          created_at: 1_700_000_000,
          updated_at: 1_700_000_000,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      ),
  });
  await assert.rejects(() => store.flushOutbox(), PaymosPartitionConflictError);

  // 2. [HIGH-5 & MEDIUM-2] Canon wire fidelity: Payment Channel 11 networks, inv_*/prj_*, paid_late, uppercase currencies, prototype safety, metadata change detection
  await assert.rejects(() =>
    store.upsertPaymentChannel({
      id: "pch_near",
      project_id: "prj_1",
      status: "active",
      is_test: true,
      currency: "USDT",
      network: "NEAR",
    }),
  );
  await assert.rejects(() =>
    store.upsertPaymentChannel({
      id: "pch_sui",
      project_id: "prj_1",
      status: "active",
      is_test: true,
      currency: "USDC",
      network: "SUI",
    }),
  );

  // inv_* & prj_* & no embedded ".."
  await assert.rejects(() =>
    store.upsertInvoice({ invoice_id: "bad_1", status: "paid", is_test: true }),
  );
  await assert.rejects(() =>
    store.upsertInvoice({ invoice_id: "inv_foo..bar", status: "paid", is_test: true }),
  );
  await assert.rejects(() =>
    store.upsertInvoice({ invoice_id: "inv_ok_1", project_id: "bad_proj", status: "paid", is_test: true }),
  );

  // Reject lowercase/unknown currencies & paid_late_at on non-expired/underpaid
  await assert.rejects(() =>
    store.upsertInvoice({
      invoice_id: "inv_curr_1",
      status: "awaiting_client",
      is_test: true,
      currency: "usd",
      amount: "10.00",
    }),
  );
  await assert.rejects(() =>
    store.upsertInvoice({
      invoice_id: "inv_late_bad",
      status: "paid",
      is_test: true,
      paid_late_at: 1_700_000_500,
    }),
  );

  // invoice.paid_late advances open awaiting_payment -> expired with paid_late_at, and rejects corrupt data.status="paid"
  await store.upsertInvoice({
    invoice_id: "inv_open_late",
    project_id: "prj_1",
    status: "awaiting_payment",
    is_test: true,
    created_at: 1_700_000_000,
    updated_at: 1_700_000_000,
  });
  await assert.rejects(() =>
    store.reconcileWebhookEvent({
      event_id: "evt_corrupt_late",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: 1_700_000_900,
      data: { invoice_id: "inv_open_late", status: "paid", is_test: true },
    }),
  );
  const openToLate = await store.reconcileWebhookEvent({
    event_id: "evt_open_late_ok",
    event_type: "invoice.paid_late",
    version: 1,
    occurred_at: 1_700_000_900,
    data: { invoice_id: "inv_open_late", is_test: true },
  });
  assert.equal(openToLate.applied, true);
  assert.equal(openToLate.reason, "paid_late_recorded");
  assert.equal(openToLate.invoice.status, "expired");
  assert.equal(openToLate.invoice.paid_late_at, 1_700_000_900);

  // Prototype-safe WEBHOOK_EVENT_TO_STATUS lookup ("toString" must throw, not return Function!)
  await assert.rejects(() =>
    store.reconcileWebhookEvent({
      event_id: "evt_proto_1",
      event_type: "toString",
      version: 1,
      occurred_at: 1_700_000_900,
      data: { invoice_id: "inv_open_late", is_test: true },
    }),
  );

  // Equal updated_at metadata merge sets applied: true
  await store.upsertInvoice({
    invoice_id: "inv_meta_1",
    project_id: "prj_1",
    status: "awaiting_payment",
    is_test: true,
    created_at: 1_700_000_000,
    updated_at: 1_700_000_000,
  });
  const metaUpd = await store.upsertInvoice({
    invoice_id: "inv_meta_1",
    project_id: "prj_1",
    status: "awaiting_payment",
    is_test: true,
    expires_at: 1_700_000_900,
    payment: { network: "TON", currency: "USDT", expected: "10.00" },
    updated_at: 1_700_000_000,
  });
  assert.equal(metaUpd.applied, true);
  assert.equal(metaUpd.invoice.expires_at, 1_700_000_900);

  // 3. [MEDIUM-3] opaqueredirect, Unix seconds created_from/created_to, cursor & non-object items, filter validation
  store.configure({
    fetch: async () => ({ type: "opaqueredirect", status: 0, headers: new Headers() }),
  });
  await assert.rejects(
    () => store.syncInvoices(),
    (err) => err instanceof PaymosHttpError && err.code === "proxy_redirect_forbidden",
  );
  await assert.rejects(() => store.syncInvoices({ created_from: "2026-01-01T00:00:00Z" }));
  await assert.rejects(() => store.syncInvoices({ created_from: 1_700_000_500, created_to: 1_700_000_100 }));
  await assert.rejects(() => store.syncInvoices({ cursor: "" }));
  await assert.rejects(() => store.listInvoices({ isTest: "true" }));
  await assert.rejects(() => store.listOutbox({ status: "bogus" }));
  await assert.rejects(() => store.listPaymentChannels({ projectId: "bad_proj" }));

  store.configure({
    fetch: async () =>
      new Response(JSON.stringify({ items: ["not-an-object"], next_cursor: null }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
  });
  await assert.rejects(
    () => store.syncInvoices({ created_from: 1_700_000_000, created_to: 1_700_000_500 }),
    (err) => err instanceof PaymosHttpError && err.code === "invalid_proxy_response",
  );

  // 4. [MEDIUM-1] table.hook simulation (this binding, creating/updating/reading, is_test flip, idempotent paymosAddon)
  const registeredHooks = { creating: null, updating: null, reading: null };
  let hookThisBound = true;
  const hookedTable = {
    name: PAYMOS_DEXIE_TABLES.invoices,
    hook(ev, fn) {
      if (this !== hookedTable) hookThisBound = false;
      registeredHooks[ev] = fn;
    },
    async get() { return undefined; },
    async put(x) { return x.invoice_id; },
    async delete() {},
    async toArray() { return []; },
    async count() { return 0; },
    where() {
      return {
        equals: () => ({ toArray: async () => [], first: async () => undefined, count: async () => 0, limit() { return this; }, reverse() { return this; } }),
        below: () => ({ toArray: async () => [], first: async () => undefined, count: async () => 0, limit() { return this; }, reverse() { return this; } }),
        belowOrEqual: () => ({ toArray: async () => [], first: async () => undefined, count: async () => 0, limit() { return this; }, reverse() { return this; } }),
        above: () => ({ toArray: async () => [], first: async () => undefined, count: async () => 0, limit() { return this; }, reverse() { return this; } }),
        aboveOrEqual: () => ({ toArray: async () => [], first: async () => undefined, count: async () => 0, limit() { return this; }, reverse() { return this; } }),
      };
    },
  };
  const hookDb = {
    name: "hook-sim-db",
    version() { return { stores() { return this; } }; },
    table() { return hookedTable; },
  };
  paymosAddon(hookDb);
  hookDb.paymos.configure({ proxyBaseUrl: "https://bff.merchant.example/pos" });
  // Repeated paymosAddon(hookDb) is idempotent and preserves configure() state!
  paymosAddon(hookDb);
  assert.equal(hookDb.paymos.getProxyBaseUrl(), "https://bff.merchant.example/pos");
  assert.equal(hookThisBound, true);
  assert.ok(typeof registeredHooks.creating === "function");
  assert.ok(typeof registeredHooks.updating === "function");
  assert.ok(typeof registeredHooks.reading === "function");

  const mutableObj = { invoice_id: "inv_h1", is_test: true };
  registeredHooks.creating("inv_h1", mutableObj);
  assert.equal(mutableObj.is_test, 1);
  assert.throws(() => registeredHooks.creating("inv_h2", { invoice_id: "inv_h2" }), RangeError);
  assert.throws(
    () => registeredHooks.updating({ is_test: false }, "inv_h1", { invoice_id: "inv_h1", is_test: 1 }),
    PaymosPartitionConflictError,
  );
  assert.equal(registeredHooks.reading({ invoice_id: "inv_h1", is_test: 1 }).is_test, true);

  // 5. [R2 LOW-1] Free ("0" / "0.00") product unit_amount & 2000-char description accepted (matching InvoiceProductSnapshot.cs)
  const desc2000 = "a".repeat(2000);
  const freeItemRes = await store.enqueueInvoice({
    project_id: "prj_1",
    external_order_id: "ord_free_gift_1",
    amount: "10.00",
    currency: "USD",
    is_test: true,
    products: [
      { title: "Main Item", quantity: 1, unit_amount: "10.00" },
      { title: "Bonus Sticker", description: desc2000, quantity: 1, unit_amount: "0" },
      { title: "Free Shipping", quantity: 1, unit_amount: "0.00" },
    ],
  });
  assert.equal(freeItemRes.record.products?.length, 3);
  assert.equal(freeItemRes.record.products?.[1]?.unit_amount, "0");
  assert.equal(freeItemRes.record.products?.[1]?.description?.length, 2000);
  assert.equal(freeItemRes.record.products?.[2]?.unit_amount, "0.00");

  // 2001-char description & >39-char unit_amount still rejected
  await assert.rejects(() =>
    store.enqueueInvoice({
      project_id: "prj_1",
      external_order_id: "ord_desc_too_long",
      amount: "10.00",
      currency: "USD",
      is_test: true,
      products: [{ title: "X", description: "a".repeat(2001), quantity: 1, unit_amount: "1.00" }],
    }),
  );
  await assert.rejects(() =>
    store.enqueueInvoice({
      project_id: "prj_1",
      external_order_id: "ord_amt_too_long",
      amount: "10.00",
      currency: "USD",
      is_test: true,
      products: [{ title: "X", quantity: 1, unit_amount: "1" + "0".repeat(20) + "." + "0".repeat(18) }],
    }),
  );
});
