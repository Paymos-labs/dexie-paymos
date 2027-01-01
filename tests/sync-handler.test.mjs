import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";

import {
  createPaymosDexieStore,
  paymosAddon,
  REDACTED,
} from "../dist/esm/index.js";
import {
  buildPaymosWebhookSignatureHeader,
  createPaymosDexieSyncHandler,
  normalizeApiBaseUrl,
  signPaymosRequest,
  validateApiKeyPair,
  verifyWebhookHttpRequest,
} from "../dist/esm/server.js";

const NOW = 1_700_000_000;
const TEST_PAYMENT_KEY = "pk_test_dexie_key";
const TEST_PAYMENT_SECRET = "sk_test_dexie_sec";
const TEST_WEBHOOK_PRIMARY = "whsec_dexie_prim";
const TEST_WEBHOOK_SECONDARY = "whsec_dexie_sec";

function listenServer(server) {
  return new Promise((resolvePromise, rejectPromise) => {
    server.once("error", rejectPromise);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolvePromise(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function closeServer(server) {
  return new Promise((resolvePromise) => {
    server.close(() => resolvePromise());
  });
}

function createTinyDexie() {
  const stores = new Map();
  const pkMap = new Map();
  return {
    name: "e2e-sync-db",
    version() {
      return {
        stores(schema) {
          for (const [k, spec] of Object.entries(schema)) {
            pkMap.set(k, spec.split(",")[0].trim().replace(/^[&+*]+/, ""));
            if (!stores.has(k)) stores.set(k, new Map());
          }
          return this;
        },
      };
    },
    table(name) {
      if (!stores.has(name)) stores.set(name, new Map());
      const map = stores.get(name);
      const pk = pkMap.get(name) ?? "id";
      const wrap = (arr) => ({
        async toArray() {
          return arr.map((x) => ({ ...x }));
        },
        async first() {
          return arr.length > 0 ? { ...arr[0] } : undefined;
        },
        async count() {
          return arr.length;
        },
        limit(n) {
          return wrap(arr.slice(0, n));
        },
        reverse() {
          return wrap([...arr].reverse());
        },
      });
      return {
        name,
        async get(id) {
          const v = map.get(id);
          return v ? { ...v } : undefined;
        },
        async put(item) {
          map.set(item[pk], { ...item });
          return item[pk];
        },
        async delete(id) {
          map.delete(id);
        },
        async toArray() {
          return Array.from(map.values(), (x) => ({ ...x }));
        },
        async count() {
          return map.size;
        },
        where(idx) {
          const read = (row) =>
            idx.startsWith("[") && idx.endsWith("]")
              ? idx.slice(1, -1).split("+").map((f) => row[f])
              : row[idx];
          return {
            equals(key) {
              return wrap(
                Array.from(map.values()).filter((r) => {
                  const v = read(r);
                  return Array.isArray(key)
                    ? Array.isArray(v) && v.length === key.length && v.every((x, i) => x === key[i])
                    : v === key;
                }),
              );
            },
            below(b) {
              return wrap(Array.from(map.values()).filter((r) => read(r) < b));
            },
            belowOrEqual(b) {
              return wrap(Array.from(map.values()).filter((r) => read(r) <= b));
            },
            above(b) {
              return wrap(Array.from(map.values()).filter((r) => read(r) > b));
            },
            aboveOrEqual(b) {
              return wrap(Array.from(map.values()).filter((r) => read(r) >= b));
            },
          };
        },
      };
    },
  };
}

test("server signer & sync handler config: enforces sk_live_*/sk_test_* ONLY, rejects rs_*/rk_*, locks baseUrl", () => {
  assert.equal(normalizeApiBaseUrl(), "https://api.paymos.io");
  assert.throws(() => normalizeApiBaseUrl("https://evil.example"));
  assert.throws(() => normalizeApiBaseUrl("http://127.0.0.1:9000"));
  assert.throws(() => normalizeApiBaseUrl("http://127.0.0.1:9000", { allowLoopbackHttp: "true" }));
  assert.equal(
    normalizeApiBaseUrl("http://[::1]:9000", { allowLoopbackHttp: true }),
    "http://[::1]:9000",
  );

  // sk_live_* / sk_test_* ONLY; rs_* and wgt_* rejected
  assert.deepEqual(validateApiKeyPair("pk_test_1", "sk_test_1"), {
    scope: "payment",
    environment: "test",
  });
  assert.deepEqual(validateApiKeyPair("pk_live_1", "sk_live_demo"), {
    scope: "payment",
    environment: "live",
  });
  assert.throws(() => validateApiKeyPair("pk_test_1", "rs_test_1"));
  assert.throws(() => validateApiKeyPair("rk_live_1", "rs_live_1"));
  assert.throws(() => validateApiKeyPair("wgt_pub", "sk_test_1"));

  // Dexie sync handler accepts Payment keys (pk_*) only; rejects Payout keys (rk_*)
  assert.throws(() =>
    createPaymosDexieSyncHandler({
      apiKey: "rk_test_1",
      apiSecret: "sk_test_1",
      authenticate: () => true,
    }),
  );
  assert.throws(() =>
    createPaymosDexieSyncHandler({
      apiKey: "pk_test_1",
      apiSecret: "rs_test_1",
      authenticate: () => true,
    }),
  );
  // Fail-closed: omitting authenticate or passing a non-function throws RangeError immediately
  assert.throws(
    () =>
      createPaymosDexieSyncHandler({
        apiKey: TEST_PAYMENT_KEY,
        apiSecret: TEST_PAYMENT_SECRET,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosDexieSyncHandler({
        apiKey: TEST_PAYMENT_KEY,
        apiSecret: TEST_PAYMENT_SECRET,
        authenticate: null,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      createPaymosDexieSyncHandler({
        apiKey: TEST_PAYMENT_KEY,
        apiSecret: TEST_PAYMENT_SECRET,
        authenticate: "yes",
      }),
    RangeError,
  );
});

test("server sync proxy + Dexie store E2E over Node http: strips browser headers, signs HMAC, caps 1 MiB, verifies dual-secret webhooks", async () => {
  const upstreamCalls = [];
  const upstreamServer = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const parsedUrl = new URL(req.url, "http://127.0.0.1");

      const expected = signPaymosRequest({
        apiKey: TEST_PAYMENT_KEY,
        apiSecret: TEST_PAYMENT_SECRET,
        timestamp: req.headers["x-request-timestamp"],
        method: req.method,
        path: parsedUrl.pathname,
        query: parsedUrl.search,
        body: rawBody,
      });

      upstreamCalls.push({
        method: req.method,
        path: parsedUrl.pathname,
        query: parsedUrl.search,
        hmacValid: req.headers.authorization === expected.authorization,
        userAgent: req.headers["user-agent"],
        cookieLeaked: "cookie" in req.headers,
        browserBearerLeaked: String(req.headers.authorization ?? "").includes("Bearer"),
        customHeaderLeaked: "x-pos-terminal" in req.headers,
      });

      if (req.headers.authorization !== expected.authorization) {
        res.writeHead(401, { "Content-Type": "application/problem+json; charset=utf-8" });
        res.end(
          JSON.stringify({
            type: "about:blank",
            title: "Unauthorized",
            status: 401,
            detail: "Invalid HMAC",
          }),
        );
        return;
      }

      if (req.method === "POST" && parsedUrl.pathname === "/v1/invoices") {
        const body = JSON.parse(rawBody);
        res.writeHead(201, { "Content-Type": "application/json; charset=utf-8" });
        res.end(
          JSON.stringify({
            invoice_id: "inv_sync_e2e_1",
            project_id: body.project_id,
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://checkout.paymos.io/invoice/inv_sync_e2e_1",
            order: {
              external_id: body.external_order_id,
              amount: body.amount,
              currency: body.currency,
            },
            created_at: NOW,
            updated_at: NOW,
          }),
        );
        return;
      }

      if (req.method === "GET" && parsedUrl.pathname === "/v1/invoices") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(
          JSON.stringify({
            items: [
              {
                invoice_id: "inv_sync_e2e_1",
                project_id: "prj_pos",
                external_order_id: "pos-ord-1",
                status: "expired",
                is_final: true,
                is_test: true,
                payment_url: "https://checkout.paymos.io/invoice/inv_sync_e2e_1",
                created_at: NOW,
                updated_at: NOW + 600,
              },
            ],
            next_cursor: null,
          }),
        );
        return;
      }

      if (req.method === "GET" && parsedUrl.pathname === "/v1/payment-channels") {
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(
          JSON.stringify({
            items: [
              {
                id: "pch_1",
                project_id: "prj_pos",
                external_id: "cust_1",
                status: "active",
                is_test: true,
                currency: "USDT",
                network: "TON",
                address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
                created_at: NOW,
                updated_at: NOW,
              },
            ],
            next_cursor: null,
          }),
        );
        return;
      }

      if (parsedUrl.pathname === "/v1/invoices/inv_redirect") {
        res.writeHead(302, { Location: "https://evil.example/steal" });
        res.end();
        return;
      }

      res.writeHead(404, { "Content-Type": "application/problem+json; charset=utf-8" });
      res.end(
        JSON.stringify({
          type: "about:blank",
          title: "Not Found",
          status: 404,
          detail: `Missing route with ${TEST_PAYMENT_SECRET}`,
        }),
      );
    });
  });

  const receivedWebhooks = [];
  const upstreamUrl = await listenServer(upstreamServer);
  const syncHandler = createPaymosDexieSyncHandler({
    apiKey: TEST_PAYMENT_KEY,
    apiSecret: TEST_PAYMENT_SECRET,
    webhookSecret: TEST_WEBHOOK_PRIMARY,
    secondaryWebhookSecret: TEST_WEBHOOK_SECONDARY,
    baseUrl: upstreamUrl,
    allowLoopbackHttp: true,
    basePath: "/api/paymos",
    allowMutations: true,
    authenticate: () => true,
    nowSeconds: () => NOW,
    onWebhookEvent(event, meta) {
      receivedWebhooks.push({ event, meta });
    },
  });

  const bffServer = createServer((req, res) => {
    void syncHandler.handleNodeRequest(req, res);
  });
  const bffUrl = await listenServer(bffServer);

  try {
    const db = createTinyDexie();
    paymosAddon(db);
    const store = createPaymosDexieStore(db, {
      proxyBaseUrl: `${bffUrl}/api/paymos`,
      allowLoopbackHttp: true,
      nowSeconds: () => NOW,
      headers: {
        Authorization: ["Bearer", "browser-session-jwt"].join(" "),
        Cookie: "sid=secret_cookie",
        "X-Pos-Terminal": "reg-01",
      },
    });

    // 1. Enqueue offline POS order & flush through live BFF sync handler
    await store.enqueueInvoice({
      external_order_id: "pos-ord-1",
      project_id: "prj_pos",
      amount: "25.00",
      currency: "USD",
      is_test: true,
    });
    const flushed = await store.flushOutbox();
    assert.equal(flushed.synced, 1);
    assert.equal(flushed.items.at(0)?.invoice_id, "inv_sync_e2e_1");

    // 2. Sync invoices (advances awaiting_client -> expired) & sync payment channels
    const syncedInv = await store.syncInvoices({ project_id: "prj_pos" });
    assert.equal(syncedInv.fetched, 1);
    assert.equal(syncedInv.updated, 1);
    assert.equal((await store.getInvoice("inv_sync_e2e_1"))?.status, "expired");

    const syncedCh = await store.syncPaymentChannels({ project_id: "prj_pos" });
    assert.equal(syncedCh.upserted, 1);
    const channels = await store.listPaymentChannels({ isTest: true, status: "active" });
    assert.equal(channels.length, 1);
    assert.equal(channels.at(0)?.network, "TON");

    // Verify all 3 upstream requests had valid HMAC-SHA256, canonical User-Agent, and ZERO browser header leaks
    assert.equal(upstreamCalls.length, 3);
    for (const c of upstreamCalls) {
      assert.equal(c.hmacValid, true);
      assert.match(c.userAgent, /^paymos-dexie\/\d+\.\d+\.\d+$/);
      assert.equal(c.cookieLeaked, false);
      assert.equal(c.browserBearerLeaked, false);
      assert.equal(c.customHeaderLeaked, false);
    }

    // 3. Upstream 302 redirect is rejected fail-closed with RFC 9457 502 + nosniff + no-store
    const redirectRes = await fetch(`${bffUrl}/api/paymos/v1/invoices/inv_redirect`);
    assert.equal(redirectRes.status, 502);
    assert.equal(redirectRes.headers.get("content-type"), "application/problem+json; charset=utf-8");
    assert.equal(redirectRes.headers.get("x-content-type-options"), "nosniff");
    assert.equal(redirectRes.headers.get("cache-control"), "no-store");

    // 4. Upstream 404 echoing apiSecret is scrubbed via O(N) redactor
    const notFoundRes = await fetch(`${bffUrl}/api/paymos/v1/invoices/inv_missing`);
    assert.equal(notFoundRes.status, 404);
    const notFoundBody = await notFoundRes.text();
    assert.equal(notFoundBody.includes(TEST_PAYMENT_SECRET), false);
    assert.equal(notFoundBody.includes(REDACTED), true);

    // 5. Oversized > 1 MiB body rejected with RFC 9457 413
    const hugeBody = `{"x":"${"a".repeat(1_048_600)}"}`;
    const tooLargeRes = await fetch(`${bffUrl}/api/paymos/v1/invoices`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: hugeBody,
    });
    assert.equal(tooLargeRes.status, 413);
    assert.equal(tooLargeRes.headers.get("x-content-type-options"), "nosniff");
    assert.equal(tooLargeRes.headers.get("cache-control"), "no-store");

    // 6. Strict RFC 8259 JSON rejects duplicate keys & __proto__
    const dupKeyRes = await fetch(`${bffUrl}/api/paymos/v1/invoices`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: '{"amount":"10.00","amount":"20.00"}',
    });
    assert.equal(dupKeyRes.status, 400);

    // 7. Mounted dual-secret webhook endpoint accepts secondaryWebhookSecret for invoice.paid_late
    const paidLateRaw = JSON.stringify({
      event_id: "evt_e2e_late_1",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: NOW + 1_200,
      data: {
        invoice_id: "inv_sync_e2e_1",
        status: "expired",
        is_test: true,
        payment: { received: "25.00", tx_hash: "tx_late_e2e" },
      },
    });
    const secondaryHeader = buildPaymosWebhookSignatureHeader({
      secret: TEST_WEBHOOK_SECONDARY,
      timestamp: NOW,
      rawBody: paidLateRaw,
    });
    const whRes = await fetch(`${bffUrl}/api/paymos/webhooks/paymos`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "X-Webhook-Signature": secondaryHeader,
      },
      body: paidLateRaw,
    });
    assert.equal(whRes.status, 200);
    assert.equal(receivedWebhooks.length, 1);
    assert.equal(receivedWebhooks.at(0)?.meta.matchedSecretIndex, 1);

    // Apply verified webhook event into Dexie store -> keeps terminal "expired" with paid_late_at!
    const reconciled = await store.reconcileWebhookEvent(receivedWebhooks.at(0).event);
    assert.equal(reconciled.applied, true);
    assert.equal(reconciled.reason, "paid_late_recorded");
    assert.equal(reconciled.invoice.status, "expired");
    assert.equal(reconciled.invoice.paid_late_at, NOW + 1_200);

    // 8. Web Fetch adapter verifies invalid webhook signature fails closed with RFC 9457 401
    const badWhWeb = await syncHandler.handleWebhookWebRequest(
      new Request("https://pos.merchant.example/api/paymos/webhooks/paymos", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Webhook-Signature": `t=${NOW},v1=${"0".repeat(64)}`,
        },
        body: paidLateRaw,
      }),
    );
    assert.equal(badWhWeb.status, 401);
    assert.equal(badWhWeb.headers.get("content-type"), "application/problem+json; charset=utf-8");
    assert.equal(badWhWeb.headers.get("x-content-type-options"), "nosniff");
    assert.equal(badWhWeb.headers.get("cache-control"), "no-store");
  } finally {
    await closeServer(bffServer);
    await closeServer(upstreamServer);
  }
});

test("webhook verifier: strict framing precedence (405 -> 413 -> 415 CE -> 400 -> 415 CT -> 401 -> 400)", () => {
  const body = JSON.stringify({
    event_id: "evt_frame_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: NOW,
    data: { invoice_id: "inv_1", status: "paid", is_test: false },
  });
  const sig = buildPaymosWebhookSignatureHeader({
    secret: TEST_WEBHOOK_PRIMARY,
    timestamp: NOW,
    rawBody: body,
  });

  // 405 Method Not Allowed
  const m405 = verifyWebhookHttpRequest({
    method: "GET",
    headers: { "Content-Type": "application/json", "X-Webhook-Signature": sig },
    rawBody: body,
    secret: TEST_WEBHOOK_PRIMARY,
    nowSeconds: NOW,
  });
  assert.equal(m405.ok, false);
  if (!m405.ok) {
    assert.equal(m405.response.status, 405);
    assert.equal(m405.response.headers.Allow, "POST");
  }

  // 415 Content-Encoding before 400
  const ce415 = verifyWebhookHttpRequest({
    method: "POST",
    headers: { "Content-Encoding": "gzip", "Content-Type": "application/json", "X-Webhook-Signature": sig },
    rawBody: body,
    secret: TEST_WEBHOOK_PRIMARY,
    nowSeconds: NOW,
  });
  assert.equal(ce415.ok, false);
  if (!ce415.ok) assert.equal(ce415.response.status, 415);

  // Missing primary secret even when secondarySecret is set -> uniform 401 constant-work fail-closed
  const noPrimary = verifyWebhookHttpRequest({
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Webhook-Signature": sig },
    rawBody: body,
    secret: "",
    secondarySecret: TEST_WEBHOOK_PRIMARY,
    nowSeconds: NOW,
  });
  assert.equal(noPrimary.ok, false);
  if (!noPrimary.ok) assert.equal(noPrimary.response.status, 401);
});

test("regression [HIGH-1, HIGH-2, HIGH-3, HIGH-5, LOW-1..2]: raw target traversal, 405->413 preflight, rawHeaders, TE/surrogates, TOCTOU, wire fidelity", async () => {
  const mutableOpts = {
    apiKey: TEST_PAYMENT_KEY,
    apiSecret: TEST_PAYMENT_SECRET,
    webhookSecret: TEST_WEBHOOK_PRIMARY,
    secondaryWebhookSecret: TEST_WEBHOOK_SECONDARY,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    basePath: "/api/paymos",
    allowMutations: true,
    authenticate: () => true,
    nowSeconds: () => NOW,
    fetch: async (url) => {
      if (url.includes("inv_stream_boom")) {
        const brokenStream = new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array([123]));
            controller.error(new Error("socket reset"));
          },
        });
        return new Response(brokenStream, { status: 200 });
      }
      if (url.includes("inv_wire_500")) {
        return new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Bad Request",
            status: 400,
            detail: "Body lied about status",
          }),
          { status: 500, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      return new Response(JSON.stringify({ items: [], next_cursor: null }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  };

  const handler = createPaymosDexieSyncHandler(mutableOpts);

  // [HIGH-3] Post-init options TOCTOU mutation has zero effect
  mutableOpts.apiSecret = "sk_test_mutated";
  mutableOpts.webhookSecret = "whsec_mutated";

  // [LOW-2] webhookPath collision & non-boolean allowMutations rejected
  assert.throws(() =>
    createPaymosDexieSyncHandler({
      apiKey: TEST_PAYMENT_KEY,
      apiSecret: TEST_PAYMENT_SECRET,
      authenticate: () => true,
      webhookPath: "/v1/invoices",
    }),
  );
  assert.throws(() =>
    createPaymosDexieSyncHandler({
      apiKey: TEST_PAYMENT_KEY,
      apiSecret: TEST_PAYMENT_SECRET,
      authenticate: () => true,
      allowMutations: "true",
    }),
  );

  // [HIGH-1] Raw target traversal, backslash, fragment, userinfo, and %2e/%2f/%5c rejected BEFORE new URL()
  for (const badTarget of [
    "/api/paymos/v1/invoices/../../etc/passwd",
    "/api/paymos/v1/invoices/inv_1\\x",
    "/api/paymos/v1/invoices#frag",
    "/api/paymos/v1/invoices/%2e%2e/balances",
    "/api/paymos/v1/invoices/inv_1%2fcancel",
    "/api/paymos/v1/invoices/inv_1%5cx",
    "https://user@bff.example/api/paymos/v1/invoices",
  ]) {
    const res = await handler.handleSyncRequest({
      method: "GET",
      url: badTarget,
      headers: {},
    });
    assert.equal(res.status, 400, `Expected 400 for bad target ${badTarget}, got ${res.status}`);
  }

  // [HIGH-1] handleNodeRequest rejects absolute-form http:// req.url!
  let nodeStatus = 0;
  let nodeHeaders = {};
  const fakeRes = {
    writableEnded: false,
    destroyed: false,
    writeHead(st, hdrs) {
      nodeStatus = st;
      nodeHeaders = hdrs;
    },
    end() {
      this.writableEnded = true;
    },
  };
  const fakeAbsReq = Object.assign(new (await import("node:events")).EventEmitter(), {
    method: "GET",
    url: "http://evil.example/api/paymos/v1/invoices",
    headers: {},
    rawHeaders: [],
    complete: true,
  });
  await handler.handleNodeRequest(fakeAbsReq, fakeRes);
  assert.equal(nodeStatus, 400);

  // [HIGH-2] PUT /webhooks/paymos with > 1 MiB body returns 405 Allow: POST (NOT 413!) via preflight
  const putHugeWh = await handler.handleWebRequest(
    new Request("https://bff.merchant.example/api/paymos/webhooks/paymos", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: "x".repeat(1_048_700),
    }),
  );
  assert.equal(putHugeWh.status, 405);
  assert.equal(putHugeWh.headers.get("allow"), "POST");

  // [HIGH-2] Node adapter preserves duplicate headers via req.rawHeaders & sends Connection: close on 413
  let dupClStatus = 0;
  const fakeDupReq = Object.assign(new (await import("node:events")).EventEmitter(), {
    method: "POST",
    url: "/api/paymos/v1/invoices",
    headers: { "content-length": "10" },
    rawHeaders: ["Content-Length", "10", "Content-Length", "10"],
    complete: true,
  });
  await handler.handleNodeRequest(fakeDupReq, {
    writableEnded: false,
    destroyed: false,
    writeHead(st) { dupClStatus = st; },
    end() {},
  });
  assert.equal(dupClStatus, 400);

  let big413Status = 0;
  let big413Headers = {};
  const fakeBigReq = Object.assign(new (await import("node:events")).EventEmitter(), {
    method: "POST",
    url: "/api/paymos/v1/invoices",
    headers: { "content-length": "2000000" },
    rawHeaders: ["Content-Length", "2000000"],
    complete: true,
  });
  await handler.handleNodeRequest(fakeBigReq, {
    writableEnded: false,
    destroyed: false,
    writeHead(st, h) { big413Status = st; big413Headers = h; },
    end() {},
  });
  assert.equal(big413Status, 413);
  assert.equal(big413Headers.Connection, "close");

  // [HIGH-2] Upstream broken response stream -> sanitized RFC 9457 502 (no crash!)
  const streamBoom = await handler.handleSyncRequest({
    method: "GET",
    url: "/api/paymos/v1/invoices/inv_stream_boom",
    headers: {},
  });
  assert.equal(streamBoom.status, 502);

  // [LOW-2] Upstream wire HTTP 500 preserved over ProblemDetails body status=400
  const wire500 = await handler.handleSyncRequest({
    method: "GET",
    url: "/api/paymos/v1/invoices/inv_wire_500",
    headers: {},
  });
  assert.equal(wire500.status, 500);

  // [HIGH-3] Bogus Transfer-Encoding without Content-Length & GET with Transfer-Encoding -> 400
  const bogusTe = await handler.handleSyncRequest({
    method: "POST",
    url: "/api/paymos/v1/invoices",
    headers: { "Transfer-Encoding": "gzip", "Content-Type": "application/json" },
    body: '{"project_id":"prj_1"}',
  });
  assert.equal(bogusTe.status, 400);

  const getTe = await handler.handleSyncRequest({
    method: "GET",
    url: "/api/paymos/v1/invoices",
    headers: { "Transfer-Encoding": "chunked" },
  });
  assert.equal(getTe.status, 400);

  // [HIGH-3] Lone surrogate body -> 400 invalid_utf8; 6-pass ?%255fmethod -> 405
  const loneSurr = await handler.handleSyncRequest({
    method: "POST",
    url: "/api/paymos/v1/invoices",
    headers: { "Content-Type": "application/json" },
    body: '{"project_id":"prj_1","note":"\uD800"}',
  });
  assert.equal(loneSurr.status, 400);

  const encMethod = await handler.handleSyncRequest({
    method: "GET",
    url: "/api/paymos/v1/invoices?%255fmethod=DELETE",
    headers: {},
  });
  assert.equal(encMethod.status, 405);

  // [HIGH-5] POST /v1/invoices requires prj_* project_id; POST /v1/payment-channels rejects NEAR/SUI; GET /v1/invoices/non_inv -> 404
  const noProj = await handler.handleSyncRequest({
    method: "POST",
    url: "/api/paymos/v1/invoices",
    headers: { "Content-Type": "application/json" },
    body: '{"amount":"10.00","currency":"USD"}',
  });
  assert.equal(noProj.status, 400);

  const nearChannel = await handler.handleSyncRequest({
    method: "POST",
    url: "/api/paymos/v1/payment-channels",
    headers: { "Content-Type": "application/json" },
    body: '{"project_id":"prj_1","network":"NEAR","currency":"USDT"}',
  });
  assert.equal(nearChannel.status, 400);

  const nonInvRoute = await handler.handleSyncRequest({
    method: "GET",
    url: "/api/paymos/v1/invoices/not_an_inv",
    headers: {},
  });
  assert.equal(nonInvRoute.status, 404);

  // [HIGH-3] Verify snapshotted original webhookSecret still works after post-init mutation
  const whBody = JSON.stringify({
    event_id: "evt_toctou_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: NOW,
    data: { invoice_id: "inv_1", status: "paid", is_test: true },
  });
  const whSig = buildPaymosWebhookSignatureHeader({
    secret: TEST_WEBHOOK_PRIMARY,
    timestamp: NOW,
    rawBody: whBody,
  });
  const whOk = await handler.handleWebhookRequest({
    method: "POST",
    url: "/api/paymos/webhooks/paymos",
    headers: { "Content-Type": "application/json", "X-Webhook-Signature": whSig },
    body: whBody,
  });
  assert.equal(whOk.status, 200);

  // [R2 HIGH-2] runNodeAdapter keeps noopError attached when returning 413 early while stream is still open (complete: false, destroyed: false)
  const EventEmitter = (await import("node:events")).EventEmitter;
  const open413Req = Object.assign(new EventEmitter(), {
    method: "POST",
    url: "/api/paymos/v1/invoices",
    headers: { "content-length": "2000000" },
    rawHeaders: ["Content-Length", "2000000"],
    complete: false,
    destroyed: false,
  });
  let open413Status = 0;
  await handler.handleNodeRequest(open413Req, {
    writableEnded: false,
    destroyed: false,
    writeHead(st) { open413Status = st; },
    end() {},
  });
  assert.equal(open413Status, 413);
  assert.equal(open413Req.listenerCount("error"), 1);
  // Client TCP reset after 413 must NOT throw unhandled 'error'!
  assert.doesNotThrow(() => open413Req.emit("error", new Error("ECONNRESET")));
  // Self-cleanup on close detaches all listeners cleanly
  open413Req.emit("close");
  assert.equal(open413Req.listenerCount("error"), 0);

  // [R2 MEDIUM-1] Direct handleWebhookRequest checks method override query & headers BEFORE 413 body check
  const hugeBody = "x".repeat(1_048_700);
  const whQueryOverride = await handler.handleWebhookRequest({
    method: "POST",
    url: "/api/paymos/webhooks/paymos?_method=DELETE",
    headers: { "Content-Type": "application/json" },
    body: hugeBody,
  });
  assert.equal(whQueryOverride.status, 405);
  assert.equal(whQueryOverride.headers.Allow, "POST");

  const whHeaderOverride = await handler.handleWebhookRequest({
    method: "POST",
    url: "/api/paymos/webhooks/paymos",
    headers: { "Content-Type": "application/json", "X-HTTP-Method-Override": "PUT" },
    body: hugeBody,
  });
  assert.equal(whHeaderOverride.status, 405);
  assert.equal(whHeaderOverride.headers.Allow, "POST");
});

test("security [Class 1]: fail-closed authenticate gate and default allowMutations=false (405 mutations_disabled)", async () => {
  let upstreamCalls = 0;
  const mockFetch = async () => {
    upstreamCalls += 1;
    return new Response(JSON.stringify({ items: [], next_cursor: null }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  // 1. Default handler (allowMutations omitted -> false) allows authenticated GET, blocks POST with 405 mutations_disabled
  const readOnlyHandler = createPaymosDexieSyncHandler({
    apiKey: TEST_PAYMENT_KEY,
    apiSecret: TEST_PAYMENT_SECRET,
    webhookSecret: TEST_WEBHOOK_PRIMARY,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    basePath: "/api/paymos",
    nowSeconds: () => NOW,
    authenticate: () => true,
    fetch: mockFetch,
  });

  const getOk = await readOnlyHandler.handleSyncRequest({
    method: "GET",
    url: "/api/paymos/v1/invoices",
    headers: {},
  });
  assert.equal(getOk.status, 200);
  assert.equal(upstreamCalls, 1);

  const postInvoiceBlocked = await readOnlyHandler.handleSyncRequest({
    method: "POST",
    url: "/api/paymos/v1/invoices",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ project_id: "prj_1", amount: "10.00", currency: "USD" }),
  });
  assert.equal(postInvoiceBlocked.status, 405);
  assert.equal(postInvoiceBlocked.headers.Allow, "GET");
  assert.equal(postInvoiceBlocked.headers["Content-Type"], "application/problem+json; charset=utf-8");
  assert.equal(postInvoiceBlocked.headers["X-Content-Type-Options"], "nosniff");
  assert.equal(postInvoiceBlocked.headers["Cache-Control"], "no-store");
  assert.equal(JSON.parse(postInvoiceBlocked.body).code, "mutations_disabled");

  const postCancelBlocked = await readOnlyHandler.handleSyncRequest({
    method: "POST",
    url: "/api/paymos/v1/invoices/inv_1/cancel",
    headers: {},
  });
  assert.equal(postCancelBlocked.status, 405);
  assert.equal(postCancelBlocked.headers.Allow, "GET");
  assert.equal(JSON.parse(postCancelBlocked.body).code, "mutations_disabled");
  assert.equal(upstreamCalls, 1);

  // 2. Runtime fail-closed authenticate: false, truthy non-boolean, and thrown error -> 401 without upstream calls or error leaks
  for (const authFn of [
    () => false,
    async () => "truthy-string",
    async () => {
      throw new Error("internal auth db failure sk_test_NeverLeak999");
    },
  ]) {
    const deniedHandler = createPaymosDexieSyncHandler({
      apiKey: TEST_PAYMENT_KEY,
      apiSecret: TEST_PAYMENT_SECRET,
      webhookSecret: TEST_WEBHOOK_PRIMARY,
      baseUrl: "http://127.0.0.1:1",
      allowLoopbackHttp: true,
      basePath: "/api/paymos",
      allowMutations: true,
      nowSeconds: () => NOW,
      authenticate: authFn,
      fetch: mockFetch,
    });

    const deniedRes = await deniedHandler.handleSyncRequest({
      method: "GET",
      url: "/api/paymos/v1/invoices",
      headers: {},
    });
    assert.equal(deniedRes.status, 401);
    assert.equal(deniedRes.headers["Content-Type"], "application/problem+json; charset=utf-8");
    assert.equal(deniedRes.headers["X-Content-Type-Options"], "nosniff");
    assert.equal(deniedRes.headers["Cache-Control"], "no-store");
    assert.equal(JSON.parse(deniedRes.body).code, "unauthorized");
    assert.equal(deniedRes.body.includes("NeverLeak999"), false);
    assert.equal(deniedRes.body.includes("internal auth db"), false);
    assert.equal(upstreamCalls, 1);
  }

  // 3. Mounted webhook route still verifies X-Webhook-Signature even when browser authenticate returns false
  const webhookWhileAuthFalse = createPaymosDexieSyncHandler({
    apiKey: TEST_PAYMENT_KEY,
    apiSecret: TEST_PAYMENT_SECRET,
    webhookSecret: TEST_WEBHOOK_PRIMARY,
    baseUrl: "http://127.0.0.1:1",
    allowLoopbackHttp: true,
    basePath: "/api/paymos",
    nowSeconds: () => NOW,
    authenticate: () => false,
    fetch: mockFetch,
  });
  const whRaw = JSON.stringify({
    event_id: "evt_auth_false_wh",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: NOW,
    data: { invoice_id: "inv_1", status: "paid", is_test: true },
  });
  const whSig = buildPaymosWebhookSignatureHeader({
    secret: TEST_WEBHOOK_PRIMARY,
    timestamp: NOW,
    rawBody: whRaw,
  });
  const whRes = await webhookWhileAuthFalse.handleSyncRequest({
    method: "POST",
    url: "/api/paymos/webhooks/paymos",
    headers: { "Content-Type": "application/json", "X-Webhook-Signature": whSig },
    body: whRaw,
  });
  assert.equal(whRes.status, 200);
  assert.equal(upstreamCalls, 1);
});
