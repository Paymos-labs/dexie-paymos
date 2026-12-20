/**
 * Browser-safe default entrypoint for `dexie-paymos`.
 *
 * Contains ZERO `node:*`, `Buffer`, `process`, or `dexie` runtime imports so
 * browser, PWA, and WebWorker bundles built with Vite, Webpack, esbuild, or
 * Rollup work cleanly out of the box alongside real Dexie.js v3/v4.
 *
 * For server-side HMAC-SHA256 signing, BFF sync proxy handling, and
 * constant-time dual-secret webhook verification, import from `dexie-paymos/server`.
 */

export * from "./catalog.js";
export * from "./problem-details.js";
export * from "./redactor.js";
export * from "./dexie-types.js";
export * from "./reconcile.js";
export {
  assertNoBrowserCredentialOptions,
  createPaymosDexieStore,
  decodeIsTestIndexFlag,
  encodeIsTestIndexFlag,
  isBrowserOrWorkerRuntime,
  normalizeProxyBaseUrl,
  PAYMOS_DEXIE_TABLES,
  PAYMOS_IS_TEST_LIVE,
  PAYMOS_IS_TEST_SANDBOX,
} from "./store.js";
export {
  attachPaymosToDexie,
  createPaymosDexieAddon,
  paymosAddon,
  PAYMOS_DEXIE_SCHEMA,
  PAYMOS_DEXIE_SCHEMA_VERSION,
} from "./addon.js";
