import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as esmBrowserExports from "../dist/esm/index.js";
import * as esmServerExports from "../dist/esm/server.js";

const require = createRequire(import.meta.url);
const cjsBrowserExports = require("../dist/cjs/index.cjs");
const cjsServerExports = require("../dist/cjs/server.cjs");

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");

function walkFiles(dir) {
  const files = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...walkFiles(full));
    else files.push(full);
  }
  return files;
}

test("packaging: ESM and CJS exports are identical for both browser (.) and server (./server)", () => {
  assert.deepEqual(Object.keys(esmBrowserExports).sort(), Object.keys(cjsBrowserExports).sort());
  assert.deepEqual(Object.keys(esmServerExports).sort(), Object.keys(cjsServerExports).sort());

  for (const name of [
    "paymosAddon",
    "createPaymosDexieAddon",
    "attachPaymosToDexie",
    "createPaymosDexieStore",
    "PAYMOS_DEXIE_SCHEMA",
    "PAYMOS_DEXIE_TABLES",
    "PaymosHttpError",
    "PaymosBrowserCredentialError",
    "PaymosPartitionConflictError",
    "PaymosOutboxConflictError",
    "PAYMOS_CATALOG",
    "redactSecrets",
    "sanitizeForDisplay",
    "createProblemDetails",
    "parseProblemDetails",
    "parseStrictJsonObject",
  ]) {
    assert.ok(name in esmBrowserExports, `Missing browser export ${name}`);
  }

  // Server-only signing/sync-handler/webhook APIs must NOT leak into browser default entrypoint
  for (const serverOnly of [
    "createPaymosDexieSyncHandler",
    "signPaymosRequest",
    "verifyPaymosWebhook",
    "verifyWebhookHttpRequest",
  ]) {
    assert.equal(serverOnly in esmBrowserExports, false, `${serverOnly} must stay in ./server`);
    assert.equal(serverOnly in esmServerExports, true, `Missing server export ${serverOnly}`);
  }
});

test("packaging: package.json enforces zero runtime dependencies, optional dexie peerDep, and canonical metadata", () => {
  const pkg = JSON.parse(readFileSync(resolve(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.name, "dexie-paymos");
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.author, "Alex Volkov <alex@paymos.io>");
  assert.equal(pkg.homepage, "https://paymos.io/docs/overview");
  assert.equal(pkg.repository.url, "git+https://github.com/Paymos-labs/dexie-paymos.git");
  assert.equal(pkg.sideEffects, false);
  assert.equal(pkg.scripts.test, "node --test");
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.peerDependencies.dexie, ">=3.0.0 <5.0.0");
  assert.equal(pkg.peerDependenciesMeta.dexie.optional, true);
  assert.equal(pkg.engines.node, ">=20.0.0");
  assert.deepEqual(pkg.files, ["dist", "LICENSE", "README.md", "CHANGELOG.md", "SECURITY.md"]);
});

test("packaging: dist/ has zero .map files, zero dexie imports, and zero Node globals in browser modules", () => {
  const distFiles = walkFiles(resolve(ROOT, "dist"));
  assert.ok(distFiles.length > 0);
  assert.deepEqual(distFiles.filter((f) => f.endsWith(".map")), []);

  const dexieImportRe = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']dexie(?:\/|["'])/;
  for (const file of distFiles.filter(
    (f) => f.endsWith(".js") || f.endsWith(".cjs") || f.endsWith(".d.ts") || f.endsWith(".d.cts"),
  )) {
    const content = readFileSync(file, "utf8");
    assert.equal(dexieImportRe.test(content), false, `Emitted artifact must not import dexie: ${file}`);
  }

  const browserFiles = new Set([
    "index.js",
    "index.cjs",
    "index.d.ts",
    "index.d.cts",
    "addon.js",
    "addon.d.ts",
    "store.js",
    "store.d.ts",
    "reconcile.js",
    "reconcile.d.ts",
    "dexie-types.js",
    "dexie-types.d.ts",
    "catalog.js",
    "catalog.d.ts",
    "problem-details.js",
    "problem-details.d.ts",
    "redactor.js",
    "redactor.d.ts",
  ]);
  const nodeBuiltinRe = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']node:/;
  const nodeGlobalRe = /\b(?:Buffer|process)\b/;

  for (const file of distFiles) {
    if (!browserFiles.has(basename(file))) continue;
    const codeOnly = readFileSync(file, "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "");
    assert.equal(nodeBuiltinRe.test(codeOnly), false, `Browser module must not import node:*: ${file}`);
    assert.equal(nodeGlobalRe.test(codeOnly), false, `Browser module must not reference Buffer/process: ${file}`);
  }
});

test("packaging: standalone TypeScript consumers compile under --strict --exactOptionalPropertyTypes --skipLibCheck false without dexie", () => {
  const tscBin = require.resolve("typescript/bin/tsc");

  // 1. Browser-only standalone consumer (types: [], ZERO @types/node, ZERO dexie!)
  const browserDir = mkdtempSync(join(tmpdir(), "dexie-paymos-browser-ts-"));
  try {
    const pkgDest = join(browserDir, "node_modules", "dexie-paymos");
    mkdirSync(pkgDest, { recursive: true });
    cpSync(resolve(ROOT, "package.json"), join(pkgDest, "package.json"));
    cpSync(resolve(ROOT, "dist"), join(pkgDest, "dist"), { recursive: true });

    writeFileSync(join(browserDir, "package.json"), '{"type":"module"}\n', "utf8");
    writeFileSync(
      join(browserDir, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          target: "ES2022",
          module: "ESNext",
          moduleResolution: "Bundler",
          lib: ["ES2022", "DOM", "DOM.Iterable"],
          types: [],
          strict: true,
          exactOptionalPropertyTypes: true,
          skipLibCheck: false,
          noEmit: true,
        },
        include: ["browser-consumer.ts"],
      }),
    );
    writeFileSync(
      join(browserDir, "browser-consumer.ts"),
      [
        'import {',
        '  createPaymosDexieStore,',
        '  paymosAddon,',
        '  PAYMOS_CATALOG,',
        '  PAYMOS_DEXIE_SCHEMA,',
        '  PaymosHttpError,',
        '  type DexieLike,',
        '  type PaymosIndexedDbLedger,',
        '} from "dexie-paymos";',
        'export function setupLedger(db: DexieLike): PaymosIndexedDbLedger {',
        '  paymosAddon(db);',
        '  return createPaymosDexieStore(db, { proxyBaseUrl: "/api/paymos" });',
        '}',
        'export const schemaKeys = Object.keys(PAYMOS_DEXIE_SCHEMA);',
        'export function isCustodial(): boolean {',
        '  return PAYMOS_CATALOG.model === "custodial";',
        '}',
        'export function isHttpErr(e: unknown): boolean {',
        '  return e instanceof PaymosHttpError && e.status >= 400;',
        '}',
      ].join("\n"),
    );

    execFileSync(process.execPath, [tscBin, "-p", join(browserDir, "tsconfig.json")], {
      cwd: browserDir,
      stdio: "pipe",
    });
  } finally {
    rmSync(browserDir, { recursive: true, force: true });
  }

  // 2. Server NodeNext standalone consumer (ZERO dexie, @types/node only)
  const serverDir = mkdtempSync(join(tmpdir(), "dexie-paymos-server-ts-"));
  try {
    const pkgDest = join(serverDir, "node_modules", "dexie-paymos");
    mkdirSync(pkgDest, { recursive: true });
    cpSync(resolve(ROOT, "package.json"), join(pkgDest, "package.json"));
    cpSync(resolve(ROOT, "dist"), join(pkgDest, "dist"), { recursive: true });

    const typesNodeSrc = resolve(ROOT, "node_modules", "@types", "node");
    const typesDest = join(serverDir, "node_modules", "@types");
    mkdirSync(typesDest, { recursive: true });
    symlinkSync(typesNodeSrc, join(typesDest, "node"), "junction");

    writeFileSync(join(serverDir, "package.json"), '{"type":"module"}\n', "utf8");
    writeFileSync(
      join(serverDir, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          target: "ES2022",
          module: "NodeNext",
          moduleResolution: "NodeNext",
          strict: true,
          exactOptionalPropertyTypes: true,
          skipLibCheck: false,
          noEmit: true,
        },
        include: ["server-consumer.ts"],
      }),
    );
    writeFileSync(
      join(serverDir, "server-consumer.ts"),
      [
        'import {',
        '  createPaymosDexieSyncHandler,',
        '  signPaymosRequest,',
        '  verifyWebhookHttpRequest,',
        '} from "dexie-paymos/server";',
        'export const sync = createPaymosDexieSyncHandler({',
        '  apiKey: "pk_test_1",',
        '  apiSecret: "sk_test_1",',
        '  webhookSecret: "whsec_demo",',
        '  secondaryWebhookSecret: "whsec_prev",',
        '  authenticate: () => true,',
        '});',
        'export const signed = signPaymosRequest({',
        '  apiKey: "pk_test_1",',
        '  apiSecret: "sk_test_1",',
        '  timestamp: 1700000000,',
        '  method: "GET",',
        '  path: "/v1/invoices",',
        '});',
        'export const wh = verifyWebhookHttpRequest({',
        '  method: "POST",',
        '  headers: {},',
        '  rawBody: "{}",',
        '  secret: "whsec_demo",',
        '});',
      ].join("\n"),
    );

    execFileSync(process.execPath, [tscBin, "-p", join(serverDir, "tsconfig.json")], {
      cwd: serverDir,
      stdio: "pipe",
    });
  } finally {
    rmSync(serverDir, { recursive: true, force: true });
  }
});
