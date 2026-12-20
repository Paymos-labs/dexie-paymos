import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import test from "node:test";

import {
  containsAnchoredSecretPrefix,
  maskKey,
  REDACTED,
  redactAndTruncate,
  redactSecrets,
  sanitizeForDisplay,
  scrubControlChars,
} from "../dist/esm/index.js";

test("redactor: Esc2Mode.All catches 2-byte alpha/underscore ESC inside control strings", () => {
  const dcsWithEscM = "\x1bPsk\x1bM_test_SECRET99\x1b\\";
  const r1 = redactSecrets(dcsWithEscM);
  assert.equal(r1.includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(dcsWithEscM).includes("SECRET99"), false);

  const apcWithEscD = "\x1b_sk\x1bD_test_SECRET88\x1b\\";
  assert.equal(redactSecrets(apcWithEscD).includes("SECRET88"), false);
});

test("redactor: Esc2Mode VT100/NonIdent/NonAlpha catches v1= and HMAC-SHA256 splits", () => {
  const sig = "a".repeat(64);
  const v1Split = `v\x1b7\x1b1=${sig}`;
  assert.equal(redactSecrets(v1Split).includes(sig), false);

  const hmacSplit = "HMAC-SHA\x1b7\x1b256 pk_test_key:AbCdEfGhIjKlMnOpQrStUvWxYz012345";
  assert.equal(redactSecrets(hmacSplit).includes("AbCdEfGhIjKlMnOpQrStUvWxYz012345"), false);
});

test("redactor: 5-bit selective control-string unwrap handles all 5 kinds + ident introducers", () => {
  const oscAndDcs = "\x1b]0;noise\x07\x1bP" + ["sk", "test", "SEL111"].join("_") + "\x1b\\";
  assert.equal(redactSecrets(oscAndDcs).includes("SEL111"), false);

  const oscAndApcBareUnderscore = "\x1b]0;noise\x07sk\x1b_test_SEL222\x1b\\";
  assert.equal(redactSecrets(oscAndApcBareUnderscore).includes("SEL222"), false);

  const pmAndSos = "\x1b^noise\x1b\\\x1bXpk_test_SEL333\x1b\\";
  assert.equal(redactSecrets(pmAndSos).includes("SEL333"), false);

  const dcsAndOsc = "\x1bPnoise\x1b\\\x1b]0;" + ["whsec", "SEL444"].join("_") + "\x07";
  assert.equal(redactSecrets(dcsAndOsc).includes("SEL444"), false);
});

test("redactor: no intermediate-pass skipping catches multi-layer percent + OSC evasions", () => {
  const vecA = "%2573k%1b]0;hi%07_test_%25252520SECRET99";
  assert.equal(redactSecrets(vecA).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(vecA).includes("SECRET99"), false);

  const vecB = "sk%1b]%250afoo%07_test_SECRET99";
  assert.equal(redactSecrets(vecB).includes("SECRET99"), false);
  assert.equal(sanitizeForDisplay(vecB).includes("SECRET99"), false);

  const vecC = "%2573k\x1b]%0afoo\x07_test_SECRET99";
  assert.equal(redactSecrets(vecC).includes("SECRET99"), false);
});

test("redactor: bounded follow-up control-strip queue catches post-strip decoded ANSI", () => {
  const payload = ["s\x1b[31m%1\x1b[31mb[31mk", "live", "REALSECRET999"].join("_");
  assert.equal(redactSecrets(payload).includes("REALSECRET999"), false);
  assert.equal(sanitizeForDisplay(payload).includes("REALSECRET999"), false);
});

test("redactor: cumulative decodePass + seenRemPasses fails closed on 7..12-pass ANSI-split", () => {
  assert.equal(redactSecrets("%252525252525\x1b[31m61"), REDACTED);
  assert.equal(redactSecrets("%2525252525\x1b[31m2561"), REDACTED);
  assert.equal(redactSecrets("%\x1b[31m25252525252561"), REDACTED);
  assert.equal(redactSecrets("%252525252525\x1b[31m252525252561"), REDACTED);
});

test("redactor: zero \\x1b[R CSI fusion preserves [REDACTED] marker intact", () => {
  assert.equal(scrubControlChars("\x1b[REDACTED]"), REDACTED);
  const dynSecret = ["sk", "test", "fusion123456"].join("_");
  const out = sanitizeForDisplay(`\x1b${dynSecret}`);
  assert.equal(out, REDACTED);
  assert.equal(out.startsWith("[REDACTED]"), true);
});

test("redactor: UTF-8/Unicode strings preserved safely and maskKey edge cases", () => {
  const sample = "Über Straße 😀 Привет 支付 order-123";
  assert.equal(redactSecrets(sample), sample);
  assert.equal(sanitizeForDisplay(sample), sample);

  const truncated = redactAndTruncate("😀😀😀😀😀", 6);
  assert.equal(truncated.isWellFormed(), true);
  assert.ok(truncated.length <= 6);

  const withSecret = "Привет " + ["pk", "test", "abc12345"].join("_") + " 支付";
  assert.equal(sanitizeForDisplay(withSecret), `Привет ${REDACTED} 支付`);

  assert.equal(containsAnchoredSecretPrefix("inv_orders_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("orders_live_1"), false);
  assert.equal(containsAnchoredSecretPrefix("pk_"), true);
  assert.equal(containsAnchoredSecretPrefix("sk_"), true);
  assert.equal(containsAnchoredSecretPrefix("rk_"), true);
  assert.equal(containsAnchoredSecretPrefix("whsec_"), true);
  assert.equal(containsAnchoredSecretPrefix("wgt_"), true);

  assert.equal(maskKey("pk_test_1234567890"), "pk_test_****");
  assert.equal(maskKey("supersecret1234"), "****");
  assert.equal(maskKey("abcd"), "****");
  assert.equal(maskKey("bad\nkey"), "(invalid)");
  assert.equal(maskKey(""), "(not configured)");
});

test("redactor: RFC 9110 challenge params vs real auth headers + quote nesting", () => {
  const challenge = 'WWW-Authenticate: Bearer realm="paymos", error="invalid_token"';
  assert.equal(redactSecrets(challenge), challenge);

  const authPrefix = ["Authorization", "Bearer"].join(": ");
  const realTokenHeader = `${authPrefix} eyJhbGciOiJIUzI1NiJ9.payload.sig`;
  assert.equal(redactSecrets(realTokenHeader), `${authPrefix} ${REDACTED}`);

  const contraction = "don't expose users' Bearer eyJhbGciOiJIUzI1NiJ9.abc.def at 5 o'clock";
  const redactedContraction = redactSecrets(contraction);
  assert.equal(redactedContraction.includes("eyJhbGciOiJIUzI1NiJ9"), false);
  assert.equal(redactedContraction.includes("don't"), true);
});

test("redactor: nF ESC, CSI, braced Unicode, Basic auth, TokenLead, and scanStart watermarks", () => {
  const secretDyn = ["sk", "test", "SECRET99"].join("_");
  const whsecDyn = ["whsec", "MYHOOK99"].join("_");

  for (const poc of [
    `\x1b sk\x1b[31m_test_SECRET99`,
    `\x1b[sk\x1b[31m_test_SECRET99`,
    `\x1b whsec\x1b[31m_MYHOOK99`,
    `\u009bsk\x1b[31m_test_SECRET99`,
    `\x1b[=sk\x1b[m_test_SECRET99`,
    `\x1b[s\x1b[mk_test_SECRET99`,
    `s\\u{000000000000\x1b[31m6b}_test_SECRET99`,
    `\x1b[w\x1b[sk\u0090x\u009c_\x1b[mtest_SECRET99`,
    `prefix\x1b[sk\x1b[m_test_SECRET99`,
  ]) {
    assert.equal(redactSecrets(poc).includes("SECRET99"), false);
    assert.equal(redactSecrets(poc).includes("MYHOOK99"), false);
    assert.equal(sanitizeForDisplay(poc).includes("SECRET99"), false);
  }

  for (const poc of [`\x1b ${secretDyn}`, `\x1b[${secretDyn}`, `\x1b ${whsecDyn}`]) {
    assert.equal(sanitizeForDisplay(poc), REDACTED);
  }

  assert.equal(redactSecrets("%252525252525\\u{000000000000\x1b[31m61}"), REDACTED);
  assert.equal(redactSecrets("Basic dXNlcjpwYXNz@").includes("dXNlcjpwYXNz"), false);
  assert.equal(redactSecrets("Basic realm=Paymos"), "Basic realm=Paymos");
  assert.equal(redactSecrets('{"h":"Bearer \\"REALTOKEN99\\""}').includes("REALTOKEN99"), false);
  assert.equal(redactSecrets('{"h":"Bearer realm=\\"paymos\\""}'), '{"h":"Bearer realm=\\"paymos\\""}');
});

test("redactor: 26 KB / 100 KB stress, 1 MiB fail-closed budget, and linear O(N) scaling", () => {
  const p6 = "%252525252561";
  const block =
    '\x1b]0;osc\x07\x1bPdcs\x1b\\\x1bXsos\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\x1b7\x1b8\x1bM\x1b1\x1b[aWWW-Authenticate: Bearer realm="paymos", Basic realm="paymos" ';
  const stress26k = p6 + block.repeat(Math.ceil(26_000 / block.length));
  const stress100k = p6 + block.repeat(Math.ceil(100_000 / block.length));

  // Warm up V8 JIT so shared CI runners stay deterministic
  for (let w = 0; w < 3; w += 1) {
    redactSecrets(p6 + block.repeat(25));
  }

  const t26 = performance.now();
  assert.equal(redactSecrets(stress26k), stress26k);
  const dt26 = performance.now() - t26;
  assert.ok(dt26 < 800, `Expected 26 KB stress < 800 ms, got ${dt26.toFixed(1)} ms`);

  const t100 = performance.now();
  assert.equal(redactSecrets(stress100k), stress100k);
  const dt100 = performance.now() - t100;
  assert.ok(dt100 < 2500, `Expected 100 KB stress < 2500 ms, got ${dt100.toFixed(1)} ms`);

  // 1 MiB adversarial multi-mode input trips MAX_DERIVED_VIEW_CHARS -> fail closed
  const stress1mb = p6 + block.repeat(Math.ceil(1_048_576 / block.length));
  assert.equal(redactSecrets(stress1mb), REDACTED);

  // Plain 1 MiB benign text passes through untouched
  const plain1mb = "normal_invoice_log_entry_123456 ".repeat(32_768);
  assert.equal(redactSecrets(plain1mb), plain1mb);

  // Linear O(N) scaling check (81 KB / 27 KB < 5.5x using min-of-3)
  const scaleBlock =
    "\x1b]0;osc\x07\x1bPdcs\x1b\\\x1bXsos\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\x1b7\x1b8\x1bM\x1b1hello_world_0123456789";
  const stress27k = p6 + scaleBlock.repeat(Math.ceil(27_000 / scaleBlock.length));
  const stress81k = p6 + scaleBlock.repeat(Math.ceil(81_000 / scaleBlock.length));

  const measureMin = (input) => {
    let best = Infinity;
    for (let s = 0; s < 3; s += 1) {
      const start = performance.now();
      assert.equal(redactSecrets(input), input);
      const elapsed = performance.now() - start;
      if (elapsed < best) best = elapsed;
    }
    return best;
  };
  const dur27 = Math.max(1, measureMin(stress27k));
  const dur81 = measureMin(stress81k);
  const ratio = dur81 / dur27;
  assert.ok(
    ratio < 5.5,
    `Expected linear O(N) scaling (< 5.5x), got ${ratio.toFixed(2)}x (${dur27.toFixed(1)} ms vs ${dur81.toFixed(1)} ms)`,
  );
});

test("redactor: [CRITICAL-1] 64k backslash-run + target runs in O(N) (< 50 ms)", () => {
  for (let w = 0; w < 3; w += 1) {
    redactSecrets("\\".repeat(1_000) + "n");
    redactSecrets("\\".repeat(1_000) + "z");
  }
  // 64k backslashes + "n" halves each decode pass (> 6 passes -> fail closed to REDACTED in O(N))
  const deepRun = "\\".repeat(64_000) + "n";
  const t0 = performance.now();
  assert.equal(redactSecrets(deepRun), REDACTED);
  const dt0 = performance.now() - t0;
  assert.ok(dt0 < 50, `Expected 64k backslash-run + 'n' < 50 ms, got ${dt0.toFixed(1)} ms`);

  // Non-target tail ("z") is untouched and also O(N)
  const benignRun = "\\".repeat(64_000) + "z";
  const t1 = performance.now();
  assert.equal(redactSecrets(benignRun), benignRun);
  const dt1 = performance.now() - t1;
  assert.ok(dt1 < 50, `Expected 64k backslash-run + 'z' < 50 ms, got ${dt1.toFixed(1)} ms`);
});

test("redactor: [CRITICAL-2] aborted & non-SGR CSI secret evasion + erase/cursor combos with zero FPs", () => {
  const sig32 = "0123456789abcdef0123456789abcdef";
  const csiCases = [
    ["v1=012345678\x1b[0123456789a\x1b[Kbcdef", "0123456789a"],
    ["v1=012345678\u009b0123456789a\u009bKbcdef", "0123456789a"],
    [`v\x1b[1=${sig32}`, sig32.slice(0, 12)],
    [`v1\x1b[=${sig32}`, sig32.slice(0, 12)],
    [`v\u009b1=${sig32}`, sig32.slice(0, 12)],
    [`v1\u009b=${sig32}`, sig32.slice(0, 12)],
    ["sk_test_\x1b[0123456789a", "0123456789a"],
    ["sk_test_\u009b0123456789a", "0123456789a"],
    [["whsec", "\x1b[0123456789a"].join("_"), "0123456789a"],
    ["Bearer \x1b[0123456789a", "0123456789a"],
    ["Bearer \x1b[0123456789aXY", "0123456789a"],
    ["Bearer \x1b[31mABC\x1b[0123456789a", "0123456789a"],
    ["Basic \x1b[12345678=a", "12345678"],
    ["HMAC-SHA256 \x1b[123456:SIG", "123456"],
    // Mid-token clean head/tail
    ["sk_test_abc\x1b[0123456789a", "0123456789a"],
    ["Bearer abcdef\x1b[0123456789a", "0123456789a"],
    ["v1=0123456789abcdef\x1b[0123456789a", "0123456789a"],
    ["v1=\x1b[0123456789a0123456789abcdef", "0123456789a"],
    ["HMAC-SHA256 key:\x1b[0123456789a", "0123456789a"],
    // Aborted CSI without final byte
    ["sk_test_\x1b[0123456789", "0123456789"],
    // Erase / cursor combos
    ["\x1b[s\x1b[k\x1b[K_test_SECRET99", "SECRET99"],
    ["\x1b[s\x1b[k\x1b[H_test_SECRET99", "SECRET99"],
    ["\x1b[B\x1b[e\x1b[Karer REALTOKEN99", "REALTOKEN99"],
    ["\x1b[H\x1b[M\x1b[KAC-SHA256 mykey:SIG123456", "SIG123456"],
    ["sk_\x1b[1t\x1b[Kest_SECRET99", "SECRET99"],
    ["\x1b[0sk_test_REAL99", "REAL99"],
  ];

  for (const [poc, leak] of csiCases) {
    const r = redactSecrets(poc);
    assert.equal(r.includes(leak), false, `redactSecrets leaked "${leak}" in ${JSON.stringify(poc)} -> ${JSON.stringify(r)}`);
    assert.equal(r.includes(REDACTED), true, `redactSecrets missed redaction for ${JSON.stringify(poc)}`);
    const d = sanitizeForDisplay(poc);
    assert.equal(d.includes(leak), false, `sanitizeForDisplay leaked "${leak}" in ${JSON.stringify(poc)} -> ${JSON.stringify(d)}`);
    assert.equal(d.includes(REDACTED), true, `sanitizeForDisplay missed redaction for ${JSON.stringify(poc)}`);
  }

  // Zero FPs on benign SGR / cursor / prose
  assert.equal(
    redactSecrets("\x1b[31msk_test_SECRET99\x1b[0m done"),
    `\x1b[31m${REDACTED}\x1b[0m done`,
  );
  assert.equal(redactSecrets("\x1b[31mHello World\x1b[0m"), "\x1b[31mHello World\x1b[0m");
  assert.equal(redactSecrets("v1=0123456789abcde\x1b[0m"), "v1=0123456789abcde\x1b[0m");
  assert.equal(redactSecrets("v1=0123456789abcde\x1b[?25h"), "v1=0123456789abcde\x1b[?25h");
  assert.equal(redactSecrets("v1=0123456789abcde\x1b[K"), "v1=0123456789abcde\x1b[K");
  assert.equal(redactSecrets("v1=0123456789abcde\x1b[H"), "v1=0123456789abcde\x1b[H");
});

test("redactor: [CRITICAL-3] = separators, adjacent split same-scheme auth, and escaped inner quotes", () => {
  const cases = [
    ["Bearer=REALTOKEN99", "REALTOKEN99"],
    ["Bearer == REALTOKEN99", "REALTOKEN99"],
    ["Bearer :+= REALTOKEN99", "REALTOKEN99"],
    ["Bearer += REALTOKEN99", "REALTOKEN99"],
    ["Bearer%253DREALTOKEN99", "REALTOKEN99"],
    ["Token=REALTOKEN99", "REALTOKEN99"],
    ["Basic=dXNlcjpwYXNz", "dXNlcjpwYXNz"],
    ["HMAC-SHA256=key:SIG9999", "SIG9999"],
    ["Bearer=Bearer=REALTOKEN99", "REALTOKEN99"],
    ["Be\x1b[31marerBearer REALTOKEN99", "REALTOKEN99"],
    ["Ba\x1b[31msicBasic dXNlcjpwYXNz", "dXNlcjpwYXNz"],
    ["To\x1b[31mkenToken REALTOKEN99", "REALTOKEN99"],
    ["HMAC-SHA\x1b[31m256HMAC-SHA256 k:SIG9999", "SIG9999"],
    ['Bearer "Bearer" REALTOKEN99', "REALTOKEN99"],
    ["Bearer 'Bearer' REALTOKEN99", "REALTOKEN99"],
    ['Bearer \\"Bearer\\" REALTOKEN99', "REALTOKEN99"],
    ["Bearer (Bearer) REALTOKEN99", "REALTOKEN99"],
    ['{"h":"Bearer \\"REAL\\\\\\"TOKEN99\\""}', "TOKEN99"],
  ];

  for (const [poc, leak] of cases) {
    const r = redactSecrets(poc);
    assert.equal(r.includes(leak), false, `redactSecrets leaked "${leak}" in ${JSON.stringify(poc)} -> ${JSON.stringify(r)}`);
    const d = sanitizeForDisplay(poc);
    assert.equal(d.includes(leak), false, `sanitizeForDisplay leaked "${leak}" in ${JSON.stringify(poc)} -> ${JSON.stringify(d)}`);
  }
});

test("redactor: [MEDIUM-4] duplicate-view CPU amplification bounded on 50 KB / 925 KB multi-control inputs", () => {
  const block = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1bM\x1b1\x1b[31mx ";
  // Warm up V8 JIT
  for (let w = 0; w < 2; w += 1) {
    redactSecrets("%252525252561" + block.repeat(20));
  }
  const dup50k = "%252525252561" + block.repeat(Math.ceil(50_000 / block.length));
  const t50 = performance.now();
  redactSecrets(dup50k);
  const dt50 = performance.now() - t50;
  assert.ok(dt50 < 800, `Expected 50 KB multi-control < 800 ms, got ${dt50.toFixed(1)} ms`);

  const dup925k = "%252525252561" + block.repeat(Math.ceil(925_000 / block.length));
  const t925 = performance.now();
  assert.equal(redactSecrets(dup925k), REDACTED);
  const dt925 = performance.now() - t925;
  assert.ok(dt925 < 2000, `Expected 925 KB fail-closed < 2000 ms, got ${dt925.toFixed(1)} ms`);

  // Non-standard CSI nested inside DCS control string is also redacted
  const nestedDcs = "\x1bPsk_test_\x1b[0123456789a\x1b\\";
  assert.equal(redactSecrets(nestedDcs).includes("0123456789a"), false);
});

test("redactor: [R2 CRITICAL-1 & HIGH-1] multi-cursor/erase/SGR CSI, DCS-wrapped CSI, \\u0022/\\x22 quoted auth, and 1 MiB CSI flood", () => {
  // 1. Multi-cursor/erase/SGR CSI & DCS-wrapped CSI (both 7-bit ESC[ and 8-bit C1 \u009b)
  const r2CsiCases = [
    ["HMAC-SH\x1b[A\x1b[B256 mykey:SIG123456", "SIG123456"],
    ["HMAC-SH\u009bA\u009bB256 mykey:SIG123456", "SIG123456"],
    ["HMA\x1b[C\x1b[B-SHA256 mykey:SIG123456", "SIG123456"],
    ["HMA\u009bC\u009bB-SHA256 mykey:SIG123456", "SIG123456"],
    ["HMAC-S\x1b[H\x1b[KA256 mykey:SIG123456", "SIG123456"],
    ["\x1b[S\x1b[K\x1b[m_test_SECRET99", "SECRET99"],
    ["\u009bS\u009bK\u009bm_test_SECRET99", "SECRET99"],
    ["\x1b[P\x1b[K\x1b[m_live_SECRET99", "SECRET99"],
    ["\x1b[R\x1b[K\x1b[m_live_SECRET99", "SECRET99"],
    ["\x1b[B\x1b[e\x1b[A\x1b[Krer REALTOKEN99", "REALTOKEN99"],
    ["\x1b[B\x1b[E\x1b[A\x1b[R\x1b[E\x1b[R\x1b[m REALTOKEN99", "REALTOKEN99"],
    ["\x1b[B\x1b[A\x1b[s\x1b[i\x1b[c\x1b[m dXNlcjpwYXNz", "dXNlcjpwYXNz"],
    ["\x1b[W\x1b[H\x1b[S\x1b[E\x1b[C\x1b[m_SECRET99", "SECRET99"],
    ["\x1bP\x1b[B\x1b[e\x1b[Karer REALTOKEN99\x1b\\", "REALTOKEN99"],
    // 2. Quoted auth with \u0022 / \x22 escaped inner quotes
    ['Bearer "REAL\\u0022TOKEN99"', "TOKEN99"],
    ['Bearer "REAL\\x22TOKEN99"', "TOKEN99"],
    ['{"h":"Bearer \\"REAL\\\\u0022TOKEN99\\""}', "TOKEN99"],
  ];

  for (const [poc, leak] of r2CsiCases) {
    const r = redactSecrets(poc);
    assert.equal(r.includes(leak), false, `redactSecrets leaked "${leak}" in ${JSON.stringify(poc)} -> ${JSON.stringify(r)}`);
    assert.equal(r.includes(REDACTED), true, `redactSecrets missed redaction for ${JSON.stringify(poc)}`);
    const d = sanitizeForDisplay(poc);
    assert.equal(d.includes(leak), false, `sanitizeForDisplay leaked "${leak}" in ${JSON.stringify(poc)} -> ${JSON.stringify(d)}`);
    assert.equal(d.includes(REDACTED), true, `sanitizeForDisplay missed redaction for ${JSON.stringify(poc)}`);
  }

  // Explicit secret with multi-cursor H+A+B (7-bit and C1)
  for (const poc of ["\x1b[H\x1b[A\x1b[Bsecret1234", "\u009bH\u009bA\u009bBsecret1234"]) {
    const r = redactSecrets(poc, ["HAsecret1234"]);
    assert.equal(r.includes("secret1234"), false, `redactSecrets explicit leaked in ${JSON.stringify(poc)} -> ${JSON.stringify(r)}`);
    const d = sanitizeForDisplay(poc, ["HAsecret1234"]);
    assert.equal(d.includes("secret1234"), false, `sanitizeForDisplay explicit leaked in ${JSON.stringify(poc)} -> ${JSON.stringify(d)}`);
  }

  // Zero FPs on benign SGR / erase / cursor / prose
  for (const benign of [
    "\x1b[31mHello World\x1b[0m",
    "\x1b[1;32mStatus: paid\x1b[0m",
    "v1=0123456789abcde\x1b[0m",
    "v1=0123456789abcde\x1b[?25h",
    "v1=0123456789abcde\x1b[K",
    "v1=0123456789abcde\x1b[H",
    "v1=0123456789abcde\x1b[2J",
    "v1=0123456789abcde\x1b[1;1H",
    "Bearer realm=\"paymos\", error=\"invalid_token\"",
    "Basic realm=\"paymos\"",
  ]) {
    assert.equal(redactSecrets(benign), benign, `Unexpected FP on benign input: ${JSON.stringify(benign)}`);
  }

  // 1 MiB SGR CSI flood stays strictly O(N) (< 400 ms on shared runners)
  const csiFlood = "\x1b[31mhello\x1b[0m ".repeat(Math.ceil(1_048_576 / 15));
  const tFlood = performance.now();
  assert.equal(redactSecrets(csiFlood), csiFlood);
  const dtFlood = performance.now() - tFlood;
  assert.ok(dtFlood < 400, `Expected 1 MiB SGR CSI flood < 400 ms, got ${dtFlood.toFixed(1)} ms`);
});
