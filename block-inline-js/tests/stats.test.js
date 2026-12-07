import { test } from "node:test";
import assert from "node:assert/strict";

import {
  INITIAL_STATS,
  computeStats,
  computeNetworkStats,
  mergeNetworkStats,
  isNetworkBlockEvent,
} from "../lib/stats.js";

test("computeStats starts from all-zero counters", () => {
  const expected = { ...INITIAL_STATS, byDirective: {}, networkByKey: {} };
  assert.deepEqual(computeStats([]), expected);
  assert.deepEqual(computeStats(undefined), expected);
});

test("computeStats counts v1 legacy event kinds", () => {
  const events = [
    { kind: "script", party: "first" },
    { kind: "script", party: "third" },
    { kind: "script", party: "third" },
    { kind: "inline-script" },
    { kind: "inline-handler" },
    { kind: "csp-violation" },
  ];
  const stats = computeStats(events);
  assert.equal(stats.scriptsFirstParty, 1);
  assert.equal(stats.scriptsThirdParty, 2);
  assert.equal(stats.inlineScripts, 1);
  assert.equal(stats.inlineHandlers, 1);
  assert.equal(stats.blocked, 1);
  assert.equal(stats.removed, 0);
});

test("computeStats counts v2 category records without double-counting blocked", () => {
  const events = [
    { kind: "script-element", category: "inline-javascript", action: "observed" },
    { kind: "script-element", category: "external-javascript", party: "third", action: "blocked" },
    { kind: "handler-attr", action: "observed" },
    { kind: "javascript-url", action: "blocked" },
    { kind: "csp-violation", action: "blocked" },
  ];
  const stats = computeStats(events);
  assert.equal(stats.inlineScripts, 1);
  assert.equal(stats.scriptsThirdParty, 1);
  assert.equal(stats.inlineHandlers, 1);
  assert.equal(stats.javascriptUrls, 1);
  // each blocked event is counted exactly once (blocked != removed)
  assert.equal(stats.blocked, 3);
});

test("computeStats counts removed containers by category", () => {
  const events = [
    { kind: "script-element", category: "json-ld", action: "removed" },
    { kind: "script-element", category: "json-data", action: "removed" },
    { kind: "script-element", category: "import-map", action: "removed" },
    { kind: "script-element", category: "speculation-rules", action: "removed" },
  ];
  const stats = computeStats(events);
  assert.equal(stats.jsonLd, 1);
  assert.equal(stats.jsonData, 1);
  assert.equal(stats.importMaps, 1);
  assert.equal(stats.specRules, 1);
  assert.equal(stats.removed, 4);
  assert.equal(stats.blocked, 0);
  // containers are data blocks, never inline scripts
  assert.equal(stats.inlineScripts, 0);
  assert.equal(stats.scriptsFirstParty, 0);
  assert.equal(stats.scriptsThirdParty, 0);
});

test("computeStats keeps blocked and removed orthogonal", () => {
  // a DOM-removed container is NOT a CSP block
  const csp = computeStats([
    { kind: "csp-violation", action: "blocked" },
    { kind: "script-element", category: "json-ld", action: "removed" },
  ]);
  assert.equal(csp.blocked, 1);
  assert.equal(csp.removed, 1);
});

test("computeStats tolerates unknown kinds/categories", () => {
  const stats = computeStats([
    { kind: "mystery", category: "no-such-category", action: "strange" },
    null,
  ]);
  assert.deepEqual(stats, {
    ...INITIAL_STATS,
    byDirective: {},
    networkByKey: {},
  });
});

test("computeStats buckets CSP violations by effective directive", () => {
  const stats = computeStats([
    {
      kind: "csp-violation",
      action: "blocked",
      directive: "default-src",
      effectiveDirective: "img-src",
    },
    {
      kind: "csp-violation",
      action: "blocked",
      directive: "connect-src",
      effectiveDirective: "connect-src",
    },
    {
      kind: "csp-violation",
      action: "blocked",
      directive: "img-src",
    },
  ]);
  assert.equal(stats.cspViolations, 3);
  assert.equal(stats.blocked, 3);
  // the effective directive wins; the deprecated one is only a fallback
  assert.deepEqual(stats.byDirective, { "img-src": 2, "connect-src": 1 });
});

test("computeStats returns a fresh byDirective map on every call", () => {
  const first = computeStats([
    { kind: "csp-violation", effectiveDirective: "img-src" },
  ]);
  const second = computeStats([]);
  assert.equal(first.byDirective["img-src"], 1);
  assert.deepEqual(second.byDirective, {});
  assert.notEqual(first.byDirective, second.byDirective);
});

test("isNetworkBlockEvent only matches ERR_BLOCKED_BY_CLIENT", () => {
  assert.equal(
    isNetworkBlockEvent({ kind: "net", status: "net::ERR_BLOCKED_BY_CLIENT" }),
    true,
  );
  assert.equal(isNetworkBlockEvent({ kind: "net", status: "200" }), false);
  assert.equal(isNetworkBlockEvent({ kind: "net", status: "" }), false);
  assert.equal(isNetworkBlockEvent(null), false);
  assert.equal(isNetworkBlockEvent(undefined), false);
});

test("computeNetworkStats counts only blocked network requests", () => {
  const { networkBlocked, networkByKey } = computeNetworkStats([
    { kind: "net", type: "prefetch", status: "net::ERR_BLOCKED_BY_CLIENT" },
    { kind: "net", type: "prefetch", status: "net::ERR_BLOCKED_BY_CLIENT" },
    { kind: "net", type: "ping", status: "net::ERR_BLOCKED_BY_CLIENT" },
    { kind: "net", type: "image", status: "200" },
    { kind: "net", type: "script", status: "" },
  ]);
  assert.equal(networkBlocked, 3);
  assert.deepEqual(networkByKey, { prefetch: 2, ping: 1 });
});

test("mergeNetworkStats rolls network blocks into the total", () => {
  const base = computeStats([
    { kind: "csp-violation", action: "blocked", effectiveDirective: "img-src" },
  ]);
  const merged = mergeNetworkStats(base, [
    { kind: "net", type: "prefetch", status: "net::ERR_BLOCKED_BY_CLIENT" },
  ]);
  assert.equal(merged.observerBlocked, 1);
  assert.equal(merged.networkBlocked, 1);
  assert.equal(merged.blocked, 2);
  assert.equal(merged.netRequests, 1);
  assert.deepEqual(merged.networkByKey, { prefetch: 1 });
});

test("mergeNetworkStats keeps the per-directive map shape", () => {
  const merged = mergeNetworkStats({}, [
    { kind: "net", type: "prefetch", status: "net::ERR_BLOCKED_BY_CLIENT" },
  ]);
  assert.deepEqual(merged.byDirective, {});
  assert.deepEqual(merged.networkByKey, { prefetch: 1 });
  assert.equal(merged.blocked, 1);
});

test("mergeNetworkStats is idempotent (repeated merges never double count)", () => {
  const base = computeStats([
    { kind: "csp-violation", action: "blocked", effectiveDirective: "img-src" },
  ]);
  const net = [
    { kind: "net", type: "prefetch", status: "net::ERR_BLOCKED_BY_CLIENT" },
  ];
  const once = mergeNetworkStats(base, net);
  const twice = mergeNetworkStats(once, net);
  const thrice = mergeNetworkStats(twice, net);
  assert.equal(thrice.blocked, 2);
  assert.equal(thrice.networkBlocked, 1);
  assert.equal(thrice.observerBlocked, 1);
});