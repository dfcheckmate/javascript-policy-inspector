import { test } from "node:test";
import assert from "node:assert/strict";

import {
  RULE_BANDS,
  allocatedNetworkRuleIds,
  buildNetworkBlockRule,
  isNetworkRuleFor,
  networkRuleIdFor,
} from "../lib/rules.js";
import { normalizeHostForRule } from "../lib/host.js";

test("the network band is disjoint from the policy and tab-override bands", () => {
  assert.equal(RULE_BANDS.SITE_POLICY, 1);
  assert.equal(RULE_BANDS.TAB_OVERRIDE, 100_000_000);
  assert.equal(RULE_BANDS.NETWORK_BLOCK, 200_000_000);
  assert.ok(RULE_BANDS.NETWORK_BLOCK >= RULE_BANDS.TAB_OVERRIDE);
  assert.ok(RULE_BANDS.NETWORK_BLOCK < 2 ** 31);
});

test("networkRuleIdFor is deterministic and stays inside the network band", () => {
  for (const host of ["example.com", "localhost", "a.io", "x".repeat(64)]) {
    const id = networkRuleIdFor(host, "prefetch");
    assert.equal(id, networkRuleIdFor(host, "prefetch"));
    assert.ok(id >= RULE_BANDS.NETWORK_BLOCK, `${id} >= band start`);
    assert.ok(id < 400_000_000, `${id} < band end`);
  }
});

test("networkRuleIdFor separates the keys of one host", () => {
  assert.notEqual(
    networkRuleIdFor("example.com", "prefetch"),
    networkRuleIdFor("example.com", "ping"),
  );
});

test("networkRuleIdFor folds subdomains onto the apex", () => {
  assert.equal(
    networkRuleIdFor("a.example.com", "prefetch"),
    networkRuleIdFor("example.com", "prefetch"),
  );
});

test("buildNetworkBlockRule produces an origin-aware block rule", () => {
  const rule = buildNetworkBlockRule("example.com", "prefetch", "block");
  assert.equal(rule.action.type, "block");
  assert.equal(rule.priority, 1);
  assert.deepEqual(rule.condition.initiatorDomains, ["example.com"]);
  assert.deepEqual(rule.condition.resourceTypes, ["prefetch"]);
  // "block all": the site's own requests are refused too
  assert.equal(rule.condition.excludedRequestDomains, undefined);
});

test("buildNetworkBlockRule third-party mode keeps the site's own requests", () => {
  const rule = buildNetworkBlockRule("example.com", "ping", "thirdParty");
  assert.deepEqual(rule.condition.initiatorDomains, ["example.com"]);
  assert.deepEqual(rule.condition.excludedRequestDomains, ["example.com"]);
  assert.deepEqual(rule.condition.resourceTypes, ["ping"]);
});

test("buildNetworkBlockRule rejects unknown keys and permissive modes", () => {
  assert.throws(
    () => buildNetworkBlockRule("example.com", "img-src", "block"),
    /unknown network key/,
  );
  assert.throws(
    () => buildNetworkBlockRule("example.com", "prefetch", "allow"),
    /restrictive mode/,
  );
});

test("buildNetworkBlockRule uses the eTLD+1 apex", () => {
  const rule = buildNetworkBlockRule("a.b.example.com", "prefetch", "block");
  assert.deepEqual(rule.condition.initiatorDomains, [
    normalizeHostForRule("a.b.example.com"),
  ]);
});

test("isNetworkRuleFor matches its own host and key only", () => {
  const rule = buildNetworkBlockRule("example.com", "prefetch", "block");
  assert.ok(isNetworkRuleFor(rule, "example.com", "prefetch"));
  assert.equal(isNetworkRuleFor(rule, "example.com", "ping"), false);
  assert.equal(isNetworkRuleFor(rule, "other.com", "prefetch"), false);
  assert.equal(isNetworkRuleFor({ id: 123 }, "example.com", "prefetch"), false);
});

test("allocatedNetworkRuleIds hands out unique ids inside the band", () => {
  const ids = allocatedNetworkRuleIds([
    { host: "a.example", modes: { prefetch: "block", ping: "block" } },
    { host: "b.example", modes: { prefetch: "block" } },
  ]);
  const values = [...ids.values()];
  assert.equal(new Set(values).size, values.length);
  for (const id of values) {
    assert.ok(id >= RULE_BANDS.NETWORK_BLOCK);
    assert.ok(id < 400_000_000);
  }
  assert.equal(ids.size, 3);
  assert.ok(ids.has("a.example|prefetch"));
  assert.ok(ids.has("b.example|ping") === false);
});

test("allocatedNetworkRuleIds is stable for the same input", () => {
  const hosts = [{ host: "a.example", modes: { prefetch: "block" } }];
  const first = allocatedNetworkRuleIds(hosts);
  const second = allocatedNetworkRuleIds(hosts);
  assert.equal(first.get("a.example|prefetch"), second.get("a.example|prefetch"));
});
