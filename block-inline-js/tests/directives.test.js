import { test } from "node:test";
import assert from "node:assert/strict";

import {
  DIRECTIVE_KEYS,
  NETWORK_KEY_NAMES,
  NETWORK_KEYS,
  RESOURCE_DIRECTIVES,
  RESOURCE_KEYS,
  RESOURCE_MODES,
  cspSourcesFor,
  directiveFor,
  isResourceMode,
  networkKeyFor,
  normalizeResourceAllows,
  normalizeResourceMode,
  normalizeResourceModes,
  resourceBundle,
  sanitizeResourceAllows,
  sanitizeResourceModes,
} from "../lib/directives.js";

test("the registry carries exactly the ten agreed resource directives", () => {
  assert.deepEqual(DIRECTIVE_KEYS, [
    "img-src",
    "connect-src",
    "frame-src",
    "form-action",
    "font-src",
    "style-src",
    "media-src",
    "worker-src",
    "manifest-src",
    "default-src",
  ]);
});

test("prefetch-src is deliberately NOT a CSP directive here", () => {
  assert.equal(DIRECTIVE_KEYS.includes("prefetch-src"), false);
  // prefetch protection is a network-level (DNR) concern
  assert.deepEqual(NETWORK_KEY_NAMES, ["prefetch", "ping"]);
  assert.equal(directiveFor("prefetch"), null);
  assert.equal(networkKeyFor("prefetch").dnrTypes[0], "prefetch");
});

test("default-src is emitted last (it is a fallback)", () => {
  assert.equal(DIRECTIVE_KEYS[DIRECTIVE_KEYS.length - 1], "default-src");
});

test("every registry entry is well formed", () => {
  for (const def of RESOURCE_DIRECTIVES) {
    assert.equal(typeof def.key, "string");
    assert.ok(def.key.length > 0);
    assert.equal(typeof def.label, "string");
    assert.ok(def.label.length > 0);
    assert.equal(typeof def.hint, "string");
    assert.ok(def.hint.length > 0);
    assert.ok(Array.isArray(def.requestTypes));
  }
  for (const key of NETWORK_KEYS) {
    assert.equal(typeof key.key, "string");
    assert.equal(typeof key.label, "string");
    assert.equal(typeof key.hint, "string");
    assert.ok(Array.isArray(key.dnrTypes));
    assert.ok(key.dnrTypes.length > 0);
  }
});

test("RESOURCE_KEYS is the union of CSP directives and network keys", () => {
  assert.deepEqual(RESOURCE_KEYS, [...DIRECTIVE_KEYS, ...NETWORK_KEY_NAMES]);
  assert.equal(new Set(RESOURCE_KEYS).size, RESOURCE_KEYS.length);
});

test("isResourceMode accepts only the tri-state values", () => {
  assert.ok(isResourceMode("allow"));
  assert.ok(isResourceMode("thirdParty"));
  assert.ok(isResourceMode("block"));
  assert.equal(isResourceMode("Block"), false);
  assert.equal(isResourceMode("third-party"), false);
  assert.equal(isResourceMode(""), false);
  assert.equal(isResourceMode(null), false);
  assert.equal(isResourceMode(undefined), false);
  assert.equal(isResourceMode(3), false);
});

test("normalizeResourceMode falls back to allow for garbage", () => {
  assert.equal(normalizeResourceMode("block"), "block");
  assert.equal(normalizeResourceMode("nonsense"), RESOURCE_MODES.ALLOW);
  assert.equal(normalizeResourceMode(undefined), RESOURCE_MODES.ALLOW);
});

test("cspSourcesFor maps the tri-state onto CSP source lists", () => {
  const img = directiveFor("img-src");
  // allow -> the directive must not be emitted at all (never `*`)
  assert.equal(cspSourcesFor(img, "allow"), null);
  assert.deepEqual(cspSourcesFor(img, "block"), ["'none'"]);
  assert.deepEqual(cspSourcesFor(img, "thirdParty"), ["'self'"]);
});

test("cspSourcesFor appends allowlist origins to third-party mode", () => {
  const img = directiveFor("img-src");
  assert.deepEqual(cspSourcesFor(img, "thirdParty", ["https://cdn.example"]), [
    "'self'",
    "https://cdn.example",
  ]);
  // duplicates and blanks are dropped
  assert.deepEqual(
    cspSourcesFor(img, "thirdParty", ["https://cdn.example", "  ", "https://cdn.example"]),
    ["'self'", "https://cdn.example"],
  );
});

test("style-src third-party keeps inline styles ('unsafe-inline' is style-scoped)", () => {
  const style = directiveFor("style-src");
  assert.deepEqual(cspSourcesFor(style, "thirdParty"), [
    "'self'",
    "'unsafe-inline'",
  ]);
  // and 'unsafe-inline' is scoped to style-src only
  const others = RESOURCE_DIRECTIVES.filter((d) => d.key !== "style-src");
  for (const def of others) {
    assert.deepEqual(def.thirdPartyExtras ?? [], []);
  }
});

test("block mode ignores the allowlist (nothing is allowed)", () => {
  const img = directiveFor("img-src");
  assert.deepEqual(cspSourcesFor(img, "block", ["https://cdn.example"]), [
    "'none'",
  ]);
});

test("normalizeResourceModes rejects unknown keys and modes", () => {
  assert.throws(
    () => normalizeResourceModes({ "img-src": "block", "evil-src": "block" }),
    /unknown resource key/,
  );
  assert.throws(
    () => normalizeResourceModes({ "img-src": "nope" }),
    /invalid resource mode/,
  );
});

test("normalizeResourceModes drops 'allow' entries (absent == allow)", () => {
  const out = normalizeResourceModes({
    "img-src": "allow",
    "connect-src": "block",
    "style-src": "thirdParty",
  });
  assert.deepEqual(out, { "connect-src": "block", "style-src": "thirdParty" });
});

test("normalizeResourceAllows validates keys and drops junk origins", () => {
  assert.throws(
    () => normalizeResourceAllows({ "evil-src": [] }),
    /unknown resource key/,
  );
  const out = normalizeResourceAllows({
    "img-src": ["https://cdn.example", "", "  ", "https://cdn.example"],
    "connect-src": [],
  });
  assert.deepEqual(out, { "img-src": ["https://cdn.example"] });
});

test("sanitizeResourceModes drops junk instead of throwing", () => {
  assert.deepEqual(
    sanitizeResourceModes({
      "img-src": "block",
      "evil-src": "block",
      "connect-src": "nope",
      "style-src": "allow",
      weird: null,
    }),
    { "img-src": "block" },
  );
  assert.deepEqual(sanitizeResourceModes(null), {});
  assert.deepEqual(sanitizeResourceModes("nope"), {});
});

test("sanitizeResourceAllows drops junk instead of throwing", () => {
  assert.deepEqual(
    sanitizeResourceAllows({
      "img-src": ["https://cdn.example", 42],
      "evil-src": ["https://x.example"],
      "connect-src": "not-a-list",
    }),
    { "img-src": ["https://cdn.example"] },
  );
  assert.deepEqual(sanitizeResourceAllows(undefined), {});
});

test("resourceBundle always yields a modes/allows pair", () => {
  assert.deepEqual(resourceBundle(), { modes: {}, allows: {} });
  assert.deepEqual(resourceBundle({ "img-src": "block" }), {
    modes: { "img-src": "block" },
    allows: {},
  });
});
