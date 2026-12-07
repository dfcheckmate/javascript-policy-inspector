import { test } from "node:test";
import assert from "node:assert/strict";

// ---------------------------------------------------------------------------
// Minimal chrome mock — in-memory areas + capturable listener registration.
// ---------------------------------------------------------------------------

function memoryArea(initial = {}) {
  const store = { ...initial };
  return {
    get: async (keys) => {
      if (keys == null) return { ...store };
      const list = typeof keys === "string" ? [keys] : Array.isArray(keys) ? keys : [];
      const out = {};
      for (const k of list) if (k in store) out[k] = structuredClone(store[k]);
      return out;
    },
    set: async (obj) => {
      for (const [k, v] of Object.entries(obj ?? {})) store[k] = v;
    },
    remove: async (keys) => {
      const list = typeof keys === "string" ? [keys] : Array.isArray(keys) ? keys : [];
      for (const k of list) delete store[k];
    },
    _dump: () => ({ ...store }),
  };
}

function listenerStore() {
  const callbacks = [];
  return {
    addListener: (fn) => callbacks.push(fn),
    get callbacks() {
      return callbacks;
    },
  };
}

const calls = [];

/** Live mirror of the dynamic rules the extension installed. */
const dynamicRules = [];

function mockChrome() {
  const alarms = new Map();
  return {
    storage: {
      local: memoryArea(),
      session: memoryArea(),
    },
    alarms: {
      create: async (name, opts) => {
        alarms.set(name, opts);
        calls.push(["alarms.create", name, opts]);
      },
      clear: async (name) => {
        alarms.delete(name);
        calls.push(["alarms.clear", name]);
      },
      clearAll: async () => {
        alarms.clear();
        calls.push(["alarms.clearAll"]);
      },
      onAlarm: listenerStore(),
    },
    runtime: {
      id: "test-ext-id",
      sendMessage: async (msg) => {
        calls.push(["sendMessage", msg]);
        return undefined;
      },
      onMessage: listenerStore(),
      onInstalled: listenerStore(),
      onStartup: listenerStore(),
    },
    tabs: {
      query: async () => [{ id: 99, url: "https://test.example/page" }],
      get: async () => ({ id: 99, url: "https://test.example/page" }),
      reload: async (tabId) => {
        calls.push(["tabs.reload", tabId]);
      },
      onActivated: listenerStore(),
      onUpdated: listenerStore(),
      onRemoved: listenerStore(),
    },
    webNavigation: { onCommitted: listenerStore() },
    webRequest: {
      onBeforeRequest: { addListener: () => {} },
      onCompleted: { addListener: () => {} },
      onErrorOccurred: { addListener: () => {} },
    },
    action: {
      setBadgeText: async () => {},
      setBadgeBackgroundColor: async () => {},
    },
    declarativeNetRequest: {
      getDynamicRules: async () => dynamicRules.map((r) => ({ ...r })),
      updateDynamicRules: async ({ removeRuleIds = [], addRules = [] } = {}) => {
        calls.push([
          "updateDynamicRules",
          { removeRuleIds: [...removeRuleIds], addRules },
        ]);
        for (const id of removeRuleIds) {
          const idx = dynamicRules.findIndex((r) => r.id === id);
          if (idx >= 0) dynamicRules.splice(idx, 1);
        }
        for (const rule of addRules) {
          const idx = dynamicRules.findIndex((r) => r.id === rule.id);
          if (idx >= 0) dynamicRules[idx] = rule;
          else dynamicRules.push(rule);
        }
      },
      setExtensionActionOptions: async () => {},
    },
    alarmsClear: alarms,
  };
}

const CHROME = mockChrome();

// expose globally before SW import (module side-effects)
globalThis.chrome = CHROME;

await import("../service-worker.js");

// Capture the message handler registered by the SW at import time.
assert.ok(
  CHROME.runtime.onMessage.callbacks.length > 0,
  "message handler registered",
);
const onMessage = CHROME.runtime.onMessage.callbacks[0];

/**
 * Drives the captured onMessage handler and returns the sendResponse value.
 * Handles the case where sendResponse is called async (the handler returns
 * `true` so we just await the callback).
 */
function drive(msg, sender = {}) {
  return new Promise((resolve) => {
    onMessage(msg, sender, resolve);
  });
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function deepEqualIgnoring(res, keys) {
  return Object.fromEntries(
    Object.entries(res).filter(([k]) => !keys.includes(k)),
  );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test("set-policy stores flags and get-state returns them", async () => {
  calls.length = 0;
  const setRes = await drive({
    type: "set-policy",
    host: "a.example",
    flags: {
      blockClassicScripts: true,
      blockModuleScripts: true,
      blockExternalScripts: false,
      blockThirdPartyScripts: true,
      blockInlineEventHandlers: true,
      blockJavascriptUrls: true,
      blockImportMaps: true,
      blockSpeculationRules: true,
      blockJsonLd: true,
      blockJsonData: false,
      reportBlockedContent: true,
    },
  });
  assert.equal(setRes.error, undefined);

  const state = await drive({ type: "get-state", host: "a.example" });
  assert.equal(state.mode, "firstPartyOnly");
  assert.equal(state.flags.blockClassicScripts, true);
  assert.ok(state.activeCsp !== null);
  assert.deepEqual(state.exceptions, []);
  assert.deepEqual(state.containerAllows, []);

  // state-changed broadcast was sent
  assert.ok(calls.some((c) => c[0] === "sendMessage" && c[1]?.type === "state-changed"));
});

test("clear-site wipes the host's policy and related storage", async () => {
  // Pre-seed: seed exceptions, inline-allows, container-allows and a legacy mode
  const { local } = CHROME.storage;
  const dump = local._dump();
  // set up as if two hosts exist; we'll only clear 'a.example'
  await drive({
    type: "set-policy",
    host: "b.other",
    flags: { blockClassicScripts: true, blockModuleScripts: true, blockExternalScripts: false, blockThirdPartyScripts: false, blockInlineEventHandlers: false, blockJavascriptUrls: false, blockImportMaps: false, blockSpeculationRules: false, blockJsonLd: false, blockJsonData: false, reportBlockedContent: true },
  });
  // add exception on a.example
  await drive({ type: "add-exception", host: "a.example", origin: "https://cdn.a.example" });
  // add container allow
  await drive({ type: "add-container-allow", host: "a.example", digest: "a".repeat(64) });
  // add inline allow
  await drive({ type: "add-inline-allow", host: "a.example", kind: "script", hash: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" });
  // seed legacy siteModes
  await local.set({ siteModes: { "a.example": "noScripts" } });
  // pre-seed a pause
  await local.set({ pausedUntil: { "a.example": { until: Date.now() + 90000, flags: null } } });
  calls.length = 0;

  const res = await drive({ type: "clear-site", host: "a.example" });
  assert.deepEqual(res, { ok: true });

  // verify all keys wiped for a.example
  const after = await CHROME.storage.local.get([
    "sitePolicies",
    "siteModes",
    "siteExceptions",
    "siteInlineAllows",
    "siteContainerAllows",
    "pausedUntil",
  ]);
  const key = "a.example";
  assert.equal(key in (after.sitePolicies ?? {}), false);
  assert.equal(key in (after.siteModes ?? {}), false);
  assert.equal(key in (after.siteExceptions ?? {}), false);
  assert.equal(key in (after.siteInlineAllows ?? {}), false);
  assert.equal(key in (after.siteContainerAllows ?? {}), false);
  assert.equal(key in (after.pausedUntil ?? {}), false);

  // b.other untouched
  assert.equal("b.other" in (after.sitePolicies ?? {}), true);

  // alarms.clear was called for resume:a.example
  assert.ok(calls.some((c) => c[0] === "alarms.clear" && c[1] === "resume:a.example"));

  // broadcast fired
  assert.ok(calls.some((c) => c[0] === "sendMessage" && c[1]?.type === "state-changed"));

  // clean up
  await local.set({ sitePolicies: {}, siteExceptions: {}, siteInlineAllows: {}, siteContainerAllows: {}, pausedUntil: {}, siteModes: {} });
});

test("add-inline-allow stores hashes; remove-inline-allow deletes one kind", async () => {
  const SCRIPT = `sha256-${"A".repeat(43)}=`;
  const ATTR = `sha256-${"B".repeat(43)}=`;

  // dedupe on re-add
  await drive({ type: "add-inline-allow", host: "hash.example", kind: "script", hash: SCRIPT });
  await drive({ type: "add-inline-allow", host: "hash.example", kind: "script", hash: SCRIPT });
  await drive({ type: "add-inline-allow", host: "hash.example", kind: "attr", hash: ATTR });

  let state = await drive({ type: "get-state", host: "hash.example" });
  assert.deepEqual(state.inlineAllows, { scripts: [SCRIPT], attrs: [ATTR] });

  const rem = await drive({
    type: "remove-inline-allow",
    host: "hash.example",
    kind: "script",
    hash: SCRIPT,
  });
  assert.deepEqual(rem.inlineAllows, { scripts: [], attrs: [ATTR] });

  state = await drive({ type: "get-state", host: "hash.example" });
  assert.deepEqual(state.inlineAllows, { scripts: [], attrs: [ATTR] });

  // unknown hashes are a no-op; the attr- prefix is tolerated on remove
  const UNKNOWN = `sha256-${"C".repeat(43)}=`;
  const unknown = await drive({
    type: "remove-inline-allow",
    host: "hash.example",
    kind: "script",
    hash: UNKNOWN,
  });
  assert.equal(unknown.error, undefined);
  state = await drive({ type: "get-state", host: "hash.example" });
  assert.deepEqual(state.inlineAllows, { scripts: [], attrs: [ATTR] });

  const prefixed = await drive({
    type: "remove-inline-allow",
    host: "hash.example",
    kind: "attr",
    hash: `attr-${ATTR}`,
  });
  assert.deepEqual(prefixed.inlineAllows, { scripts: [], attrs: [] });
  state = await drive({ type: "get-state", host: "hash.example" });
  assert.deepEqual(state.inlineAllows, { scripts: [], attrs: [] });

  // clean up the host's (now-empty) entry in the shared test store
  await CHROME.storage.local.set({ siteInlineAllows: {} });
});

test("clear-tab flushes session keys and override", async () => {
  const { session } = CHROME.storage;
  // pre-seed a session event and an override
  await session.set({
    "tabEvents:11": [{ kind: "inline-script" }],
    "tabStats:11": { inlineScripts: 1 },
    "tabNet:11": [{ method: "GET", url: "https://ext.example/x" }],
    tabOverrides: [11],
  });

  calls.length = 0;
  const res = await drive({ type: "clear-tab", tabId: 11 });
  assert.deepEqual(res, { ok: true });

  const after = await CHROME.storage.session.get([
    "tabEvents:11",
    "tabStats:11",
    "tabNet:11",
    "tabOverrides",
  ]);
  assert.equal(after["tabEvents:11"], undefined);
  assert.equal(after["tabStats:11"], undefined);
  assert.equal(after["tabNet:11"], undefined);
  assert.deepEqual(after.tabOverrides, []);
});
// ---------------------------------------------------------------------------
// resource policies (per-host CSP directives + network-level blocks)
// ---------------------------------------------------------------------------

test("set-resource-policies persists modes and get-state returns them", async () => {
  const res = await drive({
    type: "set-resource-policies",
    host: "res.example",
    modes: { "img-src": "block", "font-src": "thirdParty" },
  });
  assert.equal(res.error, undefined);
  assert.deepEqual(res.resourcePolicies, {
    "img-src": "block",
    "font-src": "thirdParty",
  });

  const state = await drive({ type: "get-state", host: "res.example" });
  assert.deepEqual(state.resourcePolicies, {
    "img-src": "block",
    "font-src": "thirdParty",
  });
  assert.deepEqual(state.resourceAllows, {});
  // the resource directives reach the composed header
  assert.ok(state.activeCsp.includes("img-src 'none'"));
  assert.ok(state.activeCsp.includes("font-src 'self'"));
});

test("set-resource-policies rejects unknown directives and modes", async () => {
  const badKey = await drive({
    type: "set-resource-policies",
    host: "res.example",
    modes: { "evil-src": "block" },
  });
  assert.match(badKey.error ?? "", /unknown resource key/);

  const badMode = await drive({
    type: "set-resource-policies",
    host: "res.example",
    modes: { "img-src": "nope" },
  });
  assert.match(badMode.error ?? "", /invalid resource mode/);
});

test("allow mode is dropped from storage (absent == allow)", async () => {
  await drive({
    type: "set-resource-policies",
    host: "res2.example",
    modes: { "img-src": "allow", "media-src": "block" },
  });
  const stored = await CHROME.storage.local.get("siteResourcePolicies");
  assert.deepEqual(stored.siteResourcePolicies["res2.example"], {
    "media-src": "block",
  });
});

test("a resource-only host still gets a CSP header rule", async () => {
  dynamicRules.length = 0;
  await drive({
    type: "set-resource-policies",
    host: "resonly.example",
    modes: { "img-src": "block" },
  });
  const rule = dynamicRules.find(
    (r) => r.condition?.requestDomains?.[0] === "resonly.example",
  );
  assert.ok(rule, "header rule installed");
  const value = rule.action.responseHeaders[0].value;
  assert.ok(value.includes("img-src 'none'"));
  // no script posture → no script-src and no default-src
  assert.equal(value.includes("script-src"), false);
  assert.equal(value.includes("default-src"), false);
});

test("resource directives are appended to an existing script posture", async () => {
  dynamicRules.length = 0;
  await drive({
    type: "set-policy",
    host: "both.example",
    flags: {
      blockClassicScripts: true,
      blockModuleScripts: true,
      blockExternalScripts: false,
      blockThirdPartyScripts: true,
      blockInlineEventHandlers: true,
      blockJavascriptUrls: true,
      blockImportMaps: false,
      blockSpeculationRules: false,
      blockJsonLd: false,
      blockJsonData: false,
      reportBlockedContent: true,
    },
  });
  await drive({
    type: "set-resource-policies",
    host: "both.example",
    modes: { "connect-src": "block" },
  });
  const rule = dynamicRules.find(
    (r) => r.condition?.requestDomains?.[0] === "both.example",
  );
  const value = rule.action.responseHeaders[0].value;
  assert.ok(value.startsWith("script-src 'self'"));
  assert.ok(value.includes("connect-src 'none'"));
  // the site's own CSP is appended to, never replaced
  assert.equal(rule.action.responseHeaders[0].operation, "append");
});

test("default-src auto-enables the classic+module pair and reports it", async () => {
  const res = await drive({
    type: "set-resource-policies",
    host: "fallback.example",
    modes: { "default-src": "block" },
  });
  assert.deepEqual(res.autoEnabled.sort(), [
    "blockClassicScripts",
    "blockModuleScripts",
  ]);
  const state = await drive({ type: "get-state", host: "fallback.example" });
  assert.equal(state.flags.blockClassicScripts, true);
  assert.equal(state.flags.blockModuleScripts, true);
  assert.ok(state.activeCsp.includes("default-src 'none'"));
  // default-src is emitted last
  const parts = state.activeCsp.split("; ");
  assert.equal(parts[parts.length - 1], "default-src 'none'");
});

test("network keys install DNR block rules, not CSP directives", async () => {
  dynamicRules.length = 0;
  await drive({
    type: "set-resource-policies",
    host: "net.example",
    modes: { prefetch: "block", ping: "thirdParty" },
  });
  const blocks = dynamicRules.filter((r) => r.action?.type === "block");
  assert.equal(blocks.length, 2);
  const prefetch = blocks.find((r) =>
    r.condition.resourceTypes.includes("prefetch"),
  );
  assert.ok(prefetch);
  assert.deepEqual(prefetch.condition.initiatorDomains, ["net.example"]);
  // "block all" mode has no excluded domain: everything from the page is refused
  assert.equal(prefetch.condition.excludedRequestDomains, undefined);
  const ping = blocks.find((r) => r.condition.resourceTypes.includes("ping"));
  assert.ok(ping);
  // third-party mode keeps the site's own requests
  assert.deepEqual(ping.condition.excludedRequestDomains, ["net.example"]);

  // no CSP header rule is created for a network-only host
  const header = dynamicRules.find(
    (r) =>
      r.action?.type === "modifyHeaders" &&
      r.condition?.requestDomains?.includes("net.example"),
  );
  assert.equal(header, undefined);
});

test("network rule ids stay inside the network band and are unique", async () => {
  dynamicRules.length = 0;
  await drive({
    type: "set-resource-policies",
    host: "band.example",
    modes: { prefetch: "block", ping: "block" },
  });
  const blocks = dynamicRules.filter((r) => r.action?.type === "block");
  const ids = blocks.map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const id of ids) {
    assert.ok(id >= 200_000_000, `id ${id} inside the network band`);
    assert.ok(id < 400_000_000, `id ${id} inside the network band`);
  }
});

test("add/remove-resource-allow manage a per-directive origin allowlist", async () => {
  const add = await drive({
    type: "add-resource-allow",
    host: "allow.example",
    directive: "img-src",
    origin: "https://cdn.example.com",
  });
  assert.deepEqual(add.resourceAllows, { "img-src": ["https://cdn.example.com"] });

  // dedupe on re-add
  await drive({
    type: "add-resource-allow",
    host: "allow.example",
    directive: "img-src",
    origin: "https://cdn.example.com",
  });
  const state = await drive({ type: "get-state", host: "allow.example" });
  assert.deepEqual(state.resourceAllows, { "img-src": ["https://cdn.example.com"] });

  // the allowlist reaches the composed header
  await drive({
    type: "set-resource-policies",
    host: "allow.example",
    modes: { "img-src": "thirdParty" },
  });
  const after = await drive({ type: "get-state", host: "allow.example" });
  assert.ok(after.activeCsp.includes("img-src 'self' https://cdn.example.com"));

  const rem = await drive({
    type: "remove-resource-allow",
    host: "allow.example",
    directive: "img-src",
    origin: "https://cdn.example.com",
  });
  assert.deepEqual(rem.resourceAllows, {});
});

test("add-resource-allow rejects junk origins and network keys", async () => {
  const bad = await drive({
    type: "add-resource-allow",
    host: "allow.example",
    directive: "img-src",
    origin: "not-a-url",
  });
  assert.match(bad.error ?? "", /http\(s\)/);

  const netKey = await drive({
    type: "add-resource-allow",
    host: "allow.example",
    directive: "prefetch",
    origin: "https://cdn.example.com",
  });
  assert.match(netKey.error ?? "", /network-level block/);
});

test("clear-site wipes the resource stores too", async () => {
  await drive({
    type: "set-resource-policies",
    host: "wipe.example",
    modes: { "img-src": "block" },
  });
  await drive({
    type: "add-resource-allow",
    host: "wipe.example",
    directive: "img-src",
    origin: "https://cdn.example.com",
  });
  await drive({ type: "clear-site", host: "wipe.example" });

  const after = await CHROME.storage.local.get([
    "siteResourcePolicies",
    "siteResourceAllows",
  ]);
  assert.equal("wipe.example" in (after.siteResourcePolicies ?? {}), false);
  assert.equal("wipe.example" in (after.siteResourceAllows ?? {}), false);
});

test("pause suspends both arms and resume restores them", async () => {
  dynamicRules.length = 0;
  await drive({
    type: "set-policy",
    host: "paused.example",
    flags: {
      blockClassicScripts: true,
      blockModuleScripts: true,
      blockExternalScripts: false,
      blockThirdPartyScripts: true,
      blockInlineEventHandlers: true,
      blockJavascriptUrls: true,
      blockImportMaps: false,
      blockSpeculationRules: false,
      blockJsonLd: false,
      blockJsonData: false,
      reportBlockedContent: true,
    },
  });
  await drive({
    type: "set-resource-policies",
    host: "paused.example",
    modes: { "img-src": "block", prefetch: "block" },
  });
  assert.ok(
    dynamicRules.some(
      (r) => r.condition?.requestDomains?.[0] === "paused.example",
    ),
  );

  const pausedBlock = () =>
    dynamicRules.find(
      (r) =>
        r.action?.type === "block" &&
        r.condition?.initiatorDomains?.includes("paused.example"),
    );

  await drive({ type: "pause-host", host: "paused.example", ms: 60000 });
  assert.equal(
    dynamicRules.some(
      (r) => r.condition?.requestDomains?.[0] === "paused.example",
    ),
    false,
    "no CSP rule while paused",
  );
  assert.equal(pausedBlock(), undefined, "no network rule while paused");

  await drive({ type: "resume-host", host: "paused.example" });
  assert.ok(
    dynamicRules.some(
      (r) => r.condition?.requestDomains?.[0] === "paused.example",
    ),
    "CSP rule restored",
  );
  assert.ok(pausedBlock(), "network rule restored");
});

test("export-settings is version 3 and carries the resource stores", async () => {
  await drive({
    type: "set-resource-policies",
    host: "export.example",
    modes: { "img-src": "block" },
  });
  const dump = await drive({ type: "export-settings" });
  assert.equal(dump.version, 3);
  assert.deepEqual(dump.siteResourcePolicies["export.example"], {
    "img-src": "block",
  });
  assert.ok("siteResourceAllows" in dump);
});

test("import-settings accepts a v3 payload with resource stores", async () => {
  await drive({
    type: "import-settings",
    data: {
      version: 3,
      sitePolicies: {},
      siteExceptions: {},
      siteInlineAllows: {},
      siteContainerAllows: {},
      siteResourcePolicies: { "imported.example": { "img-src": "block" } },
      siteResourceAllows: {
        "imported.example": { "img-src": ["https://cdn.example.com"] },
      },
    },
  });
  const state = await drive({ type: "get-state", host: "imported.example" });
  assert.deepEqual(state.resourcePolicies, { "img-src": "block" });
  assert.deepEqual(state.resourceAllows, {
    "img-src": ["https://cdn.example.com"],
  });
});

test("import-settings accepts a v2 payload (no resource stores)", async () => {
  await drive({
    type: "import-settings",
    data: {
      version: 2,
      sitePolicies: {},
      siteExceptions: {},
      siteInlineAllows: {},
      siteContainerAllows: {},
    },
  });
  const state = await drive({ type: "get-state", host: "imported.example" });
  assert.deepEqual(state.resourcePolicies, {});
  assert.deepEqual(state.resourceAllows, {});
});

test("import-settings rejects an unknown resource directive", async () => {
  const res = await drive({
    type: "import-settings",
    data: {
      version: 3,
      sitePolicies: {},
      siteExceptions: {},
      siteInlineAllows: {},
      siteContainerAllows: {},
      siteResourcePolicies: { "bad.example": { "evil-src": "block" } },
      siteResourceAllows: {},
    },
  });
  assert.match(res.error ?? "", /unknown resource key/);
});
