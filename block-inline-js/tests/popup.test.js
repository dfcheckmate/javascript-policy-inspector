import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

// ---------------------------------------------------------------------------
// Minimal DOM stub — enough of the API surface popup.js uses to render the
// resource-policy section and inspect it.
// ---------------------------------------------------------------------------

class ClassList {
  constructor() {
    this.set = new Set();
  }
  add(...names) {
    for (const n of names) this.set.add(n);
  }
  remove(...names) {
    for (const n of names) this.set.delete(n);
  }
  contains(name) {
    return this.set.has(name);
  }
  toggle(name, force) {
    const on = force === undefined ? !this.set.has(name) : force;
    if (on) this.set.add(name);
    else this.set.delete(name);
    return on;
  }
  get value() {
    return [...this.set].join(" ");
  }
}

class El {
  constructor(tag = "div") {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parentElement = null;
    this.attributes = new Map();
    this.dataset = {};
    this._text = "";
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.value = "";
    this.type = "";
    this.title = "";
    this.placeholder = "";
    this.autocomplete = "";
    this.classList = new ClassList();
    this.listeners = new Map();
  }
  get className() {
    return this.classList.value;
  }
  set className(v) {
    this.classList = new ClassList();
    for (const n of String(v).split(/\s+/).filter(Boolean)) this.classList.add(n);
  }
  get textContent() {
    if (this._text) return this._text;
    // Mirror the DOM: an element's text is the concatenation of its subtree.
    return this.children.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    this._text = String(v ?? "");
    this.children = [];
  }
  append(...nodes) {
    for (const n of nodes) {
      if (n && typeof n === "object") {
        n.parentElement = this;
        this.children.push(n);
      }
    }
  }
  appendChild(node) {
    this.append(node);
    return node;
  }
  replaceChildren(...nodes) {
    this.children = [];
    this._text = "";
    this.append(...nodes);
  }
  remove() {
    if (!this.parentElement) return;
    const i = this.parentElement.children.indexOf(this);
    if (i >= 0) this.parentElement.children.splice(i, 1);
    this.parentElement = null;
  }
  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }
  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  removeEventListener(type, fn) {
    const list = this.listeners.get(type) ?? [];
    const i = list.indexOf(fn);
    if (i >= 0) list.splice(i, 1);
  }
  dispatchEvent(event) {
    if (!event.target) event.target = this;
    let node = event.target;
    while (node) {
      for (const fn of node.listeners.get(event.type) ?? []) fn(event);
      node = node.parentElement;
    }
    return true;
  }
  /** Supports the tiny selector subset popup.js uses (tag, .class, [attr]). */
  matches(selector) {
    const attr = /\[([^=\]]+)(?:="([^"]*)")?\]/.exec(selector);
    const base = attr ? selector.slice(0, attr.index) : selector;
    if (base && !base.startsWith(".")) {
      if (this.tagName !== base.toUpperCase()) return false;
    }
    if (attr) {
      const [, key, value] = attr;
      if (key.startsWith("data-")) {
        const dk = key.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
        if (!(dk in this.dataset)) return false;
        if (value !== undefined && this.dataset[dk] !== value) return false;
      } else if (value === undefined) {
        if (this.getAttribute(key) === null) return false;
      } else if (this.getAttribute(key) !== value) {
        return false;
      }
    }
    if (base.startsWith(".")) {
      return this.classList.contains(base.slice(1));
    }
    return true;
  }
  closest(selector) {
    let node = this;
    while (node) {
      if (node.matches(selector)) return node;
      node = node.parentElement;
    }
    return null;
  }
  querySelectorAll(selector) {
    const out = [];
    const walk = (n) => {
      for (const c of n.children) {
        if (c.matches(selector)) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }
  focus() {}
}

function makeDocument(ids, attrs = new Map()) {
  const byId = new Map();
  for (const id of ids) {
    const el = new El();
    for (const [name, value] of attrs.get(id) ?? []) el.setAttribute(name, value);
    byId.set(id, el);
  }
  const body = new El("body");
  for (const el of byId.values()) body.append(el);
  return {    body,    getElementById: (id) => byId.get(id) ?? null,
    createElement: (tag) => new El(tag),
    createTextNode: (text) => {
      const n = new El("#text");
      n.textContent = text;
      return n;
    },
    querySelectorAll: (sel) => body.querySelectorAll(sel),
    addEventListener: () => {},
    execCommand: () => true,
    _byId: byId,
  };
}

// ---------------------------------------------------------------------------
// chrome stub
// ---------------------------------------------------------------------------

const sent = [];
const runtimeListeners = [];
let statePayload = null;
let activityPayload = null;

globalThis.chrome = {
  runtime: {
    sendMessage: async (msg) => {
      sent.push(msg);
      if (msg?.type === "get-state") return statePayload;
      if (msg?.type === "get-activity") return activityPayload;
      return { ok: true };
    },
    getURL: (p) => p,
    lastError: null,
    onMessage: {
      addListener: (fn) => {
        runtimeListeners.push(fn);
      },
    },
  },
  tabs: {
    query: async () => [{ id: 7, url: "https://popup.example/page" }],
    get: async () => ({ id: 7, url: "https://popup.example/page" }),
    reload: async () => {},
  },
};

globalThis.window = {
  addEventListener: () => {},
  close: () => {},
  error: null,
};

globalThis.location = { hash: "" };

// Node >= 21 exposes a read-only `navigator`; the popup only touches
// `navigator.clipboard` for the copy button, so patch the property in place.
if (!globalThis.navigator?.clipboard) {
  try {
    globalThis.navigator.clipboard = { writeText: async () => {} };
  } catch {
    Object.defineProperty(globalThis, "navigator", {
      value: { clipboard: { writeText: async () => {} } },
      configurable: true,
      writable: true,
    });
  }
}

globalThis.requestAnimationFrame = (fn) => {
  fn();
  return 1;
};

// The popup reads its element map at import time — every id popup.js looks up
// must exist, so build the map from popup.html itself.
const html = await readFile(new URL("../popup.html", import.meta.url), "utf-8");
const htmlIds = [...html.matchAll(/id="([^"]+)"/g)].map((m) => m[1]);
// Carry the real markup attributes (e.g. <details id="resources" open>) onto
// the stub elements so tests can assert on what the user actually sees.
const htmlAttrs = new Map();
for (const tag of html.matchAll(/<[^>]*\bid="[^"]+"[^>]*>/g)) {
  const id = /\bid="([^"]+)"/.exec(tag[0])?.[1];
  if (!id) continue;
  const pairs = [];
  for (const m of tag[0].matchAll(/([a-zA-Z-]+)(?:="([^"]*)")?/g)) {
    if (["id", "href", "src", "type", "class", "placeholder", "autocomplete", "accept", "title"].includes(m[1])) continue;
    pairs.push([m[1], m[2] ?? ""]);
  }
  htmlAttrs.set(id, pairs);
}
globalThis.document = makeDocument(htmlIds, htmlAttrs);

const FLAGS = {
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
};

statePayload = {
  host: "popup.example",
  flags: FLAGS,
  mode: "firstPartyOnly",
  pausedUntil: null,
  exceptions: [],
  inlineAllows: { scripts: [], attrs: [] },
  containerAllows: [],
  resourcePolicies: {
    "img-src": "block",
    "font-src": "thirdParty",
    prefetch: "block",
  },
  resourceAllows: { "font-src": ["https://cdn.example.com"] },
  warnings: ["worker-src 'self' would re-allow same-origin workers."],
  activeCsp: "script-src 'self'",
  domFilters: null,
  autoEnabled: [],
  tabOverride: false,
};

activityPayload = {
  events: [],
  netEvents: [],
  stats: null,
};

await import("../popup.js");
// let the boot promise chain settle
await new Promise((r) => setTimeout(r, 0));

const controls = document.getElementById("resource-controls");

/**
 * Finds a rendered row by the directive/key name it shows.
 * @param {string} key
 * @returns {object | null}
 */
function rowFor(key) {
  return (
    controls.querySelectorAll(".res-row").find((r) => {
      const name = r.querySelector(".res-name");
      return name && name.textContent === key;
    }) ?? null
  );
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

test("the resource section renders every CSP directive and network key", () => {
  const names = controls.querySelectorAll(".res-name").map((n) => n.textContent);
  assert.deepEqual(names, [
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
    "prefetch",
    "ping",
  ]);
});

test("every row offers the three tri-state modes", () => {
  for (const key of ["img-src", "default-src", "prefetch", "ping"]) {
    const row = rowFor(key);
    assert.ok(row, `${key} row`);
    const modes = row.querySelectorAll(".res-mode").map((b) => b.dataset.resMode);
    assert.deepEqual(modes, ["allow", "thirdParty", "block"]);
  }
});

test("the stored mode is reflected in the control", () => {
  const row = rowFor("img-src");
  const active = row.querySelectorAll(".res-mode").filter((b) =>
    b.classList.contains("active"),
  );
  assert.equal(active.length, 1);
  assert.equal(active[0].dataset.resMode, "block");
});

test("network rows say they are blocked by the network layer, not CSP", () => {
  const hint = rowFor("prefetch").querySelector(".res-hint").textContent;
  assert.ok(hint.includes("network rule"));
  assert.ok(hint.includes("not by CSP"));
});

test("the origin allowlist editor only appears in third-party mode", () => {
  // font-src is third-party -> the editor is there
  assert.ok(rowFor("font-src").querySelector(".res-allow"));
  // img-src is "block all" -> nothing is allowed, so no editor
  assert.equal(rowFor("img-src").querySelector(".res-allow"), null);
  // an unrestricted directive has no editor either
  assert.equal(rowFor("media-src").querySelector(".res-allow"), null);
});

test("the third-party row lists its allowed origins", () => {
  const list = rowFor("font-src").querySelector(".res-allow-list");
  assert.ok(list);
  assert.equal(list.children.length, 1);
  assert.ok(list.children[0].textContent.includes("https://cdn.example.com"));
});

test("warnings from the composer are surfaced", () => {
  const warn = document.getElementById("resource-warnings");
  assert.equal(warn.hidden, false);
  assert.ok(warn.textContent.includes("worker-src"));
});

test("the resource posture readout names every active restriction", () => {
  const posture = document.getElementById("resource-posture");
  const chip = document.getElementById("resource-summary");
  // The fixture stores img-src=block, font-src=thirdParty and prefetch=block.
  assert.ok(posture.textContent.includes("img-src blocked"), posture.textContent);
  assert.ok(posture.textContent.includes("font-src third-party only"), posture.textContent);
  assert.ok(posture.textContent.includes("network: prefetch blocked"), posture.textContent);
  assert.ok(posture.textContent.includes("+1 allowed"), posture.textContent);
  assert.equal(chip.textContent, "3 active");
  assert.equal(chip.classList.contains("active"), true);
});

test("the resource section is open and its controls are visible by default", () => {
  const details = document.getElementById("resources");
  assert.equal(details.getAttribute("open"), "");
});

test("the script flags and resource policies stay independent", () => {  const flagInputs = document
    .getElementById("flag-controls")
    .querySelectorAll("input[data-flag]");
  assert.equal(flagInputs.length, 11);
  // no resource key leaked into the flag model
  for (const input of flagInputs) {
    assert.ok(!input.dataset.flag.includes("src"));
  }
});

test("clicking a mode button sends the whole mode map to the worker", async () => {
  sent.length = 0;
  const row = rowFor("media-src");
  const btn = row.querySelectorAll(".res-mode").find(
    (b) => b.dataset.resMode === "block",
  );
  btn.dispatchEvent({ type: "click", target: btn });
  await new Promise((r) => setTimeout(r, 0));

  const msg = sent.find((m) => m?.type === "set-resource-policies");
  assert.ok(msg, "set-resource-policies was sent");
  assert.equal(msg.host, "popup.example");
  // the whole map is sent, with the clicked key set to the new mode
  assert.deepEqual(msg.modes, {
    "img-src": "block",
    "font-src": "thirdParty",
    prefetch: "block",
    "media-src": "block",
  });
});

test("clicking 'allow' drops the key from the map", async () => {
  sent.length = 0;
  const row = rowFor("img-src");
  const btn = row.querySelectorAll(".res-mode").find(
    (b) => b.dataset.resMode === "allow",
  );
  btn.dispatchEvent({ type: "click", target: btn });
  await new Promise((r) => setTimeout(r, 0));

  const msg = sent.find((m) => m?.type === "set-resource-policies");
  assert.ok(msg);
  assert.equal("img-src" in msg.modes, false);
});

test("the activity feed tells CSP violations and network blocks apart", async () => {
  activityPayload = {
    events: [
      {
        kind: "csp-violation",
        action: "blocked",
        effectiveDirective: "img-src",
        ts: 1000,
      },
    ],
    netEvents: [
      {
        kind: "net",
        type: "prefetch",
        status: "net::ERR_BLOCKED_BY_CLIENT",
        ts: 2000,
      },
      { kind: "net", type: "image", status: "200", ts: 2500 },
    ],
    stats: null,
  };
  // the worker broadcasts state-changed after every transition
  for (const fn of runtimeListeners) fn({ type: "state-changed" });
  await new Promise((r) => setTimeout(r, 0));

  const lines = document
    .getElementById("activity")
    .children.map((li) => li.textContent);
  // the blocked prefetch shows up, labelled as a network block
  assert.ok(
    lines.some((l) => l.includes("network") && l.includes("prefetch")),
    lines.join(" | "),
  );
  // the CSP violation names the responsible directive
  assert.ok(
    lines.some((l) => l.includes("CSP") && l.includes("img-src")),
    lines.join(" | "),
  );
  // a request that was NOT blocked stays out of the feed
  assert.equal(
    lines.some((l) => l.includes("image")),
    false,
  );
});
