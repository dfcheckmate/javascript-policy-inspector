/**
 * directives.js — registry of the resource-type CSP directives this engine can
 * deploy, plus the network-level (declarativeNetRequest) request types it can
 * block.
 *
 * Pure module: no chrome.* calls, so it stays unit-testable under plain Node.
 *
 * SCOPE (deliberate choices, not omissions):
 * - The 11 JavaScript flags in lib/flags.js remain the source of truth for
 *   *script* execution. This module covers every other resource type only;
 *   the two models never overlap, so a resource policy can never weaken a
 *   script posture.
 * - `prefetch-src` is NOT a CSP directive here. Prefetch (and ping/beacon)
 *   requests are blocked at the network level with declarativeNetRequest
 *   `block` rules instead: a content script cannot intercept them and the
 *   `prefetch-src` directive is not honoured everywhere.
 * - `worker-src` and `form-action` have no clean declarativeNetRequest
 *   equivalent (workers share the `script` request type with page scripts;
 *   form posts are main-frame navigations), so they are CSP-only.
 */

/** Tri-state mode for one resource type. */
export const RESOURCE_MODES = Object.freeze({
  /** Unrestricted — the directive is not emitted at all. */
  ALLOW: "allow",
  /** Same-origin only — CSP `'self'` plus any per-directive allowed origins. */
  THIRD_PARTY: "thirdParty",
  /** Everything refused — CSP `'none'`. */
  BLOCK: "block",
});

const RESOURCE_MODE_VALUES = new Set(Object.values(RESOURCE_MODES));

/**
 * @param {unknown} value
 * @returns {boolean} true for a valid mode string
 */
export function isResourceMode(value) {
  return typeof value === "string" && RESOURCE_MODE_VALUES.has(value);
}

/**
 * Coerces an unknown/garbage mode to the safe default.
 * @param {unknown} value
 * @returns {"allow"|"thirdParty"|"block"}
 */
export function normalizeResourceMode(value) {
  return isResourceMode(value) ? value : RESOURCE_MODES.ALLOW;
}

/**
 * CSP directives this engine can deploy, in emission order. `default-src`
 * is deliberately last: it is a fallback and reads better at the end.
 *
 * Fields:
 * - `key`             the CSP directive name
 * - `label`           human name for the popup
 * - `hint`            one-line explanation of what the directive covers
 * - `requestTypes`    webRequest resource types this directive governs
 *                     (used for reporting; empty = no request-type mapping)
 * - `thirdPartyExtras` extra CSP sources appended in third-party mode
 * - `requiresScriptPosture` true when the directive can only be emitted
 *                     alongside an explicit `script-src`
 * - `scriptNoneConflict` true when the directive can re-permit script
 *                     execution and therefore conflicts with `script-src 'none'`
 *
 * @type {ReadonlyArray<{
 *   key: string, label: string, hint: string, requestTypes: readonly string[],
 *   thirdPartyExtras?: readonly string[], requiresScriptPosture?: boolean,
 *   scriptNoneConflict?: boolean,
 * }>}
 */
export const RESOURCE_DIRECTIVES = Object.freeze([
  {
    key: "img-src",
    label: "Images & tracking pixels",
    hint: "Images, favicons, CSS background images and pixel beacons.",
    requestTypes: Object.freeze(["image"]),
  },
  {
    key: "connect-src",
    label: "Fetch, XHR & WebSockets",
    hint: "fetch(), XHR, WebSocket, EventSource and sendBeacon calls.",
    requestTypes: Object.freeze(["xmlhttprequest", "websocket"]),
  },
  {
    key: "frame-src",
    label: "Embedded frames",
    hint: "iframes and other embedded browsing contexts.",
    requestTypes: Object.freeze(["sub_frame"]),
  },
  {
    key: "form-action",
    label: "Form submissions",
    hint: "Where forms may submit — blocks cross-origin form posts.",
    requestTypes: Object.freeze([]),
  },
  {
    key: "font-src",
    label: "External fonts",
    hint: "Web fonts loaded by stylesheets.",
    requestTypes: Object.freeze(["font"]),
  },
  {
    key: "style-src",
    label: "Stylesheets",
    hint: "External stylesheets. Inline styles keep working in third-party mode.",
    requestTypes: Object.freeze(["stylesheet"]),
    // 'unsafe-inline' is scoped to style-src only: styles are not an
    // execution vector, and blocking inline styles breaks almost every site.
    thirdPartyExtras: Object.freeze(["'unsafe-inline'"]),
  },
  {
    key: "media-src",
    label: "Audio & video",
    hint: "Media files loaded by <audio>, <video> and CSS.",
    requestTypes: Object.freeze(["media"]),
  },
  {
    key: "worker-src",
    label: "Web workers",
    hint: "Web Workers and shared workers. Overrides the script-src fallback.",
    requestTypes: Object.freeze([]),
    scriptNoneConflict: true,
  },
  {
    key: "manifest-src",
    label: "Web manifests",
    hint: "Web app manifests (manifest.json).",
    requestTypes: Object.freeze(["manifest"]),
  },
  {
    key: "default-src",
    label: "Fallback for unlisted types",
    hint: "Applies to every type that has no directive of its own.",
    requestTypes: Object.freeze([]),
    requiresScriptPosture: true,
  },
]);

/**
 * Request types that are blocked at the network level because CSP has no
 * directive for them (or the directive is not universally honoured).
 *
 * Fields:
 * - `key`      stable key used in storage and in the popup
 * - `label`    human name
 * - `hint`     one-line explanation
 * - `dnrTypes` declarativeNetRequest resource types to block
 *
 * @type {ReadonlyArray<{
 *   key: string, label: string, hint: string, dnrTypes: readonly string[],
 * }>}
 */
export const NETWORK_KEYS = Object.freeze([
  {
    key: "prefetch",
    label: "Prefetch requests",
    hint: "Link prefetch and speculation-rule prefetches (network-level block).",
    dnrTypes: Object.freeze(["prefetch"]),
  },
  {
    key: "ping",
    label: "Ping & beacon requests",
    hint: "Link ping attributes and keepalive beacons (network-level block).",
    dnrTypes: Object.freeze(["ping"]),
  },
]);

/** CSP directive names, in emission order. */
export const DIRECTIVE_KEYS = Object.freeze(
  RESOURCE_DIRECTIVES.map((d) => d.key),
);

/** Network-level keys (declarativeNetRequest only). */
export const NETWORK_KEY_NAMES = Object.freeze(NETWORK_KEYS.map((k) => k.key));

/** Every key this engine can store a mode for. */
export const RESOURCE_KEYS = Object.freeze([...DIRECTIVE_KEYS, ...NETWORK_KEY_NAMES]);

const DIRECTIVE_BY_KEY = new Map(RESOURCE_DIRECTIVES.map((d) => [d.key, d]));
const NETWORK_BY_KEY = new Map(NETWORK_KEYS.map((k) => [k.key, k]));

/**
 * @param {string} key
 * @returns {object | null} the directive definition, or null when unknown
 */
export function directiveFor(key) {
  return DIRECTIVE_BY_KEY.get(key) ?? null;
}

/**
 * @param {string} key
 * @returns {object | null} the network-key definition, or null when unknown
 */
export function networkKeyFor(key) {
  return NETWORK_BY_KEY.get(key) ?? null;
}

/**
 * CSP source list for one directive/mode combination, or null when the
 * directive must not be emitted at all.
 *
 * - allow      → null (omit the directive; do not emit `*`)
 * - thirdParty → `'self'` + directive extras + the per-directive allowlist
 * - block      → `'none'`
 *
 * @param {object} def directive definition (see RESOURCE_DIRECTIVES)
 * @param {"allow"|"thirdParty"|"block"} mode
 * @param {string[]} [origins] extra allowed origins for this directive
 * @returns {string[] | null} CSP sources
 */
export function cspSourcesFor(def, mode, origins = []) {
  if (!def || mode === RESOURCE_MODES.ALLOW) return null;
  if (mode === RESOURCE_MODES.BLOCK) return ["'none'"];
  const list = ["'self'", ...(def.thirdPartyExtras ?? [])];
  for (const origin of origins ?? []) {
    if (typeof origin !== "string") continue;
    const clean = origin.trim();
    if (clean && !list.includes(clean)) list.push(clean);
  }
  return list;
}

/**
 * Validates and canonicalises a whole `{ [directive]: mode }` map.
 * Unknown keys and unknown modes are rejected — a typo must never silently
 * disable a control. `allow` entries are dropped (they behave exactly like
 * an absent entry, and keeping the store small keeps exports readable).
 *
 * @param {unknown} raw
 * @returns {{[key: string]: "thirdParty"|"block"}}
 * @throws {Error} on an unknown directive or mode
 */
export function normalizeResourceModes(raw) {
  const out = {};
  for (const [key, mode] of Object.entries(raw ?? {})) {
    if (!RESOURCE_KEYS.includes(key)) {
      throw new Error(`unknown resource key: ${key}`);
    }
    if (!isResourceMode(mode)) {
      throw new Error(`invalid resource mode: ${String(mode)}`);
    }
    if (mode === RESOURCE_MODES.ALLOW) continue;
    out[key] = mode;
  }
  return out;
}

/**
 * Validates a whole `{ [directive]: origin[] }` allowlist map. Unknown keys
 * are rejected; malformed origins are dropped (they can never match a CSP
 * source list).
 *
 * @param {unknown} raw
 * @returns {{[key: string]: string[]}}
 */
export function normalizeResourceAllows(raw) {
  const out = {};
  for (const [key, origins] of Object.entries(raw ?? {})) {
    if (!RESOURCE_KEYS.includes(key)) {
      throw new Error(`unknown resource key: ${key}`);
    }
    const list = [];
    for (const origin of Array.isArray(origins) ? origins : []) {
      if (typeof origin !== "string") continue;
      const clean = origin.trim();
      if (clean && !list.includes(clean)) list.push(clean);
    }
    if (list.length > 0) out[key] = list;
  }
  return out;
}

/**
 * Lenient read-time variant of {@link normalizeResourceModes}: unknown keys
 * and unknown modes are DROPPED instead of throwing. Stored data can be
 * corrupt (hand-edited, imported from an older build) and a corrupt store
 * must never wedge rule reconciliation — enforcement degrades to "no
 * restriction for that key", never to a crash.
 *
 * @param {unknown} raw
 * @returns {{[key: string]: "thirdParty"|"block"}}
 */
export function sanitizeResourceModes(raw) {
  const out = {};
  if (!raw || typeof raw !== "object") return out;
  for (const [key, mode] of Object.entries(raw)) {
    if (!RESOURCE_KEYS.includes(key)) continue;
    if (!isResourceMode(mode)) continue;
    if (mode === RESOURCE_MODES.ALLOW) continue;
    out[key] = mode;
  }
  return out;
}

/**
 * Lenient read-time variant of {@link normalizeResourceAllows}: unknown keys
 * are dropped, malformed origins are dropped, everything else is kept.
 *
 * @param {unknown} raw
 * @returns {{[key: string]: string[]}}
 */
export function sanitizeResourceAllows(raw) {
  const out = {};
  if (!raw || typeof raw !== "object") return out;
  for (const [key, origins] of Object.entries(raw)) {
    if (!RESOURCE_KEYS.includes(key)) continue;
    const list = [];
    for (const origin of Array.isArray(origins) ? origins : []) {
      if (typeof origin !== "string") continue;
      const clean = origin.trim();
      if (clean && !list.includes(clean)) list.push(clean);
    }
    if (list.length > 0) out[key] = list;
  }
  return out;
}

/**
 * Merges the two per-host stores into the shape the composer consumes.
 *
 * @param {object} modes `{ [directive]: mode }`
 * @param {object} allows `{ [directive]: string[] }`
 * @returns {{modes: object, allows: object}}
 */
export function resourceBundle(modes = {}, allows = {}) {
  return { modes: modes ?? {}, allows: allows ?? {} };
}
