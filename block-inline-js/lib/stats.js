/**
 * stats.js — pure per-tab counter derivation.
 *
 * Extracted from the service worker so the event-shape evolution (v1 `kind`
 * fields → v2 `category`/`action`-based records) stays unit-testable under
 * plain Node. Counters added by the layered-policy engine: removed containers,
 * category breakdowns (JSON-LD, JSON data, import maps, speculation rules)
 * and javascript: URLs, with `blocked` now distinct from `removed`.
 *
 * The resource-policy engine added a second blocking arm: network-level
 * (declarativeNetRequest) blocks, which never produce a CSP violation. They
 * are counted separately (`networkBlocked`, `networkByKey`) but still roll up
 * into the single `blocked` counter, so the existing badge and counter keep
 * their meaning: "things that were stopped".
 */

/** All-zero starting counters; spreading guarantees no missing key. */
export const INITIAL_STATS = Object.freeze({
  scriptsFirstParty: 0,
  scriptsThirdParty: 0,
  inlineScripts: 0,
  inlineHandlers: 0,
  blocked: 0,
  /** Observer-layer blocks only (excludes network-level blocks). */
  observerBlocked: 0,
  cspViolations: 0,
  networkBlocked: 0,
  removed: 0,
  javascriptUrls: 0,
  jsonLd: 0,
  jsonData: 0,
  importMaps: 0,
  specRules: 0,
  netRequests: 0,
});

const CONTAINER_STATS = Object.freeze({
  "json-ld": "jsonLd",
  "json-data": "jsonData",
  "import-map": "importMaps",
  "speculation-rules": "specRules",
});

/**
 * True when a network ledger entry was refused by the browser's network
 * layer — a declarativeNetRequest `block` rule fires as
 * `net::ERR_BLOCKED_BY_CLIENT`, which is exactly how a network-level block
 * is told apart from a CSP violation (which never reaches the network).
 * @param {object | null | undefined} e
 * @returns {boolean}
 */
export function isNetworkBlockEvent(e) {
  return typeof e?.status === "string" && e.status.includes("ERR_BLOCKED_BY_CLIENT");
}

/**
 * Counts the events (v1 legacy kinds and v2 category records) into a fresh
 * stats object. `blocked` counts CSP violations plus any record whose
 * action is "blocked" (excluding csp-violation so the same event never counts
 * twice); `removed` counts DOM-layer removals of non-executing containers.
 *
 * `byDirective` maps the responsible CSP directive to a block count; it is
 * created fresh on every call (never shared by reference).
 *
 * @param {Array<object>} events
 */
export function computeStats(events) {
  const stats = { ...INITIAL_STATS, byDirective: {}, networkByKey: {} };

  for (const e of events ?? []) {
    if (!e || typeof e !== "object") continue;

    switch (e.kind) {
      case "script":
        if (e.party === "third") stats.scriptsThirdParty++;
        else if (e.party === "first") stats.scriptsFirstParty++;
        break;
      case "inline-script":
        stats.inlineScripts++;
        break;
      case "inline-handler":
        stats.inlineHandlers++;
        break;
      case "csp-violation":
        stats.cspViolations++;
        stats.blocked++;
        countDirective(stats, e);
        break;
      // v2 records
      case "script-element":
        if (e.category === "external-javascript") {
          if (e.party === "third") stats.scriptsThirdParty++;
          else if (e.party === "first") stats.scriptsFirstParty++;
        } else if (!e.category || e.category === "inline-javascript") {
          // Container records (json-ld/json-data/import-map/…) carry other
          // categories and must never count as inline scripts.
          stats.inlineScripts++;
        }
        break;
      case "handler-attr":
        stats.inlineHandlers++;
        break;
      case "javascript-url":
        stats.javascriptUrls++;
        break;
    }

    const viaCategory = CONTAINER_STATS[e.category];
    if (viaCategory) stats[viaCategory]++;

    if (e.action === "blocked" && e.kind !== "csp-violation") stats.blocked++;
    if (e.action === "removed") stats.removed++;
  }

  // Remember the observer-layer count so a later network merge can recompute
  // the total without double counting the network arm.
  stats.observerBlocked = stats.blocked;
  return stats;
}

/**
 * Bumps the per-directive counter for a CSP violation. `effectiveDirective`
 * is the directive that actually applied (it distinguishes a real
 * `img-src` block from a `default-src` fallback); the deprecated
 * `violatedDirective` is the fallback.
 * @param {object} stats mutated in place
 * @param {object} event
 */
function countDirective(stats, event) {
  const directive = event.effectiveDirective || event.directive || "unknown";
  stats.byDirective[directive] = (stats.byDirective[directive] ?? 0) + 1;
}

/**
 * Counts the network-level blocks in a network ledger and maps them to the
 * request type that was blocked.
 * @param {Array<object>} netEvents
 * @returns {{networkBlocked: number, networkByKey: object}}
 */
export function computeNetworkStats(netEvents) {
  const networkByKey = {};
  let networkBlocked = 0;
  for (const e of netEvents ?? []) {
    if (!e || typeof e !== "object") continue;
    if (!isNetworkBlockEvent(e)) continue;
    networkBlocked++;
    const key = e.blockedKey ?? e.type ?? "other";
    networkByKey[key] = (networkByKey[key] ?? 0) + 1;
  }
  return { networkBlocked, networkByKey };
}

/**
 * Merges the network ledger's counters into a stats object. The network
 * counters are re-derived from the ledger on every call, so repeated merges
 * are idempotent and can never double count: the observer-layer count is
 * carried in `observerBlocked` and the total is recomputed from it.
 *
 * @param {object} stats observer-derived stats (from computeStats)
 * @param {Array<object>} netEvents network ledger entries
 * @returns {object} a new stats object
 */
export function mergeNetworkStats(stats, netEvents) {
  const { networkBlocked, networkByKey } = computeNetworkStats(netEvents);
  const base = stats ?? {};
  const observerBlocked = base.observerBlocked ?? base.blocked ?? 0;
  return {
    ...base,
    observerBlocked,
    networkBlocked,
    // Keep the per-directive map present even when the base has none yet
    // (a network flush can land before the first observer event).
    byDirective: base.byDirective ?? {},
    networkByKey,
    netRequests: (netEvents ?? []).length,
    blocked: observerBlocked + networkBlocked,
  };
}
