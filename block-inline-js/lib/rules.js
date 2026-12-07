/**
 * declarativeNetRequest rule construction for per-site JavaScript policies.
 * Imported by both the service worker and the popup (ESM); must stay free of
 * chrome.* calls so it remains unit-testable under plain Node.
 */

import { composePolicyFromFlags } from "./policies.js";
import { isFlags } from "./flags.js";
import { normalizeHostForRule } from "./host.js";
import { RESOURCE_MODES, networkKeyFor } from "./directives.js";

/**
 * Rule-ID bands (rule IDs are int32, max 2^31 - 1).
 * Reserving disjoint ranges up front prevents collisions once v0.3 adds
 * tab-scoped override rules alongside the per-site policy rules.
 */
export const RULE_BANDS = Object.freeze({
  /** Per-site CSP policy rules: 1 – 99,999,999 */
  SITE_POLICY: 1,
  /** Tab-scoped temporary overrides (v0.3): 100,000,000 – 199,999,999 */
  TAB_OVERRIDE: 100_000_000,
  /** Network-level block rules (prefetch/ping): 200,000,000 – 399,999,999 */
  NETWORK_BLOCK: 200_000_000,
});

const SITE_POLICY_ID_SPAN = RULE_BANDS.TAB_OVERRIDE - RULE_BANDS.SITE_POLICY;
const NETWORK_BLOCK_ID_SPAN = 400_000_000 - RULE_BANDS.NETWORK_BLOCK;

/**
 * Deterministic rule ID for a hostname (FNV-1a folded into the site-policy
 * band). The host is normalized to eTLD+1 first so subdomains share one
 * rule. Dynamic rules persist across browser restarts, so deriving IDs from
 * the hostname removes the need for a rule-ID registry.
 *
 * `>>> 0` keeps the full 32-bit unsigned entropy (FNV wraps on its own),
 * then folds modulo the band span for a non-negative id.
 * @param {string} host e.g. "example.com"
 * @returns {number} stable positive rule id
 */
export function ruleIdFor(host) {
  const h = normalizeHostForRule(host);
  let acc = 0x811c9dc5;
  for (let i = 0; i < h.length; i++) {
    acc ^= h.charCodeAt(i);
    acc = Math.imul(acc, 0x01000193);
  }
  const slot = (acc >>> 0) % SITE_POLICY_ID_SPAN;
  return RULE_BANDS.SITE_POLICY + slot;
}

/**
 * Builds a modifyHeaders rule that appends the policy's CSP to every document
 * response served by `host`.
 *
 * `append` (not `set`) is deliberate: when the site sends its own CSP, both
 * policies are enforced (they intersect), so ours can only ever add
 * restrictions — never weaken the site's own policy.
 *
 * `requestDomains` is always the eTLD+1 apex so one rule governs the whole
 * site (see normalizeHostForRule).
 *
 * All site-policy rules share priority 1; DNR breaks ties by higher rule id.
 * Since requestDomains is exact-registrable-domain, two rules never match the
 * same host — the tie-break is only a theoretical concern and is deterministic.
 *
 * @param {string} host
 * @param {{[K in keyof typeof import("./flags.js").DEFAULT_FLAGS]: boolean}} flags
 *   flag bundle; observe/container-only bundles have no CSP and yield no rule
 * @param {{origins?: string[], scriptHashes?: string[], attrHashes?: string[]}} [allows]
 * @param {number} [explicitId] caller-assigned rule id (collision-free allocation);
 *   defaults to ruleIdFor(host) for backward compatibility / standalone use
 * @param {number[]} [excludedTabIds] tabs to exempt from this rule (safe overrides
 *   that preserve the site's own CSP instead of removing headers)
 * @param {{modes?: object, allows?: object} | null} [resources] per-site resource
 *   policies appended to the header (see lib/directives.js)
 * @returns {chrome.declarativeNetRequest.Rule}
 * @throws {Error} invalid flags, an unexpressible bundle, or no enforceable CSP
 */
export function buildRule(
  host,
  flags,
  allows = {},
  explicitId = null,
  excludedTabIds = [],
  resources = null,
) {
  if (!isFlags(flags)) throw new Error(`unknown policy flags: ${String(flags)}`);
  const value = composePolicyFromFlags(flags, allows, resources);
  if (!value) throw new Error("policy has no enforceable CSP");
  const apex = normalizeHostForRule(host);
  const rule = {
    id: explicitId ?? ruleIdFor(apex),
    priority: 1,
    action: {
      type: "modifyHeaders",
      responseHeaders: [
        { header: "Content-Security-Policy", operation: "append", value },
      ],
    },
    condition: {
      requestDomains: [apex],
      resourceTypes: ["main_frame", "sub_frame"],
    },
  };
  if (excludedTabIds.length > 0) {
    rule.condition.excludedTabIds = excludedTabIds;
  }
  return rule;
}

/**
 * True when the given dynamic rule was produced by buildRule for `host`.
 * Used by the reconciler to identify which rules belong to us.
 * @param {chrome.declarativeNetRequest.Rule} rule
 * @param {string} host
 * @returns {boolean}
 */
export function isPolicyRuleFor(rule, host) {
  const apex = normalizeHostForRule(host);
  return (
    rule.id === ruleIdFor(apex) &&
    rule.action?.type === "modifyHeaders" &&
    rule.condition?.requestDomains?.[0] === apex
  );
}

/**
 * Deterministic rule ID for a host's network-level block rule.
 *
 * Derived from the host AND the blocked key (prefetch / ping), so one host
 * can carry several independent block rules without an ID registry. The
 * value is folded into the network-block band, which is disjoint from the
 * policy and tab-override bands.
 *
 * @param {string} host
 * @param {string} key network key (see lib/directives.js)
 * @returns {number} stable positive rule id inside RULE_BANDS.NETWORK_BLOCK
 */
export function networkRuleIdFor(host, key) {
  const input = `${normalizeHostForRule(host)}|${key}`;
  let acc = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    acc ^= input.charCodeAt(i);
    acc = Math.imul(acc, 0x01000193);
  }
  const slot = (acc >>> 0) % NETWORK_BLOCK_ID_SPAN;
  return RULE_BANDS.NETWORK_BLOCK + slot;
}

/**
 * Builds a declarativeNetRequest `block` rule for a request type CSP has no
 * directive for (prefetch, ping).
 *
 * The rule is origin-aware on both sides:
 * - `initiatorDomains: [apex]` — only requests started by this site.
 * - `excludedRequestDomains: [apex]` (third-party mode only) — the site's
 *   own resources stay reachable; everything else is refused.
 *
 * @param {string} host
 * @param {string} key network key ("prefetch" | "ping")
 * @param {"thirdParty"|"block"} mode restrictive mode; "allow" has no rule
 * @param {number} [explicitId] caller-assigned rule id
 * @returns {chrome.declarativeNetRequest.Rule}
 * @throws {Error} unknown key or a non-restrictive mode
 */
export function buildNetworkBlockRule(host, key, mode, explicitId = null) {
  const def = networkKeyFor(key);
  if (!def) throw new Error(`unknown network key: ${String(key)}`);
  if (mode !== RESOURCE_MODES.THIRD_PARTY && mode !== RESOURCE_MODES.BLOCK) {
    throw new Error(`network block rule needs a restrictive mode: ${String(mode)}`);
  }
  const apex = normalizeHostForRule(host);
  const rule = {
    id: explicitId ?? networkRuleIdFor(apex, key),
    priority: 1,
    action: { type: "block" },
    condition: {
      initiatorDomains: [apex],
      resourceTypes: [...def.dnrTypes],
    },
  };
  if (mode === RESOURCE_MODES.THIRD_PARTY) {
    // Keep the site's own requests; refuse everything the page pulls in.
    rule.condition.excludedRequestDomains = [apex];
  }
  return rule;
}

/**
 * True when the given dynamic rule was produced by buildNetworkBlockRule for
 * `host`/`key`.
 * @param {chrome.declarativeNetRequest.Rule} rule
 * @param {string} host
 * @param {string} key
 * @returns {boolean}
 */
export function isNetworkRuleFor(rule, host, key) {
  const apex = normalizeHostForRule(host);
  return (
    rule.id === networkRuleIdFor(apex, key) &&
    rule.action?.type === "block" &&
    rule.condition?.initiatorDomains?.[0] === apex
  );
}

/**
 * Assigns collision-free rule IDs to every (host, network key) pair by
 * linear probing inside the network-block band — the same deterministic
 * strategy as the site-policy band, so IDs stay stable across restarts
 * without persisting an allocation table.
 *
 * @param {{host: string, modes: object}[]} networkHosts sorted hosts
 * @returns {Map<string, number>} `"<host>|<key>"` → assigned rule id
 */
export function allocatedNetworkRuleIds(networkHosts) {
  const used = new Set();
  const ids = new Map();
  for (const { host, modes } of networkHosts) {
    const apex = normalizeHostForRule(host);
    for (const key of Object.keys(modes ?? {})) {
      let id = networkRuleIdFor(apex, key);
      while (used.has(id)) {
        id++;
        if (id >= RULE_BANDS.NETWORK_BLOCK + NETWORK_BLOCK_ID_SPAN) {
          id = RULE_BANDS.NETWORK_BLOCK;
        }
      }
      used.add(id);
      ids.set(`${apex}|${key}`, id);
    }
  }
  return ids;
}
