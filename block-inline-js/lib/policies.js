/**
 * JavaScript Policy Inspector — per-site enforcement modes.
 *
 * A mode maps to an appended Content-Security-Policy response header.
 * `observe` intentionally has no policy: scripts run untouched while the
 * observer content script records what loads.
 *
 * SCOPE (deliberate choices, not omissions):
 * - We gate script EXECUTION by default; the resource-type directives
 *   (img-src, connect-src, frame-src, form-action, font-src, style-src,
 *   media-src, worker-src, manifest-src, default-src) are opt-in per site and
 *   live in their own store (see lib/directives.js). They never weaken a
 *   script posture.
 * - `connect-src` is unset by default, so XHR/fetch/WebSocket stay
 *   unrestricted until a site opts in.
 * - `worker-src`/`child-src` are unset by default and fall back to
 *   `script-src`. In NO_SCRIPTS (`script-src 'none'`) Web Workers are
 *   therefore implicitly blocked; in FIRST_PARTY_ONLY same-origin workers are
 *   allowed. Intentional.
 * - `script-src-attr` is only honored by Chrome 111+ / Firefox 118+. Older
 *   engines ignore it and fall back to `script-src`, so (lacking
 *   'unsafe-inline') handlers are still blocked — a conservative failure.
 */

import { MODES, PRESETS, REMOVAL_FLAG_BY_CATEGORY, enforceDomBase } from "./flags.js";
import {
  RESOURCE_DIRECTIVES,
  RESOURCE_MODES,
  cspSourcesFor,
} from "./directives.js";

// Modes now live in lib/flags.js (the flag bundle is the source of truth);
// re-exporting keeps existing importers working.
export { MODES } from "./flags.js";

const MODE_VALUES = new Set(Object.values(MODES));

/**
 * CSP per mode. Omitting 'unsafe-inline' blocks inline <script> blocks and
 * javascript: URIs; omitting 'unsafe-eval' additionally blocks eval() /
 * new Function(); script-src-attr 'none' kills inline event handlers.
 *
 * firstPartyOnly ('self') also refuses every cross-origin script, which is
 * what makes "first-party only" enforceable without source inspection.
 */
export const CSP_POLICIES = Object.freeze({
  [MODES.OBSERVE]: null,
  [MODES.FIRST_PARTY_ONLY]:
    "script-src 'self'; script-src-attr 'none'; object-src 'none'; base-uri 'none'",
  [MODES.NO_SCRIPTS]:
    "script-src 'none'; script-src-attr 'none'; object-src 'none'; base-uri 'none'",
});

/**
 * One-line human explanation per mode — surfaced in the popup so users can
 * see what a mode does without reading CSP syntax.
 */
export const POLICY_SUMMARY = Object.freeze({
  [MODES.OBSERVE]: "All scripts allowed. Activity is being observed.",
  [MODES.FIRST_PARTY_ONLY]:
    "Same-origin scripts only. Inline JS, eval(), inline handlers and third-party scripts are blocked.",
  [MODES.NO_SCRIPTS]: "All page JavaScript is blocked.",
});

/** @param {unknown} value @returns {boolean} true for valid mode strings */
export function isMode(value) {
  return typeof value === "string" && MODE_VALUES.has(value);
}

/** Default mode for hosts with no stored preference. */
export const DEFAULT_MODE = MODES.OBSERVE;

// SHA-256 digest is 32 bytes → 44 base64 chars (plus up to 2 '=') when
// unpadded/padded. Requiring a near-full body rejects truncated tokens early
// (a short hash can never match any script) so composePolicy doesn't emit a
// dead source and the UI can report a clear error.
const SHA256_RE = /^sha256-[A-Za-z0-9+/]{40,}={0,2}$/;

/**
 * Composes a CSP from a flag bundle plus optional per-site allowances.
 * Allowance items (strings) are routed by shape:
 * - "https://origin"            → script-src source
 * - "sha256-BASE64"             → script-src hash (allows one inline script)
 * - "attr-sha256-BASE64"        → script-src-attr hash (allows one handler)
 *
 * The posture (what `script-src` is rooted at) is derived from flags:
 * - blockExternalScripts                       → `'none'` (origins replace it)
 * - blockThirdPartyScripts                     → `'self'` (+ origins)
 * - only blockClassicScripts + blockModuleScripts → `*` (block inline, allow all external)
 * - no executable/attr flag set               → null (container/report-only bundle;
 *   those flags are served by the DOM/reporting layer, not CSP)
 *
 * Combos that would require allowing inline execution while enforcing
 * handlers — any enforced posture with blockClassicScripts/blockModuleScripts
 * off, or attr-only bundles — are unexpressible because the extension never
 * emits 'unsafe-inline'; composePolicyFromFlags throws so the service worker
 * can never deploy a broken header.
 *
 * Attr hashes replace `script-src-attr 'none'`; without them handlers stay dead.
 *
 * @param {{[K in keyof typeof import("./flags.js").DEFAULT_FLAGS]: boolean}} flags
 * @param {{origins?: string[], scriptHashes?: string[], attrHashes?: string[]}} [allows]
 * @param {{modes?: object, allows?: object}} [resources] per-site resource
 *   policies (see lib/directives.js): `modes` maps a directive to
 *   allow/thirdParty/block, `allows` maps a directive to extra origins
 * @returns {string | null} policy value or null when the bundle needs no CSP
 */
export function composePolicyFromFlags(flags, allows = {}, resources = null) {
  const { parts } = composePolicyParts(flags, allows, resources);
  if (parts.length === 0) return null;
  return parts.join("; ");
}

/**
 * Splits a policy into its directive parts plus any warnings. The single
 * source of truth for both `composePolicyFromFlags` and
 * `composeExecutionPlanFromFlags`, so the deployed header and the warnings
 * the popup shows can never drift apart.
 *
 * @param {object} flags
 * @param {object} [allows]
 * @param {{modes?: object, allows?: object} | null} [resources]
 * @returns {{parts: string[], warnings: string[], hasScriptSrc: boolean}}
 */
function composePolicyParts(flags, allows = {}, resources = null) {
  const posture = postureOf(flags);
  const scriptParts = [];

  if (posture.head !== null) {
    const origins = dedupe(
      (allows.origins ?? []).map(normalizeOrigin).filter(Boolean),
    );
    const scriptHashes = dedupe(
      (allows.scriptHashes ?? []).map(String).filter((h) => SHA256_RE.test(h)),
    );
    // tolerate the observer's "attr-" prefixed form
    const attrHashes = dedupe(
      (allows.attrHashes ?? [])
        .map((h) => String(h).replace(/^attr-/, ""))
        .filter((h) => SHA256_RE.test(h)),
    );

    const srcParts = [...origins, ...scriptHashes];
    const scriptSrc =
      posture.head === "'none'"
        ? srcParts.length > 0
          ? srcParts.join(" ")
          : "'none'"
        : [posture.head, ...srcParts].join(" ");
    const attrDirective =
      attrHashes.length > 0
        ? `script-src-attr ${attrHashes.join(" ")}`
        : "script-src-attr 'none'";
    scriptParts.push(
      `script-src ${scriptSrc}`,
      attrDirective,
      "object-src 'none'",
      "base-uri 'none'",
    );
  }

  const { parts, warnings } = composeResourceParts(resources, {
    hasScriptSrc: posture.head !== null,
    scriptHead: posture.head,
  });

  return {
    parts: [...scriptParts, ...parts],
    warnings,
    hasScriptSrc: posture.head !== null,
  };
}

/**
 * Composes the resource-type directive arm of a policy.
 *
 * Every directive is emitted at most once and in registry order, so a policy
 * can never contain a duplicate or a self-conflicting directive. `default-src`
 * is only emitted alongside an explicit `script-src`: it is a *fallback*, so
 * on its own it would silently become the script policy and block inline
 * scripts.
 *
 * `script-src 'none'` stays authoritative: a `worker-src 'self'` request would
 * re-permit same-origin workers (worker-src overrides the script-src
 * fallback), so it is downgraded to `'none'` and reported as a warning.
 *
 * @param {{modes?: object, allows?: object} | null} resources
 * @param {{hasScriptSrc: boolean, scriptHead?: string | null}} context
 * @returns {{parts: string[], warnings: string[]}}
 */
export function composeResourceParts(resources, context = {}) {
  const modes = resources?.modes ?? {};
  const allows = resources?.allows ?? {};
  const parts = [];
  const warnings = [];
  const hasScriptSrc = Boolean(context.hasScriptSrc);

  for (const def of RESOURCE_DIRECTIVES) {
    const mode = modes[def.key];
    if (!mode || mode === RESOURCE_MODES.ALLOW) continue;

    if (def.requiresScriptPosture && !hasScriptSrc) {
      warnings.push(
        `${def.key} was skipped: it is only a fallback and would otherwise ` +
          `become the script policy. Blocking inline scripts was enabled for you.`,
      );
      continue;
    }

    let effective = mode;
    if (
      def.scriptNoneConflict &&
      context.scriptHead === "'none'" &&
      mode === RESOURCE_MODES.THIRD_PARTY
    ) {
      effective = RESOURCE_MODES.BLOCK;
      warnings.push(
        `${def.key} 'self' would re-allow same-origin workers and override ` +
          `script-src 'none'; kept 'none' instead.`,
      );
    }

    const extraOrigins = (allows[def.key] ?? [])
      .map(normalizeOrigin)
      .filter(Boolean);
    const sources = cspSourcesFor(def, effective, extraOrigins);
    if (!sources) continue;
    parts.push(`${def.key} ${sources.join(" ")}`);
  }

  return { parts, warnings };
}

/**
 * True when the requested resource policies can only be expressed next to a
 * script posture (i.e. `default-src` is restricted but the site has no
 * script-src). The caller completes the bundle with `enforceInlineBase` so
 * the restriction is never silently dropped.
 *
 * @param {{modes?: object}} [resources]
 * @returns {boolean}
 */
export function resourcePolicyNeedsScriptPosture(resources) {
  const modes = resources?.modes ?? {};
  return RESOURCE_DIRECTIVES.some(
    (def) =>
      def.requiresScriptPosture &&
      modes[def.key] &&
      modes[def.key] !== RESOURCE_MODES.ALLOW,
  );
}

/**
 * Composes the DOM-sanitizer arm from the four Tier-3 flags — the removal
 * surface a CSP string cannot reach (import maps, speculation rules, JSON-LD,
 * and embedded JSON data are all declarative elements, not network requests).
 *
 * Tier-1/2 flags never add DOM filters: the CSP arm owns classic/module
 * script posture and inline-event/Javascript-URL enforcement, so a bundle
 * whose only request is script posture must not imply DOM cleanup.
 *
 * @param {object} flags the flag bundle
 * @returns {string[] | null} category list of elements to strip, or null when
 *   the bundle needs no DOM sanitization (keeps popup readout truthful — a
 *   Tier-3-only bundle gets a real DOM arm instead of a silent null CSP)
 */
export function composeDomFiltersFromFlags(flags) {
  const categories = [];
  for (const [category, flagKey] of Object.entries(REMOVAL_FLAG_BY_CATEGORY)) {
    if (flags[flagKey]) categories.push(category);
  }
  return categories.length > 0 ? categories : null;
}

/**
 * Resolves the full execution plan for a flag bundle — the middleware surface
 * the service worker and popup consume. Returns BOTH arms the flag body can
 * express, enriched bottom-up by enforceDomBase, so no Tier-3 toggle can be a
 * silently dead flag:
 *
 *   - `csp`         the CSP string (or null) for Tier-1/2 posture
 *   - `domFilters`  element categories to strip (or null) for Tier-3 cleanup
 *   - `autoEnabled` flags that enforceDomBase had to enable to make the
 *                   requested removal expressible (depends on module scripts)
 *
 * @param {object} flags the flag bundle
 * @param {{origins?: string[], scriptHashes?: string[], attrHashes?: string[]}} [allows]
 * @param {{modes?: object, allows?: object} | null} [resources] per-site resource policies
 * @returns {{csp: string | null, domFilters: string[] | null, autoEnabled: string[], warnings: string[]}}
 */
export function composeExecutionPlanFromFlags(flags, allows = {}, resources = null) {
  const { flags: enriched, autoEnabled } = enforceDomBase(flags);
  const { parts, warnings } = composePolicyParts(enriched, allows, resources);
  const csp = parts.length > 0 ? parts.join("; ") : null;
  const domFilters = composeDomFiltersFromFlags(enriched);
  return { csp, domFilters, autoEnabled, warnings };
}

/**
 * Composes the CSP for a mode (preset) plus optional per-site allowances —
 * a thin wrapper over composePolicyFromFlags so the presets and the flat flag
 * model can never drift.
 *
 * @param {string} mode one of MODES
 * @param {{origins?: string[], scriptHashes?: string[], attrHashes?: string[]}} [allows]
 * @returns {string | null} policy value or null for observe
 */
export function composePolicy(mode, allows = {}) {
  if (!isMode(mode)) return null;
  return composePolicyFromFlags(PRESETS[mode], allows);
}

const NON_EXPRESSIBLE_REASON =
  "flag combination is not expressible without emitting 'unsafe-inline'";

/**
 * Root `script-src` source for a flag bundle, or null when the bundle needs
 * no CSP at all. Throws for postures this extension refuses to deploy.
 */
function postureOf(flags) {
  const wantsCsp =
    flags.blockExternalScripts ||
    flags.blockThirdPartyScripts ||
    flags.blockClassicScripts ||
    flags.blockModuleScripts ||
    flags.blockInlineEventHandlers ||
    flags.blockJavascriptUrls;

  if (!wantsCsp) {
    // Container/report-only bundles are served by the DOM/reporting layer.
    return { head: null };
  }

  if (!flags.blockClassicScripts || !flags.blockModuleScripts) {
    throw new Error(NON_EXPRESSIBLE_REASON);
  }

  const head = flags.blockExternalScripts
    ? "'none'"
    : flags.blockThirdPartyScripts
      ? "'self'"
      : "*";
  return { head };
}

function dedupe(list) {
  return [...new Set(list)];
}

/**
 * Builds a deployable CSP header from the current functional state of a host.
 * Reuses composePolicy so the header always matches what the extension would
 * enforce. Returns null when the host is in Observe (no policy to deploy).
 *
 * @param {string} mode one of MODES
 * @param {{origins?: string[], scriptHashes?: string[], attrHashes?: string[]}} [allows]
 * @returns {string | null} e.g. "Content-Security-Policy: script-src 'self' …"
 */
export function composeHeader(mode, allows = {}) {
  const value = composePolicy(mode, allows);
  if (value === null) return null;
  return `Content-Security-Policy: ${value}`;
}


/** Validates that a string is a usable http(s) origin for exceptions.
 * @param {unknown} input
 * @returns {string | null}
 */
export function normalizeOrigin(input) {
  let url;
  try {
    url = new URL(String(input));
  } catch {
    return null;
  }
  return /^https?:$/.test(url.protocol) ? url.origin : null;
}
