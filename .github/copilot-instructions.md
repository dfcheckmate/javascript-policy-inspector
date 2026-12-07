# JavaScript Policy Inspector

MV3 browser extension (Chrome/Edge + Firefox) that enforces per-site
JavaScript policies via injected CSP headers and records what each page
loaded. All state stays local.

## Commands

| Task | Command |
| --- | --- |
| Install dependencies (Yarn 4, PnP) | `yarn install` |
| Run all tests | `yarn test` → `node --test block-inline-js/tests/*.test.js` |
| Run one test file | `node --test block-inline-js/tests/policies.test.js` |
| Run one test by name | `node --test --test-name-pattern="composePolicy" block-inline-js/tests/policies.test.js` |
| Build both distributions | `yarn build` → `node scripts/build-firefox.mjs` |
| Regenerate the vendored content script | `node block-inline-js/scripts/vendor-observer.mjs` |

Run everything from the repo root. CI (`.github/workflows/test.yml`) runs the
same `node --test` invocation on Node 22.

## Layout

`block-inline-js/` is the extension source of truth: `lib/` (pure modules),
`service-worker.js` (ES-module SW), `observer.js` (vendored content script),
`popup.*`, one manifest per browser, `tests/`, `scripts/` (vendoring tools).
`scripts/build-firefox.mjs` emits the dists; `test-page/` is the manual
harness. `dist-edge/` and `dist-firefox/` are gitignored output — never edit.

## Architecture

### Three layers, one direction of authority

1. **CSP layer (service worker)** — the sole *execution* authority. Builds a
   per-site CSP and injects it as a response header via DNR `modifyHeaders`.
   `operation: "append"` is deliberate: when the site sends its own CSP both
   apply and intersect, so ours can only add restrictions, never weaken theirs.
2. **DOM layer (observer)** — removes *non-executing* containers only
   (JSON-LD, JSON data, import maps, speculation rules). Parser-inserted
   scripts run before any content script can act, so this layer must never
   touch executable scripts; removals are recorded by hash and a short snippet.
3. **Reporting layer** — observer → service worker → popup.

### The flag model is the source of truth

`lib/flags.js` holds the 11 boolean flags. The three presets (Observe /
First-party only / No scripts) are frozen flag bundles; the Advanced panel
edits the same flags. Everything downstream — CSP string, DOM filter list,
popup readout, storage — derives from a flag bundle, never from a mode string.

- `composeExecutionPlanFromFlags(flags, allows)` (`lib/policies.js`) returns
  `{ csp, domFilters, autoEnabled }`. That plan is what both layers consume.
- `lib/rules.js` turns a plan into a DNR rule. Rule IDs are FNV-1a of the
  eTLD+1 host folded into the `RULE_BANDS.SITE_POLICY` band, so no rule-ID
  registry has to be persisted.
- `syncRules()` wipes the whole site-policy band and rebuilds from storage.
  Policies are switches, so there is intentionally no diffing.

### Invariants — do not break these

- **No `unsafe-inline`, ever.** No deployed policy emits it, so inline scripts
  stay blocked unless a specific `sha256-…` hash is allow-listed.
- **Expressibility.** An enforced posture requires `blockClassicScripts` *and*
  `blockModuleScripts`; `composePolicyFromFlags` throws otherwise.
  `enforceInlineBase` / `enforceDomBase` auto-enable the pair and report
  `autoEnabled` so the popup can tell the user what it turned on. A stored
  bundle that cannot be expressed is never enforced and never crashes —
  `hasCsp()` and the `get-state` handler catch and degrade.
- **eTLD+1 folding** (`lib/host.js`) applies to both storage keys and DNR
  `requestDomains`. `requestDomains: ["example.com"]` covers the apex *and*
  its subdomains; per-subdomain entries would half-overlap the site.

### Storage

`chrome.storage.local` holds `sitePolicies` (host → flag bundle), `siteModes`
(v1 legacy, migrated one-way), `siteExceptions`, `siteInlineAllows`,
`siteContainerAllows`, and `pausedUntil`. Per-tab activity lives in
`chrome.storage.session` under `tabEvents:<id>` / `tabStats:<id>` /
`tabNet:<id>`.

### Messaging

- Popup → service worker: `chrome.runtime.sendMessage({ type, … })`. Types:
  `get-state`, `set-policy`, `set-mode`, `pause-host`/`resume-host`,
  `toggle-tab-override`, `add|remove-{exception,inline-allow,container-allow}`,
  `clear-site`, `clear-tab`, `export|import-settings`, `get-activity`.
- Observer → service worker: `{ type: "obs-events", events }`, batched every
  250 ms. Service worker → popup: broadcast `{ type: "state-changed" }`.

## `observer.js` is vendored — never hand-edit it

MV3 content scripts run as *classic* scripts; an ES `import` throws at load.
`lib/*.js` stays canonical and is covered by `node --test`; the vendor script
copies the exact exported declarations observer.js needs (brace-balanced,
`export` stripped) into a fenced block marked `DO NOT EDIT THIS BLOCK`. After
editing `lib/classify.js`, `lib/flags.js`, or `lib/host.js`, re-run
`node block-inline-js/scripts/vendor-observer.mjs` — otherwise the observer
silently keeps the old copy. The script is idempotent.

## Build outputs

`node scripts/build-firefox.mjs` writes two self-contained folders, each with
exactly one browser-appropriate manifest:

- `dist-edge/` — Chrome/Edge: `manifest.json` + ES-module `service-worker.js`
- `dist-firefox/` — Firefox: `manifest.json` (`background.scripts`) + bundled
  `service-worker.bundled.js`

Both ship `lib/` (the popup is an ES module importing `./lib/*`) and a
self-contained `observer.js`. The builder's inliner only recognises
`import { … } from "./local.js"` at line start — keep imports in that shape.

## Conventions

- `lib/*.js` must stay pure — no `chrome.*` calls — so the modules remain
  testable under plain Node. `lib/rules.js` states this rule explicitly.
- Tests use `node:test` + `node:assert/strict`.
  `tests/service-worker.test.js` carries a small in-memory `chrome` mock;
  extend it rather than reaching for a real browser.
- Never render page-supplied text via `innerHTML`. `lib/highlight.js` returns
  structured spans that the popup renders with `createElement`/`textContent`.
  `lib/beautify.js` shares that lexer — keep edge-case fixes in sync.
- JSDoc on exported functions; each `lib/` module header documents its scope
  decisions (what it deliberately does *not* do). 2-space indent, LF, final
  newline (`.editorconfig`).

## Manual verification and gotchas

- `block-inline-js/tests/fixtures/layered-policy.html` holds the expected popup
  tallies per profile; `tests/fixture.test.js` guards its category markers.
- `test-page/test.html` is the manual harness — rows turn green/red per
  profile. Under *No scripts* they stay "unknown" by design: the checker is
  itself page JavaScript. Enforcement proof lives in the DevTools console and
  the popup's Activity list.
- Hardening a page changes its observable surface, which bot-management suites
  detect; the extension warns about it but must never fingerprint the browser.
