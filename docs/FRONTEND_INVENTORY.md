# TrustGate AI — frontend inventory

Owner: Dheeraj Dewoolkar (Frontend)
Last updated: 2026-12-10

A file-by-file record of what exists, what each file owns, and which
requirement it serves. Implementation detail lives in
`FRONTEND_IMPLEMENTATION.md`; the API contract lives in `reference/`.

---

## 1. The tree

```
D:\LogicLab\
├── .gitignore
├── README.md
├── frontend\
│   ├── index.html
│   ├── styles.css
│   ├── app\
│   │   ├── api.js
│   │   ├── state.js
│   │   ├── render.js
│   │   ├── format.js
│   │   └── app.js
│   └── tests\
│       ├── verify.py
│       ├── acceptance.py
│       └── screenshots\
│           ├── 01-overview.png
│           ├── 02-import.png
│           ├── 03-import-files.png
│           ├── 04-review-modal.png
│           ├── 05-passport.png
│           ├── 06-change-monitor.png
│           └── 07-mobile.png
└── docs\
    ├── FRONTEND_INVENTORY.md      ← this file
    ├── FRONTEND_IMPLEMENTATION.md
    ├── ISSUES.md                  ← the issues register
    ├── INTEGRATION_PLAN.md        ← the joint frontend/backend plan
    ├── REPO_HANDOFF.md            ← shared-repository setup guide
    └── reference\
        ├── README.md
        ├── API_CONTRACT.md
        └── IMPORT_FLOW.md
```

---

## 2. File inventory

### `frontend/index.html` — the runnable application

The single entry point. Static markup for the shell (sidebar, bottom nav,
modal, toast) plus one `<section class="view">` per screen.

| Element | Notes |
|---|---|
| `.sidebar` | Preserved from the prototype. Nav: Overview, Import project, Components, Add component, Change Monitor, Reviews, Audit, Settings. Role switcher in the footer. |
| `.bottom-nav` | Mobile nav. Import is included. |
| 11 `<section class="view">` | One per screen; `go()` toggles `.active`. |
| `#demoBanner` | **Injected by `app.js`**, not present in the markup — so it can never appear twice. |
| `#modalBg` | Review-decision modal. `role="dialog"`, `aria-modal="true"`. |
| `<script type="module">` | Loads `app/app.js`. No bundler, no inline application script. |

Design tokens are **not** inlined — they live in `styles.css` only.

### `frontend/styles.css` — the approved visual system

Extracted **verbatim** from the approved prototype, then appended with the
import-flow styles.

| Block | Status |
|---|---|
| Lines 1–169 (the original) | **Unmodified.** All 16 design tokens byte-identical — verified by diff. |
| Lines 170+ (appended) | Import-flow styles only: `.dropzone`, `.filelist`, `.fileitem`, `.contract-note`, `.import-status`, `.inv-card`, `.badge-locked`. Reuses the approved tokens; introduces no new colours. |

The 16 preserved tokens:

```
ink #0F1B2D     slate #475569   muted #64748B    paper #F7F8FA
surface #FFFFFF border #E2E8F0  teal #0E9F8A     teal-d #0B7A6B
teal-bg #E6F7F3 amber #D97706   amber-bg #FEF3C7 red #DC2626
red-bg #FEE2E2  indigo #4F46E5  indigo-bg #EEF2FF  radius 12px
```

### `frontend/app/api.js` — the network boundary

The only file that calls `fetch`.

| Export | Purpose |
|---|---|
| `API_BASE` | `''` — same-origin. |
| `ApiError` | Normalised failure. Carries `code`, `message`, `detail`, `requestId`, `status`, `isNetwork`. Exposes `userMessage` so the UI never shows raw HTTP text. |
| `tokens` | Token and role persistence in `localStorage`, with `clear()`. |
| `request(method, path, opts)` | The single request method. Handles headers, JSON, the bearer token, `Idempotency-Key`, the network/API distinction, 401 token clearing, and `AbortSignal`. |
| `requestForm(method, path, formData, opts)` | Multipart variant for `multipart/form-data`. **Deliberately does not set `Content-Type`** — the browser must set the multipart boundary itself. Ready for the recommended import upload; not yet called. |
| `uuid()` | UUID v4 for idempotency keys. |
| `endpoints` | One wrapper per frozen endpoint — 12 business + `/api/health`. |
| `probeBackend(signal)` | The single `/api/health` availability probe. |

**Not present, deliberately:** `/api/overview`, any project-import route,
`/api/settings`, `/api/billing/plan`. The browser suite asserts all four.

### `frontend/app/state.js` — central state

| Export | Purpose |
|---|---|
| `state` | The single application state object: session, backend availability, demo flag, current view, pending component/assessment ids, loaded data, the import flow, UI flags. |
| `setSession(user, token)` / `clearSession()` | Session handling; writes through to `tokens`. |
| `VIEWS` | The view-key → element-id map. |
| `setView(view, ids)` | Switches view and updates context. An explicitly-supplied `null` id **clears** the context, so a view never renders a previous subject's data. |
| `resetImport()` / `setImportFiles(files)` | Import-flow state transitions. |

No DOM access. No network access.

### `frontend/app/format.js` — pure formatting

| Export | Purpose |
|---|---|
| `fmt.ist(iso)` | Timestamps in `en-IN`, `Asia/Kolkata`, with an explicit `IST` suffix. |
| `fmt.ago(iso)` | Relative time ("2 h ago"). |
| `fmt.dateOnly(iso)` | Date only, IST. |
| `fmt.fp(hash)` / `fmt.fullFp(hash)` | Fingerprint truncation `680c…ac5d` and the full hash. |
| `fmt.pct(v)` / `fmt.coverageParts(c)` | Coverage percentages and the verified/unknown/failed split. |
| `fmt.verdictLabel(v)` / `fmt.verdictSymbol(v)` | The **three** verdicts only. |
| `fmt.scopeConfidence(c)` | `declared` / `inferred` / `unknown`. |
| `fmt.provenanceLabel(p)` | `live_external` / `fixture` / `stubbed` / `unknown`. |
| `fmt.bytes(n)` | Human-readable sizes. |
| `detectFileType(name)` | The client-side file-type **hint**. Returns `{label, eco, known}`; `known: false` means "unrecognised — will be reported as unsupported". |
| `IMPORT_LIMITS` | `maxFiles: 200`, `maxArchiveBytes: 25 MiB`, `maxFileBytes: 2 MiB`, `maxTotalExpandedBytes: 100 MiB`, `maxCompressionRatio: 100`. The last two are decompression-bomb guards — stated to the user, enforced by the server. |

### `frontend/app/render.js` — DOM construction

One render function per view, plus shared components. **Every server-supplied
string goes through `textContent`.** `innerHTML` is never assigned.

| Export | View |
|---|---|
| `el`, `clear` | DOM helpers. `el(tag, cls, text)` builds safely. |
| `renderOverview` | Overview — attention cards, scope-labelled counts, recent decisions, quick actions. |
| `renderComponents` | Components — table, verdict pills, pager. |
| `renderImport` | **Import project** — dropzone, file inventory, the honest labelling note, the pending-contract notice with a disabled submit. |
| `renderRegister` | Add component — MCP / Package tabs, what-will-be-checked chips. |
| `renderAssessment` | Checking — progress bar and the **server's** stage list. |
| `renderReport` | Report — verdict banner, seal, firing rule, coverage bar, evidence with provenance, AI panel. |
| `renderPassport` | Trust Passport — identity, seal, key/values, actions, version history, decision timeline, audit history. |
| `renderChanges` | Change Monitor — materiality, Before/After diff cards, why it matters, what happens next. |
| `renderReviews` | Reviews — pending cards with the scope delta, decided table. |
| `renderAudit` | Audit — chain verification, event table. |
| `renderSettings` | Settings — policy, plan, preferences, security posture. |

Shared components: `verdictPill`, `provBadge`, `scopeLine`, `coverageBar`,
`scopeDiff`, `skeletonList`, `emptyState`, `errorState`, `loadingState`.

### `frontend/app/app.js` — bootstrap and behaviour

| Area | What it does |
|---|---|
| `go(view, ids)` | Routing. Switches the visible section, updates nav highlighting, loads the view's data, and manages the per-component context. |
| Boot | Probes `/api/health` **first**, then restores the session, then loads the Overview. The first render is never a raw error. |
| `enableDemoMode()` / `showDemoBanner()` | One amber banner, DOM-idempotent, with a working **Retry connection** button. |
| `ensureSession()` / `switchRole(role)` | Session restore, demo sign-in, live sign-in. |
| Loaders | `loadOverview`, `loadComponents`, `loadReviews`, `loadAudit`, `loadSettings`, `loadReport`, `loadPassport`, `loadChanges`, `loadChangeMonitor`. Each falls back to labelled demo mode if the live call fails. |
| `deriveOverview(comps, revs)` | Builds the Overview from the endpoints that exist. **No `/api/overview` call.** |
| `pollAssessment(id, componentId)` | Polls `GET /api/assessments/{id}` every 1.5 s until terminal. |
| `openReview(p)` / `submitDecision()` | The review modal. Only server-allowed decisions; reason validated; closes only on success; shows the real 403. |
| `submitRegistration()` | Validation → detection → registration. Sends **no** derived value. |
| `handleImportFiles(files)` / `validateImportFiles(files)` | The intake. Client-side limits, honest errors, no network call. |
| `renderImportView()` | Re-renders the Import screen. |
| Modal handling | Focus trap, Escape to close, restore focus, backdrop click. |
| `toast(msg, isError)` | `role="status"`, auto-dismiss. |
| `window.__trustgate` | Test surface: `go`, `state`, `endpoints`, `toast`, `clearContext`. |

### `frontend/tests/verify.py` — the browser suite

Playwright + Chromium. Serves the static frontend **and** a stub API from one
origin, mirroring the integrated FastAPI deployment.

| Mode | Result |
|---|---|
| `python3 tests/verify.py` | **80/80 passed** against the stub implementing the frozen contract |
| `python3 tests/verify.py --no-api` | **76/76 passed** with no backend (demo mode) |

### `frontend/tests/acceptance.py` — the release gate

More exhaustive than `verify.py`. It visits **every** screen, exercises
**every** interactive control, and audits the things a unit test cannot see.

| Mode | Result |
|---|---|
| `python3 tests/acceptance.py` | **122/122 passed** |
| `python3 tests/acceptance.py --no-api` | **119/119 passed** |

| Area | Checks |
|---|---|
| boot | Loads, no JS errors, one health probe, full navigation |
| screens | All 11 views render real content and are the visible section |
| interaction | Every navigation path: row → Passport → Report, Passport → Change Monitor → Reviews |
| review | Modal, allowed decisions only, reason validation, real API call, Escape |
| import | Dropzone, formats, all five limits, file listing, disabled submit, oversize rejection |
| register | Tabs, detection, registration, no derived values in the body, no page errors |
| honesty | Demo banner, no raw HTTP leakage, no stack traces, three-verdict vocabulary, no paywall |
| a11y | Labels on every input, names on every button, table headers, landmarks, live regions, one h1 per view, keyboard focus |
| responsive | Mobile / tablet / desktop, no horizontal overflow |
| contract | Only frozen endpoints, no innerHTML, no eval, 16 tokens, original CSS unmodified, no guessed passwords |

The stub implements the frozen contract exactly, including the error envelope,
the idempotency replay and the `403` path. Section 8 of
`FRONTEND_IMPLEMENTATION.md` lists what is checked.

### `docs/reference/` — the contract reference

| File | Purpose |
|---|---|
| `README.md` | The frozen 12-endpoint surface, the client rules, the error envelope, **the two open gaps**, and the product semantics the UI must not violate. |
| `API_CONTRACT.md` | Request and response shapes for all 13 endpoints, field by field, with the frontend's use of each. |
| `IMPORT_FLOW.md` | The intake design, the rules the client must never break, and the exact contract the import endpoint must satisfy. |

---

## 3. Endpoint usage map

| Endpoint | Wrapper | Called from | Notes |
|---|---|---|---|
| `GET /api/health` | `probeBackend()` | `app.js` boot | Once, before any data load |
| `POST /api/auth/login` | `endpoints.login()` | `switchRole()` | |
| `GET /api/auth/me` | `endpoints.me()` | `ensureSession()` | |
| `POST /api/components/detect` | `endpoints.detect()` | `runDetect()` | Debounced 350 ms |
| `POST /api/components` | `endpoints.registerComponent()` | `submitRegistration()` | Idempotency key |
| `GET /api/components` | `endpoints.listComponents()` | `loadComponents()`, `deriveOverview()`, `loadChangeMonitor()` | |
| `GET /api/components/{id}/passport` | `endpoints.passport()` | `loadPassport()`, `loadSettings()` | |
| `GET /api/components/{id}/changes` | `endpoints.changes()` | `loadChanges()` | |
| `POST /api/components/{id}/reassess` | `endpoints.reassess()` | Passport action | |
| `GET /api/assessments/{id}` | `endpoints.assessment()` | `loadReport()`, `pollAssessment()` | |
| `GET /api/reviews` | `endpoints.reviews()` | `loadReviews()`, `deriveOverview()`, `refreshBadges()` | |
| `POST /api/reviews/{id}/decision` | `endpoints.decideReview()` | `submitDecision()` | Idempotency key |
| `GET /api/audit` | `endpoints.audit()` | `loadAudit()` | |

**Never called:** `GET /api/overview`, `POST /api/projects/imports`,
`GET /api/projects/imports/{id}`, `GET /api/settings`, `GET /api/billing/plan`.

The two import wrappers exist in `api.js` as **commented-out** code awaiting
the B1 sign-off, so the implementation is ready without being a live call
site. The browser suite asserts both facts.

---

## 4. Design-token inventory

| Token | Value | Used for |
|---|---|---|
| `--ink` | `#0F1B2D` | Brand mark, primary text, dark stepper, toast/modal backdrop |
| `--slate` | `#475569` | Secondary text and explanatory copy |
| `--muted` | `#64748B` | Labels, timestamps, low-emphasis metadata |
| `--paper` | `#F7F8FA` | Application canvas and hover surface |
| `--surface` | `#FFFFFF` | Cards, sidebar, forms, modal |
| `--border` | `#E2E8F0` | Card, table and input boundaries |
| `--teal` | `#0E9F8A` | Primary action, positive state, progress |
| `--teal-d` | `#0B7A6B` | Primary hover, active navigation, positive text |
| `--teal-bg` | `#E6F7F3` | Allow state and active navigation background |
| `--amber` | `#D97706` | Review / attention marker |
| `--amber-bg` | `#FEF3C7` | Review pill background |
| `--red` | `#DC2626` | Blocked / critical state |
| `--red-bg` | `#FEE2E2` | Blocked background |
| `--indigo` | `#4F46E5` | AI-assisted explanation |
| `--indigo-bg` | `#EEF2FF` | AI explanation panel background |
| `--radius` | `12px` | Card and panel corner radius |

All 16 are marked *Preserve: Yes* in the Frontend Product & Experience
Blueprint v1 §2.1. None was changed.

---

## 5. Open items

| # | Item | Owner | Blocks |
|---|---|---|---|
| 1 | Freeze the project-import endpoint, body and response schema | Vishwas + Dheeraj | The Import submit button |
| 2 | Decide whether `projects`, `project_imports`, `dependency_edges` are added | Vishwas + Dheeraj | Persisted dependency history |
| 3 | Decide `/api/overview`: add as endpoint 13, or accept the page-scoped Overview | Vishwas + Dheeraj | Tenant-wide Overview counts |
| 4 | Generate the backend OpenAPI and reconcile it against `reference/API_CONTRACT.md` | Vishwas | Field-level certainty |
| 5 | Provide the seeded demo credentials. The reviewer and admin values are **blank placeholders** — they must not be guessed | Vishwas → Dheeraj | Live sign-in for those roles |
| 6 | Confirm the MCP scope-derivation rule table and its confidence values | Vishwas | `declared` / `inferred` / `unknown` accuracy |
| 7 | Approve the two decompression-bomb limits — 100 MiB total expanded, 100:1 compression ratio | Vishwas + Dheeraj | The final archive-limit values |
| 8 | Agree the shared remote and monorepo layout; replace absolute local paths in the docs with repository-relative ones | Vishwas + Dheeraj | Cross-developer integration |

Items 1–3 are the two contract gaps plus the schema question. All three are
recorded in `docs/reference/README.md` §2 and are visible in the UI, not hidden.

The full issues register — every bug found and fixed, every open gap, every
known limitation, and what the test suite does and does not prove — is in
[`ISSUES.md`](ISSUES.md).
