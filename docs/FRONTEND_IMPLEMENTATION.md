# TrustGate AI — frontend implementation

Owner: Dheeraj Dewoolkar (Frontend)
Stack: HTML + CSS + vanilla ES modules + Fetch API. No React, no bundler, no npm packages.
Last updated: 2026-12-10

---

## 0. Update — 12 Dec 2026 team alignment note

Vishwas reviewed the issues register and confirmed the frontend is in good
shape. The remaining work is **contract freeze and real integration**, not
more UI polish. Four changes were made to this build in response:

| # | Change | Why |
|---|---|---|
| 1 | The reviewer and admin demo passwords are now **blank placeholders**, not guesses. The app refuses to send an empty password to the backend and says plainly that no account is configured for that role. | The note found the values had been guessed by pattern. They were never real. |
| 2 | The import limits now include the two **decompression-bomb guards** — 100 MiB total expanded and a 100:1 compression ratio — and the Import screen states both. | The note added these to the recommended archive contract. |
| 3 | `api.js` gained a `requestForm()` multipart helper and the two import wrappers as **commented-out** code. | The recommended contract uses `multipart/form-data`. The helper is ready but no import route is called. |
| 4 | `IMPORT_FLOW.md` §5 and `reference/README.md` now carry the **recommended** contract exactly: `POST /api/projects/imports` + `GET /api/projects/imports/{import_id}`, `202 Accepted`, the processing states, the result statuses, the persistence tables and all five archive limits. | The note supplied a concrete joint recommendation to approve. |

The **Import submit button stays disabled.** The recommendation is not yet a
signed-off contract, and §10 of the note is explicit that these are values
*for joint approval*, not decisions.

---

## 1. What this is

A working, API-driven frontend for TrustGate AI. It renders real data from
the frozen 12-endpoint API contract, preserves the approved visual identity
from the `index(1).html` prototype, and adds the **Import Project** flow as
the primary entry point.

**Verified state:** two suites, both green in both modes.

| Suite | Live stub API | No backend (demo mode) |
|---|---|---|
| `tests/verify.py` — regression | **80/80** | **76/76** |
| `tests/acceptance.py` — full acceptance audit | **122/122** | **119/119** |

See §8.

---

## 2. File layout

```
D:\LogicLab\
├── .gitignore
├── README.md
├── frontend\
│   ├── index.html              ← the runnable application
│   ├── styles.css              ← the approved CSS, byte-identical, plus appended import styles
│   ├── app\
│   │   ├── api.js              ← same-origin fetch client + endpoint wrappers
│   │   ├── state.js            ← central application/session/view state
│   │   ├── render.js           ← safe render functions for all 11 views
│   │   ├── format.js           ← IST timestamps, hashes, coverage, labels
│   │   └── app.js              ← bootstrap, routing, event binding, data loading
│   └── tests\
│       ├── verify.py           ← Playwright browser verification suite
│       └── screenshots\        ← captured by the suite
└── docs\
    ├── FRONTEND_INVENTORY.md
    ├── FRONTEND_IMPLEMENTATION.md   ← this file
    └── reference\
        ├── README.md           ← the frozen contract + the two open gaps
        ├── API_CONTRACT.md     ← request/response shapes the code uses
        └── IMPORT_FLOW.md      ← the intake design + the contract it needs
```

### Module responsibilities and import rules

| Module | Owns | May import |
|---|---|---|
| `api.js` | The network boundary. Token storage, request method, error normalisation, endpoint wrappers. | nothing |
| `state.js` | Session, routing, loaded data, import-flow state. No DOM, no network. | `api.js` (token helpers only) |
| `format.js` | Pure formatting. IST timestamps, fingerprint truncation, coverage, scope confidence, file-type hints. | nothing |
| `render.js` | DOM construction for every view. All server text via `textContent`. | `format.js`, `state.js` |
| `app.js` | Bootstrap, health probe, routing, data loading, polling, modals, toasts, event binding. | all of the above |

The rule is one-directional: `app.js` → `render.js` → `format.js` →
`state.js` → `api.js`. Nothing imports `app.js`. `render.js` never calls the
network; `api.js` never touches the DOM.

---

## 3. How it runs

The frontend is served by the backend in the integrated deployment, so all
requests are same-origin (`base: ''`).

**Development (no backend):**

```bash
cd frontend
python3 -m http.server 8080
# open http://localhost:8080/
```

The app probes `GET /api/health` once at boot. When nothing answers, it
switches to **demo mode** — one amber banner, labelled fixtures, and every
mutating action refused. See §7.

**Running the browser suite:**

```bash
cd frontend
python3 tests/verify.py            # against a stub implementing the frozen contract
python3 tests/verify.py --no-api   # against no backend (verifies demo mode)
```

The suite serves the static frontend and the stub API **from one origin**,
mirroring the integrated FastAPI deployment.

---

## 4. Views

| # | View | Navigation | Data source |
|---|---|---|---|
| 1 | Overview | Sidebar | Derived from `GET /api/components` + `GET /api/reviews` — see Gap G1 |
| 2 | **Import project** | Sidebar + top bar (primary) | Local only; no endpoint exists yet |
| 3 | Components | Sidebar | `GET /api/components` |
| 4 | Add component | Sidebar + top bar (secondary) | `POST /api/components/detect`, `POST /api/components` |
| 5 | Checking | Automatic after registration | `GET /api/assessments/{id}` (polled) |
| 6 | Report | Passport → "Open full report" | `GET /api/assessments/{id}` |
| 7 | Trust Passport | Components → a row | `GET /api/components/{id}/passport` |
| 8 | Change Monitor | Sidebar + Overview | `GET /api/components/{id}/changes` |
| 9 | Reviews | Sidebar | `GET /api/reviews`, `POST /api/reviews/{id}/decision` |
| 10 | Audit | Sidebar | `GET /api/audit` |
| 11 | Settings | Sidebar | Static commercial copy; policy axes from passport data |

Navigation preserves the approved prototype structure — Overview, Components,
Change Monitor, Reviews, Audit, with Settings last — and adds **Import
project** directly after Overview and **Add component** after Components.

### Context rules

The Change Monitor and the Report are per-component. Opening them from the
sidebar with no component in context shows an **honest chooser** listing only
components that really have material changes — never a fabricated list. When
a component is already in context, the sidebar keeps that context.

---

## 5. What was preserved from the `index(1).html` prototype

| Element | Status |
|---|---|
| All 16 design tokens | **Byte-identical.** Verified by diff against the prototype source. |
| Typography, spacing, radii, card language | Preserved — the CSS block was extracted verbatim. |
| Sidebar + logo + role switcher | Preserved, plus the two new nav entries. |
| Verdict-first hierarchy | Preserved — verdict banner, seal and rule reference lead the Report. |
| Trust Passport | Preserved — left status border, seal, key/value detail, version history, decision timeline, audit history. |
| Before/After comparison | Preserved — two-column diff card, approved vs current fingerprint, `+ scope — NEW` styling. |
| Timeline, stepper, coverage bar | Preserved. |
| Dashed indigo AI-explanation panel | Preserved, and now explicitly labelled *"not verified evidence"*. |
| Modal confirmation + toast | Preserved — modal now traps focus, closes on Escape, and lists only server-allowed decisions. |
| Responsive behaviour | Preserved — sidebar hides below the breakpoint, bottom nav appears, Import is in it. |

### What changed, and why

| Change | Reason |
|---|---|
| Import Project added as the primary entry point | Blueprint: *"Make Import Project the primary entry point."* |
| Review cards show the added/removed scopes | A reviewer must see **what** changed without opening a modal. |
| Passport gained "Open full report" and "Change Monitor" actions | The Report had no navigation path — a dead end. |
| Change Monitor shows an honest chooser when no component is in context | It previously rendered an empty screen. |
| Decision reason is validated before the call | A block without a reason was rejected server-side with a raw error. |
| Raw HTTP status text is never rendered | The user sees a sentence, not `422 Unprocessable Entity`. |

**No existing CSS rule was modified.** All new styles are appended in a clearly
marked block at the end of `styles.css`, and they reuse the approved tokens.

---

## 6. The Import Project flow

Full design and the contract it needs: **`docs/reference/IMPORT_FLOW.md`**.

Summary:

- **Import project** is the primary action, in the sidebar, in the top bar of
  Overview and Components, and in the mobile bottom nav.
- The screen states the accepted formats and all five limits before anything
  is uploaded — including the two decompression-bomb guards (100 MiB total
  expanded, 100:1 ratio) that the browser cannot check but the server
  enforces.
- Drag-and-drop and the file picker both work; the dropzone is keyboard
  reachable.
- Selected files are listed with a size and a **local type hint**.
- Unsupported files are listed as *"Unrecognised — will be reported as
  unsupported"* — never silently dropped.
- A note states plainly that the labels are a local hint and that **final
  detection happens on the server**.
- The submit button is **disabled** with `aria-disabled="true"`, next to a
  notice explaining that the import endpoint is not yet frozen.
- **Nothing is sent to the server and no result is simulated.**

### Why the submit button is disabled

This is a deliberate compliance decision, not an unfinished feature.

> The frozen API contract defines 12 business endpoints and does not yet
> include a project-import route. The upload, validation and inventory
> experience is built and ready; the submission call is held until the import
> endpoint and project/import/dependency schema are jointly agreed.
> Nothing is sent to the server in the meantime, and no result is simulated.

Both blueprints forbid guessing the endpoint:

> Do not repurpose `POST /api/components` to accept a ZIP unless the backend
> owner explicitly changes the contract.
> — *Frontend Product & Experience Blueprint v1* §5.3

> Before implementing ZIP intake, jointly decide whether to add `projects`,
> `project_imports`, `dependency_edges` (or equivalent) and document exact
> relationships.
> — *Final Implementation Blueprint v3* §18

A disabled, labelled button is a clear, honest state. A button that calls a
guessed route and shows a fake inventory is a lie. The browser suite enforces
the first.

---

## 7. Contract compliance

### The frozen surface

The frontend calls exactly the 12 business endpoints plus `GET /api/health`.
`app/api.js` contains one wrapper per endpoint and nothing else. The browser
suite asserts this.

### The two open gaps

Both are recorded in `docs/reference/README.md` §2 and surfaced honestly in the
UI. Neither is invented around.

**Gap G1 — `GET /api/overview` is not in the contract.**
The Overview is derived from `GET /api/components` and `GET /api/reviews`.
Each aggregate card carries a visible scope note (*"scope: components in the
current list page"*) so the number is never presented as a whole-tenant total
it is not. The trade-off — the counts reflect the current list page, not every
component in the tenant — is stated here and in the reference doc.

**Gap G2 — there is no project-import endpoint.**
See §6. The UI is built; the call is held.

### Rules the code enforces

| Rule | Where |
|---|---|
| Same-origin `base: ''` | `api.js` → `API_BASE = ''` |
| One shared request method | `api.js` → `request()` |
| `Authorization: Bearer` when a token exists | `api.js` → `request()` |
| UUID v4 idempotency on the two POSTs that support it | `api.js` → `uuid()` |
| Failures normalised to `{code, message, detail, request_id}` | `api.js` → `ApiError` |
| Network failure distinct from an API error | `api.js` → `ApiError.isNetwork` |
| On 401 clear the token, never silently retry | `api.js` → `request()` |
| Never submit a verdict, fingerprint or scope | `app.js` → `submitRegistration()` |
| On 403 show the real permission error | `app.js` → `submitDecision()` |
| Only server-allowed decisions are offered | `app.js` → `openReview()` |
| No success is shown before backend success | `app.js` → `submitDecision()`, `submitRegistration()` |
| Abort/cancel stale requests | `request()` accepts an `AbortSignal` |

### Demo mode

Active only when the `/api/health` probe fails.

- Exactly **one** amber banner: *"Demo data — backend not running. Verdicts,
  fingerprints and history below are illustrative fixtures, not live results."*
- Every mock payload carries `demo: true`.
- **All mutating actions are refused** and say so explicitly — *"Demo mode —
  decision not recorded (no backend). Nothing was persisted."*
- The banner offers **Retry connection**, which re-probes `/api/health` and
  loads live data if the backend has come up.
- With a live same-origin backend, the banner is absent.

---

## 8. Verification

`frontend/tests/verify.py` runs the real frontend in Chromium.

```
python3 tests/verify.py            →  71/71 checks passed ✓
python3 tests/verify.py --no-api   →  67/67 checks passed ✓
```

The stub API in the test file implements the frozen contract exactly —
including the error envelope, the idempotency replay and the `403` path.

### What is checked

| Area | Examples |
|---|---|
| Boot | No JavaScript errors; the health probe runs once, before any data load. |
| Overview | Attention cards and count cards render; counts are scope-labelled. |
| Import | The dropzone exists, the file input exists, formats and limits are stated, the submit button is disabled, the pending-contract notice is shown, files are listed and labelled, unsupported files are flagged, oversize files are rejected, no request is made. |
| Import honesty | The UI never claims the server validated anything; it says final detection is server-side. |
| Components | Real rows render with verdict pills; the pager works. |
| Reviews | A pending review renders with its scope delta; the modal opens; only server-allowed decisions are offered; a block without a reason is refused and the modal stays open; a valid decision reaches the API with the right body and closes the modal. |
| Passport | Fingerprint, approved baseline, version history, decision timeline and audit hash all render. |
| Change Monitor | The detail view and the honest chooser both work; `repo:write — NEW` is shown; the approved and current fingerprints are labelled distinctly. |
| Report | Reachable from the Passport; verdict, firing rule, coverage bar, provenance badges, the human-approval requirement and the "not verified evidence" labelling all render. |
| Audit | Chain verification status renders; events list. |
| Registration | Detection calls the API and shows a result; registration reaches the API; the body carries **no** verdict, fingerprint or scopes; invalid JSON is rejected before any call. |
| Contract | `api.js` calls only the 12 endpoints + `/api/health`; it never calls `/api/overview`; it never calls a project-import or ZIP route. |
| Security | Server text is never assigned via `innerHTML`. |
| Accessibility | Modal traps focus and closes on Escape; the dropzone is keyboard reachable; mobile hides the sidebar and shows the bottom nav. |
| Honesty | No raw HTTP status codes appear anywhere in the UI. |

### Screenshots

`frontend/tests/screenshots/` — captured from the live app:

| File | Shows |
|---|---|
| `01-overview.png` | The Overview with attention cards and scope-labelled counts |
| `02-import.png` | The empty Import screen |
| `03-import-files.png` | The intake with a file inventory and the honest labelling note |
| `04-review-modal.png` | The review modal with the scope delta and reason field |
| `05-passport.png` | The full Trust Passport |
| `06-change-monitor.png` | The Before/After comparison |
| `07-mobile.png` | The mobile layout at 390×844 |

---

## 9. Known limitations

Stated plainly, so nothing here reads as finished when it is not.

| Limitation | Why | What unblocks it |
|---|---|---|
| The import submit button is disabled | No project-import endpoint exists in the frozen contract | A joint decision from Vishwas + Dheeraj on the path, body and schema. `docs/reference/IMPORT_FLOW.md` §5 has the full spec. |
| The Overview counts are page-scoped, not tenant-wide | `GET /api/overview` is not in the contract | Either add it as a documented 13th endpoint, or accept the page-scoped trade-off. |
| The Change Monitor needs a component in context, or shows a chooser | The changes endpoint is per-component | Nothing — this is the correct behaviour. |
| The intake accepts a file selection, not a directory tree | `webkitdirectory` and true ZIP handling are server-side | The import endpoint. |
| No bulk import of many components in one call | `POST /api/components` registers one component | A bulk variant, or a loop the backend orchestrates. |
| The demo fixtures are illustrative, not real results | There is no backend yet in this environment | The real API. |
| The MCP permission model is display-only | The derivation rules are backend-side | The backend's scope-derivation table. |

---

## 10. Traceability

Every requirement maps to a screen, an endpoint, a module and a test.

| Requirement | Screen | Endpoint | Module | Test |
|---|---|---|---|---|
| Import is the primary entry point | Import project | none yet | `render.js`, `app.js` | Import checks |
| Drag-and-drop intake | Import project | none yet | `render.js` | `Import view has a dropzone` |
| Client-side file limits | Import project | none yet | `app.js` | `Oversize file is rejected client-side` |
| Server-side detection is authoritative | Import project | none yet | `render.js` | `Import explains final detection happens server-side` |
| Manual registration (secondary) | Add component | `POST /api/components/detect`, `POST /api/components` | `app.js` | Registration checks |
| Verdict-first hierarchy | Report | `GET /api/assessments/{id}` | `render.js` | `Report renders a verdict` |
| Evidence provenance is visible | Report | `GET /api/assessments/{id}` | `render.js` | `Report separates evidence provenance` |
| AI never decides | Report | `GET /api/assessments/{id}` | `render.js` | `Report does not present AI text as a verdict` |
| UNKNOWN is not a verdict | Report, Passport | all | `format.js` | Verdict pills use three values only |
| Trust Passport | Trust Passport | `GET /api/components/{id}/passport` | `render.js` | Passport checks |
| Before/After comparison | Change Monitor | `GET /api/components/{id}/changes` | `render.js` | Change Monitor checks |
| Human approval calls the API | Reviews | `POST /api/reviews/{id}/decision` | `app.js` | `Decision was sent to the API` |
| Only allowed decisions are offered | Reviews | `GET /api/reviews` | `app.js` | `Modal offers only server-allowed decisions` |
| Nothing is auto-approved | Change Monitor | — | `render.js` | Copy check in the Change Monitor |
| The audit chain is verifiable | Audit | `GET /api/audit` | `render.js` | `Audit shows chain verification` |
| No invented endpoints | all | — | `api.js` | `api.js contains only the 12 contract paths + /api/health` |
| No raw HTTP leakage | all | — | `api.js`, `render.js` | `No raw HTTP status codes leaked into the UI` |
| Verdicts are never paywalled | Settings | — | `render.js` | Copy review |

---

## 11. Integration plan

The joint frontend/backend plan — the four contract decisions, who owns each,
the order of work and the merge/demo acceptance checklist — is in
**[`INTEGRATION_PLAN.md`](INTEGRATION_PLAN.md)**.

---

## 12. Issues

Every defect found and fixed, every open contract gap, and every known
limitation are recorded in **[`docs/ISSUES.md`](ISSUES.md)**. Read it before
reviewing the build — it distinguishes what was fixed, what needs a joint
decision, and what the build genuinely does not do yet.

---

## 13. Next steps

**For Dheeraj:**

1. Run the suite: `python3 frontend/tests/verify.py` and `--no-api`.
2. Review the Import screen against the real product intent.
3. Fill in `docs/reference/IMPORT_FLOW.md` §5.2 with the response shape that
   gets agreed, so §5.6 becomes a mechanical change.

**For Vishwas:**

1. Confirm the 12-endpoint contract matches `docs/reference/API_CONTRACT.md`.
2. Decide Gap G1 — add `/api/overview` as endpoint 13, or accept the
   page-scoped Overview.
3. Decide Gap G2 — the import endpoint, its body, the inventory schema, the
   `COMPLETE`/`PARTIAL`/`FAILED` vocabulary and the tables that persist
   projects, imports and dependency edges.

**Joint:**

4. Generate the OpenAPI document from the backend and reconcile it against
   `docs/reference/API_CONTRACT.md`. **The OpenAPI file wins** if they differ.

**Do not do:**

- Do not add an endpoint to the frontend that the backend has not frozen.
- Do not enable the Import submit button before Gap G2 is closed.
- Do not merge with failing tests.


Updated after each task (B01 to B13).