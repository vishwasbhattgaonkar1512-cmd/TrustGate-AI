# Integration plan — frontend ↔ backend

Owner: Dheeraj Dewoolkar (Frontend) · Backend owner: Vishwas
Created: 2026-12-10, revised from the 12 Dec 2026 team alignment note
Status: **Frontend build complete and browser-tested. Now: contract freeze → real integration.**

---

## 1. Where things stand

| Area | State | Meaning |
|---|---|---|
| Frontend browser suite | **80/80** regression + **122/122** acceptance on a stub of the frozen contract; **76/76** and **119/119** with no backend | The frontend works |
| UI regressions | Few; no live backend integration yet | The suite runs against a stub, not FastAPI |
| Frontend bugs | A1–A12, 12 fixed | Regression-covered — these should not reappear |
| Backend integration | Not yet run against the real backend | Stub tests and actual integration stay separate |
| API and persistence contract | Frozen at 12 business endpoints until B1/B2 sign off | The Import submit stays disabled |
| Project ZIP import UI | Built; submit disabled | Correct until the import endpoint exists |
| Overview | Page-scoped counts | Must not be presented as a tenant-wide total |

**The main conclusion:** the frontend is in good shape. The remaining work is
not more UI polish — it is **freezing the contract and integrating against the
real backend**.

---

## 2. The four contract decisions

### B1 · Automated Project Import API — **P0**

**Current state.** The frontend has the ZIP upload experience. The frozen
12-endpoint contract has no project-import endpoint, so the submit button is
correctly disabled.

**Recommendation to approve** (one upload endpoint + one status endpoint):

| Item | Recommendation |
|---|---|
| Upload | `POST /api/projects/imports` — `multipart/form-data`; `project_name`, `file`; optional re-import fields and `project_id`; idempotency support to be considered |
| Upload response | `202 Accepted` — `project_id`, `import_id`, `processing_state=QUEUED`, `result_status=null`, `status_url` |
| Status | `GET /api/projects/imports/{import_id}` — processing state, actual inventory, dependency edges, warnings |
| Processing states | `QUEUED`, `RUNNING`, `COMPLETED`, `FAILED` |
| Import results | `COMPLETE`, `PARTIAL`, `FAILED` — a **separate axis** from the processing lifecycle |
| Persistence | `projects`, `project_imports`, `dependency_edges`; each import keeps its own graph/history snapshot |
| Parsing | Runs in a PostgreSQL-backed durable worker, so no HTTP request is held open during parsing |

**Do not** repurpose `POST /api/components` to accept a ZIP, and **do not**
invent an endpoint.

**Archive security — server authoritative:**

| Control | Value |
|---|---|
| Compressed ZIP | ≤ 25 MiB |
| Archive entries | ≤ 200 |
| Individual expanded file | ≤ 2 MiB |
| Total expanded size | ≤ 100 MiB *(recommended — approval needed)* |
| Compression ratio | ≤ 100:1 *(recommended — approval needed)* |

The server must reject — **without inspecting the archive contents** — path
traversal, absolute paths, symlinks and special files, encrypted archives, and
duplicate or ambiguous normalised paths. It must **never** install packages,
execute scripts, or launch an MCP server.

**Frontend work when signed off:** two `api.js` wrappers (one multipart, one
status), one loader, two render functions, one state extension, the submit
button enabled. The `requestForm()` helper is already written.

---

### B2 · Tenant-wide Overview API — **P1**

**Current state.** Overview counts derive from `GET /api/components`
(limit 100) and `GET /api/reviews`. That is page/list scope, which is
adequate — but it must not be presented as a tenant-wide total.

**Recommendation to approve:** add `GET /api/overview` as a **separate
endpoint**, with counts from **tenant-scoped database aggregates**.

**Frontend work when signed off:** one `api.js` wrapper;
`deriveOverview()` is replaced by the server aggregate; the per-card scope
labels are removed.

---

### B3 · OpenAPI as the executable contract — **P2**

1. After the backend routes and Pydantic models exist, generate
   `openapi.json` from FastAPI.
2. Compare the actual paths, methods, field names, required fields and
   response schemas against `frontend/app/api.js` and `API_CONTRACT.md`.
3. **On mismatch, the generated OpenAPI is the source of truth.** Update
   `API_CONTRACT.md` and the frontend wrappers to match.
4. Add contract checks/tests so field-level drift is caught early.

---

### B4 · Development-only demo accounts — **P2**

- Use **backend-owned seeded demo accounts** for Developer, Reviewer and Admin.
- Seed **only** in explicit development/demo mode. Production must have no
  demo users and no demo passwords.
- Hash passwords with the backend's approved hashing policy. The frontend
  never stores a hash or a password.
- **Do not put passwords in any shareable document.** Share them out of band.

**Frontend state as of now:**

| Role | Email | Password |
|---|---|---|
| Developer | `developer@demo.local` | `demo-developer-2026` (placeholder) |
| Reviewer | `reviewer@demo.local` | **blank** — must not be guessed |
| Admin | `admin@demo.local` | **blank** — must not be guessed |

A blank credential makes the app refuse to sign in for that role and say
plainly that no account is configured — it never sends an empty password.

---

## 3. D1 · Repository path and team workflow — **P0 process blocker**

**The problem.** The backend's canonical local repository is on Vishwas's
machine (`E:\LogicLab`); the frontend build is on Dheeraj's (`D:\LogicLab`).
The drive letter differs per developer. The backend has A02 merged into local
`dev` and uses `feature/A03-mcp-parsing` for A03, with `git remote -v` still
empty.

**The agreed remedy:**

1. Agree **one shared remote repository**; everyone clones that same repo.
2. **Monorepo structure** at the repository root: `backend/`, `frontend/`,
   `docs/`, `README.md`.
3. The local checkout path may differ per developer — but **no absolute local
   path may be hard-coded** in code or docs.
4. Dheeraj diffs the fresh build against the existing `api.js`, `index.html`
   and uncommitted changes. **Do not overwrite uninspected files.**
5. Git workflow: `main` → `dev` → feature branches; feature work merges into
   `dev` only after review.

**Current state of the code.** No **code** hard-codes a local path — only
documentation does, and only to describe your machine. Before the repository
is shared, those become repository-relative (`frontend/…`, `docs/…`).

---

## 4. Ownership matrix

| Owner | Responsibilities | Deliverables |
|---|---|---|
| **Vishwas** — Backend / Product | B1 import endpoints/schema/status; B2 overview decision; B3 OpenAPI; B4 demo seed policy; backend archive security; routes and models | Import routes, models, archive/security tests, OpenAPI document, API implementation |
| **Dheeraj** — Frontend | Re-run the 71/71 and 67/67 suites; review the existing frontend files against the fresh build; `api.js` and `DEMO_CREDENTIALS` details; frontend wrappers, updated tests, inventory renderer | Contract freeze → frontend wrappers/loader/inventory ready |
| **Joint** | B1/B2/B4 sign-off; API contract freeze; shared repo and remote | Signed-off contract, shared repository, remote configured |

---

## 5. Work sequence

| # | Step | Owner | Output |
|---|---|---|---|
| 1 | **Repository alignment** — shared remote, monorepo root, clean Git status, frontend diff, protect existing work | Joint | One shared repo both devs clone |
| 2 | **Contract workshop** — B1 import endpoint/body/status/schema/tables; B2 overview; B4 demo account policy | Joint | Short written sign-off |
| 3 | **Backend contract implementation** — routes, Pydantic schemas, tenant scoping, server-side ZIP guards, durable job handling | Vishwas | Working endpoints |
| 4 | **OpenAPI reconciliation** — generate `openapi.json`; align `api.js` and `API_CONTRACT.md` to it | Vishwas → Dheeraj | Matching contract |
| 5 | **Frontend integration** — connect only frozen, implemented endpoints; no fake inventory or verdict | Dheeraj | Integrated frontend |
| 6 | **Real integration verification** — run the tests against the actual FastAPI backend instead of the stub; check import, error, RBAC and tenant-isolation journeys | Joint | Evidence from the real backend |
| 7 | **Demo readiness** — clean checkout and deployment, seeded dev accounts, evidence-based UI states, end-to-end rehearsal | Joint | Demo-ready build |

---

## 6. Merge / demo acceptance checklist

- [ ] B1 contract is frozen; the import button is enabled **only** after the backend endpoint is available and integrated.
- [ ] ZIP limits are enforced on the backend; unsafe archives are rejected; uploaded scripts, packages and MCP servers are never executed.
- [ ] Import progress and `COMPLETE` / `PARTIAL` / `FAILED` come from the actual worker result — no fake counts, no simulated verdict.
- [ ] Overview counts are tenant-wide, **or** the UI clearly shows that they are page-scoped.
- [ ] The generated OpenAPI and the frontend API wrappers match.
- [ ] Developer / Reviewer / Admin RBAC is verified against the real backend; production has no demo accounts.
- [ ] The frontend tests run against the actual backend integration; the stub tests are recognised as separate.
- [ ] Both sides' Git changes are reviewed, committed and clean; **no merge with failing tests**.

---

## 7. What the frontend must not do while these are pending

- Do not add an endpoint to the frontend that the backend has not frozen.
- Do not enable the Import submit button before B1 is signed off.
- Do not guess a demo password — a blank placeholder is correct.
- Do not present a page-scoped count as a tenant-wide total.
- Do not merge with failing tests.

---

## 8. Endpoint count after sign-off

If B1 and B2 are both approved, the revised contract is:

```
12 original  +  2 import  +  1 overview  =  15 business endpoints
```

`GET /api/health` remains separate and operational, and is not counted.
