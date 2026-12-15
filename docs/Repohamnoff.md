# Repository handoff — making this a shared repo

Owner: Dheeraj Dewoolkar (Frontend)
Created: 2026-12-10

This package is **ready to push**. It is a local git repository with the
`main → dev → feature` branch structure and the task-ID commit convention the
team alignment note requires.

**A remote repository is not needed to build the frontend.** It is needed for
one thing only: both developers working on the same tree. Everything else can
proceed in parallel.

---

## 1. What is already done — no remote required

| Done | Detail |
|---|---|
| Git repository initialised | `main` branch, one commit, working tree clean |
| `.gitattributes` added | LF line-ending normalisation. **This matters** — see §4 |
| `.gitignore` added | Python, Node, test artefacts, secrets, logs, local databases |
| Branch structure created | `main` → `dev` → `feature/FE-002-import-intake-ui` |
| Commit convention applied | `FEAT(FE-001): …` — task ID in the commit subject |
| Monorepo root layout | `frontend/`, `docs/`, `README.md`, `.gitignore`, `.gitattributes` |
| No absolute local paths in code | Verified — only the docs describe a specific machine |
| Fully self-contained | No CDN, no npm install, no build step, no network dependency |

---

## 2. When the remote is ready — push in this order

```bash
# 1. Create the empty remote on GitHub (no README, no .gitignore — the push
#    below would conflict with them).
#    Suggested name: logiclab-trustgate-ai

# 2. Attach the remote
git remote add origin https://github.com/<org>/logiclab-trustgate-ai.git

# 3. Push main first
git push -u origin main

# 4. Push dev
git push -u origin dev

# 5. Push the feature branch
git push -u origin feature/FE-002-import-intake-ui
```

Then set the branch protection you need: `main` should require a passing
check before merge.

---

## 3. Merging the backend in without conflicts

Vishwas's backend tree is not in this repository. The agreed monorepo layout
is:

```
logiclab-trustgate-ai/
├── backend/      ← Vishwas adds this
├── frontend/     ← this package
├── docs/         ← this package
├── README.md
├── .gitignore
└── .gitattributes
```

**Recommended sequence** — avoids a two-sided merge conflict on the first day:

1. Vishwas pushes his backend to a `feature/BE-xxx-...` branch of the same
   remote.
2. One person creates the monorepo root: `git checkout -b feature/monorepo-root`,
   moves `frontend/` and `docs/` into place if needed, adds `backend/` from
   the backend branch, and resolves any README conflict **in one place**.
3. That branch merges to `dev` after review.
4. Both developers branch from `dev` from then on.

---

## 4. The line-ending trap — read this before the first push

Dheeraj works on `D:\LogicLab` (Windows), Vishwas on `E:\LogicLab` (Windows).
If the backend tree was created without `.gitattributes`, its files may carry
CRLF endings while the frontend files carry LF. Git will then show the whole
file as changed on every checkout, and diffs become unreadable.

`.gitattributes` is committed in this package with `* text=auto eol=lf`, which
normalises everything to LF in the repository and checks out per platform.

**If the backend tree already has CRLF committed**, run this **once**, on
`main`, before anyone branches:

```bash
git add --renormalize .
git commit -m "CHORE(FE-003): normalise line endings to LF via .gitattributes"
```

That produces one large, mechanical, easy-to-review commit rather than
noise in every later diff. Do it before the first push, not after.

---

## 5. Task-ID convention

Commits carry a task ID in the subject so both developers can trace a change
to the plan:

```
<TYPE>(<TASK-ID>): <imperative summary>

FEAT(FE-001)   new capability
FIX(FE-002)    defect fix
CHORE(FE-003)  tooling, config, housekeeping
DOC(FE-004)    documentation
TEST(FE-005)   test-only change
```

`FE-001` is taken (this package). The next frontend task IDs are free from
`FE-002` onward, and the current feature branch is
`feature/FE-002-import-intake-ui`.

Backend IDs are Vishwas's to assign — the note records A02 and A03 as
backend tasks, so backend commits should use that scheme.

---

## 6. Branches

| Branch | Purpose | Merges into |
|---|---|---|
| `main` | Always releasable. No direct commits. | — |
| `dev` | Integration branch. Feature work merges here after review. | `main` on release |
| `feature/FE-002-import-intake-ui` | Current frontend feature work | `dev` |

**Rule from the team note: no merge with failing tests.** The browser suite
must be green before any merge:

```bash
cd frontend
python3 tests/verify.py                # 80/80  must pass
python3 tests/verify.py --no-api       # 76/76  must pass
python3 tests/acceptance.py            # 122/122 must pass
python3 tests/acceptance.py --no-api   # 119/119 must pass
```

---

## 7. What still needs a remote

| Item | Why it needs the shared remote |
|---|---|
| D1.5 — both sides integrating on one tree | Two separate clones cannot merge |
| B1 — Vishwas implementing the import endpoints | He needs the agreed contract, which lives in `docs/reference/` — **the contract is the dependency, not the repo** |
| B3 — OpenAPI reconciliation | Needs the backend running and the generated `openapi.json` committed to the shared tree |
| Step 6 — integration verification on the real backend | Needs one tree with both halves |

**Everything else can start today.** In particular, the frontend diff against
your existing `D:\LogicLab\frontend\` files (D1.4) needs only the files — not
a remote.

---

## 8. Frontend work that can proceed in parallel, right now

| Work | Blocked by a remote? |
|---|---|
| Reconciling the existing `api.js` and `index.html` with this build | **No** |
| Running and extending the browser suite | **No** |
| Building the import inventory renderer (§5.8 of `IMPORT_FLOW.md`) | **No** — it renders a payload shape that is already specified |
| Building the `renderImportProgress()` / `renderImportInventory()` functions | **No** — same reason |
| Deciding B1/B2/B4 sign-off | **No** — that is a conversation |
| Writing the OpenAPI contract test that will run once B3 lands | **No** — it can be written against `API_CONTRACT.md` now |

The recommended order: land the contract decisions (B1, B2, B4) and the
repository setup **in parallel**. The contract decision unblocks the backend;
the repository setup unblocks the integration. Neither waits for the other.
