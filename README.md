# TrustGate AI — LogicLabs / ActTrident 2026

Check an AI component or MCP server **before** you connect it.

TrustGate AI gives a real **Allow / Review / Block** decision for every
component in a project, with the evidence behind it — who the component is,
what it can reach, what it depends on, and what changed since you last
approved it. Nothing is approved automatically: anything that needs human
judgement is routed to a reviewer with the exact before/after difference.

---

## Repository layout

```
D:\LogicLab\
├── frontend\          ← the frontend (this repository's current work)
│   ├── index.html
│   ├── styles.css
│   ├── app\           ← api · state · render · format · app
│   └── tests\         ← Playwright browser suite + screenshots
└── docs\
    ├── FRONTEND_INVENTORY.md
    ├── FRONTEND_IMPLEMENTATION.md
    └── reference\      ← the frozen API contract and the open decisions
```

The backend is owned by Vishwas and lives elsewhere; the frontend is built
against the frozen 12-endpoint API contract documented in
`docs/reference/README.md`.

---

## Run the frontend

The frontend is served by the backend in the integrated deployment, so all
API calls are same-origin.

**With the backend running** — open the deployed URL, or, for local
development:

```bash
cd frontend
python3 -m http.server 8080
# open http://localhost:8080/
```

If no backend answers on that origin, the app detects it, shows **one amber
banner** stating that the data are illustrative fixtures, and switches to a
fully labelled demo mode. Mutating actions are refused in demo mode — nothing
is ever presented as persisted when it was not.

**Run the browser suite:**

```bash
cd frontend
python3 tests/verify.py                # 84/84  regression suite (live stub API)
python3 tests/verify.py --no-api       # 80/80  regression suite (demo mode)
python3 tests/acceptance.py            # 128/128 full acceptance audit
python3 tests/acceptance.py --no-api   # 125/125 full acceptance audit (demo mode)
```

---

## What the frontend does

| Screen | What it is for |
|---|---|
| **Overview** | What needs attention today. Attention cards, scope-labelled counts, quick actions. |
| **Import project** | *Primary entry point.* Drag in a project and the app works out what is inside it. |
| **Components** | What you are trusting, and whether it is still trusted. |
| **Add component** | *Secondary path.* Register one MCP server or package. |
| **Checking** | The real assessment stages, as the backend reports them. |
| **Report** | The verdict first, then the evidence, then the coverage. |
| **Trust Passport** | Identity, fingerprint, permissions, evidence, baseline and history for one component. |
| **Change Monitor** | Exactly what changed, before and after, and whether it matters. |
| **Reviews** | Decisions that need a human — with the real diff and a reason field. |
| **Audit** | Every decision, hash-linked, with chain verification. |
| **Settings** | Policy, plan and preferences. |

---

## Design principles the UI holds to

- **Ease of use first.** A beautiful interface that confuses people is a
  failed design.
- **UNKNOWN is first-class.** Missing or unverified evidence is never shown
  as safe, and UNKNOWN is never a verdict.
- **AI explains, it does not decide.** AI-written text sits in a separate,
  clearly labelled panel. Every verdict comes from a deterministic policy
  engine and names the rule that fired.
- **Nothing is executed.** Analysis is static. Submitted components and
  configurations are treated as untrusted input.
- **Honest evidence.** Live, fixture, stubbed and unknown evidence are
  visibly different. Unverified external evidence is never presented as
  verified.
- **The verdict is never paywalled.** Free gets the full verdict, reasons and
  remediation. Team adds shared policy, monitoring and CI.
- **India-first.** IST timestamps, plain professional English, WCAG 2.2 AA,
  and light-weight enough for low bandwidth.

---

## Current status

| Area | State |
|---|---|
| Frontend | **Built and browser-tested.** 84/84 regression checks and 128/128 acceptance checks pass against the frozen contract; 80/80 and 125/125 in demo mode. |
| Backend | Not in this repository. Owned by Vishwas. |
| API contract | Frozen at 12 business endpoints + `/api/health`. Documented in `docs/reference/`. |
| Import submission | **Held** — no project-import endpoint exists in the frozen contract. See `docs/reference/IMPORT_FLOW.md`. |
| Open contract decisions | 4 — the project-import contract, `/api/overview`, OpenAPI reconciliation, and the demo account seed. See `docs/reference/README.md` §2. |
| Repository | Not yet shared. The backend is on Vishwas's machine and the frontend on Dheeraj's, with different drive letters. A shared remote and a monorepo layout are agreed but not yet configured. |

---

## Documentation

| Document | Read it for |
|---|---|
| [`docs/FRONTEND_IMPLEMENTATION.md`](docs/FRONTEND_IMPLEMENTATION.md) | How the frontend is built, what was preserved from the prototype, how it was verified, and what is still limited. |
| [`docs/FRONTEND_INVENTORY.md`](docs/FRONTEND_INVENTORY.md) | File-by-file inventory, endpoint usage map, design-token list, open items. |
| [`docs/REPO_HANDOFF.md`](docs/REPO_HANDOFF.md) | **Repository handoff** — the branch structure, the push order, the line-ending trap, the task-ID convention, and what does *not* need a remote. |
| [`docs/INTEGRATION_PLAN.md`](docs/INTEGRATION_PLAN.md) | **Integration plan** — the four contract decisions, the ownership matrix, the seven-step work sequence and the merge/demo acceptance checklist. |
| [`docs/ISSUES.md`](docs/ISSUES.md) | **Issues register** — every bug found and fixed, every open contract gap, every known limitation, and what the test suite does and does not prove. |
| [`docs/reference/README.md`](docs/reference/README.md) | The frozen API contract, the client rules, the open gaps, and the product semantics. |
| [`docs/reference/API_CONTRACT.md`](docs/reference/API_CONTRACT.md) | Request and response shapes for every endpoint. |
| [`docs/reference/IMPORT_FLOW.md`](docs/reference/IMPORT_FLOW.md) | The drag-and-drop intake design and the contract the import endpoint must satisfy. |
