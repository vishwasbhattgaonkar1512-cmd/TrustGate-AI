# TrustGate AI

**Team:** LogicLabs
**Domain:** AI & Cybersecurity (ActTrident AI Cybersecurity Hackathon 2026)
**Focus:** Change-Aware Software Supply-Chain Security and MCP Governance
**Live Frontend:** <https://trustgate-ai.netlify.app/>
**Live Backend API:** <https://trustgate-ai-173s.onrender.com> ([Health](https://trustgate-ai-173s.onrender.com/api/health))
**Repository:** <https://github.com/vishwasbhattgaonkar1512-cmd/TrustGate-AI>

TrustGate AI is a change-aware software supply-chain security and Model Context Protocol (MCP) governance platform. It helps development and security teams track software components, validate project archives statically, collect evidence-backed assessments, detect material changes against approved baselines, and enforce accountable human review with a tamper-evident audit chain.

**Video Link:**  https://drive.google.com/file/d/1LmiSuMd0Sb_fgcI5W694q5IGyuu7dXBl/view?usp=drivesdk
---

## Problem Statement

- **Drifting third-party dependencies:** A dependency or MCP configuration approved yesterday can silently gain new capabilities or risks today.
- **Repeated full scans:** Re-evaluating entire projects on every minor change wastes effort and obscures what actually changed.
- **Missing evidence provenance:** Generic vulnerability scores rarely link back to exact manifest lines, lockfile versions, or policy versions.
- **MCP governance gaps:** AI tool integrations (`mcp.json`, `tools/list` manifests) introduce capability expansion risks (e.g., `repo:write`) that traditional package scanners do not model.
- **Accountability:** Security approvals require clear separation between automated policy evaluation and human reviewer sign-off.

---

## Proposed Solution

TrustGate AI connects:
1. **Static Project ZIP Intake:** Validates archives against traversal, symlink, and ZIP-bomb limits (`25 MiB` archive, `500` entries, `2 MiB` per file) and parses supported manifests/lockfiles/SBOMs/MCP configs without executing uploaded code.
2. **Component & Version Tracking:** Persists tenant-scoped components, canonical semantic fingerprints, and resolved versions (keeping unresolved constraints separate).
3. **Evidence-Backed Deterministic Policy:** Evaluates collected evidence against immutable `policy_versions` (`ALLOW`, `REVIEW`, `BLOCK`). Missing or failed mandatory evidence never produces `ALLOW`.
4. **Baseline & Change Monitor:** Compares new snapshots against approved baselines using field-aware semantic diffing.
5. **Human Review & Tamper-Evident Audit:** Enforces `reviewer`/`admin` RBAC for approvals and records append-only, hash-chained `audit_events`.

---

## Key Features

| Feature | Description | Implementation Status |
| :--- | :--- | :--- |
| JWT Authentication & RBAC | `developer`, `reviewer`, `admin` roles with tenant isolation | **Verified** |
| Overview Summary API | `GET /api/overview` aggregating latest decisions & recent activity | **Verified** |
| Component Registration | `POST /api/components` (`PYPI_PACKAGE`, `NPM_PACKAGE`, `MCP_SERVER`, `GIT_REPO`) | **Verified** |
| Static ZIP Intake & Parsers | `archive_validator.py` + `parsers.py` (npm, Python, CycloneDX, SPDX, MCP) | **Verified** |
| Durable PostgreSQL Job Queue | `SKIP LOCKED` job claiming, leases, retries, `scripts/run_worker.py` | **Verified** |
| Deterministic Policy & Evidence | Evidence snapshots, `ALLOW` / `REVIEW` / `BLOCK` decisions | **Verified** |
| Tamper-Evident Audit Chain | Append-only `audit_events` with `seq` and `prev_hash` -> `event_hash` | **Verified** |
| Hosted Background Worker | Free-tier Render web service queues jobs; requires co-located worker | **Deployment-limited** |

---

## Screenshots

![TrustGate AI Dashboard](docs/images/trustgate-dashboard.png)
*Authenticated Overview dashboard showing tenant-scoped component decision metrics.*

![Component Registration](docs/images/component-registration.png)
*Component registration workflow supporting PyPI/npm packages and static MCP configurations.*

![Component Inventory](docs/images/component-list.png)
*Tenant-scoped component inventory displaying component types, versions, and assessment states.*

![Project ZIP Import Workflow](docs/images/import-workflow.png)
*Project ZIP intake with archive limit validation and asynchronous job status tracking.*

---

## System Architecture

```mermaid
flowchart LR
    Browser["Browser (Vanilla HTML/CSS/JS)"] -->|"HTTPS"| Netlify["Netlify Frontend + /api/* Proxy"]
    Netlify -->|"HTTPS"| RenderAPI["Render FastAPI (trustgate.api.main:app)"]
    RenderAPI -->|"SQLAlchemy 2"| PG["PostgreSQL 16 (Migrations 0001-0004)"]
    RenderAPI -->|"Stages ZIP"| Staging["IMPORT_STAGING_DIR"]
    Worker["Background Worker (scripts/run_worker.py)"] -->|"Polls & Claims Jobs"| PG
    Worker -->|"Reads Staged ZIP"| Staging
```

*Note: On the free-tier Render deployment, `RenderAPI` and `PG` are live; `Worker` must run in a co-located environment sharing `PG` and `IMPORT_STAGING_DIR` (see Local Installation below).*

---

## Background Worker Architecture

TrustGate AI separates HTTP request handling from asynchronous archive and assessment processing:
- **FastAPI (`trustgate.api.main:app`)** accepts `POST /api/projects/imports` and `POST /api/components`, stages uploaded ZIPs into `IMPORT_STAGING_DIR`, and enqueues durable jobs in PostgreSQL (`jobs`).
- **Background Worker (`scripts/run_worker.py`)** runs as a separate process, polling PostgreSQL (`run_worker_loop` / `AssessmentWorker`) with `SELECT ... FOR UPDATE SKIP LOCKED`, claiming `run_project_import` and `run_assessment` jobs, reading staged ZIPs from `IMPORT_STAGING_DIR`, and persisting results, evidence, and decisions.

### Why We Did Not Deploy a Separate Render Background Worker

1. **Cost control:** The hosted demonstration targets zero hosting cost; a separate paid Render Background Worker was not deployed.
2. **Process separation & shared storage:** The API and worker must share both the same PostgreSQL database and the same `IMPORT_STAGING_DIR` filesystem. Render's ephemeral web-service filesystem is not shared with a developer's local Windows machine, so a local worker cannot access ZIPs staged on Render.
3. **Actual hosted behavior:** The hosted Render API accepts and queues imports (`QUEUED`), and complete asynchronous processing requires running the API, PostgreSQL, and worker together locally with shared `DATABASE_URL` and `IMPORT_STAGING_DIR`.

### Hosted Demo vs Local Complete Execution

| Capability | Hosted Netlify + Render | Local Environment (Zero Cost) |
| :--- | :--- | :--- |
| Frontend | Netlify (`https://trustgate-ai.netlify.app/`) | Served by FastAPI at `http://127.0.0.1:8000/` |
| API | Render (`https://trustgate-ai-173s.onrender.com`) | Local FastAPI (`uvicorn trustgate.api.main:app`) |
| Database | Render PostgreSQL | Local PostgreSQL 16 (`trustgate`) |
| Background worker | Not deployed | Local PowerShell (`python -m scripts.run_worker`) |
| Import processing | Queued (`QUEUED`) | Completes end-to-end when API & worker share DB + `IMPORT_STAGING_DIR` |

### Recommended Hackathon Demonstration Strategy
- **Hosted demonstration:** Show <https://trustgate-ai.netlify.app/>, live authentication, dashboard, component registration, and honest `QUEUED` import submission.
- **Local complete-processing demonstration:** Run PostgreSQL 16, FastAPI (Terminal 1), and `python -m scripts.run_worker` (Terminal 2) locally with identical `DATABASE_URL` and `IMPORT_STAGING_DIR` to demonstrate full worker logs and `COMPLETED` import/assessment results.

---

## Technology Stack

- **Backend:** Python 3.12, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2, psycopg 3, PyJWT
- **Database:** PostgreSQL 16 (custom versioned migrations `0001`–`0004` with advisory locking)
- **Frontend:** Vanilla HTML, CSS, ES Modules (`frontend/app/*.js`), Netlify (`frontend/_redirects`)
- **Quality & Testing:** `pytest`, `pytest-asyncio`, `httpx`, `ruff`

---

## Repository Structure

```text
E:\LogicLab\
├── README.md
├── docker-compose.yml
├── docs\
│   └── images\                  # Verified UI screenshots
├── frontend\
│   ├── index.html
│   ├── styles.css
│   ├── _redirects               # Netlify /api/* -> Render proxy
│   └── app\                     # api.js, app.js, state.js, render.js, format.js
└── backend\
    ├── pyproject.toml
    ├── requirements.txt
    ├── requirements.lock.txt
    ├── .env.example
    ├── Dockerfile
    ├── scripts\
    │   ├── run_worker.py        # Standalone PostgreSQL background worker
    │   ├── provision_demo.py    # Idempotent demo tenant/user provisioning
    │   └── audit_import_readonly.py
    ├── trustgate\
    │   ├── api\                 # FastAPI app, routes (auth, components, imports, reviews, audit, overview)
    │   ├── core\                # Config & structured logging
    │   ├── ingestion\           # archive_validator.py, parsers.py, storage.py
    │   ├── analysis\            # Deterministic pipeline & policy evaluation
    │   ├── adapters\            # SSRF-guarded HTTP client
    │   ├── persistence\         # SQLAlchemy models, migrations 0001-0004, repositories
    │   ├── jobs\                # AssessmentWorker (SKIP LOCKED)
    │   └── security\            # JWT auth, RBAC, AST no-exec guard, URL guard
    └── tests\                   # Unit, API, security, and PostgreSQL integration tests
```

---

## Prerequisites

- Windows 10/11 (or Linux/macOS)
- Python **3.12** (`py -3.12`)
- PostgreSQL **16**
- Git

---

## Local Installation (Completely Free, Zero Hosting Cost)

```text
Local Browser -> Local FastAPI (127.0.0.1:8000) -> Local PostgreSQL 16 <-> Local Worker (scripts.run_worker)
```

### Step A — Clone the repository
```powershell
git clone https://github.com/vishwasbhattgaonkar1512-cmd/TrustGate-AI.git
cd TrustGate-AI\backend
```

### Step B — Create a Python 3.12 virtual environment
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Step C — Install dependencies
```powershell
python -m pip install --upgrade pip
pip install -r requirements.lock.txt
```

### Step D — Configure PostgreSQL 16
Start the PostgreSQL 16 service and create the migration role, runtime role, and database:
```sql
CREATE ROLE trustgate_migrator WITH LOGIN PASSWORD '<LOCAL_MIGRATOR_PASSWORD>';
CREATE ROLE trustgate_app WITH LOGIN PASSWORD '<LOCAL_APP_PASSWORD>';
CREATE DATABASE trustgate OWNER trustgate_migrator;
```

### Step E — Configure environment variables
Copy `backend\.env.example` to `backend\.env` and set values (never commit `.env`):
```ini
APP_NAME=TrustGate AI
APP_ENV=development
LOG_LEVEL=INFO
HOST=127.0.0.1
PORT=8000
DATABASE_URL=postgresql+psycopg://trustgate_app:<LOCAL_APP_PASSWORD>@127.0.0.1:5432/trustgate
JWT_SECRET_KEY=<32+_CHAR_RANDOM_SECRET>
JWT_ALGORITHM=HS256
CORS_ORIGINS=http://127.0.0.1:8000
IMPORT_STAGING_DIR=E:\LogicLab\backend\.tmp_staging
```

### Step F — Run database migrations (`0001`–`0004`)
Run as `trustgate_migrator` (which also applies least-privilege grants to `trustgate_app`):
```powershell
$env:MIGRATOR_URL = "postgresql+psycopg://trustgate_migrator:<LOCAL_MIGRATOR_PASSWORD>@127.0.0.1:5432/trustgate"
.\.venv\Scripts\python.exe -c "
import os
from sqlalchemy import create_engine
from trustgate.persistence.migrations import run_migrations
e = create_engine(os.environ['MIGRATOR_URL'])
print('Applied:', run_migrations(e, runtime_role='trustgate_app'))
e.dispose()
"
```

### Step G — Provision demo accounts (optional, for local evaluation)
```powershell
$env:TRUSTGATE_PROVISION_DEMO_CONFIRM = "YES"
$env:TRUSTGATE_DEMO_DEVELOPER_PASSWORD = "<STRONG_DEV_PASSWORD>"
$env:TRUSTGATE_DEMO_REVIEWER_PASSWORD = "<STRONG_REVIEWER_PASSWORD>"
.\.venv\Scripts\python.exe -m scripts.provision_demo
```

### Step H — Start the FastAPI API (serves backend + static frontend)
```powershell
.\.venv\Scripts\python.exe -m uvicorn trustgate.api.main:app --host 127.0.0.1 --port 8000
```
Verify health: `GET http://127.0.0.1:8000/api/health` -> `200 OK`.

### Step I — Start the background worker (second PowerShell terminal)
Use the same `DATABASE_URL` and `IMPORT_STAGING_DIR`:
```powershell
cd E:\LogicLab\backend
.\.venv\Scripts\Activate.ps1
python -m scripts.run_worker
```

### Step J — Open the application
Open <http://127.0.0.1:8000/> in your browser and sign in.

---

## Demo Access

> Demo access is available for authorised evaluators. Contact the LogicLabs team for the current demo credentials. The application uses separate developer (`dev@demo-trustgate.local`) and reviewer (`reviewer@demo-trustgate.local`) roles to demonstrate role-based access control.

Demo accounts should use unique passwords (`>= 12` characters) and be rotated after the hackathon.

---

## API Overview

| Method | Endpoint | Purpose | Auth / Role |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Service health check | Public |
| `POST` | `/api/auth/login` | Authenticate with `tenant_slug`, `email`, `password` | Public |
| `GET` | `/api/auth/me` | Return `{ user_id, tenant_id, role }` | Authenticated |
| `GET` | `/api/overview` | Tenant-scoped KPI counts & recent decisions | Authenticated |
| `GET` | `/api/components` | List tenant components | Authenticated |
| `POST` | `/api/components` | Register component & queue assessment (`202`) | Authenticated |
| `GET` | `/api/components/{id}/passport` | Retrieve component Trust Passport | Authenticated |
| `POST` | `/api/projects/imports` | Upload project ZIP (`multipart/form-data`, `202`) | Authenticated |
| `GET` | `/api/projects/imports/{id}` | Poll import state & inventory | Authenticated |
| `GET` | `/api/reviews` | List pending review queue | `reviewer` / `admin` |
| `GET` | `/api/audit` | List tamper-evident audit events | Authenticated |

---

## Security Architecture

1. **Uploaded code is untrusted:** AST guard (`trustgate/security/ast_guard.py`) enforces static-only inspection; no uploaded scripts or MCP servers are ever executed.
2. **ZIP-bomb & traversal protection:** `archive_validator.py` enforces `25 MiB` compressed limit, `500` max entries, `2 MiB` per file, compression-ratio bounds, symlink rejection, and path-traversal checks.
3. **SSRF & DNS rebinding protection:** `url_guard.py` and `http_client.py` block private/loopback/CGNAT (`100.64.0.0/10`) ranges and pin resolved IPs.
4. **Least-privilege PostgreSQL roles:** `trustgate_app` has `SELECT, INSERT` on immutable tables (`audit_events`, `policy_versions`, `evidence_snapshots`, `decisions`, `material_changes`), `SELECT, INSERT, UPDATE` on mutable tables, and no access to `schema_migrations`.
5. **Deterministic policy:** Missing or failed mandatory evidence never produces `ALLOW`.

---

## Testing & Benchmarking

Run from `E:\LogicLab\backend`:
```powershell
.\.venv\Scripts\python.exe -m ruff check . --no-cache
.\.venv\Scripts\python.exe -m ruff format --check .
.\.venv\Scripts\python.exe -m pytest -q tests/test_api_components.py tests/test_api_imports.py tests/test_api_reviews_audit.py tests/test_api_auth.py tests/test_intake_parsers.py tests/test_archive_validator.py tests/test_http_client_gzip.py tests/test_provision_demo.py
```
- Latest verified unit/API/parser/security run: **43 passed, 5 warnings**; Ruff lint and format checks passed.
- PostgreSQL integration tests (`.\.venv\Scripts\python.exe -m pytest -v tests/integration/`) require `TRUSTGATE_TEST_DATABASE_URL` and `TRUSTGATE_TEST_APP_DATABASE_URL` configured for `trustgate_test`.
- **Benchmarking:** Performance benchmarking is part of the validation plan (`trustgate/cli/benchmark.py`). No unmeasured performance figures are claimed.

---

## Known Limitations

- The free-tier Render deployment does not include a separately deployed background worker; asynchronous `POST /api/projects/imports` jobs remain `QUEUED` until processed by a co-located worker sharing PostgreSQL and `IMPORT_STAGING_DIR`.
- Production-scale load testing and multi-node worker scaling require further validation.

---

## Hackathon Submission & Evaluation Defence

| Requirement / Criterion | TrustGate AI Evidence |
| :--- | :--- |
| **Working Prototype** | Live Netlify frontend + Render FastAPI + PostgreSQL 16 + local worker |
| **Source Code & Architecture** | Modular `backend/trustgate/` + `frontend/app/` + migrations `0001`–`0004` |
| **Functionality & Technical Excellence** | Real auth, RBAC, component registration, ZIP intake, deterministic policy |
| **Innovation** | Change-aware supply-chain assessment & static MCP capability governance |
| **Security & Privacy** | JWT, RBAC, tenant isolation, ZIP/SSRF/AST guards, append-only audit chain |

### Five-Minute Demonstration Plan
- `0:00–0:30` Problem statement & TrustGate AI overview
- `0:30–1:00` System architecture (API, PostgreSQL, worker, Netlify proxy)
- `1:00–1:40` Login (`dev@demo-trustgate.local`) & Overview dashboard
- `1:40–2:20` Component registration & Project ZIP import
- `2:20–3:10` Change-aware evidence & Trust Passport
- `3:10–4:00` Reviewer RBAC (`reviewer@demo-trustgate.local`) & Audit chain
- `4:00–4:35` Automated tests & security controls
- `4:35–5:00` Real-world applicability & conclusion

---

TrustGate AI helps software teams maintain security visibility as their software supply chains evolve—connecting component changes, evidence provenance, deterministic security decisions, and human governance into one accountable workflow.
