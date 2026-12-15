# TrustGate AI — Engineering Decisions & Open Questions

## Open Contract Decisions (Do Not Implement Without Approval)

### 1. Overview API (`GET /api/overview`)
- **Status**: OPEN — Requires team confirmation.
- **Context**: The refined API contract defines 12 business endpoints plus `/api/health`, and does not define `/api/overview`, although the UI contains an Overview screen.
- **Rule**: Do not independently invent `/api/overview`.

### 2. Automated Project Import Schema
- **Status**: OPEN — Requires joint approval.
- **Context**: Automated project import requires persistent project/import records and dependency relationships, which are not fully defined in the refined component schema.
- **Potential Additions**: `projects`, `project_imports`, `dependency_edges`.
- **Rule**: Do not silently create these tables until approved.

## Environment Notes

### 3. Python Version
- **Observed**: `Python 3.11.9` is installed in the local Windows environment.
- **Target**: `Python 3.12` per the approved stack.
- **Action**: `pyproject.toml` targets `py311` for Ruff compatibility until Python 3.12 is installed/used in Docker.

### 4. Git Repository
- **Observed**: Neither `E:\LogicLab\backend` nor `E:\LogicLab` is currently a Git repository.
- **Action**: No Git repository was initialised; awaiting owner approval if Git init is desired.


---

## Phase 11 Joint Architecture Decisions (B1 & B2) — 2026-12-13

**Approved by:** Vishwas Bhattgaonkar (Backend / System Architecture) & Dheeraj Dewoolkar (Frontend, `REVIEW_REPLY_11_3.md`)

1. **Project & Import Persistence (`0003_add_project_imports`)**:
   - Add `projects`, `project_imports`, and `dependency_edges` via additive migration `0003`.
   - Enforce tenant isolation at the database level using composite foreign keys `(tenant_id, ...)` and link `dependency_edges` versions to their corresponding components.
   - Preserve independent historical import and dependency graph snapshots on re-import.
2. **Automated Project Import API (`B1`)**:
   - `POST /api/projects/imports` (`multipart/form-data`) returns `202 Accepted` with `status_url`.
   - `GET /api/projects/imports/{import_id}` returns `import_id`, `project_id`, `processing_state`, `result_status`, `project`, `components`, `dependency_edges`, `detected_files`, `unsupported_files`, and `warnings` (each with stable `code` and `message`).
   - Keep `processing_state` (`QUEUED`, `RUNNING`, `COMPLETED`, `FAILED`) separate from `result_status` (`COMPLETE`, `PARTIAL`, `FAILED`), with `result_status` explicitly `NULL` while `QUEUED` or `RUNNING`.
   - A valid ZIP with no parseable supported manifests returns `result_status = PARTIAL`, `components = []`, and warning code `NO_PARSEABLE_MANIFESTS`.
3. **Server-Authoritative ZIP Limits & Staging**:
   - Enforce 25 MiB compressed archive, 200 entries, 2 MiB per expanded file, 100 MiB total expanded size, and 100:1 compression ratio on the backend.
   - Use durable, restricted archive storage for asynchronous worker processing.
4. **Overview Scope (`B2`)**:
   - Retain page-scoped Overview counts for P0 and defer `GET /api/overview` to P1.
