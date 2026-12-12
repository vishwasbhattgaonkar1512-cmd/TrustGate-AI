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
