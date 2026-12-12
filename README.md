# TrustGate AI

Automated, Evidence-Driven, Change-Aware Software Supply Chain Security and MCP Governance Platform.

## Repository Structure

- `backend/` — FastAPI + Python 3.12 backend (`trustgate/`, `tests/`, `docs/`)

## Backend Setup & Verification

```powershell
cd backend
python -m pip install -r requirements.txt
# Or, when a pinned lock file is present:
# python -m pip install -r requirements.lock.txt

python -m pytest -v
python -m ruff check .
```
