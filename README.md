# TrustGate AI

AI-assisted software supply-chain security and MCP governance platform (ActTrident AI Cybersecurity Hackathon 2026).

## Architecture

- **Backend**: Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, PostgreSQL 16 (`psycopg`), durable PostgreSQL job worker & transactional outbox (`API -> Services -> Core / Policy -> Persistence`).
- **API Surface**: 15 business endpoints + `GET /api/health` (documented in [backend/docs/openapi.json](backend/docs/openapi.json)).

## Setup (Python 3.12 + PostgreSQL 16)

1. Create and activate a Python 3.12 virtual environment and install pinned dependencies:
   ```powershell
   cd backend
   pip install -r requirements.lock.txt
   ```
2. Copy `backend/.env.example` to `backend/.env` and configure `DATABASE_URL`, `JWT_SECRET_KEY` (>= 32 UTF-8 bytes), and `IMPORT_STAGING_DIR`.
3. Run PostgreSQL migrations (`0001`–`0004`):
   ```powershell
   python -c "from trustgate.persistence.db import get_engine; from trustgate.persistence.migrations import run_migrations; print(run_migrations(get_engine()))"
   ```
4. Seed the `demo-trustgate` tenant (idempotent):
   ```powershell
   python -c "from trustgate.persistence.db import get_session_factory; from trustgate.cli.seed_demo import seed_github_mcp_demo; f = get_session_factory(); s = f(); print(seed_github_mcp_demo(s)); s.commit(); s.close()"
   ```
5. Start the API server and worker:
   ```powershell
   uvicorn trustgate.api.main:app --host 127.0.0.1 --port 8000
   ```

## Testing & Benchmarks

```powershell
cd backend
$env:TRUSTGATE_TEST_DATABASE_URL = "postgresql+psycopg://<user>:<pass>@localhost:5432/<db_test>"
pytest -v
ruff check .
pip check
python -m trustgate.cli.benchmark --runs 100 --warmup 10
```

## Docker Compose

See [docker-compose.yml](docker-compose.yml) and [backend/Dockerfile](backend/Dockerfile) for containerized PostgreSQL 16, one-shot migrations, API, and worker startup.
