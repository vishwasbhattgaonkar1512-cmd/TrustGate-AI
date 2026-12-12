# TrustGate AI — Backend Agent Guardrails

1. **Workspace Boundary**: All backend work must remain inside `E:\LogicLab\backend`. Do not modify frontend, prototype, or parent-folder files.
2. **Security First**: Never execute uploaded packages, scripts, binaries, build files, MCP servers, or package lifecycle hooks. Treat all uploaded content as untrusted data.
3. **Deterministic Decisions**: Security verdicts (`ALLOW`, `REVIEW`, `BLOCK`) must be produced only by the deterministic backend policy engine. AI must never determine or override a verdict.
4. **Evidence Honesty**: Every evidence record must include `kind`, `source`, `provenance`, `status` (`VERIFIED`, `UNKNOWN`, `FAILED`), `data`, `reason`, `hash`, and `retrieved_at`. `UNKNOWN` is an evidence status, not a verdict.
5. **Baseline Protection**: A new snapshot must never automatically replace an approved baseline. Only an authorised human approval can advance the approved baseline.
6. **Secrets**: Never store, log, fingerprint, or transmit actual environment variable values, tokens, API keys, credentials, or passwords.
7. **Approved Stack Only**: Python 3.12 (currently running on 3.11.9 locally), FastAPI, Pydantic v2, PostgreSQL 16, SQLAlchemy 2, `psycopg[binary]`, HTTPX, PyJWT, pytest, pytest-asyncio, Ruff. Do not introduce unapproved dependencies (no Redis, Celery, PyYAML, pickle, eval, exec, os.system, or subprocess execution of uploaded content).
8. **Strict Stage Order**: Follow A01 -> A25 in order. Do not skip prerequisites or invent unapproved endpoints/tables.
