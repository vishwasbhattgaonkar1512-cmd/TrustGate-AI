# TrustGate AI — Development Rules

## Architecture
- Modular monolith under `trustgate/`.
- Core domain logic (`trustgate/core/`) must not depend on FastAPI, SQLAlchemy, API routes, or external providers.
- Maintain strict dependency direction: `api` -> `services` -> `core` / `persistence`.

## Code Quality
- Format and lint with `ruff check .`.
- Write `pytest` tests for every implemented module.
- Keep functions small, single-purpose, and type-annotated.

## Security & Truthfulness
- Never fabricate vulnerability findings, verdicts, fingerprints, evidence, test results, or audit records.
- Never claim PostgreSQL or external services are healthy without an actual check.
- Never commit `.env` or secret values.
