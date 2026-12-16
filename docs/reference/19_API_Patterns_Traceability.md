# TrustGate AI — API Contract, Pattern Map, Traceability Matrix

Companion to `18_Engineering_Refinement_Blueprint.md`. Authoritative for frontend/backend parity.

---

# DELIVERABLE 7 — FROZEN API CONTRACT

**Base URL:** `/api` · **Auth:** `Authorization: Bearer <jwt>` except where marked · **Content-Type:** `application/json`

**Error envelope (uniform, every endpoint):**
```json
{ "error": { "code": "VALIDATION_ERROR", "message": "Human-readable sentence.",
             "detail": { "field": "reason" }, "request_id": "uuid" } }
```

| Code | HTTP | Meaning |
|---|---|---|
| `VALIDATION_ERROR` | 422 | Request body/query failed schema validation |
| `UNAUTHORIZED` | 401 | Missing/invalid/expired token |
| `FORBIDDEN` | 403 | Authenticated but role insufficient |
| `NOT_FOUND` | 404 | Absent **or** belongs to another tenant (deliberately identical) |
| `CONFLICT` | 409 | Idempotency-Key reused with a different body |
| `UNPROCESSABLE` | 422 | Semantically invalid (e.g. BLOCK without a reason) |
| `UPSTREAM_UNAVAILABLE` | 503 | A required external source is down **and** no fallback applies |
| `INTERNAL` | 500 | Unexpected — logged with request_id |

**Idempotency:** `POST /api/components` and `POST /api/reviews/{id}/decision` accept an optional `Idempotency-Key` header. Replay with the same body ⇒ the stored response, `Idempotency-Replayed: true`. Replay with a different body ⇒ 409.

---

## 7.1 Endpoint inventory — **12 endpoints** (authoritative)

| # | Method | Path | Auth | Purpose |
|---|---|---|---|---|
| 1 | POST | `/api/auth/login` | public | Exchange credentials for a JWT |
| 2 | GET | `/api/auth/me` | user | Current identity + role + tenant |
| 3 | POST | `/api/components/detect` | user | Infer component type + ecosystem from input |
| 4 | POST | `/api/components` | user | Register a component version, queue assessment |
| 5 | GET | `/api/components` | user | List components |
| 6 | GET | `/api/components/{id}/passport` | user | Full Trust Passport |
| 7 | GET | `/api/components/{id}/changes` | user | Material changes + before/after diff |
| 8 | POST | `/api/components/{id}/reassess` | user | Queue a reassessment |
| 9 | GET | `/api/assessments/{id}` | user | Assessment status, stages, verdict, evidence |
| 10 | GET | `/api/reviews` | user | Pending + decided reviews |
| 11 | POST | `/api/reviews/{id}/decision` | reviewer/admin | Record a human decision |
| 12 | GET | `/api/audit` | user | Audit events + chain verification status |

**Removed vs. the previous plan:** `GET /api/settings` and `GET /api/billing/plan`. Settings renders from data already present in `/api/overview` and `/api/components/{id}/passport`; the plan tier is static commercial copy in the frontend, not an API surface.

**Health:** `GET /api/health` (unauthenticated) — not counted; used by Docker healthcheck.

### 7.1.1 Frontend demo mode (development only — removed before the demo)

The frontend probes `GET /api/health` **once at boot**, before any data load. If the backend is absent (404 or network failure), it switches to **demo mode**: a clearly-labelled mock dataset drives the interface so the UI stays explorable without a running server.

**Rules that keep this honest:**

| Rule | Enforcement |
|---|---|
| Demo mode is always disclosed | A persistent amber banner states: *"Demo data — backend not running. Verdicts, fingerprints and history below are illustrative fixtures, not live results."* |
| Mock data is never presented as live | Every mock response carries `demo: true`; the banner is visible on every screen |
| Mutating actions are refused, not faked | Register / approve / reassess in demo mode **do not call the API and do not pretend to succeed**. The toast says: *"Demo mode — decision not recorded (no backend). Nothing was persisted."* |
| A live backend always wins | The probe runs before every load; when a backend appears, the **Retry connection** button re-probes and reloads live data, and demo mode is disabled |
| Demo mode never leaks into the backend | Purely a frontend concern — no mock code exists in `trustgate/api/`, and the backend has no demo code path at all |

**Deployment note:** FastAPI serves the frontend from the same origin, so `/api/health` resolves and demo mode never engages. Demo mode only appears when the frontend is opened from a plain static server (e.g. `python -m http.server`) with no backend mounted. **Before the judged demo, either run the full stack or confirm the banner is absent** — a visible "demo data" banner during judging would misrepresent the product.

**Verification:** `prototype/verify.py` runs a real Chromium browser against the static server and asserts 17 properties, including that exactly one banner renders, that no raw HTTP status leaks into the UI, that all ten views render, and that the 16 design tokens are unchanged.


---

## 7.2 `POST /api/auth/login` — public

**Request**
```json
{ "email": "reviewer@demo.local", "password": "demo-reviewer-2026" }
```
**Response 200**
```json
{ "access_token": "eyJhbGciOiJIUzI1NiIs…", "token_type": "bearer",
  "expires_in": 28800,
  "user": { "id": "uuid", "email": "reviewer@demo.local", "role": "reviewer",
            "tenant_id": "uuid", "tenant_name": "demo" } }
```
**Errors:** 422 malformed body · 401 bad credentials (message does not distinguish unknown-email from wrong-password).

---

## 7.3 `GET /api/auth/me` — user

**Response 200**
```json
{ "user": { "id": "uuid", "email": "developer@demo.local", "role": "developer",
            "tenant_id": "uuid", "tenant_name": "demo" } }
```

---

## 7.4 `POST /api/components/detect` — user

**Request**
```json
{ "source": "{\"mcpServers\":{\"repo-tools\":{\"command\":\"npx\",\"args\":[\"-y\",\"repo-tools-mcp\"]}}}" }
```
**Response 200**
```json
{ "component_type": "mcp", "input_form": "mcp_config",
  "confidence": "high",
  "detected_name": "repo-tools",
  "detected_version": null,
  "ecosystem": null,
  "reason": "Input contains a top-level 'mcpServers' object." }
```
**Response 200 (package form)**
```json
{ "component_type": "package", "input_form": "package",
  "confidence": "high", "detected_name": "pdf-parser",
  "detected_version": "4.2.1", "ecosystem": "npm",
  "reason": "Input matches 'name@version' in a known ecosystem." }
```
**Errors:** 422 `source` empty or > 256 KB.
**Note:** this is a *hint*, not a decision. The registration endpoint accepts `component_type` explicitly and re-validates it.

---

## 7.5 `POST /api/components` — user

**Request (MCP config form)**
```json
{ "component_type": "mcp",
  "input_form": "mcp_config",
  "source": "{\"mcpServers\":{\"repo-tools\":{\"command\":\"npx\",\"args\":[\"-y\",\"repo-tools-mcp\"],\"env\":{\"GITHUB_TOKEN\":\"secret\"}}}}",
  "version_label": "1.4.1" }
```
**Request (manifest form)**
```json
{ "component_type": "mcp", "input_form": "manifest",
  "source": "{\"server\":\"repo-tools\",\"version\":\"1.4.2\",\"capabilities\":[{\"name\":\"read_repo\",\"scope\":\"repo:read\"},{\"name\":\"write_repo\",\"scope\":\"repo:write\"}]}",
  "version_label": "1.4.2" }
```
**Request (package form)**
```json
{ "component_type": "package", "input_form": "package",
  "source": "pdf-parser@4.2.1", "ecosystem": "npm", "version_label": "4.2.1" }
```

**Response 202**
```json
{ "component_id": "uuid", "version_id": "uuid", "assessment_id": "uuid",
  "component_key": "sha256:…", "fingerprint": "680c339878ec5f19…",
  "status": "queued", "duplicate": false,
  "material_change": {
    "id": "uuid", "materiality": "material",
    "added_scopes": ["repo:write"], "removed_scopes": [],
    "why_it_matters": "This version can modify repositories. Your previous approval did not cover this capability."
  },
  "reassessment_triggered": true }
```

**Validation**
- `component_type ∈ {mcp, package}`
- `input_form ∈ {mcp_config, manifest, package}`
- `source`: 1–262144 bytes; must parse as JSON for `mcp_config`/`manifest`; must match `<ecosystem>:<name>[@version]` for `package`
- `version_label`: optional for MCP (derived from manifest or `"unknown"`); required for package
- `ecosystem ∈ {npm, PyPI}` for packages
- **MCP `env` values are redacted before storage** — only key names are kept

**Errors:** 422 validation · 409 idempotency-key reuse with a different body · 401 no token.

**DB effects:** upsert `components`; insert `component_versions`; insert `jobs`; insert `domain_events` (`MaterialChange`) if a baseline exists and the fingerprint differs; insert `idempotency_keys`; insert `audit_events` (`component_registered`).

---

## 7.6 `GET /api/components` — user

**Query:** `?q=<search>&status=<allow|review|block>&type=<mcp|package>&limit=50&offset=0`

**Response 200**
```json
{ "items": [
  { "component_id": "uuid", "name": "repo-tools", "component_type": "mcp",
    "source": "github.com/acme/repo-tools-mcp", "current_version": "1.4.2",
    "fingerprint": "9ffdba347e93272f…", "verdict": "review",
    "verdict_rule_id": "repo-write-requires-approval",
    "scope_summary": ["repo:read", "repo:write"],
    "has_material_change": true, "pending_review": true,
    "last_assessed_at": "2026-12-12T09:14:22+05:30" } ],
  "total": 1, "limit": 50, "offset": 0 }
```

---

## 7.7 `GET /api/components/{id}/passport` — user

**Response 200**
```json
{
  "identity": { "component_id": "uuid", "name": "repo-tools", "component_type": "mcp",
                "source": "github.com/acme/repo-tools-mcp", "component_key": "sha256:…",
                "created_at": "2026-12-12T07:02:11+05:30" },
  "current_version": { "version_id": "uuid", "version_label": "1.4.2",
    "fingerprint": "9ffdba347e93272f…", "created_at": "2026-12-12T09:12:03+05:30",
    "input_form": "manifest" },
  "versions": [ { "version_id": "uuid", "version_label": "1.4.2", "fingerprint": "9ffdba…",
                  "is_baseline": false, "created_at": "…" },
                { "version_id": "uuid", "version_label": "1.4.1", "fingerprint": "680c3398…",
                  "is_baseline": true, "created_at": "…" } ],
  "baseline": { "version_id": "uuid", "version_label": "1.4.1",
                "fingerprint": "680c3398…", "approved_by": "reviewer@demo.local",
                "approved_at": "2026-12-12T08:40:00+05:30",
                "superseded": false },
  "scopes": [ { "scope": "repo:read", "confidence": "declared", "source": "manifest",
                "reason": "Operator declared capability 'read_repo'" },
              { "scope": "repo:write", "confidence": "declared", "source": "manifest",
                "reason": "Operator declared capability 'write_repo'" } ],
  "unknown_scopes": [],
  "dependencies": { "count": 14, "critical": 0, "high": 0, "packages": [] },
  "evidence": [ { "kind": "source_integrity", "source": "trustgate",
                  "provenance": "fixture", "status": "verified",
                  "hash": "b1946ac9…", "retrieved_at": "…",
                  "summary": "Source repository signature matches the approved fixture." } ],
  "coverage": { "verified_pct": 82, "unknown_pct": 18, "failed_pct": 0,
                "unknown_reasons": [ "Runtime behaviour cannot be observed — static analysis only." ] },
  "current_decision": { "verdict": "review", "rule_id": "repo-write-requires-approval",
    "reason": "This version can write to repositories, which requires human approval.",
    "actor": "system", "created_at": "…", "requires_human_approval": true },
  "decisions": [ { "verdict": "review", "rule_id": "repo-write-requires-approval",
                   "source": "system", "actor": "system", "created_at": "…" },
                 { "verdict": "allow", "rule_id": "read-scope-allow", "source": "system",
                   "actor": "system", "created_at": "…" } ],
  "review": { "pending": true, "review_id": "uuid", "required_reason": true,
              "allowed_decisions": ["approve", "request_changes", "block"] },
  "audit": [ { "seq": 4, "action": "review_decided", "actor": "reviewer@demo.local",
               "created_at": "…", "hash": "…" } ]
}
```

**Errors:** 404 unknown or other tenant · 401.

---

## 7.8 `GET /api/components/{id}/changes` — user

**Response 200**
```json
{ "material_changes": [
  { "id": "uuid", "materiality": "material",
    "from_version": "1.4.1", "to_version": "1.4.2",
    "from_fingerprint": "680c339878ec5f19…", "to_fingerprint": "9ffdba347e93272f…",
    "added_scopes": ["repo:write"], "removed_scopes": [],
    "changed_fields": ["scopes", "version_label"],
    "why_it_matters": "This version can modify repositories. Your previous approval only covered reading them.",
    "reassessment_id": "uuid", "detected_at": "2026-12-12T09:12:05+05:30" } ] }
```
**Response 200 (no changes)**
```json
{ "material_changes": [] }
```

---

## 7.9 `POST /api/components/{id}/reassess` — user

**Request:** `{}` (no body required)
**Response 202**
```json
{ "assessment_id": "uuid", "status": "queued", "kind": "reassess" }
```
**DB effects:** insert `jobs` (`reassess`, dedupe `reassess:<version_id>`).

---

## 7.10 `GET /api/assessments/{id}` — user

**Response 200 (running)**
```json
{ "assessment_id": "uuid", "status": "running", "progress": 43,
  "current_stage": "permissions",
  "stages": [
    { "key": "identify",     "label": "Identifying component",   "status": "done",    "detail": "repo-tools 1.4.2" },
    { "key": "dependencies", "label": "Checking dependencies",    "status": "done",    "detail": "14 packages" },
    { "key": "capabilities", "label": "Checking capabilities",    "status": "done",    "detail": "2 tools" },
    { "key": "permissions",  "label": "Checking permissions",     "status": "running", "detail": "Deriving scopes…" },
    { "key": "provenance",   "label": "Verifying source",         "status": "pending", "detail": null },
    { "key": "correlate",    "label": "Correlating risks",        "status": "pending", "detail": null },
    { "key": "evaluate",     "label": "Applying your policy",     "status": "pending", "detail": null } ] }
```
**Response 200 (completed)**
```json
{ "assessment_id": "uuid", "status": "completed", "progress": 100,
  "verdict": "review",
  "verdict_label": "Needs review",
  "verdict_rule_id": "repo-write-requires-approval",
  "verdict_reason": "This version can write to repositories, which requires human approval.",
  "requires_human_approval": true,
  "coverage": { "verified_pct": 82, "unknown_pct": 18, "failed_pct": 0 },
  "scopes": [ … ], "unknown_scopes": [ … ],
  "evidence": [ … ], "findings": [ … ],
  "explanation": { "text": "This update gives the tool more power than you approved…",
                   "source": "template", "is_ai": false },
  "component_id": "uuid", "version_id": "uuid", "fingerprint": "9ffdba34…" }
```
**Response 200 (failed)**
```json
{ "assessment_id": "uuid", "status": "failed", "progress": 57,
  "error": { "code": "UPSTREAM_UNAVAILABLE",
             "message": "Could not reach the vulnerability database. The result is incomplete." },
  "stages": [ … ] }
```
**Errors:** 404 unknown assessment · 401.

---

## 7.11 `GET /api/reviews` — user

**Response 200**
```json
{ "pending": [
    { "review_id": "uuid", "component_id": "uuid", "component_name": "repo-tools",
      "version_label": "1.4.2", "verdict": "review",
      "rule_id": "repo-write-requires-approval",
      "reason": "This version can write to repositories, which requires human approval.",
      "added_scopes": ["repo:write"], "removed_scopes": [],
      "requires_reason": true,
      "allowed_decisions": ["approve", "request_changes", "block"],
      "waiting_since": "2026-12-12T09:12:06+05:30",
      "assigned_role": "reviewer" } ],
  "decided": [
    { "review_id": "uuid", "component_name": "pdf-parser", "version_label": "4.2.1",
      "decision": "approve", "actor": "reviewer@demo.local",
      "reason": "Standard parser, no elevated scopes.", "decided_at": "…" } ] }
```

---

## 7.12 `POST /api/reviews/{id}/decision` — reviewer/admin

**Request**
```json
{ "decision": "approve", "reason": "Write access was intentional; the team has approved it for this repo." }
```
**Field rules**
| `decision` | Allowed when | Reason |
|---|---|---|
| `approve` | review is pending | optional (recommended) |
| `request_changes` | review is pending | **required**, ≥ 10 chars |
| `block` | review is pending | **required**, ≥ 10 chars |

**Response 200**
```json
{ "review_id": "uuid", "decision": "approve", "verdict": "allow",
  "baseline_updated": true, "new_baseline_version_id": "uuid",
  "audit_event": { "seq": 5, "hash": "9c1f2a…" },
  "decided_at": "2026-12-12T10:02:44+05:30" }
```
**Errors**
- 401 no token
- **403 role is `developer`** — `{"error":{"code":"FORBIDDEN","message":"Only a reviewer can approve a change."}}`
- 409 review already decided
- 422 `decision` not in the allowed set for this review
- **422 `reason` missing/too short for `block` or `request_changes`**
- 404 unknown review or other tenant

**DB effects (single transaction):** insert `decisions` (source=`human`, actor_id) · insert `audit_events` (hash-chained) · if `approve`: supersede the old `baselines` row and insert the new one · mark the review resolved. **All four or none.**

---

## 7.13 `GET /api/audit` — user

**Query:** `?limit=100&offset=0&component_id=<uuid>`
**Response 200**
```json
{ "items": [
    { "seq": 5, "action": "review_decided", "entity_type": "decision",
      "entity_id": "uuid", "component_name": "repo-tools",
      "actor": "reviewer@demo.local", "actor_role": "reviewer",
      "payload": { "decision": "approve", "verdict": "allow" },
      "prev_hash": "…", "hash": "9c1f2a…", "created_at": "2026-12-12T10:02:44+05:30" } ],
  "total": 5, "limit": 100, "offset": 0,
  "chain": { "valid": true, "length": 5, "checked_up_to_seq": 5,
             "broken_at_seq": null, "verified_at": "2026-12-12T10:02:45+05:30" } }
```
**Note:** `chain.valid` is computed by walking the chain server-side on every call (5 rows — trivial at this scale). At scale this becomes a cached check; documented in ADR.

---

## 7.14 `GET /api/health` — public

```json
{ "status": "ok", "db": "ok", "worker": "ok", "version": "1.0.0",
  "pending_jobs": 0 }
```
Used by the Docker healthcheck. If the DB is unreachable ⇒ 503.

---

## 7.15 Worked example — the complete Trust Drift scenario

### Step 1 — register v1.4.1 (manifest, read-only)

`POST /api/components`
```json
{ "component_type": "mcp", "input_form": "manifest",
  "source": "{\"server\":\"repo-tools\",\"version\":\"1.4.1\",\"capabilities\":[{\"name\":\"read_repo\",\"scope\":\"repo:read\"}]}",
  "version_label": "1.4.1" }
```
⇒ `202`. `component_key = sha256("demo|mcp|repo-tools")`. `fingerprint = 680c3398…`.
DB: `components` (new), `component_versions` (v1.4.1), `jobs` (assess), `audit_events` (component_registered).

Worker runs the pipeline → scopes `["repo:read"]` → policy: no rule fires except `read-scope-allow` ⇒ **ALLOW**, `requires_human_approval=false`.
**Baseline creation:** because the verdict is ALLOW and the component is new, `baselines` gets a row bound to v1.4.1 + fingerprint `680c3398…`. DB: `assessments`, `evidence_snapshots`, `decisions`, `baselines`.

### Step 2 — register v1.4.2 (manifest, + write)

Same `source` server name ⇒ **same `component_key` ⇒ same `components` row, new `component_versions` row.**
`fingerprint = 9ffdba34…` ≠ baseline fingerprint ⇒ diff:
```json
{ "added_scopes": ["repo:write"], "removed_scopes": [],
  "changed_fields": ["scopes","version_label"], "identity_changed": false }
```
⇒ `materiality = MATERIAL`. `domain_events` receives `MaterialChange` **in the same transaction**.

Worker runs the pipeline → scopes `["repo:read","repo:write"]` → policy fires `repo-write-requires-approval` ⇒ **REVIEW**, `requires_human_approval=true`.
The dispatcher sees `MaterialChange` → enqueues a `reassess` job (deduped) → the reassessment produces the same REVIEW from the same rule. **The baseline is NOT updated.** DB: `material_changes`, `domain_events`, `assessments` (x2), `decisions`, `audit_events`.

### Step 3 — reviewer approves

`POST /api/reviews/{id}/decision` with `{"decision":"approve","reason":"…"}` as a `reviewer` token.
⇒ Transaction: insert `decisions` (verdict=allow, source=human) · insert `audit_events` (hash-chained) · supersede baseline v1.4.1 · insert new baseline v1.4.2.
⇒ `200` with `baseline_updated: true`.

**A `developer` token on the same call ⇒ 403.** That is P0-15.

### Step 4 — verify

`GET /api/components/{id}/passport` shows two versions, the new baseline, three decisions (ALLOW, REVIEW, ALLOW), and the audit history. `GET /api/audit` shows the chain `valid: true`.

---

# DELIVERABLE 8 — DESIGN-PATTERN IMPLEMENTATION MAP

**Counting rule (resolves C14):** a pattern counts as implemented **only** when (1) its code exists, (2) a test proves the behaviour, and (3) a demo step exercises it. We ship **6 patterns**, down from 9. Three were removed because they added abstraction without solving a real problem in this scope.

## 8.1 Retained patterns

### P-1 Chain of Responsibility
| Field | Value |
|---|---|
| **Module** | `trustgate/analysis/pipeline.py` + `trustgate/analysis/stages/*.py` |
| **Problem** | The assessment has 7 heterogeneous steps (identity, dependencies, capabilities, permissions, provenance, correlation, policy). Each needs different data, different failure modes, and must be testable alone. A monolith method would be untestable; a switch statement would grow. |
| **Implementation** | `Stage` protocol: `key`, `label`, `run(ctx) -> StageResult`. `Pipeline.run(ctx)` iterates `self.stages` in order, writing each result into `ctx.stages[]` with status/duration/detail. A stage may return `short_circuit=True` to stop the chain (used when a mandatory evidence axis fails). Each stage is independently constructible and independently testable. |
| **Test** | `test_pipeline.py` — (a) stages execute in declared order; (b) a failing stage does not prevent later stages from running in isolation; (c) a short-circuit stops subsequent stages; (d) each stage's status/detail is recorded in `ctx.stages`; (e) the whole pipeline is deterministic for identical input. |
| **Demonstration** | The Assessment screen renders the 7 stage rows with live per-stage status from `assessments.stages` — the exact output of the chain. |
| **Trade-off** | 7 files + a context object instead of one function. Payoff: each stage is testable in isolation and the UI's progress display is the pipeline's own bookkeeping, not a parallel invention. |

### P-2 Adapter
| Field | Value |
|---|---|
| **Module** | `trustgate/adapters/{base,http_client,osv,npm,pypi}.py` |
| **Problem** | OSV, npm and PyPI return four different response shapes with different error conventions and different failure modes. Without normalisation, every downstream module (correlation, policy, UI) would know about four external formats. |
| **Implementation** | `Adapter` protocol: `fetch(target) -> EvidenceBlock`. `base.py` defines `EvidenceBlock{kind, source, provenance, status, data, reason, hash, retrieved_at}` and a `EvidenceBuilder`. Each adapter converts its upstream shape into an `EvidenceBlock` and never lets upstream JSON escape. `http_client.py` centralises timeout, retry, circuit breaker, allowlist and cache so no adapter can bypass the SSRF guard. |
| **Test** | `test_adapters.py` — (a) every adapter returns a schema-valid `EvidenceBlock`; (b) identical fixture inputs across adapters yield the same schema keys; (c) a malformed upstream response yields `status=failed` with a reason, never an exception; (d) an unreachable upstream yields `status=unknown`, **never** `verified`; (e) the OSV adapter's positional `results[]` map to the right queries. |
| **Demonstration** | The Report's evidence drawer shows blocks from OSV, npm and the TrustGate source check in one uniform shape with a per-block `provenance` badge. |
| **Trade-off** | One extra translation layer per source (~30 lines each). Payoff: the policy engine and the UI never import an upstream client library. |

### P-3 Strategy
| Field | Value |
|---|---|
| **Module** | `trustgate/analysis/strategy.py` |
| **Problem** | MCP servers and software packages have fundamentally different evidence: MCP has tools/transport/commands; packages have registries/versions/dependencies. A single analysis path would accumulate conditionals in every stage. |
| **Implementation** | `Analyzer` protocol with `capability_evidence(ctx)` and `dependency_evidence(ctx)`. `MCPAnalyzer` derives capabilities from the MCP config; `PackageAnalyzer` derives them from registry metadata. The pipeline selects the analyzer once, at the capabilities stage, from `component.component_type`. |
| **Test** | `test_strategy.py` — (a) the MCP analyzer is selected for `component_type='mcp'` and the package analyzer for `'package'`; (b) both return the same `EvidenceBlock` shape; (c) an unknown type raises a typed error rather than falling through silently. |
| **Demonstration** | Registering a package shows a "Checking dependencies" stage with dependency counts; registering an MCP server shows a "Checking capabilities" stage with tool counts. Different evidence, same pipeline, same UI. |
| **Trade-off** | Two analyzer classes plus a selection point. Payoff: adding a third ecosystem later means one new class, not edits across seven stages. |

### P-4 Specification (Rules Engine)
| Field | Value |
|---|---|
| **Module** | `trustgate/core/policy.py` + `trustgate/core/rules/default_rules.py` |
| **Problem** | The verdict must be deterministic, explainable, auditable, and changeable without touching code. It must be possible to answer "which exact rule produced REVIEW?" with a string in the database. Hard-coded `if` statements cannot do that. |
| **Implementation** | `Rule` frozen dataclass `{id, description, severity, verdict, requires_human_approval, evaluate(ctx) -> RuleHit \| None}`. `PolicyEngine.evaluate(ctx) -> Decision` is a **pure function**: it evaluates rules in a declared fixed order (mandatory-evidence gate → BLOCK rules → REVIEW rules → ALLOW rules), collects hits, and returns the winning verdict plus the firing rule id and the hits. Rules are data, declared in `default_rules.py`. |
| **Test** | `test_policy_engine.py` — (a) determinism: the same context evaluated 100× gives identical output; (b) attribution: the returned `rule_id` is the id of a rule that actually fired; (c) ordering: a BLOCK rule wins over a REVIEW rule regardless of declaration order; (d) `repo:write` ⇒ REVIEW with `requires_human_approval=true`; (e) `test_unknown_never_allows.py` — any mandatory axis UNKNOWN/FAILED ⇒ verdict ∈ {REVIEW, BLOCK}, never ALLOW. |
| **Demonstration** | The Report shows a verdict panel reading: *"Needs review — rule `repo-write-requires-approval` fired: this version can write to repositories."* The rule id is a literal string in `decisions.verdict_rule_id`. |
| **Trade-off** | An indirection layer between evidence and verdict. Payoff: policy becomes data a judge can read, a reviewer can reason about, and a test can assert against. This is the single strongest Pillar-B artefact. |

### P-5 Observer (transactional outbox)
| Field | Value |
|---|---|
| **Module** | `trustgate/events/{bus,dispatcher,handlers}.py` |
| **Problem** | Change detection must trigger reassessment **without the detector knowing how reassessment works**, and the trigger must survive a process crash. In-process pub/sub loses events on restart; polling source tables has no payload. |
| **Implementation** | `bus.publish(event)` INSERTs into `domain_events` **inside the caller's transaction** — so the event is committed exactly when the state change is. `dispatcher.py` polls unpublished rows with `SELECT ... FOR UPDATE SKIP LOCKED`, invokes subscribed handlers, then stamps `published_at`. `handlers.py` maps `MaterialChange` → enqueue a `reassess` job. Delivery is **at-least-once**, so handlers are idempotent (the job's `dedupe_key` is unique). |
| **Test** | `test_observer.py` — (a) publishing inside a transaction that later rolls back leaves **no** event row; (b) the dispatcher invokes the handler for a published event; (c) a handler enqueues exactly one job even when the event is delivered twice; (d) a handler that throws leaves `published_at` null and increments `attempts`; (e) an unknown `event_type` is ignored without crashing the dispatcher. |
| **Demonstration** | Registering v1.4.2 produces a reassessment **with no button press**. The Assessment screen shows a second run labelled `reassess` that the user never requested. |
| **Trade-off** | A dispatcher loop, a table, and at-least-once semantics to reason about. Payoff: durable, crash-safe, decoupled triggering — and it makes the reassessment genuinely automatic rather than a frontend call. |

### P-6 Repository
| Field | Value |
|---|---|
| **Module** | `trustgate/persistence/repositories/*.py` |
| **Problem** | SQL scattered through route handlers couples HTTP to the database, makes tenant scoping optional, and makes the schema impossible to change safely. Tenant isolation must be *structural*, not a convention each developer remembers. |
| **Implementation** | One repository class per aggregate with explicit methods (`get`, `list_for_tenant`, `insert`, `supersede`). **Every read and write takes `tenant_id` as a required first argument**, sourced from the auth context — never from the request body. All SQL lives in `persistence/`. `session_scope()` is a context manager giving one transaction per unit of work. |
| **Test** | `test_repository.py` — (a) CRUD per repository; (b) `test_tenant_isolation.py` — a cross-tenant read returns `None` (the service turns that into 404, not 403, so tenant existence is not leaked); (c) no repository method accepts a `tenant_id` from a request payload — asserted by an AST check that `tenant_id` parameters are keyword-only in every repository method. |
| **Demonstration** | Code tour: routes → services → repositories. The DB boundary is one directory. |
| **Trade-off** | More files, a mapping layer, and boilerplate. Payoff: tenant isolation becomes a compile-time-ish property, and the architecture is legible to a judge in 30 seconds. |

### P-7 Null Object (retained — it encodes the product's core honesty claim)
| Field | Value |
|---|---|
| **Module** | `trustgate/core/models.py` (`UnknownEvidence`, `FailedEvidence`) |
| **Problem** | "Missing evidence" is the central case of this product, not an edge case. If missing evidence were `None` or an exception, it would be dropped somewhere — and a dropped gap silently becomes ALLOW, which is the exact failure the product exists to prevent. |
| **Implementation** | `UnknownEvidence(reason)` and `FailedEvidence(reason)` implement the same `Evidence` protocol as `VerifiedEvidence`. They flow through the pipeline, into the policy engine, into the coverage calculation, and into the UI's "What we could not check" section — as first-class objects with a reason, never as absence. |
| **Test** | `test_null_object.py` — (a) a failed adapter returns `FailedEvidence`, not an exception; (b) `UnknownEvidence` is accepted anywhere `Evidence` is; (c) the coverage calculation counts UNKNOWN toward the unknown percentage, never toward verified; (d) a policy rule can match on `UNKNOWN` scope confidence. |
| **Demonstration** | The third demo config uses an unmappable command. The Passport shows a scope `UNKNOWN:unmapped-capability:…` in grey, the coverage bar shows a grey segment, and the verdict is REVIEW. |
| **Trade-off** | A wider type hierarchy. Payoff: the "unknown is never safe" property is enforced by the type system rather than by discipline. |

## 8.2 Removed patterns (with reasons)

| Pattern | Previously claimed | Why removed |
|---|---|---|
| **Entity / Unit of Work** | Separate pattern | The unit-of-work behaviour is real but is *incidental* to the Repository pattern. Splitting them double-counts one design decision. It survives as the `session_scope()` context manager documented under P-6, and the atomicity test (`test_atomicity.py`) proves it. |
| **Facade** | Separate pattern | `TrustService` is a legitimate façade, but a façade over services we already expose individually adds a layer without removing duplication. Retained as a *structural convention* (all routes call `TrustService`), documented in `ARCHITECTURE.md`, but not claimed as a demonstrated pattern. |
| **Null Object — original placement** | `adapters/base.py` | Not removed — *relocated* to `core/models.py`, because the null objects must be constructible by the domain layer, not only by adapters. |

**Net: 9 claimed → 7 retained as demonstrated patterns (P-1…P-7, with P-6 absorbing the Unit-of-Work behaviour).** We will state in `PATTERN_EVIDENCE.md`: *"Seven patterns, each with a file, a test and a demo step. Three further patterns were considered and merged or dropped, with reasons."*

## 8.3 Pattern → file → test → demo map

| Pattern | File(s) | Test file | Demo step |
|---|---|---|---|
| Chain of Responsibility | `analysis/pipeline.py`, `analysis/stages/*.py` | `test_pipeline.py` | Assessment screen's 7 live stages |
| Adapter | `adapters/base.py`, `adapters/{osv,npm,pypi}.py` | `test_adapters.py` | Report evidence drawer, uniform shape |
| Strategy | `analysis/strategy.py` | `test_strategy.py` | MCP vs package stage differences |
| Specification | `core/policy.py`, `core/rules/default_rules.py` | `test_policy_engine.py`, `test_unknown_never_allows.py` | "Rule `repo-write-requires-approval` fired" |
| Observer | `events/{bus,dispatcher,handlers}.py` | `test_observer.py` | Automatic reassessment with no click |
| Repository | `persistence/repositories/*.py` | `test_repository.py`, `test_tenant_isolation.py` | Code tour; cross-tenant 404 |
| Null Object | `core/models.py` | `test_null_object.py` | Grey UNKNOWN scope + coverage segment |

---

# DELIVERABLE 14 — END-TO-END TRACEABILITY MATRIX

**Legend:** REQ = requirement · UI = screen · API = endpoint · SVC = service · MOD = module · DB = table · T = test · DEMO = demo step

| REQ | UI screen | API | Service | Module | DB entity | Test | Demo |
|---|---|---|---|---|---|---|---|
| P0-01 registration | Register | `POST /api/components` | `component_service` | `core/canonical.py` | `components`, `component_versions` | `test_canonicalisation.py` | 1 |
| P0-02 identity | Register, Components | `POST /api/components` | `component_service` | `core/canonical.py` | `components.component_key` | `test_component_identity.py` | 1, 5 |
| P0-03 canonical | (backend only) | — | — | `core/canonical.py` | `component_versions.canonical` | `test_canonicalisation.py` | — |
| P0-04 fingerprint | Passport | `GET …/passport` | `passport_service` | `core/fingerprint.py` | `component_versions.fingerprint` | `test_fingerprint.py` | 4 |
| P0-05 MCP parse | Register | `POST /api/components/detect` | `component_service` | `adapters/base.py` | `component_versions.submitted_payload` | `test_mcp_parser.py` | 1 |
| P0-06 derivation | Passport | `GET …/passport` | `passport_service` | `core/permissions.py` | `component_versions.derived_scopes` | `test_permission_derivation.py` | 3, 6 |
| P0-07 evidence | Report | `GET /api/assessments/{id}` | `assessment_service` | `adapters/base.py` | `evidence_snapshots` | `test_evidence_schema.py` | 3 |
| P0-08 OSV | Report | `GET /api/assessments/{id}` | `assessment_service` | `adapters/osv.py` | `evidence_snapshots` | `test_osv_adapter.py` | 3 |
| P0-09 policy | Report | `GET /api/assessments/{id}` | `assessment_service` | `core/policy.py` | `decisions.verdict_rule_id` | `test_policy_engine.py` | 3, 6 |
| P0-10 UNKNOWN | Report (coverage) | `GET /api/assessments/{id}` | `assessment_service` | `core/policy.py` | `evidence_snapshots.status` | `test_unknown_never_allows.py` | 3 |
| P0-11 baseline | Passport | `GET …/passport` | `component_service` | `core/policy.py` | `baselines` | `test_baseline.py` | 4 |
| P0-12 change detect | Change Monitor | `GET …/changes` | `change_service` | `core/diff.py` | `material_changes` | `test_change_detection.py` | 5 |
| P0-13 reassessment | Assessment | `GET /api/assessments/{id}` | `events/handlers.py` | `events/bus.py` | `domain_events`, `jobs` | `test_reassessment_trigger.py` | 5 |
| P0-14 write→REVIEW | Report, Reviews | `GET /api/reviews` | `assessment_service` | `core/rules/default_rules.py` | `decisions` | `test_policy_engine.py` | 6 |
| P0-15 authorisation | Reviews | `POST /api/reviews/{id}/decision` | `review_service` | `security/auth.py` | `decisions.actor_id` | `test_authorization.py` | 7 |
| P0-16 atomicity | — | — | `review_service` | `persistence/db.py` | `decisions`+`audit_events`+`baselines` | `test_atomicity.py` | 7 |
| P0-17 audit chain | Audit | `GET /api/audit` | `overview_service` | `security/audit.py` | `audit_events` | `test_audit_chain.py` | 8 |
| P0-18 evidence hash | Report drawer | `GET /api/assessments/{id}` | `assessment_service` | `adapters/base.py` | `evidence_snapshots.hash` | `test_evidence_hash.py` | 3 |
| P0-19 passport | Passport | `GET …/passport` | `passport_service` | — | all above | `test_passport.py` | 4, 8 |
| P0-20 changes API | Change Monitor | `GET …/changes` | `change_service` | `core/diff.py` | `material_changes.diff` | `test_changes_endpoint.py` | 5 |
| P0-21 overview | Overview | `GET /api/overview` | `overview_service` | — | aggregate queries | `test_overview.py` | 1 |
| P0-22 idempotency | (transparent) | `POST /api/components` | `component_service` | `persistence/repositories/idempotency_repo.py` | `idempotency_keys` | `test_idempotency.py` | 1 |
| P0-23 SSRF | Register (error) | `POST /api/components` | `component_service` | `security/url_guard.py` | — | `test_ssrf.py` | — (judge probe) |
| P0-24 tenant isolation | (transparent) | all | all services | repositories | `tenant_id` columns | `test_tenant_isolation.py` | 7 (403/404 demo) |
| P0-25 static only | — | — | — | `analysis/`+`adapters/` | — | `test_no_exec.py` | 4 (narration) |
| P0-26 frontend live | all 10 | all 12 | — | `frontend/app/*` | — | `test_frontend_contract.py` | all |
| P0-27 E2E | — | — | — | — | all tables | `test_end_to_end.py` | full 22-step |
| P0-28 deploy | — | — | — | `docker/` | — | manual | — |
| P1-02 coverage | Report | `GET /api/assessments/{id}` | `assessment_service` | `analysis/stages/correlate.py` | derived | `test_overview.py` | 3 |
| P1-03 unknown list | Report | `GET /api/assessments/{id}` | `assessment_service` | `core/models.py` | `evidence_snapshots` | `test_null_object.py` | 3 |
| P1-06 logging | — | — | all | `api/main.py` | — | manual | — |
| P1-10 a11y | all | — | — | `frontend/index.html` | — | manual + axe | — |

## 14.1 Demo step numbering (used above)

| # | Step | Pillar demonstrated |
|---|---|---|
| 1 | Register v1.4.1 (manifest, `repo:read`) → assessment runs → ALLOW | A — working pipeline |
| 2 | (cont.) Policy names the rule `read-scope-allow` | A, B — Specification |
| 3 | Report: verdict, rule, evidence blocks, coverage meter, "what we could not check" | A, C — evidence honesty |
| 4 | Passport: real fingerprint, version history, baseline | A — Trust Passport |
| 5 | Register v1.4.2 (+`repo:write`) → diff → **automatic** reassessment, no click | A — the innovation; B — Observer |
| 6 | Report: REVIEW, rule `repo-write-requires-approval` fires | A, B — Specification |
| 7 | Reviews → reviewer approves with a reason; a developer token gets 403 | A, C — human gate |
| 8 | Passport + Audit: new baseline, decision history, hash chain valid | A, C — tamper evidence |

**No step involves a hardcoded verdict, fingerprint, diff, or audit row.**
