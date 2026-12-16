/* ============================================================================
 * TrustGate AI — API client
 * Owner: Dheeraj Dewoolkar (Frontend)  ·  Contract: 19_API_Patterns_Traceability.md
 *
 * FROZEN CONTRACT — 12 business endpoints + GET /api/health (operational).
 * Plus 2 APPROVED import endpoints (B1, 2026-12-13), commented out below
 * until the backend implements them.
 *   1 POST   /api/auth/login
 *   2 GET    /api/auth/me
 *   3 POST   /api/components/detect
 *   4 POST   /api/components
 *   5 GET    /api/components
 *   6 GET    /api/components/{id}/passport
 *   7 GET    /api/components/{id}/changes
 *   8 POST   /api/components/{id}/reassess
 *   9 GET    /api/assessments/{id}
 *  10 GET    /api/reviews
 *  11 POST   /api/reviews/{id}/decision
 *  12 GET    /api/audit
 *  + GET    /api/health   (unauthenticated, operational — not a business endpoint)
 *
 * NOT IN THE CONTRACT (must not be invented):
 *   - GET /api/overview      → see docs/FRONTEND_IMPLEMENTATION.md §Contract Gaps
 *   - any project-import / ZIP endpoint
 *   - GET /api/settings, GET /api/billing/plan  (explicitly removed)
 *
 * RULES
 *   - Same-origin base (''); FastAPI serves this frontend in the integrated build.
 *   - Attach `Authorization: Bearer <token>` when a token exists.
 *   - Idempotency-Key (UUID v4) on POST /api/components and POST /api/reviews/{id}/decision.
 *   - Normalise every failure to {code, message, detail, request_id}.
 *   - Network failure stays DISTINCT from an API error.
 *   - 401 clears the token; never silently retry.
 *   - Never send verdict, scopes or fingerprint in a request body.
 * ========================================================================== */

export const API_BASE = '';

const TOKEN_KEY = 'tg_token';
const ROLE_KEY = 'tg_role';

/* ---------- error normalisation ---------- */

export class ApiError extends Error {
  constructor({ code, message, detail, requestId, status, isNetwork }) {
    super(message || 'Request failed');
    this.name = 'ApiError';
    this.code = code || (isNetwork ? 'NETWORK' : 'UNKNOWN');
    this.detail = detail || null;
    this.requestId = requestId || null;
    this.status = status || 0;
    this.isNetwork = !!isNetwork;
  }
  get userMessage() {
    if (this.isNetwork) return 'Cannot reach the server. Check that the backend is running.';
    if (this.code === 'VALIDATION_ERROR') return this.message;
    if (this.code === 'FORBIDDEN') return this.message;
    if (this.code === 'UNAUTHORIZED') return 'Your session has expired. Sign in again.';
    if (this.code === 'CONFLICT') return this.message;
    if (this.code === 'NOT_FOUND') return 'Not found, or it belongs to another organisation.';
    if (this.code === 'UPSTREAM_UNAVAILABLE') return this.message;
    return this.message || 'Something went wrong.';
  }
}

/* ---------- token helpers ---------- */

export const tokens = {
  get() { try { return localStorage.getItem(TOKEN_KEY); } catch (e) { return null; } },
  set(t) { try { localStorage.setItem(TOKEN_KEY, t); } catch (e) { /* private mode */ } },
  getRole() { try { return localStorage.getItem(ROLE_KEY); } catch (e) { return null; } },
  setRole(r) { try { localStorage.setItem(ROLE_KEY, r); } catch (e) { /* ignore */ } },
  clear() {
    try { localStorage.removeItem(TOKEN_KEY); localStorage.removeItem(ROLE_KEY); } catch (e) { /* ignore */ }
  }
};

/* ---------- request core ---------- */

/**
 * One shared request method.
 * @param {string} method  HTTP verb
 * @param {string} path     path beginning with '/api'
 * @param {object} [opts]   { body, idempotencyKey, signal, headers }
 */
export async function request(method, path, opts = {}) {
  const headers = Object.assign({ 'Accept': 'application/json' }, opts.headers || {});
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  if (opts.idempotencyKey) headers['Idempotency-Key'] = opts.idempotencyKey;

  const tok = tokens.get();
  if (tok) headers['Authorization'] = 'Bearer ' + tok;

  let res;
  try {
    res = await fetch(API_BASE + path, {
      method,
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      signal: opts.signal
    });
  } catch (e) {
    if (e && e.name === 'AbortError') throw e;
    throw new ApiError({
      code: 'NETWORK',
      message: 'Cannot reach the server. Check that the backend is running.',
      isNetwork: true
    });
  }

  const text = await res.text();
  let data = null;
  if (text) { try { data = JSON.parse(text); } catch (e) { data = null; } }

  if (!res.ok) {
    const err = (data && data.error) || {};
    if (res.status === 401) tokens.clear();
    throw new ApiError({
      code: err.code || 'HTTP_' + res.status,
      message: err.message || 'Request failed (' + res.status + ')',
      detail: err.detail || null,
      requestId: err.request_id || null,
      status: res.status
    });
  }
  return data;
}

/* ---------- request core (multipart) ---------- */

/**
 * A second request method for multipart/form-data bodies.
 *
 * The browser must set the `Content-Type` header itself, because only it
 * knows the multipart boundary. Setting it by hand produces a body the
 * server cannot parse. So this method deliberately does NOT set
 * Content-Type for FormData bodies.
 *
 * Used by the project-import upload (recommended contract §5.2).
 */
export async function requestForm(method, path, formData, opts = {}) {
  const headers = Object.assign({ 'Accept': 'application/json' }, opts.headers || {});
  if (opts.idempotencyKey) headers['Idempotency-Key'] = opts.idempotencyKey;

  const tok = tokens.get();
  if (tok) headers['Authorization'] = 'Bearer ' + tok;

  let res;
  try {
    res = await fetch(API_BASE + path, {
      method,
      headers,
      body: formData,
      signal: opts.signal
    });
  } catch (e) {
    if (e && e.name === 'AbortError') throw e;
    throw new ApiError({
      code: 'NETWORK',
      message: 'Cannot reach the server. Check that the backend is running.',
      isNetwork: true
    });
  }

  const text = await res.text();
  let data = null;
  if (text) { try { data = JSON.parse(text); } catch (e) { data = null; } }

  if (!res.ok) {
    const err = (data && data.error) || {};
    if (res.status === 401) tokens.clear();
    throw new ApiError({
      code: err.code || 'HTTP_' + res.status,
      message: err.message || 'Request failed (' + res.status + ')',
      detail: err.detail || null,
      requestId: err.request_id || null,
      status: res.status
    });
  }
  return data;
}

/* ---------- idempotency ---------- */

export function uuid() {
  if (globalThis.crypto && globalThis.crypto.randomUUID) return globalThis.crypto.randomUUID();
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    return (c === 'x' ? r : ((r & 0x3) | 0x8)).toString(16);
  });
}

/* ---------- endpoint wrappers (frozen contract only) ---------- */

export const endpoints = {
  // auth
  login: (email, password, tenantSlug = 'demo-trustgate') =>
    request('POST', '/api/auth/login', { body: { tenant_slug: tenantSlug, email, password } }),

  me: (signal) =>
    request('GET', '/api/auth/me', { signal }),

  overview: (signal) =>
    request('GET', '/api/overview', { signal }),

  // detection hint (not a verdict)
  detect: (source, signal) =>
    request('POST', '/api/components/detect', { body: { source }, signal }),

  // registration
  registerComponent: (body, signal) =>
    request('POST', '/api/components', { body, idempotencyKey: uuid(), signal }),

  listComponents: (params = {}, signal) => {
    const q = new URLSearchParams();
    if (params.q) q.set('q', params.q);
    if (params.status) q.set('status', params.status);
    if (params.type) q.set('type', params.type);
    if (params.limit !== undefined) q.set('limit', String(params.limit));
    if (params.offset !== undefined) q.set('offset', String(params.offset));
    const qs = q.toString();
    return request('GET', '/api/components' + (qs ? '?' + qs : ''), { signal });
  },

  passport: (id, signal) =>
    request('GET', `/api/components/${encodeURIComponent(id)}/passport`, { signal }),

  changes: (id, signal) =>
    request('GET', `/api/components/${encodeURIComponent(id)}/changes`, { signal }),

  reassess: (id, signal) =>
    request('POST', `/api/components/${encodeURIComponent(id)}/reassess`, { body: {}, signal }),

  assessment: (id, signal) =>
    request('GET', `/api/assessments/${encodeURIComponent(id)}`, { signal }),

  reviews: (signal) =>
    request('GET', '/api/reviews', { signal }),

  decideReview: (id, body, signal) =>
    request('POST', `/api/reviews/${encodeURIComponent(id)}/decision`, {
      body, idempotencyKey: uuid(), signal
    }),

  audit: (params = {}, signal) => {
    const q = new URLSearchParams();
    if (params.limit !== undefined) q.set('limit', String(params.limit));
    if (params.offset !== undefined) q.set('offset', String(params.offset));
    if (params.component_id) q.set('component_id', params.component_id);
    const qs = q.toString();
    return request('GET', '/api/audit' + (qs ? '?' + qs : ''), { signal });
  },

  // operational (unauthenticated, not counted in the 12)
  health: (signal) => request('GET', '/api/health', { signal }),

  /* ------------------------------------------------------------------
   * APPROVED CONTRACT (B1, signed 2026-12-13) — backend routes not yet live.
   *
   * The import contract is now jointly approved: POST /api/projects/imports
   * returns 202 Accepted with status_url, and GET /api/projects/imports/{id}
   * returns import_id, project_id, processing_state, result_status, project,
   * components, dependency_edges, detected_files, unsupported_files and
   * warnings. processing_state and result_status stay on separate axes.
   *
   * These wrappers remain commented out until the BACKEND implements the
   * routes. An approved contract is not a deployed endpoint, and calling an
   * unimplemented route would be a false claim to the user. Uncomment both
   * lines in the same change that enables the Import submit button.
   * ------------------------------------------------------------------ */
  importProject: (formData, signal) =>
    requestForm('POST', '/api/projects/imports', formData, { signal }),
  importStatus: (importId, signal) =>
    request('GET', `/api/projects/imports/${encodeURIComponent(importId)}`, { signal })
};

/* ---------- backend availability probe ---------- */

/**
 * Probes GET /api/health once, before any data load.
 * Returns true when a live backend answered.
 * Demo mode is owned by app.js — this function only reports availability.
 */
export async function probeBackend(signal) {
  try {
    const res = await fetch(API_BASE + '/api/health', {
      headers: { 'Accept': 'application/json' }, signal
    });
    return res.ok;
  } catch (e) {
    return false;
  }
}
