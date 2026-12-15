/* ============================================================================
 * TrustGate AI — central application state
 * Owner: Dheeraj Dewoolkar (Frontend)
 *
 * Holds session, view routing, loaded data and the import flow state.
 * No DOM access here. No network access here.
 * ========================================================================== */

import { tokens } from './api.js';

export const state = {
  /* session */
  token: tokens.get(),
  user: null,
  role: tokens.getRole(),
  authenticated: false,

  /* backend availability */
  backendOnline: false,
  demoMode: false,
  probeDone: false,

  /* routing */
  view: 'overview',
  pendingComponentId: null,
  pendingAssessmentId: null,

  /* loaded data — every field below comes from a real API response */
  components: { items: [], total: 0, limit: 50, offset: 0 },
  componentQuery: { q: '', status: '', type: '', limit: 50, offset: 0 },

  reviews: { pending: [], decided: [] },
  audit: { items: [], total: 0, limit: 100, offset: 0, chain: null },

  passport: null,
  changes: null,
  assessment: null,
  currentReview: null,

  /* import flow (project-first primary journey) */
  import: {
    step: 'select',          // select | preview | importing | done
    file: null,
    files: [],               // [{name, size, type, status}]
    status: null,            // COMPLETE | PARTIAL | FAILED
    inventory: null,         // populated only from a real backend response
    warnings: [],
    error: null,
    contractBlocked: false   // true until the import endpoint is frozen
  },

  /* ui */
  toast: null,
  lastError: null
};

/* ---------- session ---------- */

export function setSession(user, token) {
  state.user = user;
  state.role = user ? user.role : null;
  state.authenticated = !!user;
  if (token) { state.token = token; tokens.set(token); }
  if (user) tokens.setRole(user.role);
}

export function clearSession() {
  state.user = null;
  state.role = null;
  state.token = null;
  state.authenticated = false;
  tokens.clear();
}

/* ---------- routing ---------- */

export const VIEWS = {
  overview: 'view-overview',
  components: 'view-components',
  import: 'view-import',
  register: 'view-register',
  assessment: 'view-assessment',
  report: 'view-report',
  passport: 'view-passport',
  change: 'view-change',
  reviews: 'view-reviews',
  audit: 'view-audit',
  settings: 'view-settings'
};

export function setView(view, ids = {}) {
  state.view = view;
  /* An explicitly-supplied id replaces the current context; a null value
     clears it, so a view never silently renders the previous component's data. */
  if ('componentId' in ids) state.pendingComponentId = ids.componentId || null;
  if ('assessmentId' in ids) state.pendingAssessmentId = ids.assessmentId || null;
}

/* ---------- import flow ---------- */

export function resetImport() {
  state.import = {
    step: 'select', file: null, files: [], status: null, inventory: null,
    warnings: [], error: null, contractBlocked: false
  };
}

export function setImportFiles(files) {
  state.import.files = files;
  state.import.file = files.length ? files[0] : null;
  state.import.step = files.length ? 'preview' : 'select';
  state.import.error = null;
}
