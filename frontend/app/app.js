/* ============================================================================
 * TrustGate AI — application bootstrap, routing and event binding
 * Owner: Dheeraj Dewoolkar (Frontend)
 *
 * Responsibilities: health probe, demo-mode bootstrap, session, routing,
 * data loading, polling, modal handling, toasts, import flow wiring.
 * ========================================================================== */

import { endpoints, tokens, probeBackend, uuid, ApiError } from './api.js';
import { state, setSession, clearSession, setView, VIEWS, resetImport, setImportFiles } from './state.js';
import { fmt, detectFileType, IMPORT_LIMITS } from './format.js';
import * as R from './render.js';

/* ---------- tiny DOM helper ---------- */
const $ = (id) => document.getElementById(id);

/* ---------- demo mode ----------
 * Only active when the backend health probe fails. Every mock payload carries
 * demo:true and the amber banner is always visible. Mutating actions are
 * refused — they never pretend to persist. */
const DEMO = {
  ON: 'Verdicts, fingerprints and history below are illustrative fixtures, not live results.',
  MOCK: null
};

/* ==========================================================================
   TOAST
   ========================================================================== */
let toastTimer = null;
function toast(msg, isError) {
  const t = $('toast');
  t.textContent = msg;
  t.className = 'toast show' + (isError ? ' err' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.className = 'toast'; }, 4200);
}

/* ==========================================================================
   MODAL (focus-trapped, Escape-closable)
   ========================================================================== */
let lastFocused = null;

function openModal(title, bodyNode, submitLabel, onSubmit) {
  lastFocused = document.activeElement;
  $('modalTitle').textContent = title;
  const body = $('modalBody');
  R.clear(body);
  body.appendChild(bodyNode);
  $('modalSubmit').textContent = submitLabel || 'Submit decision';
  $('modalSubmit').onclick = onSubmit;
  $('modalBg').classList.add('show');
  const first = body.querySelector('textarea,select,input,button');
  if (first) first.focus(); else $('modalSubmit').focus();
}

function closeModal() {
  $('modalBg').classList.remove('show');
  if (lastFocused && lastFocused.focus) lastFocused.focus();
}

document.addEventListener('keydown', (e) => {
  if (!$('modalBg').classList.contains('show')) return;
  if (e.key === 'Escape') { closeModal(); return; }
  if (e.key === 'Tab') {
    const f = $('modalBody').querySelectorAll('textarea,select,input,button,[tabindex]:not([tabindex="-1"])');
    const list = Array.from(f).concat([$('modalCancel'), $('modalSubmit')]);
    if (!list.length) return;
    const first = list[0], last = list[list.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
});

/* ==========================================================================
   ROUTER
   ========================================================================== */
const LOADERS = {
  overview: loadOverview,
  components: loadComponents,
  reviews: loadReviews,
  audit: loadAudit,
  settings: loadSettings,
  report: loadReport,
  assessment: loadAssessment
};

function go(view, ids = {}) {
  /* Context-scoped views keep an existing subject when none is supplied, so
     "Change Monitor" shows the component you are looking at. It falls back to
     an honest chooser only when there is genuinely no context. */
  const ctx = Object.assign({}, ids);
  if (view === 'report' && !('assessmentId' in ctx)) ctx.assessmentId = state.pendingAssessmentId || null;
  setView(view, ctx);
  const target = VIEWS[view] || 'view-overview';
  document.querySelectorAll('.view').forEach((s) => s.classList.remove('active'));
  $(target).classList.add('active');
  document.querySelectorAll('.nav-item').forEach((n) =>
    n.classList.toggle('active', n.dataset.view === view));
  window.scrollTo({ top: 0, behavior: 'smooth' });
  if (LOADERS[view]) LOADERS[view]();
  /* The register form is stateful, so it must be rendered every time the
     view is opened — not just once at boot. Otherwise returning to
     "Add component" shows an empty card. */
  if (view === 'register') renderRegisterView();
  if (view === 'passport' && state.pendingComponentId) loadPassport(state.pendingComponentId);
  if (view === 'change') {
    if (state.pendingComponentId) loadChanges(state.pendingComponentId);
    else loadChangeMonitor();
  }
  if (view === 'import') renderImportView();
}

/* ==========================================================================
   SESSION
   ========================================================================== */
/* ==========================================================================
   DEMO CREDENTIALS — development only
   --------------------------------------------------------------------------
   These are placeholders so the app can sign in during local development.
   They are NOT the backend's seeded accounts.

   Per the team alignment note (12 Dec 2026, B4):
     - The backend owns the seeded demo accounts; these constants must be
       reconciled with the backend's seed values.
     - Accounts must be seeded ONLY in explicit development/demo mode.
       Production must have no demo users and no demo passwords.
     - Passwords must be hashed by the backend using its approved hashing
       policy. The frontend never stores a hash or a password.
     - Passwords must NOT be written into any shareable document. They are
       shared out of band.
   ========================================================================== */
async function handleLoginSubmit(tenantSlug, email, password) {
  const slug = (tenantSlug || 'demo-trustgate').trim();
  const em = (email || '').trim();
  if (!slug || !em || !password) {
    toast('Tenant slug, email, and password are required.', true);
    return false;
  }
  try {
    const r = await endpoints.login(em, password, slug);
    tokens.set(r.access_token);
    const me = await endpoints.me();
    const identity = { ...me, email: em };
    setSession(identity, r.access_token);
    renderSession();
    toast('Signed in as ' + (identity.email || identity.user_id) + ' (' + identity.role + ')');
    refreshBadges();
    return true;
  } catch (e) {
    clearSession();
    renderSession();
    toast(e.userMessage || 'Sign-in failed', true);
    return false;
  }
}

async function switchRole(role) {
  if (state.demoMode) {
    setSession({ email: role + '@demo-trustgate.local', role, tenant_id: 'demo', tenant_name: 'demo' }, null);
    renderSession();
    toast('Demo mode — signed in as ' + role + ' (no backend call made).');
    return;
  }
  clearSession();
  renderSession();
  toast('Sign in with your ' + role + ' credentials.');
}

function renderSession() {
  $('sessionName').textContent = state.user
    ? (state.user.email || state.user.user_id || 'Signed in')
    : 'Not signed in';
  $('sessionRole').textContent = state.user && state.user.role ? ' · ' + state.user.role : '';
  const signOutBtn = $('btnSignOut');
  if (signOutBtn) signOutBtn.style.display = state.user ? '' : 'none';
}

function renderLoginScreen(errorMsg = null) {
  const host = $('overviewBody');
  if (!host) return;
  while (host.firstChild) host.removeChild(host.firstChild);
  const card = document.createElement('div');
  card.className = 'card';
  card.style.maxWidth = '420px';

  const h = document.createElement('h3');
  h.textContent = 'Sign in to TrustGate AI';
  card.appendChild(h);

  const errEl = document.createElement('p');
  errEl.style.cssText = 'color:var(--red, #b91c1c);font-size:13px;margin:8px 0';
  errEl.textContent = errorMsg || '';
  if (!errorMsg) errEl.style.display = 'none';
  card.appendChild(errEl);

  const makeField = (labelText, type, defaultVal, placeholder) => {
    const lbl = document.createElement('label');
    lbl.textContent = labelText;
    lbl.style.cssText = 'display:block;font-size:13px;font-weight:600;margin:10px 0 4px';
    const inp = document.createElement('input');
    inp.className = 'input';
    inp.type = type;
    inp.value = defaultVal || '';
    if (placeholder) inp.placeholder = placeholder;
    inp.style.width = '100%';
    card.appendChild(lbl);
    card.appendChild(inp);
    return inp;
  };

  const slugIn = makeField('Tenant slug', 'text', 'demo-trustgate', 'demo-trustgate');
  const emailIn = makeField('Email', 'email', '', 'dev@demo-trustgate.local');
  const passIn = makeField('Password', 'password', '', 'Password');

  const btn = document.createElement('button');
  btn.className = 'btn btn-primary';
  btn.textContent = 'Sign in';
  btn.style.marginTop = '14px';
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    const ok = await handleLoginSubmit(slugIn.value, emailIn.value, passIn.value);
    btn.disabled = false;
    if (ok) {
      renderRegisterView();
      loadOverview();
      refreshBadges();
    } else {
      errEl.textContent = 'Sign-in failed. Check your tenant slug, email, and password.';
      errEl.style.display = '';
    }
  });
  card.appendChild(btn);
  host.appendChild(card);
}

async function ensureSession() {
  if (state.demoMode) {
    setSession({ email: 'developer@demo.local', role: tokens.getRole() || 'developer',
      tenant_id: 'demo', tenant_name: 'demo' }, null);
    renderSession();
    return true;
  }
  if (tokens.get()) {
    try {
      const me = await endpoints.me();
      setSession(me, tokens.get());
      renderSession();
      return true;
    } catch (e) {
      clearSession();
    }
  }
  renderSession();
  return false;
}

/* ==========================================================================
   DEMO MODE BOOTSTRAP
   ========================================================================== */
function enableDemoMode() {
  if (state.demoMode) return;
  state.demoMode = true;
  showDemoBanner();
}

function showDemoBanner() {
  if ($('demoBanner')) return;
  const b = R.el('div', 'err-box');
  b.id = 'demoBanner';
  b.style.cssText = 'background:var(--amber-bg);border:1px solid #FDE68A;color:#92400E;margin-bottom:18px';
  b.appendChild(R.el('b', null, 'Demo data — backend not running'));
  b.appendChild(document.createTextNode(' ' + DEMO.ON));
  const btn = R.el('button', 'btn btn-secondary btn-sm', 'Retry connection');
  btn.style.marginLeft = '10px';
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    btn.textContent = 'Checking…';
    const ok = await probeBackend();
    if (ok) {
      state.demoMode = false;
      state.backendOnline = true;
      const banner = $('demoBanner');
      if (banner) banner.remove();
      toast('Backend connected — loading live data.');
      await ensureSession();
      loadOverview();
      refreshBadges();
    } else {
      state.demoMode = true;
      btn.disabled = false;
      btn.textContent = 'Retry connection';
      toast('Still no backend on this origin — staying in demo mode.', true);
      loadOverview();
    }
  });
  b.appendChild(btn);
  $('main').insertBefore(b, $('main').firstChild);
}

/* ==========================================================================
   DATA LOADERS
   ========================================================================== */
function normalizeComponentResponse(response) {
  if (Array.isArray(response)) {
    return { items: response, total: response.length };
  }
  if (response && Array.isArray(response.items)) {
    return { items: response.items, total: response.total ?? response.items.length };
  }
  if (response && Array.isArray(response.components)) {
    return { items: response.components, total: response.total ?? response.components.length };
  }
  throw new Error('Unexpected components API response format');
}

function canAccessReviews() {
  return state.role === 'reviewer' || state.role === 'admin';
}

async function loadOverview() {
  const host = $('overviewBody');
  R.skeletonList(5, host);
  try {
    let data;
    if (state.demoMode) {
      data = demoOverview();
    } else {
      const ov = await endpoints.overview();
      data = {
        counts: {
          total: ov.total_components ?? 0,
          allow: ov.allowed_count ?? 0,
          review: ov.needs_review_count ?? 0,
          block: ov.blocked_count ?? 0,
          unassessed: ov.unassessed_count ?? 0
        },
        attention: [],
        recent_decisions: (ov.recent_decisions || []).map((d) => ({
          ...d,
          verdict: String(d.verdict || '').toLowerCase()
        }))
      };
    }
    R.renderOverview(host, data, (v, ids) => go(v, ids || {}));
    $('overviewSub').textContent = 'What needs your attention today · ' + fmt.ist(new Date().toISOString());
    refreshBadges();
  } catch (e) {
    if (!state.demoMode && (!e || e.status === 0)) { enableDemoMode(); return loadOverview(); }
    R.clear(host);
    host.appendChild(R.errorState(e, loadOverview));
  }
}

function deriveOverview(comps, revs) {
  const items = comps.items || [];
  const counts = { allow: 0, review: 0, block: 0, total: items.length };
  items.forEach((c) => {
    const v = String(c.verdict || c.latest_verdict || '').toLowerCase();
    if (counts[v] !== undefined) counts[v] += 1;
  });
  const attention = [];
  (revs.pending || []).forEach((p) => {
    attention.push({
      title: p.component_name + ' — decision required',
      reason: p.reason || '',
      severity: 'critical',
      cta: 'Open Reviews',
      view: 'reviews'
    });
  });
  items.filter((c) => c.has_material_change).forEach((c) => {
    attention.push({
      title: 'Material change — ' + c.name + ' v' + (c.current_version || ''),
      reason: 'A component changed since its approved baseline. Reassessment required.',
      severity: 'critical',
      cta: 'Review this change',
      view: 'change',
      component_id: c.component_id
    });
  });
  return { counts, attention, recent_activity: [], scopeNote: 'derived from GET /api/components and GET /api/reviews' };
}

async function loadComponents() {
  const host = $('componentsBody');
  R.skeletonList(5, host);
  try {
    const raw = state.demoMode
      ? demoComponents()
      : await endpoints.listComponents(state.componentQuery);
    const data = normalizeComponentResponse(raw);
    state.components = data;
    R.renderComponents(host, data,
      (id) => go('passport', { componentId: id }),
      (kind, value) => {
        if (kind === 'page') { state.componentQuery.offset = value; loadComponents(); }
        else if (kind === 'import') go('import');
      });
  } catch (e) {
    console.error('[loadComponents] failed:', e && e.message, e && e.stack, e);
    if (!state.demoMode && (!e || e.status === 0)) { enableDemoMode(); return loadComponents(); }
    R.clear(host);
    host.appendChild(R.errorState(e, loadComponents));
  }
}

async function loadReviews() {
  const host = $('reviewsBody');
  R.skeletonList(4, host);
  try {
    const r = state.demoMode ? demoReviews() : await endpoints.reviews();
    state.reviews = r;
    R.renderReviews(host, r, openReview, switchRole);
    refreshBadges();
  } catch (e) {
    if (!state.demoMode && (!e || e.status === 0)) { enableDemoMode(); return loadReviews(); }
    R.clear(host);
    host.appendChild(R.errorState(e, loadReviews));
  }
}

function normalizeAuditResponse(raw) {
  if (!Array.isArray(raw)) return raw;
  const events = [...raw].sort((x, y) => (x.seq ?? 0) - (y.seq ?? 0));
  if (!events.length) {
    return { events: [], chain: { valid: true, empty: true, verified_count: 0 } };
  }
  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i];
    if (ev.seq === undefined || ev.seq === null || !ev.event_hash) {
      return { events, chain: { valid: false, incomplete: true, broken_at_seq: ev.seq ?? i + 1 } };
    }
    if (i === 0) {
      if (ev.prev_hash !== null && ev.prev_hash !== undefined) {
        return { events, chain: { valid: false, broken_at_seq: ev.seq } };
      }
    } else {
      const prev = events[i - 1];
      if (ev.seq !== prev.seq + 1 || ev.prev_hash !== prev.event_hash) {
        return { events, chain: { valid: false, broken_at_seq: ev.seq } };
      }
    }
  }
  return { events, chain: { valid: true, verified_count: events.length } };
}

async function loadAudit() {
  const host = $('auditBody');
  R.skeletonList(5, host);
  try {
    const raw = state.demoMode ? demoAudit() : await endpoints.audit({ limit: 100, offset: 0 });
    const a = normalizeAuditResponse(raw);
    state.audit = a;
    R.renderAudit(host, a);
  } catch (e) {
    if (!state.demoMode && (!e || e.status === 0)) { enableDemoMode(); return loadAudit(); }
    R.clear(host);
    host.appendChild(R.errorState(e, loadAudit));
  }
}

async function loadSettings() {
  const host = $('settingsBody');
  R.skeletonList(4, host);
  try {
    let mandatory = [];
    if (!state.demoMode) {
      try {
        const p = await endpoints.passport(state.pendingComponentId || 'demo');
        if (p && p.policy) mandatory = p.policy.mandatory_axes || [];
      } catch (e) { /* policy optional */ }
    }
    R.renderSettings(host, { mandatory_axes: mandatory });
  } catch (e) {
    if (!state.demoMode && (!e || e.status === 0)) { enableDemoMode(); return loadSettings(); }
    R.clear(host);
    host.appendChild(R.errorState(e, loadSettings));
  }
}

async function loadAssessment() {
  const host = $('assessBody');
  if (!state.pendingAssessmentId) {
    R.clear(host);
    host.appendChild(R.emptyState(
      'No assessment selected',
      'Register a component or open a Trust Passport to watch its assessment run.'));
    $('assessSub').textContent = 'Status: none';
    return;
  }
  R.skeletonList(4, host);
  try {
    const a = state.demoMode ? demoAssessment('running') : await endpoints.assessment(state.pendingAssessmentId);
    state.assessment = a;
    R.renderAssessment(host, a);
    $('assessSub').textContent = 'Status: ' + a.status +
      (a.current_stage ? ' · ' + a.current_stage : '') +
      (a.verdict ? ' · ' + fmt.verdictLabel(a.verdict) : '');
  } catch (e) {
    if (!state.demoMode && (!e || e.status === 0)) { enableDemoMode(); return loadAssessment(); }
    R.clear(host);
    host.appendChild(R.errorState(e, loadAssessment));
  }
}

async function loadReport() {
  const host = $('reportBody');
  if (!state.pendingAssessmentId) {
    R.clear(host);
    host.appendChild(R.emptyState('No assessment selected', 'Register or open a component to see its report.'));
    return;
  }
  R.skeletonList(6, host);
  try {
    const a = state.demoMode ? demoAssessment() : await endpoints.assessment(state.pendingAssessmentId);
    state.assessment = a;
    $('reportSub').textContent = 'Component ' + (a.component_id || '').slice(0, 8) +
      ' · Version ' + (a.version_id || '').slice(0, 8) + ' · Fingerprint ' + fmt.fp(a.fingerprint);
    R.renderReport(host, a, (v, ids) => go(v, ids || {}));
  } catch (e) {
    if (!state.demoMode && (!e || e.status === 0)) { enableDemoMode(); return loadReport(); }
    R.clear(host);
    host.appendChild(R.errorState(e, loadReport));
  }
}

async function loadPassport(id) {
  const host = $('passportBody');
  R.skeletonList(6, host);
  try {
    const p = state.demoMode ? demoPassport() : await endpoints.passport(id);
    state.passport = p;
    /* The passport payload carries the current assessment id; remember it so
       "Open full report" can navigate to a real assessment, not a guess. */
    const pAssessment = (p.current_version && p.current_version.assessment_id) ||
                        p.current_assessment_id || p.assessment_id || null;
    if (pAssessment) state.pendingAssessmentId = pAssessment;
    R.renderPassport(host, p,
      async () => {
        try {
          const r = await endpoints.reassess(id);
          state.pendingAssessmentId = r.assessment_id;
          toast('Reassessment queued.');
          go('assessment');
          pollAssessment(r.assessment_id, id);
        } catch (e) { toast(e.userMessage || 'Reassessment failed', true); }
      },
      (v, ids) => go(v, Object.assign({ assessmentId: pAssessment }, ids || {})));
  } catch (e) {
    console.error('[loadPassport] failed:', { id, status: e && e.status, message: e && e.message, stack: e && e.stack }, e);
    if (!state.demoMode && (!e || e.status === 0)) { enableDemoMode(); return loadPassport(id); }
    R.clear(host);
    host.appendChild(R.errorState(e, () => loadPassport(id)));
  }
}

async function loadChanges(id) {
  const host = $('changeBody');
  R.skeletonList(5, host);
  try {
    const c = state.demoMode ? demoChanges() : await endpoints.changes(id);
    state.changes = c;
    $('changeSub').textContent = 'Material changes and before/after comparison';
    R.renderChanges(host, c, (v, ids) => go(v, ids || {}));
  } catch (e) {
    if (!state.demoMode && (!e || e.status === 0)) { enableDemoMode(); return loadChanges(id); }
    R.clear(host);
    host.appendChild(R.errorState(e, () => loadChanges(id)));
  }
}

/**
 * The Change Monitor is per-component. When the user opens it from the nav
 * there is no component in context, so we show an honest chooser listing the
 * components that actually have material changes — never a fabricated list.
 */
async function loadChangeMonitor() {
  const host = $('changeBody');
  R.skeletonList(4, host);
  try {
    const rawCs = state.demoMode
      ? demoComponents()
      : await endpoints.listComponents({ limit: 100, offset: 0 });
    const cs = normalizeComponentResponse(rawCs);
    const withChanges = (cs.items || []).filter((c) => c.has_material_change);
    R.clear(host);
    if (!withChanges.length) {
      host.appendChild(R.emptyState(
        'No material changes',
        'Nothing has changed since the last approved baseline. You will be told here when something does.',
        'View components',
        () => go('components')));
      return;
    }
    const card = R.el('div', 'card');
    card.appendChild(R.el('h3', null, 'Components with material changes'));
    const list = R.el('div');
    list.style.marginTop = '10px';
    withChanges.forEach((c) => {
      const row = R.el('div', 'fileitem');
      row.style.cursor = 'pointer';
      const l = R.el('div');
      l.appendChild(R.el('b', null, c.name));
      const m = R.el('div', 'fmeta', 'v' + (c.current_version || '—') + ' · ' + (c.source || ''));
      l.appendChild(m);
      row.appendChild(l);
      const b = R.el('button', 'btn btn-secondary btn-sm', 'View change →');
      b.addEventListener('click', (ev) => { ev.stopPropagation(); go('change', { componentId: c.component_id }); });
      row.appendChild(b);
      row.addEventListener('click', () => go('change', { componentId: c.component_id }));
      list.appendChild(row);
    });
    card.appendChild(list);
    host.appendChild(card);
  } catch (e) {
    if (!state.demoMode && (!e || e.status === 0)) { enableDemoMode(); return loadChangeMonitor(); }
    R.clear(host);
    host.appendChild(R.errorState(e, loadChangeMonitor));
  }
}

async function refreshBadges() {
  try {
    if (state.demoMode || canAccessReviews()) {
      const r = state.demoMode ? demoReviews() : await endpoints.reviews();
      const n = (r.pending || []).length;
      $('badgeReviews').textContent = n ? String(n) : '';
    } else {
      $('badgeReviews').textContent = '';
    }
    const rawCs = state.demoMode
      ? demoComponents()
      : await endpoints.listComponents({ limit: 100, offset: 0 });
    const cs = normalizeComponentResponse(rawCs);
    const m = (cs.items || []).filter((c) => c.has_material_change).length;
    $('badgeChanges').textContent = m ? String(m) : '';
  } catch (e) { /* badges are non-critical */ }
}

/* ==========================================================================
   ASSESSMENT POLLING (real backend progress)
   ========================================================================== */
let pollTimer = null;

async function pollAssessment(id, componentId) {
  clearInterval(pollTimer);
  const tick = async () => {
    try {
      const a = state.demoMode ? demoAssessment('running') : await endpoints.assessment(id);
      R.renderAssessment($('assessBody'), a);
      $('assessSub').textContent = 'Status: ' + a.status + (a.current_stage ? ' · ' + a.current_stage : '');
      if (a.status === 'completed') {
        clearInterval(pollTimer); pollTimer = null;
        state.pendingAssessmentId = id;
        /* Auto-advance to the report ONLY if the user is still watching the
           assessment. A deferred navigation must never yank the user away
           from a screen they have moved to in the meantime. */
        setTimeout(() => {
          if (state.view === 'assessment') go('report');
        }, 600);
      } else if (a.status === 'failed') {
        clearInterval(pollTimer); pollTimer = null;
      }
    } catch (e) {
      clearInterval(pollTimer); pollTimer = null;
      const eb = $('assessErr');
      R.clear(eb);
      eb.appendChild(R.errorState(e, () => pollAssessment(id, componentId)));
    }
  };
  await tick();
  pollTimer = setInterval(tick, 1500);
}

/* ==========================================================================
   REVIEW MODAL
   ========================================================================== */
let currentReview = null;
let decisionKind = 'approve';

function openReview(p) {
  currentReview = p;
  decisionKind = 'approve';

  const wrap = R.el('div');
  const info = R.el('div');
  info.style.cssText = 'background:var(--paper);border-radius:10px;padding:14px;margin-bottom:14px';
  info.appendChild(R.el('div', null, p.component_name + ' · v' + p.version_label));
  const rs = R.el('p');
  rs.style.cssText = 'color:var(--slate);font-size:13px;margin-top:6px';
  rs.textContent = p.reason || '';
  info.appendChild(rs);
  if (p.rule_id) { const c = R.el('code', null, p.rule_id); info.appendChild(c); }
  if ((p.added_scopes || []).length) {
    const sc = R.el('div');
    sc.style.marginTop = '10px';
    p.added_scopes.forEach((s) => sc.appendChild(R.el('div', 'perm add', '+ ' + s + ' — NEW')));
    info.appendChild(sc);
  }
  wrap.appendChild(info);

  const lab = R.el('label', null, 'Reason' + (p.requires_reason ? ' (required)' : ' (recommended)'));
  lab.setAttribute('for', 'reasonInput');
  lab.style.cssText = 'display:block;font-weight:600;font-size:14px;margin-bottom:6px';
  wrap.appendChild(lab);

  const ta = R.el('textarea');
  ta.id = 'reasonInput';
  ta.rows = 3;
  ta.placeholder = 'Why are you approving or blocking this?';
  wrap.appendChild(ta);

  const err = R.el('div', 'err-msg');
  err.id = 'reasonErr';
  err.hidden = true;
  wrap.appendChild(err);

  const opts = R.el('div');
  opts.style.cssText = 'display:flex;gap:8px;margin-top:12px;flex-wrap:wrap';
  (p.allowed_decisions || ['approve']).forEach((d) => {
    const b = R.el('button', 'btn btn-secondary btn-sm', d.replace('_', ' '));
    b.addEventListener('click', () => {
      decisionKind = d;
      opts.querySelectorAll('button').forEach((x) => { x.className = 'btn btn-secondary btn-sm'; });
      b.className = 'btn btn-primary btn-sm';
      $('modalSubmit').textContent = d === 'block' ? 'Block this change'
        : d === 'request_changes' ? 'Request changes' : 'Approve change';
    });
    opts.appendChild(b);
  });
  wrap.appendChild(opts);

  openModal('Review decision — ' + p.component_name, wrap, 'Approve change', submitDecision);
}

async function submitDecision() {
  const p = currentReview;
  if (!p) return;
  const ta = $('reasonInput');
  const reason = (ta.value || '').trim();
  const err = $('reasonErr');

  const needsReason = p.requires_reason && decisionKind !== 'approve';
  if (needsReason && reason.length < 10) {
    err.hidden = false;
    err.textContent = 'Please give a reason of at least 10 characters.';
    ta.focus();
    return;
  }

  const btn = $('modalSubmit');
  btn.disabled = true;
  try {
    if (state.demoMode) {
      /* Demo mode refuses mutating actions — it never pretends to persist. */
      closeModal();
      toast('Demo mode — decision not recorded (no backend). Nothing was persisted.');
      return;
    }
    const r = await endpoints.decideReview(p.review_id, { decision: decisionKind, reason });
    closeModal();
    toast('Decision recorded' + (r.baseline_updated ? ' — the baseline was updated.' : '.'));
    loadReviews();
    loadPassport(p.component_id);
    loadAudit();
    refreshBadges();
  } catch (e) {
    err.hidden = false;
    err.textContent = e.status === 403
      ? 'Only a reviewer can decide this. Switch to the Reviewer role and try again.'
      : (e.userMessage || 'Could not record the decision.');
  } finally {
    btn.disabled = false;
  }
}

/* ==========================================================================
   REGISTER FLOW
   ========================================================================== */
const reg = {
  tab: 'mcp', mcpConfig: '', version: '', ecosystem: 'npm',
  pkgName: '', pkgVersion: '', detectChip: 'Not checked yet',
  detectClass: 'pill-unknown', detectTitle: '', mcpError: ''
};

function renderRegisterView() {
  reg.mcpError = '';
  R.renderRegister($('registerBody'), reg, {
    onTab: (t) => { reg.tab = t; reg.mcpError = ''; renderRegisterView(); },
    onMcpInput: (v) => { reg.mcpConfig = v; scheduleDetect(); },
    onMcpFile: (v) => { reg.mcpConfig = v; scheduleDetect(); },
    onVersion: (v) => { reg.version = v; },
    onEcosystem: (v) => { reg.ecosystem = v; },
    onPkgName: (v) => { reg.pkgName = v; },
    onPkgVersion: (v) => { reg.pkgVersion = v; },
    onCancel: () => go('components'),
    onSubmit: submitRegistration
  });
}

let detectTimer = null;
function scheduleDetect() {
  clearTimeout(detectTimer);
  const chip = $('detectChip');
  /* Clear the previous result immediately. A detection result belongs to the
     text that produced it — showing a stale one would misrepresent what the
     system understands about the current input. */
  if (chip) {
    chip.textContent = 'Checking…';
    chip.className = 'pill pill-unknown';
    chip.title = '';
  }
  reg.detectChip = 'Checking…'; reg.detectClass = 'pill-unknown'; reg.detectTitle = '';
  detectTimer = setTimeout(runDetect, 350);
}

async function runDetect() {
  const src = (reg.mcpConfig || '').trim();
  const chip = $('detectChip');
  if (!chip) return;
  if (!src) {
    chip.textContent = 'Not checked yet'; chip.className = 'pill pill-unknown'; chip.title = '';
    reg.detectChip = 'Not checked yet'; reg.detectClass = 'pill-unknown'; reg.detectTitle = '';
    return;
  }
  const setChip = (text, cls, title) => {
    chip.textContent = text; chip.className = 'pill ' + cls; chip.title = title || '';
    reg.detectChip = text; reg.detectClass = cls; reg.detectTitle = title || '';
  };
  if (state.demoMode) {
    const d = demoDetect(src);
    setChip('✓ Detected: ' + (d.detected_name || d.component_type), 'pill-allow', d.reason || '');
    return;
  }
  try {
    const d = await endpoints.detect(src);
    setChip('✓ Detected: ' + (d.detected_name || d.component_type) +
           (d.detected_version ? ' ' + d.detected_version : ''), 'pill-allow', d.reason || '');
  } catch (e) {
    setChip("We couldn't identify this — you can still continue", 'pill-review', '');
  }
}

async function submitRegistration() {
  reg.mcpError = '';
  let body;
  try {
    if (reg.tab === 'mcp') {
      const src = (reg.mcpConfig || '').trim();
      if (!src) throw { message: 'Paste an MCP configuration first.' };
      let parsed;
      try { parsed = JSON.parse(src); }
      catch (e) { throw { message: 'That is not valid JSON. Check for a missing comma or quote.' }; }
      body = { component_type: 'MCP_SERVER', source: 'mcp-config', mcp_config: parsed };
      if (reg.version && reg.version.trim()) body.submitted_version = reg.version.trim();
    } else {
      if (!reg.pkgName.trim()) throw { message: 'Enter a package name.' };
      if (!reg.pkgVersion.trim()) throw { message: 'Enter the exact package version.' };
      const eco = String(reg.ecosystem || 'pypi').toLowerCase();
      const ctype = eco === 'npm' ? 'NPM_PACKAGE' : 'PYPI_PACKAGE';
      body = {
        component_type: ctype,
        source: reg.pkgName.trim(),
        submitted_version: reg.pkgVersion.trim()
      };
    }
  } catch (e) {
    reg.mcpError = e.message;
    R.setRegisterError($('registerBody'), e.message);
    toast(e.message, true);
    return;
  }

  if (state.demoMode) {
    toast('Demo mode — nothing was registered or persisted (no backend).');
    /* Set the context BEFORE navigating, so the assessment loader renders the
       fixture stages instead of an empty state. */
    state.pendingAssessmentId = 'demo-assessment-0001';
    go('assessment');
    setTimeout(() => {
      if (state.view === 'assessment') go('report');
    }, 1600);
    return;
  }

  try {
    const r = await endpoints.registerComponent(body);
    state.pendingComponentId = r.component_id;
    state.pendingAssessmentId = r.assessment_id;
    toast(r.duplicate ? 'Already registered — showing the existing assessment.' : 'Registered. Assessment queued.');
    go('assessment');
    pollAssessment(r.assessment_id, r.component_id);
    return;
  } catch (e) {
    reg.mcpError = e.userMessage || 'Registration failed';
    R.setRegisterError($('registerBody'), reg.mcpError);
    toast(reg.mcpError, true);
  }
}

/* ==========================================================================
   IMPORT FLOW (project-first primary journey)
   ========================================================================== */
function renderImportView() {
  R.renderImport($('importBody'), state.import, {
    onFiles: handleImportFiles,
    onProjectName: (name) => {
      state.import.projectName = name;
    },
    onSubmit: handleImportSubmit,
    onReset: () => {
      stopImportPoll();
      resetImport();
      renderImportView();
    }
  });
}

let _importPollTimer = null;
let _importPollInFlight = false;

function stopImportPoll() {
  if (_importPollTimer) {
    clearTimeout(_importPollTimer);
    _importPollTimer = null;
  }
  _importPollInFlight = false;
}

function handleImportFiles(files) {
  const err = validateImportFiles(files);
  if (err) {
    state.import.error = err;
    state.import.files = [];
    state.import.file = null;
    state.import.step = 'select';
    renderImportView();
    toast(err, true);
    return;
  }
  state.import.error = null;
  const rawFile = files[0];
  setImportFiles([{ name: rawFile.name, size: rawFile.size, type: rawFile.type }]);
  state.import.file = rawFile;
  if (!state.import.projectName) {
    state.import.projectName = rawFile.name.replace(/\.zip$/i, '');
  }
  renderImportView();
}

function validateImportFiles(files) {
  if (!files || !files.length) return 'Choose one ZIP archive.';
  if (files.length > 1) return 'Upload one ZIP archive at a time.';
  const f = files[0];
  if (!f.name.toLowerCase().endsWith('.zip')) {
    return f.name + ' is not a .zip archive.';
  }
  if (f.size > IMPORT_LIMITS.maxArchiveBytes) {
    return f.name + ' is larger than ' + fmt.bytes(IMPORT_LIMITS.maxArchiveBytes) + '.';
  }
  return null;
}

async function handleImportSubmit() {
  const name = (state.import.projectName || '').trim();
  if (!name) {
    state.import.error = 'Project name is required.';
    renderImportView();
    return;
  }
  if (!state.import.file) {
    state.import.error = 'Choose a valid ZIP archive.';
    renderImportView();
    return;
  }
  stopImportPoll();
  state.import.error = null;
  state.import.step = 'importing';
  state.import.result = null;
  renderImportView();

  const fd = new FormData();
  fd.append('project_name', name);
  fd.append('file', state.import.file, state.import.file.name);

  try {
    const res = await endpoints.importProject(fd);
    state.import.importId = res.import_id;
    state.import.result = res;
    renderImportView();
    scheduleImportPoll(res.import_id);
  } catch (err) {
    state.import.step = 'preview';
    state.import.error = err instanceof ApiError ? err.message : 'Import upload failed.';
    renderImportView();
    toast(state.import.error, true);
  }
}

function scheduleImportPoll(importId) {
  stopImportPoll();
  const tick = async () => {
    if (_importPollInFlight || state.import.importId !== importId) return;
    _importPollInFlight = true;
    try {
      const statusRes = await endpoints.importStatus(importId);
      state.import.result = statusRes;
      if (statusRes.processing_state === 'COMPLETED' || statusRes.processing_state === 'FAILED') {
        state.import.step = 'done';
        stopImportPoll();
        renderImportView();
        if (statusRes.processing_state === 'COMPLETED') {
          refreshBadges();
        }
        return;
      }
      renderImportView();
      _importPollInFlight = false;
      _importPollTimer = setTimeout(tick, 1500);
    } catch (err) {
      _importPollInFlight = false;
      stopImportPoll();
      state.import.error = err instanceof ApiError ? err.message : 'Status polling failed.';
      renderImportView();
    }
  };
  _importPollTimer = setTimeout(tick, 1000);
}

/* ==========================================================================
   DEMO FIXTURES (development only — every payload carries demo:true)
   ========================================================================== */
const MOCK_FP_A = 'sha256:680c339878ec5f1904830612becab6a1e1fc0e802860487aacd424b35cc2ac5d';
const MOCK_FP_B = 'sha256:9ffdba347e93272f6f4cacd25f81cc919db8b7ae50b5781bee45e92a2926d361';
const MOCK_ID = 'demo-component-0001';
const mockIso = (h) => new Date(Date.now() - h * 3600000).toISOString();
const MOCK_SCOPES = [
  { scope: 'repo:read', confidence: 'declared', source: 'manifest', reason: "Operator declared capability 'read_repo'" },
  { scope: 'repo:write', confidence: 'declared', source: 'manifest', reason: "Operator declared capability 'write_repo'" }
];
/* An unmapped capability stays UNKNOWN. We never guess a scope the manifest
   did not declare — this is the UNKNOWN-first-class rule in action. */
const MOCK_UNKNOWN_SCOPES = [
  { scope: 'repo:admin', confidence: 'unknown', reason: 'No manifest declares this capability.' }
];
const MOCK_COVERAGE = { verified_pct: 82, unknown_pct: 18, failed_pct: 0, unknown_reasons: ['Runtime behaviour cannot be observed — static analysis only.'] };
const MOCK_STAGES = [
  { key: 'identify', label: 'Identifying component', status: 'done', detail: 'repo-tools 1.4.2' },
  { key: 'dependencies', label: 'Checking dependencies', status: 'done', detail: '14 packages' },
  { key: 'capabilities', label: 'Checking capabilities', status: 'done', detail: '2 tools' },
  { key: 'permissions', label: 'Checking permissions', status: 'done', detail: '2 scopes derived' },
  { key: 'provenance', label: 'Verifying source', status: 'done', detail: 'Fixture signature matched' },
  { key: 'correlate', label: 'Correlating risks', status: 'done', detail: '18% coverage unknown' },
  { key: 'evaluate', label: 'Applying your policy', status: 'done', detail: 'repo-write-requires-approval' }
];
const MOCK_EVIDENCE = [
  { kind: 'source_integrity', source: 'trustgate', provenance: 'fixture', status: 'verified', hash: MOCK_FP_A, retrieved_at: mockIso(2), data: { signature: 'sha256:9f2c…a41b' } },
  { kind: 'dependencies', source: 'npm', provenance: 'stubbed', status: 'verified', hash: 'b1946ac9…', retrieved_at: mockIso(2), data: { count: 14, critical: 0, high: 1 } },
  { kind: 'osv', source: 'osv', provenance: 'live_external', status: 'verified', hash: '9c1f2a55…', retrieved_at: mockIso(2), data: { findings: 0, queried: 14 } }
];

function demoComponents() {
  return {
    items: [
      { component_id: MOCK_ID, name: 'repo-tools', component_type: 'mcp', source: 'github.com/acme/repo-tools-mcp', current_version: '1.4.2', fingerprint: MOCK_FP_B, verdict: 'review', verdict_rule_id: 'repo-write-requires-approval', scope_summary: ['repo:read', 'repo:write'], has_material_change: true, pending_review: true, last_assessed_at: mockIso(2) },
      { component_id: 'demo-0002', name: 'pdf-parser', component_type: 'package', source: 'npm:pdf-parser', current_version: '4.2.1', fingerprint: 'sha256:11ab44…9c02', verdict: 'allow', verdict_rule_id: 'read-scope-allow', scope_summary: ['fs:read'], has_material_change: false, pending_review: false, last_assessed_at: mockIso(26) },
      { component_id: 'demo-0003', name: 'data-sync-mcp', component_type: 'mcp', source: 'github.com/acme/data-sync', current_version: '1.4.0', fingerprint: 'sha256:55cf19…3e70', verdict: 'block', verdict_rule_id: 'unverified-source', scope_summary: ['repo:read'], has_material_change: false, pending_review: false, last_assessed_at: mockIso(50) }
    ],
    total: 3, limit: 100, offset: 0, demo: true
  };
}
function demoReviews() {
  return {
    pending: [{ review_id: 'demo-review-0001', component_id: MOCK_ID, component_name: 'repo-tools', version_label: '1.4.2', verdict: 'review', rule_id: 'repo-write-requires-approval', reason: 'This version can write to repositories, which requires human approval.', added_scopes: ['repo:write'], removed_scopes: [], requires_reason: true, allowed_decisions: ['approve', 'request_changes', 'block'], waiting_since: mockIso(2), assigned_role: 'reviewer' }],
    decided: [{ review_id: 'demo-review-0002', component_name: 'pdf-parser', version_label: '4.2.1', decision: 'approve', actor: 'reviewer@demo.local', reason: 'Standard parser, no elevated scopes.', decided_at: mockIso(26) }],
    demo: true
  };
}
function demoAudit() {
  return {
    items: [
      { seq: 4, action: 'change_detected', entity_type: 'material_change', entity_id: 'demo-change-0001', component_name: 'repo-tools', actor: 'system', payload: { added_scopes: ['repo:write'] }, prev_hash: '7a2e4410…', hash: '9c1f2a55…', created_at: mockIso(2) },
      { seq: 3, action: 'component_registered', entity_type: 'component', entity_id: MOCK_ID, component_name: 'repo-tools', actor: 'developer@demo.local', payload: { version: '1.4.2' }, prev_hash: 'a1b2c3d4…', hash: '7a2e4410…', created_at: mockIso(2) },
      { seq: 2, action: 'assessment_completed', entity_type: 'assessment', entity_id: 'demo-assessment-0001', component_name: 'pdf-parser', actor: 'system', payload: { verdict: 'allow' }, prev_hash: 'f0e1d2c3…', hash: 'a1b2c3d4…', created_at: mockIso(26) }
    ],
    total: 3, limit: 100, offset: 0,
    chain: { valid: true, length: 3, checked_up_to_seq: 3, broken_at_seq: null, verified_at: mockIso(0) },
    demo: true
  };
}
function demoOverview() {
  const comps = demoComponents();
  return {
    counts: { allow: 1, review: 1, block: 1, total: 3 },
    attention: [
      { title: 'Material change — repo-tools v1.4.2', reason: 'Permissions expanded: read-only → read + write. Reassessment required.', severity: 'critical', cta: 'Review this change', view: 'change', component_id: MOCK_ID },
      { title: '1 review waiting for a human decision', reason: 'repo-tools-mcp permission expansion · Waiting 2 hours', severity: 'warning', cta: 'Open Reviews', view: 'reviews' }
    ],
    recent_activity: [
      { summary: 'repo-tools-mcp changed to v1.4.2', created_at: mockIso(2) },
      { summary: 'pdf-parser allowed', created_at: mockIso(26) }
    ],
    demo: true
  };
}
function demoPassport() {
  return {
    identity: { component_id: MOCK_ID, name: 'repo-tools', component_type: 'mcp', source: 'github.com/acme/repo-tools-mcp', component_key: 'sha256:demo…0001', created_at: mockIso(30) },
    current_version: { version_id: 'demo-version-0001', version_label: '1.4.2', fingerprint: MOCK_FP_B, created_at: mockIso(2), input_form: 'manifest', assessment_id: 'demo-assessment-0001' },
    versions: [
      { version_id: 'demo-version-0001', version_label: '1.4.2', fingerprint: MOCK_FP_B, is_baseline: false, created_at: mockIso(2) },
      { version_id: 'demo-version-0000', version_label: '1.4.1', fingerprint: MOCK_FP_A, is_baseline: true, created_at: mockIso(30) }
    ],
    baseline: { version_id: 'demo-version-0000', version_label: '1.4.1', fingerprint: MOCK_FP_A, approved_by: 'reviewer@demo.local', approved_at: mockIso(28), superseded: false },
    scopes: MOCK_SCOPES, unknown_scopes: MOCK_UNKNOWN_SCOPES,
    dependencies: { count: 14, critical: 0, high: 1, packages: [] },
    evidence: MOCK_EVIDENCE, coverage: MOCK_COVERAGE,
    current_decision: { verdict: 'review', rule_id: 'repo-write-requires-approval', reason: 'This version can write to repositories, which requires human approval.', actor: 'system', created_at: mockIso(2), requires_human_approval: true },
    decisions: [
      { verdict: 'review', rule_id: 'repo-write-requires-approval', source: 'system', actor: 'system', created_at: mockIso(2), reason: 'This version can write to repositories, which requires human approval.' },
      { verdict: 'allow', rule_id: 'read-scope-allow', source: 'system', actor: 'system', created_at: mockIso(30), reason: 'All mandatory evidence present and no write scope.' }
    ],
    review: { pending: true, review_id: 'demo-review-0001', required_reason: true, allowed_decisions: ['approve', 'request_changes', 'block'] },
    audit: [{ seq: 4, action: 'change_detected', actor: 'system', created_at: mockIso(2), hash: '9c1f2a55…' }],
    demo: true
  };
}
function demoChanges() {
  return {
    material_changes: [{
      id: 'demo-change-0001', materiality: 'material',
      from_version: '1.4.1', to_version: '1.4.2',
      from_fingerprint: MOCK_FP_A, to_fingerprint: MOCK_FP_B,
      before_scopes: ['repo:read'], after_scopes: ['repo:read', 'repo:write'],
      added_scopes: ['repo:write'], removed_scopes: [],
      changed_fields: ['scopes', 'version_label'], identity_changed: false,
      why_it_matters: 'This version can modify repositories. Your previous approval only covered reading them.',
      reassessment_id: 'demo-assessment-0001', detected_at: mockIso(2), component_id: MOCK_ID
    }],
    demo: true
  };
}
function demoAssessment(status) {
  const running = status === 'running';
  return {
    assessment_id: 'demo-assessment-0001', component_id: MOCK_ID, version_id: 'demo-version-0001',
    status: running ? 'running' : 'completed', progress: running ? 43 : 100,
    current_stage: running ? 'permissions' : null,
    stages: MOCK_STAGES,
    verdict: 'review', verdict_label: 'Needs review — permissions have expanded since approval',
    verdict_rule_id: 'repo-write-requires-approval',
    verdict_reason: 'This version can write to repositories, which requires human approval.',
    requires_human_approval: true,
    coverage: MOCK_COVERAGE,
    scopes: MOCK_SCOPES, unknown_scopes: MOCK_UNKNOWN_SCOPES,
    evidence: MOCK_EVIDENCE, findings: [],
    explanation: { text: 'This update gives the tool more power than you approved. The decision above comes from policy checks, not from AI.', source: 'template', is_ai: false },
    fingerprint: MOCK_FP_B, demo: true
  };
}
function demoDetect(src) {
  try {
    const parsed = JSON.parse(src);
    if (parsed && parsed.mcpServers) {
      const names = Object.keys(parsed.mcpServers);
      return { component_type: 'mcp', input_form: 'mcp_config', confidence: 'high', detected_name: names[0] || 'mcp-server', detected_version: null, ecosystem: null, reason: "Input contains a top-level 'mcpServers' object." };
    }
    if (parsed && parsed.capabilities) {
      return { component_type: 'mcp', input_form: 'manifest', confidence: 'high', detected_name: parsed.server || 'mcp-server', detected_version: parsed.version || null, ecosystem: null, reason: 'Input contains a capability manifest.' };
    }
  } catch (e) { /* not JSON */ }
  const m = src.trim().match(/^([\w.-]+):([\w.-]+)@(.+)$/);
  if (m) return { component_type: 'package', input_form: 'package', confidence: 'high', detected_name: m[2], detected_version: m[3], ecosystem: m[1], reason: 'Input matches ecosystem:name@version.' };
  return { component_type: 'mcp', input_form: 'mcp_config', confidence: 'low', detected_name: 'mcp-server', detected_version: null, ecosystem: null, reason: 'Could not identify confidently.' };
}

/* ==========================================================================
   BOOT
   ========================================================================== */
document.addEventListener('DOMContentLoaded', async () => {
  /* nav wiring */
  document.querySelectorAll('[data-view]').forEach((b) =>
    b.addEventListener('click', () => go(b.dataset.view)));
  $('btnImportTop').addEventListener('click', () => go('import'));
  $('btnImportComp').addEventListener('click', () => go('import'));
  $('btnRegisterTop').addEventListener('click', () => go('register'));
  $('btnRegisterComp').addEventListener('click', () => go('register'));
  const signOutBtn = $('btnSignOut');
  if (signOutBtn) {
    signOutBtn.addEventListener('click', () => {
      clearSession();
      renderSession();
      renderLoginScreen();
    });
  }
  $('modalCancel').addEventListener('click', closeModal);
  $('modalBg').addEventListener('click', (e) => { if (e.target === $('modalBg')) closeModal(); });

  /* backend probe FIRST, so the first render is never a raw error */
  const online = await probeBackend();
  state.backendOnline = online;
  state.probeDone = true;
  if (!online) enableDemoMode();

  const authed = await ensureSession();
  if (!authed && !state.demoMode) {
    renderLoginScreen();
    return;
  }
  renderRegisterView();
  loadOverview();
  refreshBadges();
});

/* expose a tiny surface for the browser test harness */
window.__trustgate = {
  go, state, endpoints, toast,
  /* Test/support hook: clear the current component/assessment context so a
     view falls back to its honest chooser instead of stale data. */
  clearContext() {
    state.pendingComponentId = null;
    state.pendingAssessmentId = null;
  }
};
