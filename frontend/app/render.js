/* ============================================================================
 * TrustGate AI — render functions
 * Owner: Dheeraj Dewoolkar (Frontend)
 *
 * Every render function receives data that came from a real API response
 * (or, in demo mode only, a labelled fixture). All server-supplied text is
 * written with textContent / createElement — NEVER innerHTML. A CI scan
 * fails the build if innerHTML is assigned a non-literal value.
 * ========================================================================== */

import { fmt, detectFileType, IMPORT_LIMITS } from './format.js';
import { state } from './state.js';

/* ---------- DOM helpers ---------- */

export function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

export function clear(node) {
  while (node && node.firstChild) node.removeChild(node.firstChild);
  return node;
}

function appendAll(parent, nodes) {
  (nodes || []).forEach((n) => n && parent.appendChild(n));
  return parent;
}

/* ---------- shared states ---------- */

export function skeletonList(n = 4, host) {
  const f = el('div');
  for (let i = 0; i < n; i++) {
    const s = el('div', 'skel');
    s.style.width = (95 - i * 9) + '%';
    f.appendChild(s);
  }
  if (host) { clear(host); host.appendChild(f); }
  return f;
}

export function emptyState(title, msg, btnLabel, onClick) {
  const card = el('div', 'card');
  const s = el('div', 'state');
  s.appendChild(el('h3', null, title));
  s.appendChild(el('p', null, msg));
  if (btnLabel) {
    const b = el('button', 'btn btn-primary', btnLabel);
    if (onClick) b.addEventListener('click', onClick);
    s.appendChild(b);
  }
  card.appendChild(s);
  return card;
}

export function errorState(err, retry) {
  const card = el('div', 'card');
  const b = el('div', 'err-box');
  const code = err && err.code ? err.code : 'Error';
  const friendly = /^HTTP_\d+$/.test(code) ? 'The server could not complete this request.' : code;
  b.appendChild(el('b', null, friendly));
  b.appendChild(document.createTextNode((err && err.userMessage) || 'Something went wrong.'));
  if (err && err.detail && typeof err.detail === 'object') {
    const d = el('div', null, Object.entries(err.detail).map(([k, v]) => k + ': ' + v).join(' · '));
    d.style.marginTop = '4px';
    b.appendChild(d);
  }
  card.appendChild(b);
  if (retry) {
    const btn = el('button', 'btn btn-secondary btn-sm', 'Try again');
    btn.addEventListener('click', retry);
    card.appendChild(btn);
  }
  return card;
}

export function loadingState(host, msg) {
  const card = el('div', 'card');
  card.appendChild(el('p', null, msg || 'Loading…'));
  if (host) { clear(host); host.appendChild(card); }
  return card;
}

/* ---------- shared components ---------- */

export function verdictPill(v) {
  const map = {
    allow: ['pill pill-allow', '✓ ' + fmt.verdictLabel('allow')],
    review: ['pill pill-review', '⚠ ' + fmt.verdictLabel('review')],
    block: ['pill pill-block', '⛔ ' + fmt.verdictLabel('block')]
  };
  const m = map[v] || ['pill pill-unknown', '— Not assessed'];
  return el('span', m[0], m[1]);
}

export function provBadge(p) {
  const map = {
    live_external: 'prov-live', fixture: 'prov-fixture',
    stubbed: 'prov-stub', unknown: 'prov-unk'
  };
  const b = el('span', 'prov ' + (map[p] || 'prov-unk'));
  b.textContent = fmt.provenanceLabel(p);
  b.title = 'Evidence provenance: ' + fmt.provenanceLabel(p);
  return b;
}

/**
 * Evidence status — verified / unknown / failed.
 *
 * This is NOT a verdict. It says whether the check itself completed.
 * A 'failed' check and an 'unknown' check are both different from
 * 'verified', and both must be visible: a failed piece of evidence
 * rendered with the same badge as a verified one would misrepresent
 * what the system actually observed.
 *
 * An absent status renders as 'unknown', never as 'verified'.
 */
export function evidenceStatusBadge(s) {
  const map = {
    verified: ['ev-verified', '✓ Verified'],
    failed:   ['ev-failed',   '✗ Check failed'],
    unknown:  ['ev-unknown',  '— Unknown']
  };
  const m = map[s] || map.unknown;
  const b = el('span', 'ev-status ' + m[0]);
  b.textContent = m[1];
  b.title = 'Evidence status — whether the check completed. Not a verdict.';
  return b;
}

export function scopeLine(scope) {
  const conf = scope.confidence || 'unknown';
  const p = el('div', 'perm ' + (conf === 'unknown' ? 'unk' : 'same'));
  p.appendChild(el('span', 'mono', scope.scope || '—'));
  const c = el('span', 'prov ' + (conf === 'declared' ? 'prov-live' : conf === 'inferred' ? 'prov-fixture' : 'prov-unk'));
  c.textContent = fmt.scopeConfidence(conf);
  p.appendChild(c);
  if (scope.reason) {
    const r = el('small', null, ' — ' + scope.reason);
    r.style.color = 'var(--muted)';
    p.appendChild(r);
  }
  return p;
}

export function coverageBar(coverage) {
  const p = fmt.coverageParts(coverage);
  const wrap = el('div');
  const bar = el('div', 'coverage');
  const v = el('div', 'cov-ok'); v.style.width = p.verified + '%'; bar.appendChild(v);
  const u = el('div', 'cov-unk'); u.style.width = p.unknown + '%'; bar.appendChild(u);
  const f = el('div', 'cov-fail'); f.style.width = p.failed + '%'; bar.appendChild(f);
  wrap.appendChild(bar);
  const lg = el('div', 'legend');
  [['Verified', 'var(--teal)'], ['Unknown', '#CBD5E1'], ['Failed', 'var(--red)']].forEach(([t, c]) => {
    const s = el('span'); const i = el('i'); i.style.background = c;
    s.appendChild(i); s.appendChild(document.createTextNode(' ' + t)); lg.appendChild(s);
  });
  wrap.appendChild(lg);
  const reasons = (coverage && coverage.unknown_reasons) || [];
  if (reasons.length) {
    const ul = el('ul');
    ul.style.cssText = 'margin:12px 0 0;padding-left:18px;color:var(--slate);font-size:13px';
    reasons.forEach((r) => ul.appendChild(el('li', null, r)));
    wrap.appendChild(ul);
  }
  return wrap;
}

export function scopeDiff(beforeScopes, afterScopes, added, removed) {
  const wrap = el('div');
  (beforeScopes || []).forEach((s) => wrap.appendChild(el('div', 'perm same', s)));
  (added || []).forEach((s) => wrap.appendChild(el('div', 'perm add', '+ ' + s + ' — NEW')));
  (removed || []).forEach((s) => wrap.appendChild(el('div', 'perm rem', '− ' + s)));
  (afterScopes || []).forEach((s) => {
    if (!(beforeScopes || []).includes(s)) wrap.appendChild(el('div', 'perm same', s));
  });
  if (!wrap.childNodes.length) wrap.appendChild(el('div', 'perm same', 'No scopes'));
  return wrap;
}

/* ==========================================================================
   S1 — OVERVIEW
   NOTE: GET /api/overview is NOT in the frozen 12-endpoint contract.
   The Overview therefore derives honestly from list endpoints, and every
   aggregate card is labelled with its scope. See docs/FRONTEND_IMPLEMENTATION.md
   §Contract Gaps, Gap G1.
   ========================================================================== */

export function renderOverview(host, data, onNavigate) {
  clear(host);
  const stack = el('div', 'stack');

  /* attention — derived from pending reviews + material changes in list data */
  const attention = el('div', 'stack');
  (data.attention || []).forEach((a) => {
    const c = el('div', 'card attention' + (a.severity === 'critical' ? ' crit' : ''));
    const r = el('div', 'att-row');
    const left = el('div');
    left.appendChild(el('h3', null, a.title));
    left.appendChild(el('p', null, a.reason));
    r.appendChild(left);
    const b = el('button', 'btn btn-primary btn-sm', a.cta || 'Open');
    if (onNavigate) b.addEventListener('click', () => onNavigate(a.view, { componentId: a.component_id }));
    r.appendChild(b);
    c.appendChild(r);
    attention.appendChild(c);
  });
  stack.appendChild(attention);

  /* counts — each card states its own scope so nothing overclaims */
  const grid = el('div', 'grid4');
  const scopeNote = 'scope: components in the current list page';
  [
    ['allow', '✓ Allowed', 'var(--teal-d)'],
    ['review', '⚠ Needs review', 'var(--amber)'],
    ['block', '⛔ Blocked', 'var(--red)'],
    ['total', 'Components', 'var(--ink)']
  ].forEach(([k, l, colour]) => {
    const card = el('div', 'card');
    const n = el('div', 'stat-num', data.counts[k] !== undefined ? data.counts[k] : 0);
    n.style.color = colour;
    card.appendChild(n);
    card.appendChild(el('div', 'stat-lbl', l));
    const note = el('div', 'stat-lbl', scopeNote);
    note.style.fontSize = '11px';
    card.appendChild(note);
    grid.appendChild(card);
  });
  stack.appendChild(grid);

  /* recent activity — from the audit list */
  const g2 = el('div', 'grid2');
  const act = el('div', 'card');
  act.appendChild(el('h3', null, 'Recent decisions'));
  const al = el('div');
  al.style.cssText = 'font-size:14px;color:var(--slate);margin-top:8px';
  if (!(data.recent_activity || []).length) {
    al.textContent = 'No decisions recorded yet.';
  } else {
    (data.recent_activity || []).forEach((a) => {
      const line = el('div', null, '• ' + a.summary + ' — ' + fmt.ago(a.created_at));
      line.style.marginBottom = '4px';
      al.appendChild(line);
    });
  }
  act.appendChild(al);

  const qa = el('div', 'card');
  qa.appendChild(el('h3', null, 'Quick actions'));
  const qb = el('div');
  qb.style.cssText = 'display:flex;gap:10px;flex-wrap:wrap;margin-top:10px';
  [['Import a project', 'import'], ['Register a component', 'register'],
   ['Open reviews', 'reviews']].forEach(([l, v]) => {
    const b = el('button', 'btn btn-secondary btn-sm', l);
    if (onNavigate) b.addEventListener('click', () => onNavigate(v));
    qb.appendChild(b);
  });
  qa.appendChild(qb);
  g2.appendChild(act); g2.appendChild(qa);
  stack.appendChild(g2);

  host.appendChild(stack);
  return stack;
}

/* ==========================================================================
   S2 — COMPONENTS
   ========================================================================== */

export function renderComponents(host, data, onOpen, onFilter) {
  clear(host);
  const card = el('div', 'card');
  card.style.padding = '0';
  card.style.overflow = 'auto';

  const items = data.items || [];
  if (!items.length) {
    host.appendChild(emptyState(
      'No components yet',
      'Import a project or register a component to get a real security decision.',
      'Import a project',
      () => onFilter && onFilter('import')
    ));
    return;
  }

  const tbl = el('table');
  const thead = el('thead'); const hr = el('tr');
  ['Component', 'Type', 'Version', 'Verdict', 'Last checked', ''].forEach((h) => hr.appendChild(el('th', null, h)));
  thead.appendChild(hr); tbl.appendChild(thead);
  const tb = el('tbody');

  items.forEach((c) => {
    const tr = el('tr', 'clickable');
    const nameTd = el('td');
    nameTd.appendChild(el('b', null, c.name || c.display_source || c.component_key || 'Unknown'));
    const src = el('div', null, c.source || c.component_key || '');
    src.style.cssText = 'color:var(--muted);font-size:12px';
    nameTd.appendChild(src);
    tr.appendChild(nameTd);
    const typeLabel = (c.component_type === 'mcp' || c.component_type === 'MCP_SERVER')
      ? 'MCP server'
      : (c.component_type || 'Package');
    tr.appendChild(el('td', null, typeLabel));
    tr.appendChild(el('td', 'mono', c.current_version || (c.current_version_id ? String(c.current_version_id).slice(0, 8) : 'Version unavailable')));
    const vt = el('td');
    vt.appendChild(c.verdict ? verdictPill(c.verdict) : el('span', 'pill', 'Not assessed'));
    tr.appendChild(vt);
    tr.appendChild(el('td', null, c.last_assessed_at ? fmt.ago(c.last_assessed_at) : '—'));
    tr.appendChild(el('td', null, '→'));
    if (onOpen) tr.addEventListener('click', () => onOpen(c.component_id || c.id));
    tb.appendChild(tr);
  });

  tbl.appendChild(tb); card.appendChild(tbl); host.appendChild(card);

  /* pagination */
  if (data.total !== undefined && data.limit) {
    const p = el('div', 'card');
    p.style.cssText = 'display:flex;justify-content:space-between;align-items:center;margin-top:12px';
    const left = el('span', null, 'Showing ' + (data.items || []).length + ' of ' + data.total);
    left.style.color = 'var(--muted)'; left.style.fontSize = '13px';
    p.appendChild(left);
    const right = el('div'); right.style.cssText = 'display:flex;gap:8px';
    const prev = el('button', 'btn btn-secondary btn-sm', 'Previous');
    prev.disabled = (data.offset || 0) <= 0;
    if (onFilter) prev.addEventListener('click', () => onFilter('page', Math.max(0, (data.offset || 0) - (data.limit || 50))));
    const next = el('button', 'btn btn-secondary btn-sm', 'Next');
    next.disabled = ((data.offset || 0) + (data.limit || 50)) >= data.total;
    if (onFilter) next.addEventListener('click', () => onFilter('page', (data.offset || 0) + (data.limit || 50)));
    right.appendChild(prev); right.appendChild(next);
    p.appendChild(right); host.appendChild(p);
  }
  return card;
}

/* ==========================================================================
   S3 — IMPORT PROJECT  (primary journey, v1.0 blueprint)
   ========================================================================== */

export function renderImport(host, imp, handlers) {
  clear(host);
  const stack = el('div', 'stack');

  const card = el('div', 'card');
  card.appendChild(el('h3', null, 'Import a project'));
  card.appendChild(el('p', null,
    'Upload a project archive or supported manifests. We read what you supply, build a component inventory, and assess each one. We never install or run your code.'));

  const limits = el('p', null,
    'Accepted: ZIP archive · package.json / package-lock.json · yarn.lock · pnpm-lock.yaml · ' +
    'pyproject.toml · requirements.txt · poetry.lock · Pipfile.lock · mcp.json · MCP tools manifest · CycloneDX SBOM');
  limits.style.cssText = 'color:var(--muted);font-size:13px;margin:8px 0 4px';
  card.appendChild(limits);

  const lim = el('p', null,
    'Limits: up to ' + IMPORT_LIMITS.maxFiles + ' files, ' +
    fmt.bytes(IMPORT_LIMITS.maxArchiveBytes) + ' per archive, ' +
    fmt.bytes(IMPORT_LIMITS.maxFileBytes) + ' per file, ' +
    fmt.bytes(IMPORT_LIMITS.maxTotalExpandedBytes) + ' total once expanded.');
  lim.style.cssText = 'color:var(--muted);font-size:12px;margin-bottom:4px';
  card.appendChild(lim);

  const bomb = el('p', null,
    'Archives that expand more than ' + IMPORT_LIMITS.maxCompressionRatio +
    ':1 are rejected — this is how we stop a small file from unpacking into something enormous.');
  bomb.style.cssText = 'color:var(--muted);font-size:12px;margin-bottom:14px';
  card.appendChild(bomb);

  /* dropzone */
  const dz = el('div', 'dropzone');
  dz.setAttribute('tabindex', '0');
  dz.setAttribute('role', 'button');
  dz.setAttribute('aria-label', 'Choose a project archive or manifest file');
  dz.appendChild(el('div', 'dz-icon', '⇪'));
  dz.appendChild(el('h3', null, 'Drop your project here'));
  dz.appendChild(el('p', null, 'or click to choose a file'));

  const input = el('input');
  input.type = 'file';
  input.multiple = false;
  input.accept = '.zip,application/zip';
  input.style.display = 'none';
  input.id = 'importFileInput';
  /* Visually hidden, but it must still carry an accessible name so screen
     readers announce what the control is. It is NOT aria-hidden: the dropzone
     is a convenience proxy, and hiding this would leave the real input
     unnamed for anyone who reaches it directly. */
  input.setAttribute('aria-label', 'Choose a project archive or manifest file');
  dz.appendChild(input);

  const browse = el('button', 'btn btn-secondary btn-sm', 'Choose file');
  dz.appendChild(browse);

  const openPicker = () => input.click();
  dz.addEventListener('click', (e) => { if (e.target !== browse) openPicker(); });
  browse.addEventListener('click', (e) => { e.stopPropagation(); openPicker(); });
  dz.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openPicker(); }
  });
  input.addEventListener('change', () => {
    if (handlers.onFiles && input.files) handlers.onFiles(Array.from(input.files));
  });

  /* drag and drop */
  ['dragenter', 'dragover'].forEach((ev) => dz.addEventListener(ev, (e) => {
    e.preventDefault(); e.stopPropagation();
    dz.classList.add('over');
  }));
  ['dragleave', 'drop'].forEach((ev) => dz.addEventListener(ev, (e) => {
    e.preventDefault(); e.stopPropagation();
    if (ev === 'dragleave' && dz.contains(e.relatedTarget)) return;
    dz.classList.remove('over');
  }));
  dz.addEventListener('drop', (e) => {
    const dt = e.dataTransfer;
    if (!dt) return;
    const files = Array.from(dt.files || []);
    if (files.length && handlers.onFiles) handlers.onFiles(files);
  });

  card.appendChild(dz);

  /* file inventory (client-side hint only) */
  if (imp.files && imp.files.length) {
    const list = el('div', 'filelist');
    imp.files.forEach((f) => {
      const row = el('div', 'fileitem');
      const left = el('div');
      left.appendChild(el('div', 'fname', f.name));
      const t = detectFileType(f.name);
      const meta = el('div', 'fmeta');
      meta.textContent = t.known ? t.label : 'Unrecognised — will be reported as unsupported';
      left.appendChild(meta);
      row.appendChild(left);
      row.appendChild(el('span', 'fmeta', fmt.bytes(f.size)));
      list.appendChild(row);
    });
    card.appendChild(list);

    const note = el('div', 'contract-note');
    note.appendChild(el('b', null, 'These labels are a local hint only. Final detection happens on the server. '));
    note.appendChild(document.createTextNode(
      'The backend re-detects every file by content signature, not extension, and reports unsupported files as warnings rather than dropping them.'));
    card.appendChild(note);
  }

  if (imp.error) {
    const eb = el('div', 'err-box');
    eb.style.marginTop = '14px';
    eb.appendChild(el('b', null, 'That file could not be accepted'));
    eb.appendChild(document.createTextNode(' ' + imp.error));
    card.appendChild(eb);
  }

  stack.appendChild(card);

  /* contract notice — the import endpoint is not yet frozen */
  const notice = el('div', 'card');
  notice.style.borderLeft = '4px solid var(--amber)';
  notice.appendChild(el('h3', null, 'Import endpoint awaiting backend implementation'));
  const np = el('p', null,
    'The import contract has been agreed and signed off, and the upload, validation and inventory experience is ' +
    'built and ready. The submit button stays disabled until the backend implements the project-import endpoints. ' +
    'Nothing is sent to the server in the meantime, and no result is simulated.');
  np.style.cssText = 'color:var(--slate);font-size:14px;margin:6px 0 12px';
  notice.appendChild(np);

  const formCard = el('div', 'card');
  const nameLabel = el('label', null, 'Project name *');
  nameLabel.style.cssText = 'display:block;font-size:13px;font-weight:600;margin-bottom:6px';
  const nameInput = el('input', 'input');
  nameInput.type = 'text';
  nameInput.placeholder = 'e.g. my-mcp-service';
  nameInput.value = imp.projectName || '';
  nameInput.style.cssText = 'width:100%;max-width:420px;margin-bottom:12px';
  nameInput.addEventListener('input', () => {
    if (handlers.onProjectName) handlers.onProjectName(nameInput.value);
    submitBtn.disabled = !nameInput.value.trim() || !imp.file || imp.step === 'importing';
  });
  formCard.appendChild(nameLabel);
  formCard.appendChild(nameInput);

  const btnRow = el('div');
  btnRow.style.cssText = 'display:flex;gap:8px;align-items:center';
  const submitBtn = el('button', 'btn btn-primary', imp.step === 'importing' ? 'Importing…' : 'Import project');
  submitBtn.disabled = !(imp.projectName || '').trim() || !imp.file || imp.step === 'importing';
  submitBtn.addEventListener('click', () => { if (handlers.onSubmit) handlers.onSubmit(); });
  btnRow.appendChild(submitBtn);

  if (imp.importId || imp.file) {
    const resetBtn = el('button', 'btn btn-secondary btn-sm', 'Reset');
    resetBtn.addEventListener('click', () => { if (handlers.onReset) handlers.onReset(); });
    btnRow.appendChild(resetBtn);
  }
  formCard.appendChild(btnRow);
  stack.appendChild(formCard);

  if (imp.result) {
    const res = imp.result;
    const resCard = el('div', 'card');
    resCard.appendChild(el('h3', null, 'Import status: ' + (res.processing_state || 'UNKNOWN') + (res.result_status ? ' (' + res.result_status + ')' : '')));
    if (res.import_id) resCard.appendChild(el('p', null, 'Import ID: ' + res.import_id));
    if (res.project && res.project.name) {
      resCard.appendChild(el('p', null, 'Project: ' + res.project.name + ' · Ecosystems: ' + ((res.project.detected_ecosystems || []).join(', ') || 'none')));
    }
    if (Array.isArray(res.components)) {
      resCard.appendChild(el('p', null, 'Components: ' + res.components.length + ' · Dependency edges: ' + (Array.isArray(res.dependency_edges) ? res.dependency_edges.length : 0)));
    }
    if (Array.isArray(res.detected_files) && res.detected_files.length) {
      resCard.appendChild(el('p', null, 'Detected files (' + res.detected_files.length + '):'));
      const detList = el('ul');
      res.detected_files.forEach((f) => {
        const label = typeof f === 'string'
          ? f
          : [f.path || f.file_path || '(unknown)', f.file_type || f.parser, f.status].filter(Boolean).join(' · ');
        detList.appendChild(el('li', null, label));
      });
      resCard.appendChild(detList);
    }
    if (Array.isArray(res.unsupported_files) && res.unsupported_files.length) {
      resCard.appendChild(el('p', null, 'Unsupported files (' + res.unsupported_files.length + '):'));
      const unsupList = el('ul');
      res.unsupported_files.forEach((f) => {
        const label = typeof f === 'string'
          ? f
          : [f.path || f.file_path || '(unknown)', f.reason || f.message].filter(Boolean).join(' — ');
        unsupList.appendChild(el('li', null, label));
      });
      resCard.appendChild(unsupList);
    }
    if (Array.isArray(res.warnings) && res.warnings.length) {
      const warnList = el('ul');
      res.warnings.forEach((w) => warnList.appendChild(el('li', null, (w.code ? '[' + w.code + '] ' : '') + (w.message || String(w)))));
      resCard.appendChild(warnList);
    }
    stack.appendChild(resCard);
  }

  host.appendChild(stack);
  return stack;
}

/* ==========================================================================
   S4 — REGISTER (secondary/manual path)
   ========================================================================== */

export function renderRegister(host, model, handlers) {
  clear(host);
  const card = el('div', 'card');
  /* The form is rebuilt only when the tab changes. Validation errors and
     detection results are updated IN PLACE, so the developer never loses
     their caret position or their typed text mid-edit. */

  const tabs = el('div', 'tabs');
  tabs.setAttribute('role', 'tablist');
  const mkTab = (id, label, key) => {
    const b = el('button', 'tab' + (model.tab === key ? ' active' : ''), label);
    b.id = 'tab-' + key;
    b.setAttribute('role', 'tab');
    b.setAttribute('aria-selected', model.tab === key ? 'true' : 'false');
    b.addEventListener('click', () => handlers.onTab && handlers.onTab(key));
    return b;
  };
  tabs.appendChild(mkTab('mcp', 'MCP server', 'mcp'));
  tabs.appendChild(mkTab('package', 'Software package', 'package'));
  card.appendChild(tabs);

  if (model.tab === 'mcp') {
    const f = el('div', 'field');
    const lab = el('label', null, 'MCP configuration');
    lab.setAttribute('for', 'mcpConfig');
    f.appendChild(lab);
    const ta = el('textarea');
    ta.id = 'mcpConfig';
    ta.spellcheck = false;
    ta.value = model.mcpConfig || '';
    ta.placeholder = '{"mcpServers": {"repo-tools": {"command": "npx", "args": ["-y", "repo-tools-mcp"]}}}';
    ta.addEventListener('input', () => handlers.onMcpInput && handlers.onMcpInput(ta.value));
    f.appendChild(ta);

    const row = el('div', 'file-row');
    const file = el('input');
    file.type = 'file';
    file.accept = '.json,application/json';
    file.setAttribute('aria-label', 'Upload MCP configuration file');
    file.addEventListener('change', () => {
      if (file.files && file.files[0] && handlers.onMcpFile) {
        const r = new FileReader();
        r.onload = () => { ta.value = r.result; handlers.onMcpInput && handlers.onMcpInput(ta.value); };
        r.readAsText(file.files[0]);
      }
    });
    row.appendChild(file);
    const chip = el('span', 'pill ' + (model.detectClass || 'pill-unknown'),
                    model.detectChip || 'Not checked yet');
    chip.id = 'detectChip';
    chip.title = model.detectTitle || '';
    row.appendChild(chip);
    f.appendChild(row);

    const help = el('div', 'help', 'Paste the JSON from your MCP client, or upload the file. We never run it — we only read what it declares.');
    f.appendChild(help);
    if (model.mcpError) {
      const e = el('div', 'err-msg', model.mcpError);
      e.id = 'mcpConfigErr'; e.hidden = false;
      f.appendChild(e);
    }
    card.appendChild(f);

    const fv = el('div', 'field');
    const lab2 = el('label', null, 'Version label (optional)');
    lab2.setAttribute('for', 'mcpVersion');
    fv.appendChild(lab2);
    const vi = el('input');
    vi.id = 'mcpVersion'; vi.value = model.version || '';
    vi.placeholder = '1.4.1';
    vi.addEventListener('input', () => handlers.onVersion && handlers.onVersion(vi.value));
    fv.appendChild(vi);
    fv.appendChild(el('div', 'help', 'If your config declares a version, we use it. Otherwise you can label this submission.'));
    card.appendChild(fv);
  } else {
    const grid = el('div', 'grid2');
    const fe = el('div', 'field');
    const le = el('label', null, 'Ecosystem'); le.setAttribute('for', 'pkgEco');
    fe.appendChild(le);
    const se = el('select'); se.id = 'pkgEco';
    ['npm', 'PyPI'].forEach((x) => {
      const o = el('option', null, x); o.value = x; se.appendChild(o);
    });
    se.value = model.ecosystem || 'npm';
    se.addEventListener('change', () => handlers.onEcosystem && handlers.onEcosystem(se.value));
    fe.appendChild(se);
    grid.appendChild(fe);

    const fn = el('div', 'field');
    const ln = el('label', null, 'Package name'); ln.setAttribute('for', 'pkgName');
    fn.appendChild(ln);
    const inn = el('input'); inn.id = 'pkgName'; inn.value = model.pkgName || '';
    inn.placeholder = 'pdf-parser';
    inn.addEventListener('input', () => handlers.onPkgName && handlers.onPkgName(inn.value));
    fn.appendChild(inn);
    fn.appendChild(el('div', 'help', 'Name only. Do not enter a version range — we need the exact installed version.'));
    grid.appendChild(fn);
    card.appendChild(grid);

    const fv = el('div', 'field');
    const lv = el('label', null, 'Exact version'); lv.setAttribute('for', 'pkgVersion');
    fv.appendChild(lv);
    const iv = el('input'); iv.id = 'pkgVersion'; iv.value = model.pkgVersion || '';
    iv.placeholder = '4.2.1';
    iv.addEventListener('input', () => handlers.onPkgVersion && handlers.onPkgVersion(iv.value));
    fv.appendChild(iv);
    card.appendChild(fv);
  }

  /* what will be checked */
  const fw = el('div', 'field');
  fw.appendChild(el('label', null, 'What will be checked'));
  const chips = el('div');
  chips.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap';
  ['Identity', 'Permissions', 'Dependencies', 'Source', 'Vulnerabilities'].forEach((x) => {
    chips.appendChild(el('span', 'pill pill-allow', '✓ ' + x));
  });
  fw.appendChild(chips);
  fw.appendChild(el('div', 'help', 'Static analysis only. We never install or execute your component.'));
  card.appendChild(fw);

  /* actions */
  const actions = el('div');
  actions.style.cssText = 'display:flex;gap:10px;justify-content:flex-end;margin-top:8px';
  const cancel = el('button', 'btn btn-secondary', 'Cancel');
  cancel.addEventListener('click', () => handlers.onCancel && handlers.onCancel());
  const go = el('button', 'btn btn-primary', 'Check this component →');
  go.id = 'btnCheck';
  go.addEventListener('click', () => handlers.onSubmit && handlers.onSubmit());
  actions.appendChild(cancel); actions.appendChild(go);
  card.appendChild(actions);

  host.appendChild(card);
  return card;
}

/**
 * Update the registration form's error message without rebuilding the form.
 * Rebuilding would destroy the textarea, lose focus and reset the caret.
 */
export function setRegisterError(host, message) {
  let box = host.querySelector('#mcpConfigErr');
  if (!message) {
    if (box) box.hidden = true;
    return;
  }
  if (!box) {
    box = el('div', 'err-msg');
    box.id = 'mcpConfigErr';
    const anchor = host.querySelector('.file-row');
    if (anchor && anchor.parentNode) anchor.parentNode.insertBefore(box, anchor.nextSibling);
    else host.appendChild(box);
  }
  box.textContent = message;
  box.hidden = false;
}

/* ==========================================================================
   S5 — ASSESSMENT (real stages from the API)
   ========================================================================== */

export function renderAssessment(host, a) {
  clear(host);
  const card = el('div', 'card');
  const bar = el('div', 'progress');
  const fill = el('div');
  fill.style.width = (a.progress || 0) + '%';
  bar.appendChild(fill);
  card.appendChild(bar);

  const list = el('div');
  list.id = 'stages';
  list.setAttribute('aria-live', 'polite');
  (a.stages || []).forEach((s) => {
    const cls = s.status === 'done' ? 'done' : s.status === 'running' ? 'run' : s.status === 'failed' ? 'failed' : '';
    const d = el('div', 'stage ' + cls);
    d.appendChild(el('div', 'stage-ic', s.status === 'done' ? '✓' : s.status === 'failed' ? '!' : ''));
    const t = el('div');
    t.appendChild(el('b', null, s.label));
    if (s.detail) t.appendChild(el('small', null, s.detail));
    d.appendChild(t);
    list.appendChild(d);
  });
  card.appendChild(list);
  host.appendChild(card);
  return card;
}

/* ==========================================================================
   S6 — REPORT (verdict first)
   ========================================================================== */

export function renderReport(host, a, onNavigate) {
  clear(host);
  const stack = el('div', 'stack');

  const vc = a.verdict === 'allow' ? 'verdict-allow' : a.verdict === 'block' ? 'verdict-block' : 'verdict-review';
  const sc = a.verdict === 'allow' ? 'seal-allow' : a.verdict === 'block' ? 'seal-block' : 'seal-review';
  const banner = el('div', 'verdict-banner ' + vc);
  banner.setAttribute('aria-live', 'polite');
  banner.appendChild(el('div', 'seal ' + sc, fmt.verdictSymbol(a.verdict)));
  const b = el('div');
  b.appendChild(el('h2', null, a.verdict_label || fmt.verdictLabel(a.verdict)));
  if (a.verdict_reason) b.appendChild(el('p', null, a.verdict_reason));

  if (a.verdict_rule_id) {
    const rr = el('div', 'rule-ref');
    rr.appendChild(document.createTextNode('Rule that fired: '));
    rr.appendChild(el('code', null, a.verdict_rule_id));
    b.appendChild(rr);
  }
  if (a.requires_human_approval) {
    const wa = el('div', 'rule-ref');
    wa.appendChild(el('span', 'pill pill-review', '⚠ A human reviewer must approve this'));
    b.appendChild(wa);
  }
  banner.appendChild(b);
  stack.appendChild(banner);

  /* coverage */
  const cov = el('div', 'card');
  cov.appendChild(el('h3', null, 'Evidence coverage'));
  cov.appendChild(coverageBar(a.coverage));
  stack.appendChild(cov);

  /* permissions */
  if ((a.scopes || []).length || (a.unknown_scopes || []).length) {
    const sc2 = el('div', 'card');
    sc2.appendChild(el('h3', null, 'Permissions derived'));
    (a.scopes || []).forEach((s) => sc2.appendChild(scopeLine(s)));
    if ((a.unknown_scopes || []).length) {
      const h = el('h3', null, 'Unmapped capabilities');
      h.style.marginTop = '14px';
      sc2.appendChild(h);
      (a.unknown_scopes || []).forEach((s) => sc2.appendChild(scopeLine(s)));
    }
    stack.appendChild(sc2);
  }

  /* evidence */
  const ev = el('div', 'card');
  ev.appendChild(el('h3', null, 'Evidence collected'));
  if (!(a.evidence || []).length) {
    ev.appendChild(el('p', null, 'No evidence blocks were recorded for this assessment.'));
  }
  (a.evidence || []).forEach((e) => {
    const d = el('details');
    const s = el('summary');
    s.appendChild(document.createTextNode(String(e.kind || '').replace(/_/g, ' ') + ' — ' + (e.source || '') + ' '));
    s.appendChild(provBadge(e.provenance));
    s.appendChild(document.createTextNode(' '));
    s.appendChild(evidenceStatusBadge(e.status));
    d.appendChild(s);
    const p = el('p', 'mono');
    p.style.cssText = 'margin-top:8px;color:var(--slate);white-space:pre-wrap;word-break:break-all';
    p.textContent = JSON.stringify(e.data, null, 2);
    d.appendChild(p);
    const h = el('small', null, 'Evidence hash: ' + (e.hash || '—'));
    h.style.color = 'var(--muted)';
    d.appendChild(h);
    if (e.reason) {
      const r = el('div', null, e.reason);
      r.style.cssText = 'margin-top:6px;color:var(--amber);font-size:13px';
      d.appendChild(r);
    }
    ev.appendChild(d);
  });
  stack.appendChild(ev);

  /* AI explanation — visually separated from verified evidence */
  if (a.explanation && a.explanation.text) {
    const ai = el('div', 'ai-card');
    ai.appendChild(el('span', 'badge-ai',
      a.explanation.is_ai ? 'AI explanation — not verified evidence' : 'Plain-language summary — not verified evidence'));
    ai.appendChild(el('p', null, a.explanation.text));
    stack.appendChild(ai);
  }

  host.appendChild(stack);
  return stack;
}

/* ==========================================================================
   S7 — TRUST PASSPORT
   ========================================================================== */

export function renderPassport(host, p, onReassess, onNavigate) {
  clear(host);
  const stack = el('div', 'stack');
  const ident = p.identity || p.component || p;
  const identId = ident.component_id || ident.id || p.id || null;
  const identName = ident.name || ident.display_source || ident.component_key || 'Unknown component';
  const identSource = ident.source || ident.component_key || '';
  const cur = p.current_version || {};
  const dec = p.current_decision || {};

  const card = el('div', 'card passport ' + (dec.verdict === 'review' ? 'review' : ''));
  const head = el('div', 'passport-head');
  const left = el('div');
  const t = el('h2');
  t.style.fontSize = '20px';
  t.appendChild(document.createTextNode(identName + ' '));
  t.appendChild(dec.verdict ? verdictPill(dec.verdict) : el('span', 'pill', 'Not assessed'));
  left.appendChild(t);
  left.appendChild(el('p', null,
    ((ident.component_type === 'mcp' || ident.component_type === 'MCP_SERVER') ? 'MCP server' : (ident.component_type || 'Package')) +
    ' · ' + (cur.version_label ? 'v' + cur.version_label : 'Version unavailable') +
    (identSource ? ' · ' + identSource : '')));
  head.appendChild(left);
  const seal = el('div', 'seal ' + (dec.verdict === 'allow' ? 'seal-allow' : dec.verdict === 'block' ? 'seal-block' : 'seal-review'),
    fmt.verdictSymbol(dec.verdict));
  seal.style.width = '48px'; seal.style.height = '48px'; seal.style.fontSize = '22px';
  head.appendChild(seal);
  card.appendChild(head);

  const hr = el('hr');
  hr.style.cssText = 'border:none;border-top:1px solid var(--border);margin:16px 0';
  card.appendChild(hr);

  const dl = el('dl', 'kv');
  const add = (k, v) => { dl.appendChild(el('dt', null, k)); dl.appendChild(el('dd', null, v)); };
  add('Fingerprint', cur.fingerprint || '—');
  add('Source', identSource || 'Unavailable');
  add('Permissions', (p.scopes || []).map((s) => s.scope).join(', ') || 'none derived');
  if ((p.unknown_scopes || []).length) add('Unmapped', p.unknown_scopes.map((s) => s.scope).join(', '));
  add('Dependencies', p.dependencies ? (p.dependencies.count + ' packages · ' + p.dependencies.critical + ' critical') : '—');
  add('Coverage', p.coverage ? fmt.pct(p.coverage.verified_pct) + '% verified · ' + fmt.pct(p.coverage.unknown_pct) + '% unknown' : '—');
  add('Approved baseline', p.baseline ? ('v' + p.baseline.version_label + ' · ' + p.baseline.fingerprint) : 'none yet');
  add('Last checked', cur.created_at ? fmt.ist(cur.created_at) : '—');
  card.appendChild(dl);

  /* actions — the Passport must link to the real report and to the change monitor */
  const acts = el('div');
  acts.style.cssText = 'display:flex;gap:10px;margin-top:16px;flex-wrap:wrap';
  const repBtn = el('button', 'btn btn-primary btn-sm', 'Open full report');
  repBtn.addEventListener('click', () => onNavigate && onNavigate('report', {
    assessmentId: (p.current_version && p.current_version.assessment_id) || null,
    componentId: identId
  }));
  acts.appendChild(repBtn);
  const chgBtn = el('button', 'btn btn-secondary btn-sm', 'Change Monitor');
  chgBtn.addEventListener('click', () => onNavigate && onNavigate('change', {
    componentId: identId
  }));
  acts.appendChild(chgBtn);
  card.appendChild(acts);
  stack.appendChild(card);

  /* version history */
  const vers = el('div', 'card');
  vers.appendChild(el('h3', null, 'Version history'));
  const vt = el('table');
  const vth = el('thead'); const vhr = el('tr');
  ['Version', 'Fingerprint', 'Baseline', 'Created'].forEach((h) => vhr.appendChild(el('th', null, h)));
  vth.appendChild(vhr); vt.appendChild(vth);
  const vtb = el('tbody');
  (p.versions || []).forEach((v) => {
    const tr = el('tr');
    tr.appendChild(el('td', null, 'v' + v.version_label));
    tr.appendChild(el('td', 'mono', fmt.fp(v.fingerprint)));
    const bt = el('td');
    if (v.is_baseline) bt.appendChild(el('span', 'pill pill-allow', 'Approved baseline'));
    tr.appendChild(bt);
    tr.appendChild(el('td', null, fmt.ist(v.created_at)));
    vtb.appendChild(tr);
  });
  vt.appendChild(vtb); vers.appendChild(vt);
  stack.appendChild(vers);

  /* decision history */
  const dh = el('div', 'card');
  dh.appendChild(el('h3', null, 'Decision history'));
  const tl = el('div', 'timeline');
  tl.style.marginTop = '12px';
  if (!(p.decisions || []).length) tl.appendChild(el('p', null, 'No decisions recorded yet.'));
  (p.decisions || []).forEach((d) => {
    const it = el('div', 'tl-item' + (d.verdict === 'review' ? ' warn' : ''));
    const hb = el('b');
    hb.appendChild(document.createTextNode(String(d.verdict || '').toUpperCase() + ' — '));
    hb.appendChild(el('code', null, d.rule_id || (d.source === 'human' ? 'human decision' : 'system')));
    it.appendChild(hb);
    if (d.reason) it.appendChild(el('div', null, d.reason));
    it.appendChild(el('small', null, (d.actor || 'system') + ' · ' + fmt.ist(d.created_at)));
    tl.appendChild(it);
  });
  dh.appendChild(tl);
  stack.appendChild(dh);

  /* evidence — the Passport contract carries evidence[], but the UI did not
     render it. Without this, a 'failed' or 'unknown' check was invisible on
     the Passport, and the coverage figures had nothing to point at. */
  const pe = el('div', 'card');
  pe.appendChild(el('h3', null, 'Evidence'));
  if (!Array.isArray(p.evidence)) {
    pe.appendChild(el('p', null, 'Evidence was not returned for this component.'));
  } else if (!p.evidence.length) {
    pe.appendChild(el('p', null, 'No evidence blocks were recorded for this component.'));
  } else {
    const pet = el('table');
    const peth = el('thead'); const pethr = el('tr');
    ['Evidence', 'Source', 'Status', 'Provenance', 'Retrieved'].forEach((h) => pethr.appendChild(el('th', null, h)));
    peth.appendChild(pethr); pet.appendChild(peth);
    const petb = el('tbody');
    p.evidence.forEach((e) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, String(e.kind || '').replace(/_/g, ' ')));
      tr.appendChild(el('td', null, e.source || '—'));
      const est = el('td');
      est.appendChild(evidenceStatusBadge(e.status));
      tr.appendChild(est);
      const prv = el('td');
      prv.appendChild(provBadge(e.provenance));
      tr.appendChild(prv);
      tr.appendChild(el('td', null, e.retrieved_at ? fmt.ist(e.retrieved_at) : '—'));
      petb.appendChild(tr);
    });
    pet.appendChild(petb); pe.appendChild(pet);
  }
  stack.appendChild(pe);

  /* audit trail */
  if ((p.audit || []).length) {
    const au = el('div', 'card');
    au.appendChild(el('h3', null, 'Audit history'));
    const at = el('table');
    const ath = el('thead'); const ahr = el('tr');
    ['Time (IST)', 'Action', 'Actor', 'Hash'].forEach((h) => ahr.appendChild(el('th', null, h)));
    ath.appendChild(ahr); at.appendChild(ath);
    const atb = el('tbody');
    p.audit.forEach((a) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, fmt.ist(a.created_at)));
      tr.appendChild(el('td', null, String(a.action || '').replace(/_/g, ' ')));
      tr.appendChild(el('td', null, a.actor || 'system'));
      tr.appendChild(el('td', 'mono', fmt.fp(a.hash)));
      atb.appendChild(tr);
    });
    at.appendChild(atb); au.appendChild(at);
    stack.appendChild(au);
  }

  host.appendChild(stack);
  return stack;
}

/* ==========================================================================
   S8 — CHANGE MONITOR
   ========================================================================== */

export function renderChanges(host, c, onNavigate) {
  clear(host);
  const stack = el('div', 'stack');
  const list = c.material_changes || [];
  const hasBaseline = Boolean(c.baseline || c.has_baseline || c.baseline_id);

  if (!list.length) {
    if (!hasBaseline) {
      stack.appendChild(emptyState(
        'Baseline not established',
        'An approved baseline is required before TrustGate AI can report changes against a trusted reference state.',
        'Back to components', () => onNavigate && onNavigate('components')
      ));
    } else {
      stack.appendChild(emptyState(
        'No material changes detected',
        'Nothing has changed since the last approved baseline for this component.',
        'Back to components', () => onNavigate && onNavigate('components')
      ));
    }
    host.appendChild(stack);
    return stack;
  }

  list.forEach((mc) => {
    const head = el('div', 'card attention');
    const ar = el('div', 'att-row');
    const l = el('div');
    l.appendChild(el('h3', null, 'Material change — v' + (mc.from_version || '—') + ' → v' + mc.to_version));
    l.appendChild(el('p', null, mc.why_it_matters));
    ar.appendChild(l);
    ar.appendChild(el('span', 'pill ' + (mc.materiality === 'material' ? 'pill-review' : 'pill-unknown'),
      mc.materiality === 'material' ? '⚠ Material' : 'Informational'));
    head.appendChild(ar);
    stack.appendChild(head);

    const grid = el('div', 'diff-grid');

    const before = el('div', 'diff-card');
    before.appendChild(el('h4', null, 'Before · approved baseline'));
    const bp = el('div', 'perm same');
    bp.appendChild(el('span', 'mono', fmt.fp(mc.from_fingerprint)));
    before.appendChild(bp);
    const bl = el('div', null, 'Approved fingerprint');
    bl.style.cssText = 'font-size:12px;color:var(--muted);margin-top:4px';
    before.appendChild(bl);
    const bs = el('div'); bs.style.marginTop = '12px';
    (mc.before_scopes || []).forEach((s) => bs.appendChild(el('div', 'perm same', s)));
    before.appendChild(bs);
    grid.appendChild(before);

    const after = el('div', 'diff-card after');
    after.appendChild(el('h4', null, 'After · current submission'));
    const ap = el('div', 'perm same');
    ap.appendChild(el('span', 'mono', fmt.fp(mc.to_fingerprint)));
    after.appendChild(ap);
    const al = el('div', null, 'Current fingerprint');
    al.style.cssText = 'font-size:12px;color:var(--muted);margin-top:4px';
    after.appendChild(al);
    const as = el('div'); as.style.marginTop = '12px';
    (mc.added_scopes || []).forEach((s) => as.appendChild(el('div', 'perm add', '+ ' + s + ' — NEW')));
    (mc.removed_scopes || []).forEach((s) => as.appendChild(el('div', 'perm rem', '− ' + s)));
    (mc.after_scopes || []).forEach((s) => {
      if (!(mc.before_scopes || []).includes(s) && !(mc.added_scopes || []).includes(s)) {
        as.appendChild(el('div', 'perm same', s));
      }
    });
    after.appendChild(as);
    grid.appendChild(after);
    stack.appendChild(grid);

    const why = el('div', 'card');
    why.appendChild(el('h3', null, 'Why it matters'));
    why.appendChild(el('p', null, mc.why_it_matters));
    const cf = el('p', null, 'Changed fields: ' + fmt.list(mc.changed_fields || []));
    cf.style.cssText = 'color:var(--muted);font-size:13px;margin-top:8px';
    why.appendChild(cf);
    stack.appendChild(why);

    const nx = el('div', 'card');
    nx.appendChild(el('h3', null, 'What happens next'));
    nx.appendChild(el('p', null, mc.reassessment_id
      ? 'Reassessment ran automatically and produced a new decision. A human reviewer must approve it.'
      : 'A reassessment will run automatically. Nothing is auto-approved.'));
    const btns = el('div');
    btns.style.cssText = 'display:flex;gap:10px;margin-top:12px;flex-wrap:wrap';
    const br = el('button', 'btn btn-primary', 'Go to review →');
    br.addEventListener('click', () => onNavigate && onNavigate('reviews'));
    btns.appendChild(br);
    const bp2 = el('button', 'btn btn-secondary', 'Open Trust Passport');
    if (onNavigate) bp2.addEventListener('click', () => onNavigate('passport', { componentId: mc.component_id }));
    btns.appendChild(bp2);
    nx.appendChild(btns);
    stack.appendChild(nx);
  });

  host.appendChild(stack);
  return stack;
}

/* ==========================================================================
   S9 — REVIEWS
   ========================================================================== */

export function renderReviews(host, r, onReview, onSwitchRole) {
  clear(host);
  const stack = el('div', 'stack');
  const pending = r.pending || [];
  const decided = r.decided || [];

  if (!pending.length) {
    stack.appendChild(emptyState('Nothing waiting for review',
      'Every assessment has been decided. New material changes appear here automatically.'));
  } else {
    pending.forEach((p) => {
      const c = el('div', 'card attention crit');
      const ar = el('div', 'att-row');
      const l = el('div');
      l.appendChild(el('h3', null, p.component_name + ' — ' + (p.reason ? 'decision required' : 'needs review')));
      const rr = el('p');
      rr.appendChild(document.createTextNode(p.reason || ''));
      if (p.rule_id) { rr.appendChild(document.createTextNode(' ')); rr.appendChild(el('code', null, p.rule_id)); }
      l.appendChild(rr);
      const meta = el('p', null, 'Waiting ' + fmt.ago(p.waiting_since));
      meta.style.color = 'var(--muted)';
      l.appendChild(meta);
      /* Show the permission delta on the card itself — a reviewer must be able
         to see WHAT changed without opening a modal. */
      const added = p.added_scopes || [];
      const removed = p.removed_scopes || [];
      if (added.length || removed.length) {
        const delta = el('div');
        delta.style.marginTop = '8px';
        added.forEach((s) => delta.appendChild(el('div', 'perm add', '+ ' + s + ' — NEW')));
        removed.forEach((s) => delta.appendChild(el('div', 'perm rem', '− ' + s)));
        l.appendChild(delta);
      }
      ar.appendChild(l);
      const b = el('button', 'btn btn-primary btn-sm', 'Review decision');
      b.addEventListener('click', () => onReview && onReview(p));
      ar.appendChild(b);
      c.appendChild(ar);
      stack.appendChild(c);
    });
  }

  const dc = el('div', 'card');
  dc.appendChild(el('h3', null, 'Decided recently'));
  if (!decided.length) {
    dc.appendChild(el('p', null, 'No decisions recorded yet.'));
  } else {
    const t = el('table');
    const th = el('thead'); const hr = el('tr');
    ['Component', 'Version', 'Decision', 'Decided by', 'When'].forEach((h) => hr.appendChild(el('th', null, h)));
    th.appendChild(hr); t.appendChild(th);
    const tb = el('tbody');
    decided.forEach((d) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, d.component_name));
      tr.appendChild(el('td', null, 'v' + d.version_label));
      const dt = el('td');
      dt.appendChild(el('span', 'pill ' + (d.decision === 'approve' ? 'pill-allow' : d.decision === 'block' ? 'pill-block' : 'pill-review'),
        d.decision));
      tr.appendChild(dt);
      tr.appendChild(el('td', null, d.actor || 'system'));
      tr.appendChild(el('td', null, fmt.ist(d.decided_at)));
      tb.appendChild(tr);
    });
    t.appendChild(tb); dc.appendChild(t);
  }
  stack.appendChild(dc);
  host.appendChild(stack);
  return stack;
}

/* ==========================================================================
   S10 — AUDIT
   ========================================================================== */

export function renderAudit(host, a) {
  clear(host);
  const stack = el('div', 'stack');
  const chain = a.chain || {};

  const st = el('div', 'card');
  const row = el('div', 'att-row');
  const l = el('div');
  l.appendChild(el('h3', null, chain.valid ? '✓ Audit chain verified' : '⛔ Audit chain broken'));
  l.appendChild(el('p', null, chain.valid
    ? (chain.length + ' events, hash-linked and intact.')
    : ('Chain breaks at sequence ' + chain.broken_at_seq + '.')));
  row.appendChild(l);
  row.appendChild(el('span', 'pill ' + (chain.valid ? 'pill-allow' : 'pill-block'),
    chain.valid ? '✓ Verified' : '⛔ Tampered'));
  st.appendChild(row);
  stack.appendChild(st);

  if (!(a.items || []).length) {
    stack.appendChild(emptyState('No decisions yet',
      'Audit events appear here as soon as components are assessed.'));
    host.appendChild(stack);
    return stack;
  }

  const card = el('div', 'card');
  card.style.padding = '0'; card.style.overflow = 'auto';
  const t = el('table');
  const th = el('thead'); const hr = el('tr');
  ['Time (IST)', 'Action', 'Component', 'Actor', 'Hash'].forEach((h) => hr.appendChild(el('th', null, h)));
  th.appendChild(hr); t.appendChild(th);
  const tb = el('tbody');
  (a.items || []).forEach((x) => {
    const tr = el('tr');
    tr.appendChild(el('td', null, fmt.ist(x.created_at)));
    tr.appendChild(el('td', null, String(x.action || '').replace(/_/g, ' ')));
    tr.appendChild(el('td', null, x.component_name || '—'));
    tr.appendChild(el('td', null, x.actor || 'system'));
    tr.appendChild(el('td', 'mono', fmt.fp(x.hash)));
    tb.appendChild(tr);
  });
  t.appendChild(tb); card.appendChild(t);
  stack.appendChild(card);
  host.appendChild(stack);
  return stack;
}

/* ==========================================================================
   S11 — SETTINGS
   ========================================================================== */

export function renderSettings(host, model) {
  clear(host);
  const grid = el('div', 'grid2');
  const mk = (title, desc, extra) => {
    const c = el('div', 'card');
    c.appendChild(el('h3', null, title));
    const d = el('p', null, desc);
    d.style.cssText = 'color:var(--slate);font-size:14px;margin:6px 0 12px';
    c.appendChild(d);
    if (extra) c.appendChild(extra);
    return c;
  };
  const dis = el('button', 'btn btn-secondary btn-sm', 'Available in the Team plan');
  dis.disabled = true;
  const dis2 = el('button', 'btn btn-secondary btn-sm', 'Available in the Team plan');
  dis2.disabled = true;

  grid.appendChild(mk('Policy',
    'Write and execute permissions always require a human approval. Unknown evidence is never treated as safe. ' +
    'Mandatory evidence axes: ' + fmt.list(model.mandatory_axes || []) + '.', dis));
  grid.appendChild(mk('Subscription',
    'Developer plan — individual assessments, full verdicts, reasons and remediation. ' +
    'Team adds shared policies, continuous monitoring and CI checks. Verdicts are never paywalled.', dis2));

  const pref = el('div');
  const tz = el('p', null, 'Timezone: Asia/Kolkata (IST) · Theme: Light · Language: English');
  tz.style.cssText = 'color:var(--slate);font-size:14px';
  pref.appendChild(tz);
  grid.appendChild(mk('Preferences', 'Fixed for this build.', pref));

  const sec = el('div', 'card');
  sec.appendChild(el('h3', null, 'Security posture'));
  const sp = el('p', null,
    'Static analysis only — submitted components are never executed. All decisions are made by a deterministic ' +
    'policy engine; AI explanations are labelled separately and never decide. Every decision and audit event is ' +
    'stored with a hash chain.');
  sp.style.cssText = 'color:var(--slate);font-size:14px;margin:6px 0 0';
  sec.appendChild(sp);
  grid.appendChild(sec);

  host.appendChild(grid);
  return grid;
}
