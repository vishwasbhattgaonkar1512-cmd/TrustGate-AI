/* ============================================================================
 * TrustGate AI — formatting helpers
 * Owner: Dheeraj Dewoolkar (Frontend)
 *
 * IST timestamps · fingerprint truncation · coverage · scope confidence ·
 * verdict labels · byte sizes · relative time.
 * Pure functions only — no DOM, no network.
 * ========================================================================== */

const IST = 'Asia/Kolkata';

export const fmt = {
  /* --- dates: India-first, IST-aware --- */
  ist(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return '—';
    try {
      return new Intl.DateTimeFormat('en-IN', {
        timeZone: IST,
        day: '2-digit', month: 'short', year: 'numeric',
        hour: '2-digit', minute: '2-digit', hour12: true
      }).format(d) + ' IST';
    } catch (e) {
      return d.toISOString();
    }
  },

  ago(iso) {
    if (!iso) return '—';
    const diff = (Date.now() - new Date(iso).getTime()) / 1000;
    if (isNaN(diff)) return '—';
    if (diff < 45) return 'just now';
    if (diff < 3600) return Math.floor(diff / 60) + ' min ago';
    if (diff < 86400) return Math.floor(diff / 3600) + ' h ago';
    if (diff < 604800) return Math.floor(diff / 86400) + ' d ago';
    return fmt.ist(iso);
  },

  dateOnly(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return '—';
    try {
      return new Intl.DateTimeFormat('en-IN', {
        timeZone: IST, day: '2-digit', month: 'short', year: 'numeric'
      }).format(d);
    } catch (e) { return d.toISOString().slice(0, 10); }
  },

  /* --- fingerprints --- */
  /** Truncates a 64-hex SHA-256 to `first4…last4` for display. */
  fp(hash) {
    if (!hash) return '—';
    const h = String(hash).replace(/^sha256:/, '');
    if (h.length <= 12) return h;
    return h.slice(0, 4) + '…' + h.slice(-4);
  },

  fullFp(hash) {
    if (!hash) return '—';
    return String(hash).replace(/^sha256:/, '');
  },

  /* --- coverage --- */
  pct(v) {
    return typeof v === 'number' && isFinite(v) ? Math.round(v) : 0;
  },

  coverageParts(coverage) {
    const c = coverage || {};
    return {
      verified: fmt.pct(c.verified_pct),
      unknown: fmt.pct(c.unknown_pct),
      failed: fmt.pct(c.failed_pct)
    };
  },

  /* --- verdicts (three only — UNKNOWN is an evidence status, not a verdict) --- */
  verdictLabel(v) {
    if (v === 'allow') return 'Allowed';
    if (v === 'review') return 'Needs review';
    if (v === 'block') return 'Blocked';
    return 'Not assessed';
  },

  verdictSymbol(v) {
    if (v === 'allow') return '✓';
    if (v === 'review') return '!';
    if (v === 'block') return '×';
    return '—';
  },

  /* --- scope confidence --- */
  scopeConfidence(c) {
    if (c === 'declared') return 'Declared';
    if (c === 'inferred') return 'Inferred';
    if (c === 'unknown') return 'Unknown';
    return c || 'Unknown';
  },

  /* --- evidence provenance --- */
  provenanceLabel(p) {
    switch (p) {
      case 'live_external': return 'Live';
      case 'fixture': return 'Fixture';
      case 'stubbed': return 'Stubbed';
      case 'unknown': return 'Unknown';
      default: return p || 'Unknown';
    }
  },

  /* --- sizes --- */
  bytes(n) {
    if (typeof n !== 'number' || !isFinite(n)) return '—';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  },

  /* --- plain text --- */
  sentence(s) {
    if (!s) return '—';
    const t = String(s).trim();
    return t.length ? t.charAt(0).toUpperCase() + t.slice(1) : '—';
  },

  list(arr, sep = ', ') {
    return (arr && arr.length) ? arr.join(sep) : '—';
  },

  truncate(s, n = 80) {
    if (!s) return '—';
    const t = String(s);
    return t.length > n ? t.slice(0, n - 1) + '…' : t;
  }
};

/* --- file-type helpers for the import flow --- */

const KNOWN = [
  { re: /(^|\/)package(-lock)?\.json$/i, label: 'npm manifest', eco: 'npm' },
  { re: /(^|\/)package-lock\.json$/i, label: 'npm lockfile', eco: 'npm' },
  { re: /(^|\/)yarn\.lock$/i, label: 'yarn lockfile', eco: 'npm' },
  { re: /(^|\/)pnpm-lock\.yaml$/i, label: 'pnpm lockfile', eco: 'npm' },
  { re: /(^|\/)pyproject\.toml$/i, label: 'Python project', eco: 'PyPI' },
  { re: /(^|\/)requirements(-[\w-]+)?\.txt$/i, label: 'Python requirements', eco: 'PyPI' },
  { re: /(^|\/)poetry\.lock$/i, label: 'poetry lockfile', eco: 'PyPI' },
  { re: /(^|\/)Pipfile\.lock$/i, label: 'pipenv lockfile', eco: 'PyPI' },
  { re: /(^|\/)mcp\.json$/i, label: 'MCP client config', eco: 'mcp' },
  { re: /(^|\/)\.mcp\.json$/i, label: 'MCP client config', eco: 'mcp' },
  { re: /(^|\/)mcp-?config.*\.json$/i, label: 'MCP config', eco: 'mcp' },
  { re: /(^|\/)tools.*\.json$/i, label: 'MCP tools manifest', eco: 'mcp' },
  { re: /(^|\/)sbom.*\.json$/i, label: 'SBOM (CycloneDX)', eco: 'sbom' },
  { re: /(^|\/)bom.*\.json$/i, label: 'SBOM', eco: 'sbom' }
];

/**
 * Client-side hint only. The authoritative detection is the backend's.
 * Returns {label, eco, known} — `known` false means "unsupported / unknown".
 */
export function detectFileType(name) {
  for (const k of KNOWN) {
    if (k.re.test(name)) return { label: k.label, eco: k.eco, known: true };
  }
  return { label: 'Unrecognised file', eco: null, known: false };
}

/**
 * Import limits.
 *
 * The first three are the client's own convenience checks — they give the
 * developer an immediate, specific message instead of a slow failure.
 *
 * `maxTotalExpandedBytes` and `maxCompressionRatio` are DECOMPRESSION-BOMB
 * guards. The browser cannot check them for a ZIP it has not unpacked, and
 * unpacking one in the browser would be the wrong thing to do. They are
 * recorded here so the UI can state them honestly, and they are enforced
 * authoritatively on the server.
 */
export const IMPORT_LIMITS = {
  maxArchiveBytes: 25 * 1024 * 1024,       // 25 MiB compressed ZIP
  maxFileBytes: 2 * 1024 * 1024,           // 2 MiB per expanded file
  maxFiles: 500,                           // archive entries
  maxTotalExpandedBytes: 100 * 1024 * 1024,// 100 MiB total expanded size
  maxCompressionRatio: 100                 // 100:1 compression ratio
};
