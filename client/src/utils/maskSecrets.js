/* ============================================================================
 * Secret Masking for Shown & Copied Commands (BUILD-SPEC 3.19.1, R18)
 * ============================================================================ */

const SECRET_PREFIX_RE = /^(?:eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+)*|ghp_[A-Za-z0-9_]+|gho_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|sk-[A-Za-z0-9_-]+|xox[a-zA-Z0-9_-]+)$/;
const QUERY_PARAM_RE = /([?&](?:key|api_key|apikey|token|access_token|secret|password)=)([^&\s'"`]+)/gi;
const HEADER_FLAG_QUOTED_RE = /((?:-H|--header)\s+)(['"])(Authorization|Cookie|X-API-Key|X-Auth-Token)(\s*:\s*)([^'"]+)\2/gi;
const HEADER_FLAG_UNQUOTED_RE = /((?:-H|--header)\s+)(Authorization|Cookie|X-API-Key|X-Auth-Token)(\s*:\s*)([^\s'"]+)/gi;
const AUTH_SCHEME_RE = /^([A-Za-z][A-Za-z0-9_-]{1,19})(\s+)(.+)$/;

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Returns true when a value looks like an API key, token, or JWT.
 * Hostnames, URLs, file paths, and spaced strings return false.
 */
export function looksLikeKey(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (/[\s/\\]/.test(trimmed) || trimmed.includes('://')) return false;
  if (SECRET_PREFIX_RE.test(trimmed)) return true;
  if (trimmed.includes('.')) return false;
  if (trimmed.length < 20) return false;
  if (/^ars0n-framework-v2-[a-z0-9-]+-\d+$/.test(trimmed)) return false; // our own container names
  if (!/^[A-Za-z0-9_-]+$/.test(trimmed)) return false;
  return /[A-Za-z]/.test(trimmed) && /\d/.test(trimmed);
}

function maskHeaderValue(headerName, value) {
  if (value.trim() === '****') return { value, replaced: false };
  if (headerName.toLowerCase() === 'authorization') {
    const m = value.match(AUTH_SCHEME_RE);
    if (m) {
      if (m[3].trim() === '****') return { value, replaced: false };
      return { value: `${m[1]}${m[2]}****`, replaced: true };
    }
  }
  return { value: '****', replaced: true };
}

/**
 * Mask secret values inside a command string with "****" (BUILD-SPEC 3.19.1).
 * Order:
 *  1. Exact occurrences of secretValues (longest first)
 *  2. Sensitive URL query parameters (?key=, ?api_key=, ?token=, ...)
 *  3. Header flags (-H / --header) for Authorization, Cookie, X-API-Key, X-Auth-Token
 *  4. Remaining whitespace-separated tokens matching looksLikeKey()
 */
export function maskSecrets(text, { secretValues = [] } = {}) {
  if (text === null || text === undefined) return { masked: '', found: 0 };
  let out = String(text);
  if (!out) return { masked: '', found: 0 };
  let found = 0;

  // 1. Exact secretValues (longest first)
  const uniqueSecrets = [...new Set(
    (Array.isArray(secretValues) ? secretValues : [])
      .filter((s) => typeof s === 'string' && s.trim().length > 0)
  )].sort((a, b) => b.length - a.length);

  for (const secret of uniqueSecrets) {
    const re = new RegExp(escapeRegExp(secret), 'g');
    out = out.replace(re, () => {
      found += 1;
      return '****';
    });
  }

  // 2. Sensitive URL query params
  out = out.replace(QUERY_PARAM_RE, (match, prefix, val) => {
    if (val === '****') return match;
    found += 1;
    return `${prefix}****`;
  });

  // 3. Header flags (-H / --header)
  out = out.replace(HEADER_FLAG_QUOTED_RE, (match, flag, quote, headerName, sep, val) => {
    const res = maskHeaderValue(headerName, val);
    if (!res.replaced) return match;
    found += 1;
    return `${flag}${quote}${headerName}${sep}${res.value}${quote}`;
  });

  out = out.replace(HEADER_FLAG_UNQUOTED_RE, (match, flag, headerName, sep, val) => {
    const res = maskHeaderValue(headerName, val);
    if (!res.replaced) return match;
    found += 1;
    return `${flag}${headerName}${sep}${res.value}`;
  });

  // 4. Remaining whitespace-separated tokens matching looksLikeKey
  out = out.replace(/\S+/g, (token) => {
    if (token === '****' || token.includes('****')) return token;

    // Preserve surrounding quotes or trailing punctuation
    const m = token.match(/^(['"]?)(.*?)([,'";)\]]*)$/);
    if (!m) return token;
    const [, lead, core, trail] = m;

    // Handle --flag=secret or key=secret
    const eqIdx = core.indexOf('=');
    if (eqIdx > 0 && !core.includes('://')) {
      const lhs = core.slice(0, eqIdx + 1);
      const rhs = core.slice(eqIdx + 1);
      const rhsClean = rhs.replace(/^['"]|['"]$/g, '');
      if (looksLikeKey(rhsClean)) {
        found += 1;
        const qStart = rhs.startsWith('"') || rhs.startsWith("'") ? rhs[0] : '';
        const qEnd = rhs.endsWith('"') || rhs.endsWith("'") ? rhs[rhs.length - 1] : '';
        return `${lead}${lhs}${qStart}****${qEnd}${trail}`;
      }
      return token;
    }

    if (looksLikeKey(core)) {
      found += 1;
      return `${lead}****${trail}`;
    }
    return token;
  });

  return { masked: out, found };
}
