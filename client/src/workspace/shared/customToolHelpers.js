import yaml from 'js-yaml';

// Takes and Gives vocabularies for Bring Your Own Tool (BUILD.md section 2).
// Attack vectors are intentionally excluded in this version.
export const TAKES_OPTIONS = [
  { value: 'target', label: 'Target itself', low: 'target' },
  { value: 'network_ranges', label: 'Network ranges', low: 'network ranges' },
  { value: 'root_domains', label: 'Root domains', low: 'root domains' },
  { value: 'subdomains', label: 'Subdomains', low: 'subdomains' },
  { value: 'live_web_servers', label: 'Live web servers', low: 'live web servers' },
  { value: 'endpoints', label: 'Endpoints', low: 'endpoints' },
];

export const GIVES_OPTIONS = [
  { value: 'network_ranges', label: 'Network ranges', low: 'network ranges' },
  { value: 'root_domains', label: 'Root domains', low: 'root domains' },
  { value: 'subdomains', label: 'Subdomains', low: 'subdomains' },
  { value: 'live_web_servers', label: 'Live web servers', low: 'live web servers' },
  { value: 'endpoints', label: 'Endpoints', low: 'endpoints' },
  { value: 'findings', label: 'Findings', low: 'findings' },
];

const TAKES_WFS = {
  target: ['company', 'wildcard', 'url'],
  company_name: ['company'],
  network_ranges: ['company'],
  root_domains: ['company', 'wildcard'],
  subdomains: ['wildcard'],
  live_web_servers: ['company', 'wildcard', 'url'],
  endpoints: ['url'],
};

const GIVES_WFS = {
  network_ranges: ['company'],
  root_domains: ['company'],
  subdomains: ['wildcard'],
  live_web_servers: ['wildcard'],
  endpoints: ['url'],
  findings: ['company', 'wildcard', 'url'],
};

export const BUILTIN_PLACEHOLDERS = new Set(['targets', 'target', 'header', 'rate']);

export function takesLabel(key) {
  const rec = TAKES_OPTIONS.find((o) => o.value === key);
  return rec ? rec.label : String(key || '');
}

export function takesLowLabel(key) {
  const rec = TAKES_OPTIONS.find((o) => o.value === key);
  return rec ? rec.low : String(key || 'targets').replace(/_/g, ' ');
}

export function givesLabel(key) {
  const rec = GIVES_OPTIONS.find((o) => o.value === key);
  return rec ? rec.label : String(key || '');
}

export function givesLowLabel(key) {
  const rec = GIVES_OPTIONS.find((o) => o.value === key);
  return rec ? rec.low : String(key || 'results').replace(/_/g, ' ');
}

/**
 * Returns which workflow bases ('company' | 'wildcard' | 'url') a (takes, gives) pair fits.
 * Mirrors server/utils/customToolSpec.go CustomToolWorkflows().
 */
export function customToolWorkflows(takes, gives) {
  const t = String(takes || '').trim().toLowerCase();
  const g = String(gives || '').trim().toLowerCase();
  const tw = TAKES_WFS[t] || [];
  const gw = new Set(GIVES_WFS[g] || []);
  return tw.filter((w) => gw.has(w));
}

export function toolFitsWorkflow(tool, baseKey) {
  const base = String(baseKey || '').trim().toLowerCase();
  if (!tool || !base) return false;
  if (Array.isArray(tool.workflows) && tool.workflows.length > 0) {
    return tool.workflows.includes(base);
  }
  const spec = tool.spec || tool;
  return customToolWorkflows(spec.takes, spec.gives).includes(base);
}

export function deriveToolNameFromImage(image) {
  const noDigest = String(image || '').split('@')[0].trim();
  const lastSeg = noDigest.split('/').pop() || '';
  const base = lastSeg.split(':')[0] || '';
  return base.replace(/[^A-Za-z0-9._ -]/g, '').slice(0, 40) || 'tool';
}

export function registryDisplayName(registryOrImage) {
  const s = String(registryOrImage || '').trim().toLowerCase();
  if (s.startsWith('ghcr.io')) return 'GitHub';
  if (s.startsWith('quay.io')) return 'Quay';
  return 'Docker Hub';
}

export function shortDigest(imageOrDigest) {
  const s = String(imageOrDigest || '');
  const idx = s.indexOf('sha256:');
  if (idx >= 0) return s.slice(idx + 7, idx + 19);
  return '';
}

export function formatImageSize(bytes) {
  const n = Number(bytes || 0);
  if (!Number.isFinite(n) || n <= 0) return '';
  if (n >= 1024 * 1024 * 1024) return `${(n / (1024 * 1024 * 1024)).toFixed(1)} GB`;
  if (n >= 1024 * 1024) return `${Math.round(n / (1024 * 1024))} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${n} B`;
}

/**
 * Extracts custom {word} placeholders from a command string in order of first appearance,
 * excluding built-in placeholders ({targets}, {target}, {header}, {rate}).
 */
export function extractCustomPlaceholders(command) {
  const out = [];
  const seen = new Set();
  const re = /\{([a-z][a-z0-9_]{0,31})\}/g;
  const src = String(command || '');
  let m;
  while ((m = re.exec(src)) !== null) {
    const key = m[1];
    if (BUILTIN_PLACEHOLDERS.has(key) || seen.has(key)) continue;
    seen.add(key);
    out.push(key);
  }
  return out;
}

export function defaultLabelForKey(key) {
  const s = String(key || '').replace(/[_-]+/g, ' ').trim();
  if (!s) return 'Setting';
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/**
 * Renders a human-readable command preview for the "Runs" box in AddCustomToolPage.
 */
export function renderPreviewCommand(programOrName, command, settings = [], values = {}, feed = 'file') {
  const byKey = new Map((settings || []).map((s) => [s.key, s]));
  const replaced = String(command || '')
    .replace(/\[([^\[\]]*)\]/g, (_, inner) => {
      if (!inner.includes('{header}') && !inner.includes('{rate}')) return `[${inner}]`;
      return inner;
    })
    .replace(/\{([a-z][a-z0-9_]{0,31})\}/g, (_, key) => {
      if (key === 'targets') return '/ars0n/targets.txt';
      if (key === 'target') return 'app.northwind.example';
      if (key === 'header') return 'X-Custom: <target header>';
      if (key === 'rate') return '10';
      const meta = byKey.get(key);
      if (!meta) return `{${key}}`;
      const rawVal = values[key] !== undefined ? values[key] : meta.default;
      if (meta.kind === 'switch') {
        const on = rawVal === true || rawVal === 'true';
        return on ? String(meta.adds || '') : '';
      }
      return String(rawVal ?? '');
    })
    .replace(/\s{2,}/g, ' ')
    .trim();
  const prefix = String(programOrName || 'tool').trim();
  if (feed === 'each') {
    return `${prefix} ${replaced}`.trim();
  }
  return `${prefix} ${replaced}`.trim();
}

/**
 * Converts a custom tool's settings array into a toolOptionSchema.js compatible options map
 * so ToolOptionField.js renders them identically to built-in tool settings.
 */
export function customToolSettingsToOptionSchema(settings = []) {
  const options = {};
  for (const s of settings || []) {
    if (!s || !s.key) continue;
    const kind = String(s.kind || 'text').toLowerCase();
    if (kind === 'number') {
      options[s.key] = {
        label: s.label || defaultLabelForKey(s.key),
        kind: 'float',
        default: s.default,
        min: s.min !== undefined && s.min !== null && s.min !== '' ? Number(s.min) : undefined,
        max: s.max !== undefined && s.max !== null && s.max !== '' ? Number(s.max) : undefined,
        help: s.default !== undefined && s.default !== '' ? `Default: ${s.default}` : undefined,
      };
    } else if (kind === 'choice') {
      options[s.key] = {
        label: s.label || defaultLabelForKey(s.key),
        kind: 'enum',
        choices: Array.isArray(s.options) ? s.options : [],
        default: s.default,
      };
    } else if (kind === 'switch') {
      options[s.key] = {
        label: s.label || defaultLabelForKey(s.key),
        kind: 'bool',
        default: Boolean(s.default),
        help: s.adds ? `When on, adds: ${s.adds}` : undefined,
      };
    } else {
      options[s.key] = {
        label: s.label || defaultLabelForKey(s.key),
        kind: 'string',
        default: String(s.default ?? ''),
        placeholder: String(s.default ?? ''),
      };
    }
  }
  return options;
}

/**
 * Normalizes a custom tool spec object to clean JSON payload ready for POST/PUT /api/custom-tools.
 */
export function buildCustomToolSpecPayload(draft) {
  const settings = (draft.settings || []).map((s) => {
    const kind = String(s.kind || 'text').toLowerCase();
    const out = {
      key: String(s.key || '').trim(),
      label: String(s.label || defaultLabelForKey(s.key)).trim(),
      kind,
    };
    if (kind === 'number') {
      out.default = Number(s.default);
      if (s.min !== undefined && s.min !== '' && s.min !== null) out.min = Number(s.min);
      if (s.max !== undefined && s.max !== '' && s.max !== null) out.max = Number(s.max);
    } else if (kind === 'switch') {
      out.default = s.default === true || s.default === 'true';
      out.adds = String(s.adds || '').trim();
    } else if (kind === 'choice') {
      const opts = Array.isArray(s.options)
        ? s.options.map((x) => String(x).trim()).filter(Boolean)
        : String(s.optionsText || '').split(',').map((x) => x.trim()).filter(Boolean);
      out.options = opts;
      out.default = String(s.default || opts[0] || '').trim();
    } else {
      out.default = String(s.default ?? '');
    }
    return out;
  });

  const readMode = String(draft.read?.mode || 'lines').toLowerCase();
  const read = { mode: readMode };
  if (readMode === 'json') read.field = String(draft.read?.field || '').trim();
  if (readMode === 'pattern') read.pattern = String(draft.read?.pattern || '').trim();

  const payload = {
    format: 'ars0n-tool',
    version: 1,
    name: String(draft.name || '').trim(),
    about: String(draft.about || '').trim(),
    image: String(draft.image || '').trim(),
    takes: String(draft.takes || 'subdomains').trim().toLowerCase(),
    gives: String(draft.gives || 'subdomains').trim().toLowerCase(),
    feed: String(draft.feed || 'file').trim().toLowerCase(),
    command: String(draft.command || '').trim(),
    settings,
    read,
    minutes: Number(draft.minutes) || 30,
  };
  if (draft.program && String(draft.program).trim()) {
    payload.program = String(draft.program).trim();
  }
  if (draft.size_bytes && Number(draft.size_bytes) > 0) {
    payload.size_bytes = Number(draft.size_bytes);
  }
  return payload;
}

export function toolSpecToYaml(spec) {
  const clean = buildCustomToolSpecPayload(spec);
  // Strip size_bytes from exported portable YAML so file stays tidy.
  const { size_bytes: _sz, ...portable } = clean;
  if (!portable.settings || portable.settings.length === 0) {
    delete portable.settings;
  }
  return yaml.dump(portable, { lineWidth: 100, noRefs: true, sortKeys: false });
}

/**
 * Parses a YAML or JSON tool document in the browser.
 * Never pulls an image or saves anything; only fills the form state.
 */
export function parseToolDocumentText(rawText) {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    return { ok: false, error: 'The file is empty.', spec: null };
  }
  if (rawText.length > 64 * 1024) {
    return { ok: false, error: 'Tool file exceeds the 64 KB limit.', spec: null };
  }
  let parsed;
  try {
    parsed = yaml.load(rawText, { schema: yaml.JSON_SCHEMA });
  } catch (err) {
    return { ok: false, error: `Could not read tool file: ${err?.message || 'invalid YAML'}`, spec: null };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, error: 'Tool file must contain a single tool object.', spec: null };
  }
  if (parsed.format && parsed.format !== 'ars0n-tool') {
    return { ok: false, error: `Unsupported format "${parsed.format}". Expected "ars0n-tool".`, spec: null };
  }
  if (parsed.version && Number(parsed.version) !== 1) {
    return { ok: false, error: `Unsupported tool file version ${parsed.version}. Expected version 1.`, spec: null };
  }
  const settings = Array.isArray(parsed.settings)
    ? parsed.settings.map((s) => ({
        key: String(s?.key || '').trim(),
        label: String(s?.label || defaultLabelForKey(s?.key)).trim(),
        kind: String(s?.kind || 'text').toLowerCase(),
        default: s?.default ?? '',
        min: s?.min,
        max: s?.max,
        options: Array.isArray(s?.options) ? s.options.map((x) => String(x)) : [],
        optionsText: Array.isArray(s?.options) ? s.options.join(', ') : '',
        adds: String(s?.adds || ''),
      }))
    : [];

  return {
    ok: true,
    error: null,
    spec: {
      name: String(parsed.name || '').trim(),
      about: String(parsed.about || '').trim(),
      image: String(parsed.image || '').trim(),
      program: String(parsed.program || '').trim(),
      takes: String(parsed.takes || 'subdomains').trim().toLowerCase(),
      gives: String(parsed.gives || 'subdomains').trim().toLowerCase(),
      feed: String(parsed.feed || 'file').trim().toLowerCase(),
      command: String(parsed.command || '').trim(),
      settings,
      read: {
        mode: String(parsed.read?.mode || 'lines').toLowerCase(),
        field: String(parsed.read?.field || ''),
        pattern: String(parsed.read?.pattern || ''),
      },
      minutes: Number(parsed.minutes) || 30,
      size_bytes: Number(parsed.size_bytes) || 0,
    },
  };
}

export function downloadToolYaml(tool) {
  const spec = tool?.spec || tool;
  const text = toolSpecToYaml(spec);
  const blob = new Blob([text], { type: 'application/x-yaml' });
  const url = URL.createObjectURL(blob);
  const slug = String(tool?.slug || spec?.name || 'tool')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'tool';
  const a = document.createElement('a');
  a.href = url;
  a.download = `${slug}.tool.yaml`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
