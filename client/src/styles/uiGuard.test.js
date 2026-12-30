// @vitest-environment node
// The UI standard guard. Every file under client/src stays on the design system: buttons come in
// the house tiers (no outline-*, red only on a final destructive confirm), titles are never red,
// every list is a DataTable, colours come from tokens.css and nothing is smaller than 12px.
// Runs at zero findings with no baseline file (BUILD-SPEC 5.10.6, 5.10.8).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseAst } from 'vite';

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const RULES = {
  'outline-button': 'an outline-* button: use <Button tier="secondary"> or tier="link"',
  'danger-button': 'red on an action that is not a final destructive confirm',
  'danger-title': 'a red (text-danger) title: titles use --text',
  'raw-table': 'a raw <Table>/<table>: render rows with <DataTable>',
  'raw-color': 'a raw colour literal: use a token, or readToken() for canvas drawing',
  'green-color': 'a green colour outside graph/syntax tokens: progress uses --done/--done-line and worked labels use neutral --success-*',
  'small-font': 'a font size below 12px: the floor is --font-size-12',
  'retired-token': 'a retired token or class: use its replacement from tokens.css',
  'bootstrap-badge': 'a Bootstrap badge: use the quiet tag (af-tag), <StatusPill> or <HttpStatusCode>',
  'bootstrap-color': 'a Bootstrap color class: use a token. Muted text is text-muted or --text-secondary',
  'uppercase-text': 'text in capital letters: titles and labels are in sentence case',
  'italic-text': 'text in italics: a hint uses --text-secondary',
};

// Permanent exceptions. Every entry names the rule, the file, a substring of the finding's text,
// and why. Claude reviews every addition. Starts empty.
const ALLOW = [];

// A danger confirm's label must start with one of these. Anything else is routine work in red.
const DESTRUCTIVE_LABEL = /^(Delete|Remove|Revoke|Disable|Discard|Demote|Cancel|Stop|Reset|Regenerate|Rotate|Overwrite|Replace|Purge|Clear|Sign out|Unpair|Forget)\b/;

const HEX = /#(?:[0-9a-f]{8}|[0-9a-f]{6}|[0-9a-f]{3,4})(?![-\w])/i;
const FUNC_COLOR = /\b(?:rgba?|hsla?)\(/i;
const HUE_ROTATE_RE = /hue-rotate\(\s*(-?[0-9]*\.?[0-9]+)\s*deg\s*\)/gi;

function rgbIsGreen(r, g, b) {
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const d = max - min;
  if (d < 16) return false;
  let h = 0;
  if (max === r) h = ((g - b) / d) % 6;
  else if (max === g) h = (b - r) / d + 2;
  else h = (r - g) / d + 4;
  h *= 60;
  if (h < 0) h += 360;
  return h >= 75 && h <= 175;
}

function hasGreenLiteral(value) {
  const s = String(value || '');
  const hexRe = /#([0-9a-f]{8}|[0-9a-f]{6}|[0-9a-f]{3,4})(?![-\w])/gi;
  let m;
  while ((m = hexRe.exec(s)) !== null) {
    const h = m[1];
    let r; let g; let b;
    if (h.length === 3 || h.length === 4) {
      r = parseInt(h[0] + h[0], 16);
      g = parseInt(h[1] + h[1], 16);
      b = parseInt(h[2] + h[2], 16);
    } else {
      r = parseInt(h.slice(0, 2), 16);
      g = parseInt(h.slice(2, 4), 16);
      b = parseInt(h.slice(4, 6), 16);
    }
    if (rgbIsGreen(r, g, b)) return true;
  }
  const rgbRe = /\brgba?\(\s*([0-9.]+)\s*[,\s]\s*([0-9.]+)\s*[,\s]\s*([0-9.]+)/gi;
  while ((m = rgbRe.exec(s)) !== null) {
    if (rgbIsGreen(parseFloat(m[1]), parseFloat(m[2]), parseFloat(m[3]))) return true;
  }
  const hslRe = /\bhsla?\(\s*(-?[0-9.]+)(?:deg)?\s*[,\s]\s*([0-9.]+)%/gi;
  while ((m = hslRe.exec(s)) !== null) {
    const h = ((parseFloat(m[1]) % 360) + 360) % 360;
    const sat = parseFloat(m[2]);
    if (sat >= 15 && h >= 75 && h <= 175) return true;
  }
  HUE_ROTATE_RE.lastIndex = 0;
  while ((m = HUE_ROTATE_RE.exec(s)) !== null) {
    const deg = ((parseFloat(m[1]) % 360) + 360) % 360;
    if (deg >= 70 && deg <= 170) return true;
  }
  return false;
}
const RETIRED = /--af-scan-|--af-cancel-|--af-danger-solid-|--af-target-card-|--af-running-rail|--af-text-dim|\baf-btn-scan\b|\baf-btn-cancel-scan\b|\baf-scope-card\b|\baf-card-running\b|--flow-/;
const BOOTSTRAP_COLOR = /(?<![-\w])(?:bg|text|border|badge|table|link)-(?:danger|warning|success|info|primary|dark|light|white(?:-50)?|black)(?![-\w])|(?<![-\w])(?:bg|border)-secondary(?![-\w])/;
const BOOTSTRAP_BG = /^(?:danger|warning|success|info|primary|secondary|dark|light)$/;
// Written in capitals, and not only an abbreviation such as HTTP or GraphQL.
const SHOUTED = /^[A-Z][A-Z ]*[A-Z]{2} [A-Z][A-Z ]+$/;
const BUTTONISH = new Set(['Button', 'ToggleButton', 'DropdownButton', 'SplitButton', 'Dropdown.Toggle']);
const TITLE_TAGS = /^(Modal\.Title|Card\.Title|Offcanvas\.Title|h[1-6])$/;
const TITLE_CLASS = /\b(modal-title|card-title|af-modal-title|af-section-title)\b/;

// A CSS length below 12px. A bare number is px, as in React inline styles.
function belowFloor(raw) {
  const m = String(raw).trim().match(/^(-?[0-9]*\.?[0-9]+)(rem|em|px|%)?$/);
  if (!m) return false;
  const n = parseFloat(m[1]);
  const unit = m[2] || 'px';
  if (unit === 'px') return n < 12;
  if (unit === '%') return n < 75;
  return n < 0.75;
}

function lineStarts(text) {
  const out = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) out.push(i + 1);
  return out;
}
function lineOf(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= offset) lo = mid; else hi = mid - 1;
  }
  return lo + 1;
}

function jsxName(n) {
  if (!n) return '';
  if (n.type === 'JSXIdentifier') return n.name;
  if (n.type === 'JSXMemberExpression') return `${jsxName(n.object)}.${jsxName(n.property)}`;
  return '';
}

function childNodes(node) {
  const out = [];
  for (const k of Object.keys(node)) {
    if (k === 'parent') continue;
    const v = node[k];
    if (Array.isArray(v)) v.forEach((c) => c && typeof c.type === 'string' && out.push(c));
    else if (v && typeof v === 'object' && typeof v.type === 'string') out.push(v);
  }
  return out;
}

// Every string a node could produce: literals and template parts, through ternaries and joins.
function strings(node) {
  const out = [];
  (function walk(x) {
    if (!x) return;
    if (x.type === 'Literal' && typeof x.value === 'string') out.push(x.value);
    if (x.type === 'TemplateElement') out.push(x.value.cooked ?? x.value.raw ?? '');
    childNodes(x).forEach(walk);
  })(node);
  return out;
}

// The static text a label starts with: a string, a template's first part, or null when dynamic.
function labelPrefix(node) {
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value.trim();
  if (node.type === 'TemplateLiteral') return (node.quasis[0]?.value.cooked ?? '').trim() || null;
  if (node.type === 'JSXExpressionContainer') return labelPrefix(node.expression);
  return null;
}

function checkJs(source, rel) {
  const found = [];
  const starts = lineStarts(source);
  const add = (rule, node, text) => found.push({ rule, file: rel, line: lineOf(starts, node.start ?? 0), text: String(text).slice(0, 80) });
  const ast = parseAst(source, { lang: 'jsx' }, rel);
  const inUi = rel.startsWith('components/ui/');
  const isDataTable = rel === 'components/ui/DataTable.js';

  // react-bootstrap names can be aliased (import { Table as T }); map local name to imported name.
  const rb = new Map();
  for (const st of ast.body) {
    if (st.type === 'ImportDeclaration' && st.source.value === 'react-bootstrap') {
      for (const sp of st.specifiers) if (sp.imported) rb.set(sp.local.name, sp.imported.name ?? sp.imported.value);
    }
  }
  const resolve = (local) => {
    const head = local.split('.')[0];
    return rb.has(head) ? local.replace(/^[^.]+/, rb.get(head)) : local;
  };

  const seen = new Set();
  (function walk(node, parent) {
    if (node.type === 'JSXOpeningElement') {
      const local = jsxName(node.name);
      const name = resolve(local);
      const attr = (k) => node.attributes.find((a) => a.type === 'JSXAttribute' && a.name?.name === k);
      const variant = attr('variant') ? strings(attr('variant').value) : [];
      const cls = attr('className') ? strings(attr('className').value) : [];
      if (BUTTONISH.has(name)) {
        if (variant.some((v) => v.startsWith('outline-'))) add('outline-button', node, `variant ${variant.join('|')}`);
        if (!inUi && variant.includes('danger')) add('danger-button', node, `variant ${variant.join('|')}`);
      }
      const tier = attr('tier') ? strings(attr('tier').value) : [];
      const tone = attr('tone') ? strings(attr('tone').value) : [];
      if (tier.includes('danger') || (local === 'InlineConfirm' && tone.includes('danger'))) {
        const labelAttr = attr('confirmLabel') || attr('label');
        let label = labelAttr ? labelPrefix(labelAttr.value) : null;
        if (label === null && parent?.type === 'JSXElement') {
          const text = parent.children.find((c) => c.type === 'JSXText' && c.value.trim());
          label = text ? text.value.trim() : null;
        }
        if (label === null || !DESTRUCTIVE_LABEL.test(label)) add('danger-button', node, `danger label "${label ?? '(dynamic)'}"`);
      }
      if ((TITLE_TAGS.test(name) || cls.some((c) => TITLE_CLASS.test(c))) && cls.some((c) => /\btext-danger\b/.test(c))) {
        add('danger-title', node, `${name} text-danger`);
      }
      if (name === 'Badge') add('bootstrap-badge', node, `<${local}>`);
      const bg = attr('bg') ? strings(attr('bg').value) : [];
      if (bg.some((v) => BOOTSTRAP_BG.test(v))) add('bootstrap-badge', node, `bg ${bg.join('|')}`);
      if (!isDataTable && (local === 'table' || name === 'Table')) add('raw-table', node, `<${local}>`);
    }

    if (node.type === 'CallExpression') {
      const callee = node.callee.type === 'Identifier' ? node.callee.name : node.callee.property?.name;
      const arg = node.arguments[0];
      if (!inUi && (callee === 'confirmDialog' || callee === 'confirm') && arg?.type === 'ObjectExpression') {
        const prop = (k) => arg.properties.find((p) => p.key && (p.key.name === k || p.key.value === k));
        const toneProp = prop('tone') || prop('variant');
        const toneValue = toneProp ? labelPrefix(toneProp.value) : 'danger'; // confirmDialog defaults to danger
        if (toneValue === 'danger') {
          const label = prop('confirmLabel') ? labelPrefix(prop('confirmLabel').value) : null;
          if (label === null || !DESTRUCTIVE_LABEL.test(label)) add('danger-button', node, `confirm label "${label ?? '(default)'}"`);
        }
      }
    }

    if (node.type === 'JSXText' && SHOUTED.test(node.value.trim())) add('uppercase-text', node, node.value.trim());

    if (node.type === 'Property' && node.key) {
      const key = node.key.name ?? node.key.value;
      if (key === 'textTransform' && strings(node.value).includes('uppercase')) add('uppercase-text', node, 'textTransform uppercase');
      if (key === 'fontStyle' && strings(node.value).includes('italic')) add('italic-text', node, 'fontStyle italic');
    }

    if (node.type === 'Property' && node.key && ['fontSize', 'font-size'].includes(node.key.name ?? node.key.value)) {
      const vals = [];
      (function lits(v) {
        if (!v) return;
        if (v.type === 'Literal' && (typeof v.value === 'string' || typeof v.value === 'number')) vals.push(v.value);
        else if (v.type === 'ConditionalExpression') { lits(v.consequent); lits(v.alternate); }
        else if (v.type === 'LogicalExpression') { lits(v.left); lits(v.right); }
      })(node.value);
      for (const v of vals) if (belowFloor(v)) add('small-font', node, `fontSize ${v}`);
    }

    if ((node.type === 'Literal' && typeof node.value === 'string') || node.type === 'TemplateElement') {
      const isImport = parent && (parent.type === 'ImportDeclaration' || parent.type === 'ImportExpression' || parent.type === 'ExportNamedDeclaration' || parent.type === 'ExportAllDeclaration');
      const s = node.type === 'Literal' ? node.value : (node.value.cooked ?? node.value.raw ?? '');
      if (!isImport && !seen.has(node.start)) {
        seen.add(node.start);
        if (/\bbtn-outline-[a-z]+/.test(s)) add('outline-button', node, s);
        if (!inUi && /\bbtn-danger\b/.test(s)) add('danger-button', node, s);
        if (HEX.test(s) || FUNC_COLOR.test(s)) add('raw-color', node, s);
        if (RETIRED.test(s)) add('retired-token', node, s);
        if (BOOTSTRAP_COLOR.test(s)) add('bootstrap-color', node, s);
        if (/(?<![-\w])text-uppercase(?![-\w])/.test(s)) add('uppercase-text', node, s);
        if (/(?<![-\w])fst-italic(?![-\w])/.test(s)) add('italic-text', node, s);
        for (const m of s.matchAll(/font-size\s*:\s*([0-9.]+(?:rem|em|px|%))/g)) if (belowFloor(m[1])) add('small-font', node, m[0]);
      }
    }

    for (const c of childNodes(node)) walk(c, node);
  })(ast, null);
  return found;
}

function checkCss(css, rel) {
  const found = [];
  const clean = css.replace(/\/\*[\s\S]*?\*\//g, (c) => c.replace(/[^\n]/g, ' '));
  const starts = lineStarts(clean);
  const add = (rule, offset, text) => found.push({ rule, file: rel, line: lineOf(starts, offset), text: String(text).trim().slice(0, 80) });
  let m;
  const selRe = /([^{}]+)\{/g;
  while ((m = selRe.exec(clean)) !== null) {
    const sel = m[1];
    if (sel.trim().startsWith('@')) continue;
    if (/\.btn-outline-[a-z]+/.test(sel)) add('outline-button', m.index, sel);
    if (/\.btn-danger\b/.test(sel)) add('danger-button', m.index, sel);
    if (/\.(modal|card)-title[^,{]*\.text-danger|\.text-danger[^,{]*\.(modal|card)-title/.test(sel)) add('danger-title', m.index, sel);
    if (RETIRED.test(sel)) add('retired-token', m.index, sel);
  }
  const declRe = /([a-z-]+)\s*:\s*([^;{}]+);/g;
  while ((m = declRe.exec(clean)) !== null) {
    const [, prop, value] = m;
    if (RETIRED.test(prop) || RETIRED.test(value)) add('retired-token', m.index, `${prop}: ${value}`);
    if (prop.startsWith('--')) {
      // Token definitions hold literal values, but green is reserved strictly for graph and code highlighting.
      if (!prop.startsWith('--graph-') && !prop.startsWith('--syn-') && hasGreenLiteral(value)) {
        add('green-color', m.index, `${prop}: ${value}`);
      }
      continue;
    }
    if (HEX.test(value) || FUNC_COLOR.test(value)) add('raw-color', m.index, `${prop}: ${value}`);
    if (hasGreenLiteral(value)) add('green-color', m.index, `${prop}: ${value}`);
    if (prop === 'text-transform' && /\buppercase\b/.test(value)) add('uppercase-text', m.index, `${prop}: ${value}`);
    if (prop === 'font-style' && /\bitalic\b/.test(value)) add('italic-text', m.index, `${prop}: ${value}`);
    if (prop === 'font-size' && value.replace('!important', '').trim().split(/\s+/).some(belowFloor)) add('small-font', m.index, `${prop}: ${value}`);
  }
  return found;
}

function sources() {
  const out = [];
  (function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (/\.(js|css)$/.test(e.name) && !e.name.endsWith('.test.js') && e.name !== 'setupTests.js') out.push(p);
    }
  })(SRC);
  return out.sort();
}

function allowed(f) {
  return ALLOW.some((a) => a.rule === f.rule && a.file === f.file && f.text.includes(a.match));
}

function scan() {
  const all = [];
  for (const abs of sources()) {
    const rel = path.relative(SRC, abs).split(path.sep).join('/');
    const text = fs.readFileSync(abs, 'utf8');
    all.push(...(rel.endsWith('.css') ? checkCss(text, rel) : checkJs(text, rel)));
  }
  return all;
}

test('the checker catches what it should', () => {
  const js = `import { Badge as B, Button, Table as T } from 'react-bootstrap';
export default function X({ n }) {
  confirmDialog({ title: 'Run?', confirmLabel: 'Run anyway' });
  confirmDialog({ title: 'Delete', confirmLabel: \`Delete \${n} ranges\` });
  confirmDialog({ title: 'Big job', confirmLabel: 'Run anyway', tone: 'primary' });
  return (<div>
    <Button variant="outline-danger">Config</Button>
    <Button variant={n ? 'danger' : 'secondary'}>Scan</Button>
    <Modal.Title className="text-danger fs-5">Results</Modal.Title>
    <T size="sm"><tbody /></T>
    <table />
    <span style={{ color: '#ff5c5c', fontSize: '0.7rem' }}>x</span>
    <a href="#add-endpoint" className="af-btn-scan">y</a>
    <Button tier="danger">Save</Button>
    <Button tier="danger">Delete 3 targets</Button>
    <B bg="success">200</B>
    <Chip bg={n ? 'danger' : 'none'} />
    <span className="text-warning">not sent</span>
    <div className={\`p-2 border-secondary \${n ? 'text-white-50' : 'text-muted'}\`} style={{ color: 'var(--text-secondary)' }}>HTTP</div>
    <b className="text-uppercase" style={{ textTransform: 'uppercase', fontStyle: 'italic' }}>DEMONSTRATED BY</b>
    <i className="fst-italic" style={{ color: 'var(--flow-cyan)' }}>GraphQL API</i>
  </div>);
}`;
  const css = '.a { color: #fff; font-size: 11px; } .btn-outline-danger { color: var(--text); } '
    + '.modal-title.text-danger { color: var(--text); } :root { --x: #fff; --bad-green: #5cc98f; --graph-ok: #28a745; --syn-ok: #4ec9b0; } '
    + '.b { background: rgba(0,0,0,.5); font-size: var(--font-size-12); } '
    + '.c { text-transform: uppercase; font-style: italic; } .d { text-transform: none; color: var(--flow-cyan); }';
  const count = (findings) => Object.fromEntries(Object.keys(RULES).map((r) => [r, findings.filter((f) => f.rule === r).length]));
  expect(count(checkJs(js, 'modals/Fixture.js'))).toEqual({
    'outline-button': 1, 'danger-button': 3, 'danger-title': 1, 'raw-table': 2, 'raw-color': 1, 'green-color': 0, 'small-font': 1, 'retired-token': 2,
    'bootstrap-badge': 3, 'bootstrap-color': 4, 'uppercase-text': 3, 'italic-text': 2,
  });
  expect(count(checkCss(css, 'styles/fixture.css'))).toEqual({
    'outline-button': 1, 'danger-button': 0, 'danger-title': 1, 'raw-table': 0, 'raw-color': 2, 'green-color': 1, 'small-font': 1, 'retired-token': 1,
    'bootstrap-badge': 0, 'bootstrap-color': 0, 'uppercase-text': 1, 'italic-text': 1,
  });
});

test('every allowlist entry has a reason and still matches a finding', () => {
  const findings = scan();
  for (const a of ALLOW) {
    expect(a.why && a.why.length > 10, `allowlist entry without a reason: ${JSON.stringify(a)}`).toBe(true);
    expect(findings.some((f) => f.rule === a.rule && f.file === a.file && f.text.includes(a.match)),
      `stale allowlist entry, remove it: ${JSON.stringify(a)}`).toBe(true);
  }
});

test('no file breaks the UI standard', () => {
  const findings = scan().filter((f) => !allowed(f));
  const grouped = new Map();
  for (const f of findings) {
    const k = `${f.rule}\0${f.file}`;
    if (!grouped.has(k)) grouped.set(k, []);
    grouped.get(k).push(f);
  }
  const violations = [];
  for (const [k, list] of grouped.entries()) {
    const [rule, file] = k.split('\0');
    const lines = list.map((f) => `  ${f.file}:${f.line} ${f.text}`);
    violations.push(`${rule} in ${file}: ${list.length} found (${RULES[rule]})\n${lines.join('\n')}`);
  }
  expect(violations, `UI standard violations:\n${violations.join('\n')}`).toEqual([]);
});
