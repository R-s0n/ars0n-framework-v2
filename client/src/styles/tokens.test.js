// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readToken } from '../utils/cssTokens';

const SRC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TOKENS_FILE = path.join(SRC_DIR, 'styles', 'tokens.css');

// Every house token from app-skeleton/client/src/tokens.css with its exact value.
const APP_SKELETON_TOKENS = {
  '--surface-canvas': '#202020',
  '--surface-panel': '#272727',
  '--surface-raised': '#303030',
  '--surface-overlay': '#363636',
  '--border-hairline': 'rgba(255, 255, 255, 0.08)',
  '--border-subtle': '#4a4a4a',
  '--border-control': '#707070',
  '--text': '#f2f2f2',
  '--text-secondary': '#a6a6a6',
  '--text-tertiary': '#949494',
  '--primary-bg': '#f2f2f2',
  '--primary-bg-hover': '#ffffff',
  '--primary-fg': '#202020',
  '--red': '#cd0000',
  '--red-hover': '#b80000',
  '--red-pressed': '#a30000',
  '--red-fg': '#ffffff',
  '--red-tint': '#ff5c5c',
  '--done': '#d94f4f',
  '--done-line': '#ff5c5c',
  '--done-fg': '#202020',
  '--focus-ring': '#f2f2f2',
  '--focus-ring-width': '2px',
  '--focus-ring-offset': '2px',
  '--link': 'var(--text)',
  '--link-hover': '#ffffff',
  '--link-offset': '3px',
  '--danger-bg': '#3b2020',
  '--danger-text': '#ffb4b4',
  '--danger-icon': '#ff5c5c',
  '--warning-bg': '#382d17',
  '--warning-text': '#f5d08a',
  '--warning-icon': '#f0b54a',
  '--success-bg': '#303030',
  '--success-text': '#f2f2f2',
  '--success-icon': '#f2f2f2',
  '--info-bg': '#1f2a38',
  '--info-text': '#c4d8f5',
  '--info-icon': '#8fb8f0',
  '--severity-critical': '#ff5c5c',
  '--severity-high': '#ff9150',
  '--severity-medium': '#f2c94c',
  '--severity-low': '#6cb6ff',
  '--severity-info': '#a6a6a6',
  '--font-ui': "'Inter Variable', Inter, system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif",
  '--font-mono': "'JetBrains Mono Variable', 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace",
  '--font-size-12': '0.75rem',
  '--font-size-13': '0.8125rem',
  '--font-size-14': '0.875rem',
  '--font-size-16': '1rem',
  '--font-size-20': '1.25rem',
  '--font-size-24': '1.5rem',
  '--font-size-28': '1.75rem',
  '--font-size-36': '2.25rem',
  '--font-weight-regular': '400',
  '--font-weight-medium': '500',
  '--font-weight-semibold': '600',
  '--line-height-body': '1.5',
  '--line-height-heading': '1.2',
  '--tracking-heading': '-0.01em',
  '--tracking-display': '-0.02em',
  '--space-1': '0.25rem',
  '--space-2': '0.5rem',
  '--space-3': '0.75rem',
  '--space-4': '1rem',
  '--space-5': '1.5rem',
  '--space-6': '2rem',
  '--space-7': '3rem',
  '--space-8': '4rem',
  '--width-narrow': '34rem',
  '--width-medium': '45rem',
  '--radius-sm': '6px',
  '--radius-md': '8px',
  '--radius-lg': '12px',
  '--radius-pill': '999px',
  '--shadow-overlay': '0 8px 24px rgba(0, 0, 0, 0.4)',
  '--backdrop': 'rgba(0, 0, 0, 0.6)',
  '--duration-fast': '150ms',
  '--duration-base': '200ms',
  '--ease-out': 'ease-out',
  '--transition-colors':
    'color var(--duration-fast) var(--ease-out), background-color var(--duration-fast) var(--ease-out), border-color var(--duration-fast) var(--ease-out), text-decoration-color var(--duration-fast) var(--ease-out)',
  '--toolbar-h': '60px',
};

const FRAMEWORK_AND_DV_TOKENS = {
  '--surface-sunken': '#181818',
  '--border-overlay-control': '#a6a6a6',
  '--target-bar-h': '56px',
  '--metrics-h': '0px',
  '--rail-w': '15rem',
  '--rail-w-collapsed': '64px',
  '--workspace-rail-w': '20rem',
  '--help-w': '432px',
  '--docs-tree-w': '292px',
  '--kb-sidebar-w': '22rem',
  '--pane-max': '1600px',
  '--drawer-w': '420px',
  '--modal-sm': '34rem',
  '--modal-md': '45rem',
  '--modal-lg': '64rem',
  '--modal-xl': 'min(96rem, calc(100vw - 64px))',
  '--progress-fill': 'var(--info-icon)',
  '--progress-track': 'var(--surface-raised)',
  '--z-targetbar': '1020',
  '--z-toolbar': '1030',
  '--z-menu': '1040',
  '--z-drawer': '1045',
  '--dv-offense': '#d95926',
  '--dv-defense': '#3987e5',
  '--dv-muted': '#6b6b6b',
  '--dv-neutral': '#8a8a8a',
  '--dv-grid': '#343434',
  '--dv-track': '#3a3a3a',
  '--dv-heat-1': '#933a19',
  '--dv-heat-2': '#b2461d',
  '--dv-heat-3': '#d95926',
  '--dv-heat-4': '#f08a5d',
  '--dv-on-heat-dark': '#ffffff',
  '--dv-on-heat-light': '#0b0b0b',
};

function stripCssComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, '');
}

function normalizeWhitespace(value) {
  return value.replace(/\s+/g, ' ').trim();
}

function parseRuleBlocks(css) {
  const clean = stripCssComments(css);
  const blocks = [];
  const blockRe = /([^{}]+)\{([^{}]*)\}/g;
  let match;
  while ((match = blockRe.exec(clean)) !== null) {
    const selector = normalizeWhitespace(match[1]);
    const body = match[2];
    const props = [];
    const declRe = /(--[a-zA-Z0-9_-]+)\s*:\s*([^;]+);/g;
    let decl;
    while ((decl = declRe.exec(body)) !== null) {
      props.push({ name: decl[1], value: normalizeWhitespace(decl[2]) });
    }
    blocks.push({ selector, props });
  }
  return blocks;
}

function collectSourceFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectSourceFiles(full));
    } else if (/\.(js|css)$/.test(entry.name) && !entry.name.endsWith('.test.js') && !entry.name.endsWith('.spec.js')) {
      out.push(full);
    }
  }
  return out;
}

describe('Design tokens contract (tokens.css)', () => {
  const cssText = fs.readFileSync(TOKENS_FILE, 'utf8');
  const blocks = parseRuleBlocks(cssText);

  const rootTokenMap = new Map();
  const allDefinedTokens = new Set();
  for (const block of blocks) {
    for (const { name, value } of block.props) {
      allDefinedTokens.add(name);
      if (block.selector.includes(':root') && !rootTokenMap.has(name)) {
        rootTokenMap.set(name, value);
      }
    }
  }

  test('defines every app-skeleton house token with its exact value', () => {
    const mismatches = [];
    for (const [name, expected] of Object.entries(APP_SKELETON_TOKENS)) {
      const actual = rootTokenMap.get(name);
      if (actual !== expected) {
        mismatches.push(`${name}: expected "${expected}", got "${actual ?? '(missing)'}"`);
      }
    }
    expect(mismatches).toEqual([]);
  });

  test('defines every framework layout and rs0n-io data-viz token with its exact value', () => {
    const mismatches = [];
    for (const [name, expected] of Object.entries(FRAMEWORK_AND_DV_TOKENS)) {
      const actual = rootTokenMap.get(name);
      if (actual !== expected) {
        mismatches.push(`${name}: expected "${expected}", got "${actual ?? '(missing)'}"`);
      }
    }
    expect(mismatches).toEqual([]);
  });

  test('every var(--name) used in src/**/*.js and src/**/*.css is defined in tokens.css or is a --bs-* variable', () => {
    const files = collectSourceFiles(SRC_DIR);
    const missing = [];
    const varRe = /var\(\s*(--[a-zA-Z0-9_-]+)/g;

    for (const file of files) {
      const text = fs.readFileSync(file, 'utf8');
      const cleaned = file.endsWith('.css') ? stripCssComments(text) : text;
      const rel = path.relative(SRC_DIR, file).split(path.sep).join('/');
      let match;
      while ((match = varRe.exec(cleaned)) !== null) {
        const token = match[1];
        if (token.startsWith('--bs-')) continue;
        if (!allDefinedTokens.has(token)) {
          missing.push(`${rel}: ${token}`);
        }
      }
    }
    expect(missing).toEqual([]);
  });

  test('no custom property is defined twice in the same block', () => {
    const duplicates = [];
    for (const block of blocks) {
      const seen = new Set();
      for (const { name } of block.props) {
        if (seen.has(name)) {
          duplicates.push(`${block.selector}: duplicate ${name}`);
        }
        seen.add(name);
      }
    }
    expect(duplicates).toEqual([]);
  });

  test('readToken reads and trims custom properties from document.documentElement', () => {
    const origDocument = globalThis.document;
    const origGetComputedStyle = globalThis.getComputedStyle;
    try {
      const fakeRoot = {};
      globalThis.document = { documentElement: fakeRoot };
      globalThis.getComputedStyle = (el) => ({
        getPropertyValue: (prop) => (el === fakeRoot && prop === '--dv-offense' ? '  #d95926  ' : ''),
      });
      expect(readToken('--dv-offense')).toBe('#d95926');
      expect(readToken('dv-offense')).toBe('#d95926');
      expect(readToken('--missing')).toBe('');
    } finally {
      globalThis.document = origDocument;
      globalThis.getComputedStyle = origGetComputedStyle;
    }
  });
});
