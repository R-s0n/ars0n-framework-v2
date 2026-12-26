// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, test, expect } from 'vitest';
import { parseAst } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKSPACE_DIR = __dirname;
const APP_JS_PATH = path.resolve(__dirname, '../App.js');

const ALLOWED_GLOBALS = new Set([
  'window',
  'document',
  'console',
  'navigator',
  'localStorage',
  'sessionStorage',
  'fetch',
  'setTimeout',
  'clearTimeout',
  'setInterval',
  'clearInterval',
  'requestAnimationFrame',
  'cancelAnimationFrame',
  'Math',
  'JSON',
  'Date',
  'Number',
  'String',
  'Boolean',
  'Array',
  'Object',
  'Promise',
  'Set',
  'Map',
  'WeakMap',
  'RegExp',
  'Error',
  'Intl',
  'URL',
  'URLSearchParams',
  'encodeURIComponent',
  'decodeURIComponent',
  'parseInt',
  'parseFloat',
  'isNaN',
  'isFinite',
  'Infinity',
  'NaN',
  'undefined',
  'React',
  'process',
  'CustomEvent',
  'Event',
  'Blob',
  'FileReader',
  'FormData',
  'AbortController',
  'IntersectionObserver',
  'ResizeObserver',
]);

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.name.endsWith('.js') && !entry.name.endsWith('.test.js')) {
      out.push(full);
    }
  }
  return out.sort();
}

function collectPatternNames(pattern, out) {
  if (!pattern) return;
  switch (pattern.type) {
    case 'Identifier':
      out.add(pattern.name);
      break;
    case 'ObjectPattern':
      for (const prop of pattern.properties || []) {
        if (prop.type === 'RestElement') collectPatternNames(prop.argument, out);
        else collectPatternNames(prop.value, out);
      }
      break;
    case 'ArrayPattern':
      for (const el of pattern.elements || []) collectPatternNames(el, out);
      break;
    case 'AssignmentPattern':
      collectPatternNames(pattern.left, out);
      break;
    case 'RestElement':
      collectPatternNames(pattern.argument, out);
      break;
    default:
      break;
  }
}

function childEntries(node) {
  const entries = [];
  for (const [key, val] of Object.entries(node)) {
    if (key === 'type' || key === 'start' || key === 'end' || key === 'loc' || key === 'range') continue;
    if (Array.isArray(val)) {
      for (const item of val) {
        if (item && typeof item === 'object' && typeof item.type === 'string') {
          entries.push({ key, node: item });
        }
      }
    } else if (val && typeof val === 'object' && typeof val.type === 'string') {
      entries.push({ key, node: val });
    }
  }
  return entries;
}

function analyzeFile(source, filePath) {
  const ast = parseAst(source, { lang: 'jsx' }, filePath);
  const declared = new Set();
  const used = new Set();
  const wsKeysRead = new Set();

  // First pass: collect all declared names across module and nested scopes
  (function collectDecl(node) {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'ImportSpecifier' || node.type === 'ImportDefaultSpecifier' || node.type === 'ImportNamespaceSpecifier') {
      if (node.local?.name) declared.add(node.local.name);
    } else if (node.type === 'VariableDeclarator') {
      collectPatternNames(node.id, declared);
      if (
        node.init?.type === 'Identifier' &&
        node.init.name === 'ws' &&
        node.id?.type === 'ObjectPattern'
      ) {
        for (const prop of node.id.properties || []) {
          if (prop.type === 'Property' && !prop.computed) {
            const k = prop.key?.name ?? prop.key?.value;
            if (typeof k === 'string') wsKeysRead.add(k);
          }
        }
      }
    } else if (node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression') {
      if (node.id?.name) declared.add(node.id.name);
      for (const p of node.params || []) collectPatternNames(p, declared);
    } else if (node.type === 'ClassDeclaration' || node.type === 'ClassExpression') {
      if (node.id?.name) declared.add(node.id.name);
    } else if (node.type === 'CatchClause' && node.param) {
      collectPatternNames(node.param, declared);
    }
    for (const { node: child } of childEntries(node)) {
      collectDecl(child);
    }
  })(ast);

  // Second pass: collect referenced identifiers and ws.<key> reads
  (function collectUse(node, parent, propKey) {
    if (!node || typeof node !== 'object') return;

    if (node.type === 'MemberExpression' && !node.computed) {
      if (node.object?.type === 'Identifier' && node.object.name === 'ws' && node.property?.type === 'Identifier') {
        wsKeysRead.add(node.property.name);
      }
    }

    if (node.type === 'JSXIdentifier') {
      const name = node.name;
      if (
        parent?.type === 'JSXOpeningElement' &&
        propKey === 'name' &&
        /^[A-Z]/.test(name)
      ) {
        used.add(name);
      } else if (parent?.type === 'JSXMemberExpression' && propKey === 'object') {
        used.add(name);
      }
      return;
    }

    if (node.type === 'Identifier') {
      const skip =
        (parent?.type === 'MemberExpression' && propKey === 'property' && !parent.computed) ||
        (parent?.type === 'Property' && propKey === 'key' && !parent.computed && !parent.shorthand) ||
        (parent?.type === 'MethodDefinition' && propKey === 'key' && !parent.computed) ||
        (parent?.type === 'ImportSpecifier' || parent?.type === 'ImportDefaultSpecifier' || parent?.type === 'ImportNamespaceSpecifier') ||
        (parent?.type === 'ExportSpecifier') ||
        (parent?.type === 'VariableDeclarator' && propKey === 'id') ||
        (parent?.type === 'FunctionDeclaration' && propKey === 'id') ||
        (parent?.type === 'FunctionExpression' && propKey === 'id') ||
        (parent?.type === 'ClassDeclaration' && propKey === 'id') ||
        (parent?.type === 'ClassExpression' && propKey === 'id') ||
        (parent?.type === 'CatchClause' && propKey === 'param') ||
        (parent?.type === 'LabeledStatement' && propKey === 'label') ||
        (parent?.type === 'BreakStatement' && propKey === 'label') ||
        (parent?.type === 'ContinueStatement' && propKey === 'label') ||
        (parent?.type === 'ObjectPattern') ||
        (parent?.type === 'ArrayPattern') ||
        (parent?.type === 'RestElement') ||
        (parent?.type === 'AssignmentPattern' && propKey === 'left') ||
        ((parent?.type === 'FunctionDeclaration' || parent?.type === 'FunctionExpression' || parent?.type === 'ArrowFunctionExpression') && propKey === 'params');

      if (!skip) {
        used.add(node.name);
      }
      return;
    }

    // Do not walk into declaration pattern identifiers as value references
    for (const { key, node: child } of childEntries(node)) {
      if (
        (node.type === 'VariableDeclarator' && key === 'id') ||
        ((node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' || node.type === 'ArrowFunctionExpression') && key === 'params') ||
        (node.type === 'CatchClause' && key === 'param') ||
        (node.type === 'ImportDeclaration') ||
        (node.type === 'Property' && key === 'key' && !node.computed && !node.shorthand)
      ) {
        continue;
      }
      collectUse(child, node, key);
    }
  })(ast, null, null);

  const free = [...used].filter((name) => !declared.has(name) && !ALLOWED_GLOBALS.has(name)).sort();
  return { free, wsKeysRead };
}

function collectAppWsKeys() {
  const source = fs.readFileSync(APP_JS_PATH, 'utf8');
  const ast = parseAst(source, { lang: 'jsx' }, APP_JS_PATH);
  const keys = new Set();

  (function walk(node) {
    if (!node || typeof node !== 'object') return;
    if (
      node.type === 'VariableDeclarator' &&
      node.id?.type === 'Identifier' &&
      node.id.name === 'ws' &&
      node.init?.type === 'ObjectExpression'
    ) {
      for (const prop of node.init.properties || []) {
        if (prop.type === 'Property' && !prop.computed) {
          const k = prop.key?.name ?? prop.key?.value;
          if (typeof k === 'string') keys.add(k);
        }
      }
    }
    for (const { node: child } of childEntries(node)) walk(child);
  })(ast);

  return keys;
}

describe('Workspace static scope and ws coverage (BUILD-SPEC 1.15.6, A2)', () => {
  test('no file in client/src/workspace/** references an undeclared free identifier', () => {
    const files = walkFiles(WORKSPACE_DIR);
    expect(files.length).toBeGreaterThan(0);

    const failures = [];
    for (const file of files) {
      const rel = path.relative(WORKSPACE_DIR, file).split(path.sep).join('/');
      const src = fs.readFileSync(file, 'utf8');
      const { free } = analyzeFile(src, file);
      if (free.length > 0) {
        failures.push(`${rel}: ${free.join(', ')}`);
      }
    }
    expect(failures).toEqual([]);
  });

  test('every ws key read in client/src/workspace/** is provided by App.js const ws = { ... }', () => {
    const appWsKeys = collectAppWsKeys();
    expect(appWsKeys.size).toBeGreaterThan(300);

    const files = walkFiles(WORKSPACE_DIR);
    const missing = [];
    for (const file of files) {
      const rel = path.relative(WORKSPACE_DIR, file).split(path.sep).join('/');
      const src = fs.readFileSync(file, 'utf8');
      const { wsKeysRead } = analyzeFile(src, file);
      for (const k of wsKeysRead) {
        if (!appWsKeys.has(k)) {
          missing.push(`${rel}: ws.${k}`);
        }
      }
    }
    expect(missing).toEqual([]);
  });
});
