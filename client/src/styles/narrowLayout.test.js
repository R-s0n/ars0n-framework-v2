// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const css = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), 'shell.css'), 'utf8')
  .replace(/\r\n/g, '\n');
const rule = (selector, from = 0) => {
  const at = css.indexOf(`\n${selector} {`, from);
  return at < 0 ? '' : css.slice(at, css.indexOf('}', at));
};

describe('room for messages', () => {
  const sheets = ['tokens.css', 'cards.css', 'shell.css', 'tables.css', 'activity.css'].map((file) => (
    fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), file), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '')));
  const rules = sheets.flatMap((sheet) => [...sheet.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => [m[1].trim(), m[2]]));

  it('nothing is as high as the whole window', () => {
    expect(rules.filter(([, body]) => /\b100d?vh\b/.test(body.replace(/--view-h:[^;]*;/, ''))).map(([name]) => name)).toEqual([]);
  });

  it('what is pinned to the bottom of the window ends above the messages', () => {
    const pinned = rules.filter(([, body]) => /position: fixed/.test(body) && /\b(bottom|inset): (?!auto)/.test(body) && !/var\(--notice-h\)/.test(body));
    expect(pinned.map(([name]) => name)).toEqual(['.af-toast-region']);
  });
});

// jsdom has no layout, so these hold on to the rules that keep a 390 px page from scrolling sideways.
describe('narrow screens', () => {
  it('lets the previous and next buttons wrap instead of widening the page', () => {
    expect(rule('.af-pager-link')).toMatch(/white-space: normal/);
    expect(rule('.af-pager-link')).toMatch(/min-width: 0/);
  });

  it('shows icons instead of text in the toolbar on a phone', () => {
    const phone = css.slice(css.indexOf('@media (max-width: 599px) {\n  .af-tb-brand-text'));
    expect(phone.slice(0, 200)).toMatch(/\.af-tb-label/);
  });

  it('wraps section titles in the rail to two lines', () => {
    const wrap = rule('.af-rail--expanded .af-rail-title--wrap');
    expect(wrap).toMatch(/white-space: normal/);
    expect(wrap).toMatch(/-webkit-line-clamp: 2/);
  });
});
