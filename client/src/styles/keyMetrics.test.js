// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const read = (file) => fs.readFileSync(path.join(DIR, file), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
const rulesOf = (css) => [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => ({ name: m[1].trim().replace(/\s+/g, ' '), body: m[2] }));
const shell = rulesOf(read('shell.css'));
const bodies = (selector) => shell.filter((r) => r.name.endsWith(selector)).map((r) => r.body);

describe('the key metrics row and what sticks below it', () => {
  it('everything that starts below the target bar starts below the row too', () => {
    const forgotten = fs.readdirSync(DIR).filter((file) => file.endsWith('.css') && file !== 'tokens.css')
      .flatMap((file) => rulesOf(read(file)))
      .filter((r) => r.body.split(';').some((line) => line.includes('--target-bar-h') && !line.includes('--metrics-h')))
      .map((r) => r.name);
    // The target menu opens over the row, and the row itself is what comes right below the bar.
    expect(forgotten).toEqual(['.af-target-menu', '.af-metrics']);
  });

  it('gives the sticky row the height the others leave free', () => {
    expect(bodies('.af-metrics')[0]).toMatch(/[^-]height: 4\.25rem;/);
    expect(bodies('.af-shell:has(> .af-metrics)')).toEqual([expect.stringContaining('--metrics-h: 4.25rem;')]);
  });

  it('sticks from 960px only', () => {
    const [everywhere, wide, narrow, phone] = bodies('.af-metrics');
    expect(everywhere).not.toMatch(/position/);
    expect(wide).toMatch(/position: sticky/);
    expect(narrow).toMatch(/repeat\(3, minmax\(0, 1fr\)\)/);
    expect(phone).toMatch(/repeat\(2, minmax\(0, 1fr\)\)/);
    expect(narrow + phone).not.toMatch(/position/);
    const css = read('shell.css');
    const media = css.slice(0, css.indexOf('.af-shell:has(> .af-metrics)')).match(/@media [^{]+/g).at(-1);
    expect(media.trim()).toBe('@media (min-width: 960px)');
  });

  it('lets the target bar shrink again after it wrapped', () => {
    expect(bodies('.af-targetbar')[0]).toMatch(/min-height: 56px/);
  });
});

describe('contrast of the key metrics row', () => {
  const token = (name) => read('tokens.css').match(new RegExp(`${name}: (#[0-9a-f]{6});`))[1];
  const luminance = (hex) => [1, 3, 5]
    .map((at) => parseInt(hex.slice(at, at + 2), 16) / 255)
    .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
    .reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
  const contrast = (a, b) => {
    const [light, dark] = [luminance(token(a)), luminance(token(b))].sort((x, y) => y - x);
    return Math.round(((light + 0.05) / (dark + 0.05)) * 100) / 100;
  };

  it('is above 4.5 to 1 for the small text, at rest and under the pointer', () => {
    const [atRest] = bodies('.af-metrics');
    const [hover] = bodies('.af-metric:hover');
    expect(atRest).toMatch(/var\(--surface-canvas\)/);
    expect(hover).toMatch(/var\(--surface-panel\)/);
    expect(contrast('--red-tint', '--surface-canvas')).toBe(5.38);
    expect(contrast('--red-tint', '--surface-panel')).toBe(4.93);
    expect(contrast('--text-secondary', '--surface-canvas')).toBeGreaterThan(4.5);
    expect(contrast('--text-secondary', '--surface-panel')).toBeGreaterThan(4.5);
  });
});
