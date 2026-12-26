// @vitest-environment node
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..');

describe('Documentation generator and link/coverage integrity', () => {
  it('passes node scripts/gen-docs.mjs --check with zero drift or broken links', () => {
    const out = execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'gen-docs.mjs'), '--check'], {
      cwd: ROOT,
      encoding: 'utf8',
    });
    expect(out).toContain('gen-docs --check PASSED');
  });
});
