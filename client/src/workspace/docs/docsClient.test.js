// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { WORKFLOW_CARDS } from '../../data/workflowCards';
import { docPathForTool } from './docsClient';

const DOCS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..', 'server', 'docs');

describe('docPathForTool', () => {
  it('finds a page for every tool on a workflow card', () => {
    const keys = new Set(WORKFLOW_CARDS.flatMap((c) => [c.tool, ...(c.toolKeys || [])]).filter(Boolean));
    expect(keys.size).toBeGreaterThan(40);
    const missing = [...keys].filter((k) => !fs.existsSync(path.join(DOCS, `${docPathForTool(k)}.md`)));
    expect(missing).toEqual([]);
  });
});
