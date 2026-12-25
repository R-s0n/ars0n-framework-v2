// @vitest-environment node
import { describe, test, expect } from 'vitest';
import {
  WORKFLOW_CARDS,
  placementsForSection,
  placementsOfTool,
  orderPlacements,
} from './workflowCards';
import { TOOL_NAMES } from './toolNames';

describe('workflowCards placement records (BUILD-SPEC 2.11.9, 2.18 check 23)', () => {
  test('every placement has unique id, valid tool, valid kind, and at most 3 extra metrics', () => {
    const ids = new Set();
    const validKinds = new Set(['scan', 'pipeline', 'workspace', 'manual', 'list']);

    for (const p of WORKFLOW_CARDS) {
      expect(ids.has(p.id)).toBe(false);
      ids.add(p.id);
      expect(validKinds.has(p.kind)).toBe(true);
      if (p.tool !== null) {
        expect(TOOL_NAMES[p.tool] || p.name).toBeDefined();
      }
      expect((p.metrics || []).length).toBeLessThanOrEqual(3);
    }
  });

  test('every `after` references a placement in the same section/pipeline with no cycles', () => {
    const groups = new Map();
    for (const p of WORKFLOW_CARDS) {
      const groupKey = `${p.workflow}/${p.section}/${p.pipeline || 'root'}`;
      const list = groups.get(groupKey) || [];
      list.push(p);
      groups.set(groupKey, list);
    }

    for (const [, list] of groups.entries()) {
      const keys = new Set(list.map((p) => p.tool || p.id));
      for (const p of list) {
        if (p.after !== null && p.after !== undefined) {
          expect(keys.has(p.after)).toBe(true);
          expect(p.after).not.toBe(p.tool || p.id);
        }
      }
      const ordered = orderPlacements(list);
      expect(ordered).toHaveLength(list.length);
    }
  });

  test('Wildcard subdomain-scraping cards render in exact Auto scan order', () => {
    const cards = placementsForSection('wildcard', 'subdomain-scraping');
    expect(cards.map((c) => c.tool)).toEqual([
      'sublist3r',
      'assetfinder',
      'gau',
      'ctl',
      'subfinder',
    ]);
  });

  test('httpx has three placements in the Wildcard workflow', () => {
    const httpxPlacements = placementsOfTool('httpx', 'wildcard');
    expect(httpxPlacements).toHaveLength(3);
  });
});
