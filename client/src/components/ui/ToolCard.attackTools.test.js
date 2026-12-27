import React from 'react';
import { describe, test, expect, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import { VectorScanCard } from '../../workspace/url/URLAttackSectionBodies';
import { ATTACK_TOOL_SECTIONS } from '../../data/attackTools';
import { TOOL_NAMES } from '../../data/toolNames';

afterEach(() => cleanup());

describe('ToolCard attack tools (BUILD-SPEC 2.16.4, 5.11)', () => {
  test('every one of the 31 attack tools renders Scan -> Results -> Configure -> More in decision-1 order', () => {
    const clicks = [];
    let toolCount = 0;

    for (const section of ATTACK_TOOL_SECTIONS) {
      for (const tool of section.tools) {
        toolCount += 1;
        cleanup();
        const displayName = TOOL_NAMES[tool.key]?.name || tool.name;

        render(
          <VectorScanCard
            tool={tool}
            sectionKey={`url/${section.key}`}
            status={{
              eligibility: { eligible: 5, total: 10, scan_unit: 'vector' },
              scan: { status: 'completed', finding_count: 1 },
            }}
            onScan={(t) => clicks.push(['Scan', t.key])}
            onResults={(t) => clicks.push(['Results', t.key])}
            onConfig={(t) => clicks.push(['Configure', t.key])}
          />
        );

        const actionButtons = Array.from(
          document.querySelectorAll('.af-actions > button, .af-actions > .af-overflow-menu > button')
        ).map((b) => b.getAttribute('aria-label') || b.textContent.trim());

        expect(actionButtons).toEqual([
          'Scan',
          'Results',
          'Configure',
          `More actions for ${displayName}`,
        ]);

        // StatusPill is rendered and heading displays canonical tool name
        expect(screen.getByRole('heading', { level: 3, name: displayName })).toBeInTheDocument();
        expect(document.querySelector('.af-pill')).not.toBeNull();
        expect(document.querySelector('pre')).toBeNull();

        fireEvent.click(screen.getByRole('button', { name: 'Scan' }));
        fireEvent.click(screen.getByRole('button', { name: 'Results' }));
        fireEvent.click(screen.getByRole('button', { name: 'Configure' }));
      }
    }

    expect(toolCount).toBe(31);
    expect(clicks).toHaveLength(toolCount * 3);
    expect(clicks.filter(([action]) => action === 'Scan')).toHaveLength(toolCount);

    const keys = ATTACK_TOOL_SECTIONS.flatMap((s) => s.tools.map((t) => `${s.key}/${t.key}`));
    expect(new Set(keys).size).toBe(keys.length);
  });
});
