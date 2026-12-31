import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import {
  builtInIdsOf,
  builtInLessons,
  resolveEffectiveWorkflow,
  validateCustomWorkflowDraft,
  buildWorkflowExportPayload,
  parseImportedWorkflowJson,
} from './customWorkflow';
import WorkflowsPage from '../WorkflowsPage';
import WorkflowEditorPage from '../WorkflowEditorPage';
import { WorkspaceContext } from '../WorkspaceContext';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('Custom workflows engine and UI (Nested Workflows Section 5)', () => {
  it('resolveEffectiveWorkflow keeps base workflow key, reorders/renames steps, and hides off KPI tiles', () => {
    const custom = {
      id: 'cw-1',
      name: 'Quick wildcard pass',
      base: 'wildcard',
      steps: [
        { id: 'subdomain-scraping', parent: null, off_tools: ['gau'] },
        { id: 'consolidate-round-1', parent: null },
        { id: 'nuclei', parent: null, title: 'Quick Nuclei pass' },
      ],
    };

    const eff = resolveEffectiveWorkflow('wildcard', custom);
    // Must keep base workflow key 'wildcard' so rail scan markers & Auto scan match!
    expect(eff.workflow).toBe('wildcard');
    expect(eff.sections.map((s) => s.id)).toEqual([
      'subdomain-scraping',
      'consolidate-round-1',
      'nuclei',
    ]);
    expect(eff.sections[2].title).toBe('Quick Nuclei pass');
    expect(eff.sections[0].offTools.has('gau')).toBe(true);
    // Screenshots come only from decision-point, which is off -> must be hidden
    expect(eff.moreResults.map((k) => k.label)).toEqual(['Subdomains found']);
    // Live web servers KPI comes from consolidate-round-1 -> stays visible
    expect(eff.kpis.map((k) => k.label)).toEqual(['Subdomains', 'Live web servers', 'Findings']);
  });

  it('builtInLessons names every built-in lesson with its route, also in nested workflows and own lessons', () => {
    const inner = { id: 'cw-in', name: 'Inner', base: 'wildcard', steps: [{ id: 'nuclei', parent: null }] };
    const outer = {
      id: 'cw-out',
      name: 'Outer',
      base: 'wildcard',
      steps: [
        { id: 'notes', kind: 'manual', parent: null, title: 'Take notes' },
        { id: 'guess', kind: 'custom', parent: null, title: 'Guess names', moved_tools: ['wildcard/brute-force/shuffledns', 'wildcard/brute-force/cewl'] },
        { id: 'check', kind: 'workflow', workflow_id: 'cw-in', parent: null },
      ],
    };
    const eff = resolveEffectiveWorkflow('wildcard', outer, [inner, outer]);
    expect(builtInLessons(eff.sections).map(({ id, path, top }) => [id, path, top.id])).toEqual([
      ['brute-force', 'guess', 'guess'],
      ['nuclei', 'check/nuclei', 'check'],
    ]);
    expect(eff.sections.map(builtInIdsOf)).toEqual([[], ['brute-force'], []]);
    expect(builtInIdsOf(null)).toEqual([]);
    expect(eff.kpis.map((k) => k.label)).toEqual(['Subdomains', 'Findings']);
  });

  it('validateCustomWorkflowDraft detects missing prerequisites and names the missing provider step', () => {
    const draft = [
      { id: 'subdomain-scraping', parent: null, title: 'Subdomain scraping' },
      { id: 'nuclei', parent: null, title: 'Nuclei scanning' },
    ];
    const res = validateCustomWorkflowDraft('wildcard', draft, 'Broken pass');
    expect(res.valid).toBe(true);
    expect(res.warnings).toHaveLength(1);
    expect(res.warnings[0].stepId).toBe('nuclei');
    expect(res.warnings[0].message).toBe('Needs live web servers, but nothing here finds them.');
    expect(res.warnings[0].missingProviderId).toBe('consolidate-round-1');
  });

  it('parseImportedWorkflowJson treats JSON as untrusted, drops unknown step ids, and reports them', () => {
    const raw = JSON.stringify({
      format: 'ars0n-workflow',
      version: 1,
      name: 'Imported\u0007 pass',
      base: 'wildcard',
      steps: [
        { id: 'subdomain-scraping', parent: null, off_tools: ['gau', 'unknown_tool'] },
        { id: 'future-step-v9', parent: null },
        { id: 'consolidate-round-1', parent: 'future-step-v9' },
      ],
    });
    const res = parseImportedWorkflowJson(raw);
    expect(res.ok).toBe(true);
    expect(res.droppedIds).toEqual(['future-step-v9']);
    expect(res.draft.name).toBe('Imported pass');
    expect(res.draft.steps).toEqual([
      { id: 'subdomain-scraping', parent: null, off_tools: ['gau'] },
      { id: 'consolidate-round-1', parent: null, off_tools: [] },
    ]);

    expect(parseImportedWorkflowJson('{"format":"wrong","version":1}').ok).toBe(false);
    expect(buildWorkflowExportPayload(res.draft).format).toBe('ars0n-workflow');
  });

  it('parseImportedWorkflowJson keeps a child workflow this install has, and reports one it resets', () => {
    const known = [{ id: 'w-1', base: 'wildcard' }, { id: 'u-1', base: 'url' }];
    const parse = (wildcardChild, urlChild) => parseImportedWorkflowJson(JSON.stringify({
      format: 'ars0n-workflow',
      version: 1,
      name: 'Nested',
      base: 'company',
      steps: [
        { id: 'wildcard-workflow', parent: null, workflow_id: wildcardChild },
        { id: 'url-workflow', parent: null, workflow_id: urlChild },
      ],
    }), known);

    const kept = parse('w-1', 'u-1');
    expect(kept.draft.steps.map((s) => s.workflow_id)).toEqual(['w-1', 'u-1']);
    expect(kept.resetChildIds).toEqual([]);

    // The first is not on this install, the second has the wrong base.
    const reset = parse('w-9', 'w-1');
    expect(reset.draft.steps.some((s) => 'workflow_id' in s)).toBe(false);
    expect(reset.resetChildIds).toEqual(['wildcard-workflow', 'url-workflow']);
  });

  it('WorkflowsPage renders Ready to use, Yours, and all 8 Under construction cards', () => {
    const onOpenEditor = vi.fn();
    render(
      <WorkspaceContext.Provider
        value={{
          customWorkflows: [
            {
              id: 'cw-1',
              name: 'Quick wildcard pass',
              base: 'wildcard',
              steps: [{ id: 'subdomain-scraping', parent: null }],
              usage_count: 3,
              can_edit: true,
            },
          ],
        }}
      >
        <WorkflowsPage onOpenEditor={onOpenEditor} />
      </WorkspaceContext.Provider>
    );

    expect(screen.getByRole('heading', { level: 1, name: 'Workflows' })).toBeInTheDocument();
    expect(screen.getByText('Quick wildcard pass')).toBeInTheDocument();
    expect(screen.getByText(/For Wildcard targets · 1 of 10 steps · used by 3 targets/i)).toBeInTheDocument();
    expect(screen.getByText('Hardware and IoT')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Import a workflow' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    expect(onOpenEditor).toHaveBeenCalledWith('cw-1');
  });

  it('WorkflowEditorPage points out a missing dependency, still saves, and offers 1-click Turn on fix', () => {
    const customWf = {
      id: 'cw-1',
      name: 'Quick wildcard pass',
      base: 'wildcard',
      can_edit: true,
      steps: [
        { id: 'subdomain-scraping', parent: null },
        { id: 'consolidate-round-1', parent: null },
        { id: 'nuclei', parent: null },
      ],
    };

    render(
      <WorkspaceContext.Provider value={{ customWorkflows: [customWf] }}>
        <WorkflowEditorPage workflowId="cw-1" initialView="list" onBack={vi.fn()} onOpenEditor={vi.fn()} />
      </WorkspaceContext.Provider>
    );

    const saveBtn = screen.getByRole('button', { name: 'Save workflow' });
    expect(saveBtn).toBeEnabled();

    // Turning off Consolidate and probe, round 1 breaks Nuclei's live_web_servers need
    fireEvent.click(screen.getByRole('switch', { name: 'Include Consolidate and probe, round 1' }));
    expect(saveBtn).toBeEnabled();

    // Select Nuclei scanning -> inspector shows warning + 1-click Turn on button
    fireEvent.click(screen.getByRole('button', { name: /Nuclei scanning/i }));
    const fixBtn = screen.getByRole('button', { name: 'Turn on Consolidate and probe, round 1' });
    fireEvent.click(fixBtn);
    expect(screen.queryByRole('button', { name: 'Turn on Consolidate and probe, round 1' })).toBeNull();
  });
});
