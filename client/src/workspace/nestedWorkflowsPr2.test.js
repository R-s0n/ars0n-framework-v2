import React from 'react';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { parseHashRoute, resolveSectionByPath, serializeHashRoute } from '../shell/useHashRoute';
import {
  buildWorkflowExportPayload,
  computeWorkflowGraphMetrics,
  resolveEffectiveWorkflow,
} from './sections/customWorkflow';
import WorkflowPane from './WorkflowPane';
import WorkflowRail from '../shell/WorkflowRail';
import WorkflowEditorPage from './WorkflowEditorPage';
import { WorkspaceContext } from './WorkspaceContext';
import { TargetProgressProvider } from './useTargetProgress';
import ScanStateProvider from '../scan/ScanStateProvider';
import { ToolPreferencesProvider } from '../scan/useToolPreferences';
import { createScanStore } from '../scan/scanStore';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

beforeEach(() => {
  window.localStorage.clear();
  window.matchMedia = vi.fn().mockImplementation((q) => ({
    matches: q.includes('1280px') || q.includes('960px'),
    media: q,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    addListener: vi.fn(),
    removeListener: vi.fn(),
  }));
});

const TOKEN_WF = {
  id: 'wf-token',
  name: 'Token checks',
  base: 'url',
  can_edit: true,
  steps: [
    { id: 'authentication', parent: null },
    {
      id: 'jwt-alg-none',
      kind: 'manual',
      parent: null,
      title: 'Check JWT alg none',
      note: '<img src=x onerror=alert(1)> [bad link](https://evil.example) **not bold**',
    },
  ],
};

const OUTER_URL_WF = {
  id: 'wf-outer',
  name: 'Northwind URL',
  base: 'url',
  can_edit: true,
  steps: [
    { id: 'starting-point', parent: null },
    { id: 'token-pack', kind: 'workflow', parent: null, title: 'Token checks', workflow_id: 'wf-token' },
  ],
};

const COMPANY_WF = {
  id: 'wf-company',
  name: 'Northwind Company',
  base: 'company',
  can_edit: true,
  steps: [{ id: 'network-ranges', parent: null }],
};

describe('PR 2: Any workflow inside any workflow', () => {
  it('parses multi-segment workspace routes up to 5 levels and falls back to nearest known parent on unknown segment', () => {
    const parsed = parseHashRoute('#/url/token-pack/jwt-alg-none?t=u-1');
    expect(parsed).toEqual({
      view: 'workspace',
      workflow: 'url',
      sectionId: 'token-pack/jwt-alg-none',
      targetId: 'u-1',
    });
    expect(serializeHashRoute(parsed)).toBe('#/url/token-pack/jwt-alg-none?t=u-1');

    const eff = resolveEffectiveWorkflow('url', OUTER_URL_WF, [OUTER_URL_WF, TOKEN_WF]);
    const exact = resolveSectionByPath(eff, 'token-pack/jwt-alg-none');
    expect(exact.exact).toBe(true);
    expect(exact.section?.id).toBe('jwt-alg-none');
    expect(exact.trail).toHaveLength(2);

    // Unknown child under known nested parent falls back to token-pack (nearest known parent), never blank
    const fallback = resolveSectionByPath(eff, 'token-pack/deleted-step');
    expect(fallback.exact).toBe(false);
    expect(fallback.resolvedPath).toBe('token-pack');
    expect(fallback.section?.id).toBe('token-pack');
  });

  it('renders kind:"manual" note strictly as plain text with zero HTML, Markdown, or links', () => {
    const eff = resolveEffectiveWorkflow('url', OUTER_URL_WF, [OUTER_URL_WF, TOKEN_WF]);
    const setMark = vi.fn().mockResolvedValue(null);
    const progress = {
      target_id: 'u-1',
      type: 'URL',
      workflow_id: 'wf-outer',
      percent: 25,
      lessons_done: 0,
      lessons_total: 2,
      lessons: [
        { path: 'starting-point', title: 'Starting point', state: 'open', percent: 0, steps_done: 0, steps_total: 2 },
        {
          path: 'token-pack',
          title: 'Token checks',
          state: 'open',
          percent: 50,
          nested: {
            over: 'lessons',
            found: 2,
            finished: 1,
            lessons: [
              { path: 'authentication', title: 'Authentication', state: 'done', percent: 100 },
              {
                path: 'jwt-alg-none',
                title: 'Check JWT alg none',
                state: 'open',
                percent: 0,
                steps_done: 0,
                steps_total: 1,
                steps: [{ key: 'custom/wf-token/jwt-alg-none', type: 'hand', state: 'todo' }],
              },
            ],
          },
        },
      ],
    };

    const ws = {
      activeTarget: { id: 'u-1', type: 'URL', scope_target: 'https://app.northwind.example', workflow_id: 'wf-outer' },
      route: { view: 'workspace', workflow: 'url', sectionId: 'token-pack/jwt-alg-none', targetId: 'u-1' },
      sectionLocks: {},
      targetProgress: progress,
    };

    render(
      <ScanStateProvider store={createScanStore()} targetId="u-1">
        <ToolPreferencesProvider value={{ turnedOffMap: new Map(), isTurnedOff: () => null, canChange: () => true }}>
          <TargetProgressProvider value={{ progress, setMark, childProgressMap: {}, sectionChildrenMap: {} }}>
            <WorkspaceContext.Provider value={ws}>
              <WorkflowPane workflow={eff} />
            </WorkspaceContext.Provider>
          </TargetProgressProvider>
        </ToolPreferencesProvider>
      </ScanStateProvider>
    );

    const noteBox = screen.getByTestId('manual-step-note');
    expect(noteBox.textContent).toContain('<img src=x onerror=alert(1)>');
    expect(noteBox.textContent).toContain('[bad link](https://evil.example)');
    expect(noteBox.textContent).toContain('**not bold**');
    expect(noteBox.querySelector('img')).toBeNull();
    expect(noteBox.querySelector('a')).toBeNull();
    expect(noteBox.querySelector('strong')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Mark as done' }));
    expect(setMark).toHaveBeenCalledWith({
      step: 'custom/wf-token/jwt-alg-none',
      item: '',
      state: 'done',
    });
  });

  it('renders nested custom workflows (over:"lessons") in WorkflowRail with stacked box and multi-segment links', () => {
    const eff = resolveEffectiveWorkflow('url', OUTER_URL_WF, [OUTER_URL_WF, TOKEN_WF]);
    const progress = {
      target_id: 'u-1',
      type: 'URL',
      workflow_id: 'wf-outer',
      percent: 25,
      lessons_done: 0,
      lessons_total: 2,
      lessons: [
        { path: 'starting-point', title: 'Starting point', state: 'open', percent: 0 },
        {
          path: 'token-pack',
          title: 'Token checks',
          state: 'open',
          percent: 50,
          nested: {
            over: 'lessons',
            found: 2,
            finished: 1,
            lessons: [
              { path: 'authentication', title: 'Authentication', state: 'done', percent: 100 },
              { path: 'jwt-alg-none', title: 'Check JWT alg none', state: 'open', percent: 0 },
            ],
          },
        },
      ],
    };

    render(
      <ScanStateProvider store={createScanStore()} targetId="u-1">
        <TargetProgressProvider value={{ progress, childProgressMap: {}, sectionChildrenMap: {} }}>
          <WorkflowRail
            workflow={eff}
            sectionId="overview"
            progress={progress}
            ws={{ activeTarget: { id: 'u-1', type: 'URL', scope_target: 'https://app.northwind.example' } }}
          />
        </TargetProgressProvider>
      </ScanStateProvider>
    );

    expect(screen.getByText('Workflow, 2 lessons')).toBeTruthy();
    const chev = screen.getByRole('button', { name: 'Open Token checks' });
    fireEvent.click(chev);
    const innerLink = screen.getByRole('link', { name: /Check JWT alg none/i });
    expect(innerLink.getAttribute('href')).toBe('#/url/token-pack/jwt-alg-none');
  });

  it('WorkflowEditorPage shows levels count, 3 add choices, ineligible reasons, read-only nested preview, and v2 export', () => {
    const onOpenEditor = vi.fn();
    render(
      <WorkspaceContext.Provider value={{ customWorkflows: [OUTER_URL_WF, TOKEN_WF, COMPANY_WF] }}>
        <WorkflowEditorPage workflowId="wf-outer" initialView="list" onBack={vi.fn()} onOpenEditor={onOpenEditor} />
      </WorkspaceContext.Provider>
    );

    // Levels indicator
    expect(screen.getByTestId('workflow-levels-badge').textContent).toBe('2 of 5 levels');

    // All 3 Add options exist
    expect(screen.getByRole('button', { name: 'Add a built-in step' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Add a step by hand' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Add another workflow' })).toBeTruthy();

    // Expand nested workflow preview inline (read-only) + click "Open this workflow"
    fireEvent.click(screen.getByRole('button', { name: 'Show lessons in Token checks' }));
    expect(screen.getByText('Read-only preview of Token checks')).toBeTruthy();
    expect(screen.getByText('Check JWT alg none')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Open this workflow' }));
    expect(onOpenEditor).toHaveBeenCalledWith('wf-token');

    // Open "Add another workflow": ineligible workflows are listed with reasons, not hidden
    fireEvent.click(screen.getByRole('button', { name: 'Add another workflow' }));
    expect(screen.getByText('This is the workflow you are editing')).toBeTruthy();
    expect(screen.getByText('Built for company targets, not url')).toBeTruthy();

    // Adding a step by hand creates a manual step with plain-text instructions textarea
    fireEvent.click(screen.getByRole('button', { name: 'Add a step by hand' }));
    expect(screen.getByLabelText('Instructions (plain text)')).toBeTruthy();

    // Version 2 export includes referenced nested workflows
    const exported = buildWorkflowExportPayload(OUTER_URL_WF, [OUTER_URL_WF, TOKEN_WF]);
    expect(exported.version).toBe(2);
    expect(exported.workflows).toHaveLength(1);
    expect(exported.workflows[0].id).toBe('wf-token');

    // Graph metrics block adding a workflow that would make a loop
    const metrics = computeWorkflowGraphMetrics([OUTER_URL_WF, TOKEN_WF], TOKEN_WF);
    expect(metrics.reasonForAdding(OUTER_URL_WF, 'url')).toMatch(/loop/i);
  });
});
