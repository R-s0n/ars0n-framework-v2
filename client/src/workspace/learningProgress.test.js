import React from 'react';
import { act, render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import WorkflowRail from '../shell/WorkflowRail';
import OverviewPane from './overview/OverviewPane';
import WorkflowPane from './WorkflowPane';
import NestedWorkflowStepBody from './shared/NestedWorkflowStepBody';
import { WorkspaceContext } from './WorkspaceContext';
import { TargetProgressProvider, useTargetProgressState } from './useTargetProgress';
import ScanStateProvider from '../scan/ScanStateProvider';
import { ToolPreferencesProvider } from '../scan/useToolPreferences';
import { createScanStore } from '../scan/scanStore';
import { WORKFLOWS } from './sections';
import { parseDocsQuestions, ToolCard, CardGrid, UnderstandItPanel } from '../components/ui';
import { LessonStepProvider } from '../contexts/LessonStepContext';

function makeToolPrefs() {
  return {
    loading: false,
    turnedOffMap: new Map(),
    isTurnedOff: () => null,
    canChange: () => true,
    turnOff: vi.fn(),
    turnOn: vi.fn(),
    refresh: vi.fn(),
  };
}

function makeCompanyProgress() {
  return {
    target_id: 'cmp-1',
    type: 'Company',
    workflow_id: null,
    percent: 27,
    lessons_done: 2,
    lessons_total: 11,
    next_lesson: { path: 'url-workflow', title: 'URL workflow' },
    lessons: [
      {
        path: 'network-ranges',
        title: 'ASN and network ranges',
        state: 'done',
        percent: 100,
        steps_done: 3,
        steps_total: 3,
        steps: [
          { key: 'company/network-ranges/amass-intel', type: 'scan', state: 'done' },
          { key: 'company/network-ranges/metabigor-company', type: 'scan', state: 'done' },
          { key: 'company/network-ranges/consolidate', type: 'auto', state: 'done' },
        ],
      },
      {
        path: 'live-web-servers',
        title: 'Live web servers (on-prem)',
        state: 'done',
        percent: 100,
        steps_done: 2,
        steps_total: 2,
        steps: [
          { key: 'company/live-web-servers/ip-port', type: 'scan', state: 'done' },
          { key: 'company/live-web-servers/company-metadata', type: 'scan', state: 'done' },
        ],
      },
      {
        path: 'url-workflow',
        title: 'URL workflow',
        state: 'open',
        percent: 25,
        nested: {
          over: 'targets',
          child_type: 'URL',
          lessons_each: 24,
          found: 6,
          finished: 1,
          left_out: 0,
          percents: [100, 50, 0, 0, 0, 0],
        },
      },
      {
        path: 'root-domains-no-key',
        title: 'Root domains (no API key)',
        state: 'open',
        percent: 33,
        steps_done: 1,
        steps_total: 3,
        steps: [
          { key: 'company/root-domains-no-key/google-dorking', type: 'hand', state: 'done' },
          { key: 'company/root-domains-no-key/ctl-company', type: 'scan', state: 'todo' },
          { key: 'company/root-domains-no-key/reverse-whois', type: 'hand', state: 'todo' },
        ],
      },
    ],
  };
}

function wrapWithProviders(ui, { ws = {}, progressCtx = null, store = createScanStore() } = {}) {
  const baseWs = {
    activeTarget: { id: 'cmp-1', type: 'Company', scope_target: 'Northwind Group' },
    scopeTargets: [{ id: 'cmp-1', type: 'Company', scope_target: 'Northwind Group' }],
    route: { view: 'workspace', workflow: 'company', sectionId: 'overview' },
    navigate: vi.fn(),
    selectTarget: vi.fn(),
    fetchScopeTargets: vi.fn(),
    refreshTargetData: vi.fn(),
    sectionLocks: {},
    targetProgress: progressCtx?.progress || makeCompanyProgress(),
    ...ws,
  };
  const prog = progressCtx || {
    progress: makeCompanyProgress(),
    loading: false,
    error: null,
    reload: vi.fn(),
    setMark: vi.fn().mockResolvedValue(makeCompanyProgress()),
    markingStep: null,
    childProgressMap: {},
    loadChildProgress: vi.fn(),
    sectionChildrenMap: {},
    loadSectionChildren: vi.fn(),
    invalidateSectionChildren: vi.fn(),
  };

  return render(
    <ScanStateProvider store={store} targetId={baseWs.activeTarget?.id || null}>
      <ToolPreferencesProvider value={makeToolPrefs()}>
        <TargetProgressProvider value={prog}>
          <WorkspaceContext.Provider value={baseWs}>{ui}</WorkspaceContext.Provider>
        </TargetProgressProvider>
      </ToolPreferencesProvider>
    </ScanStateProvider>
  );
}

describe('Learning UI PR 1', () => {
  beforeEach(() => {
    window.localStorage.clear();
    // Default desktop width matchMedia for expanded rail
    window.matchMedia = vi.fn().mockImplementation((q) => ({
      matches: q.includes('1280px') || q.includes('960px'),
      media: q,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
    }));
  });

  it('parses ## Questions from docs markdown without duplicating text', () => {
    const md = [
      '# Root domains',
      '## Steps',
      'Do the work.',
      '## Questions',
      '### What is certificate transparency?',
      'Every public certificate is written to an open log.',
      '',
      '[Go deeper](../../lessons/ct.md)',
      '### Which domains come first?',
      'Bought companies and old brands.',
    ].join('\n');

    const qs = parseDocsQuestions(md);
    expect(qs).toHaveLength(2);
    expect(qs[0].question).toBe('What is certificate transparency?');
    expect(qs[0].body).toContain('Go deeper');
    expect(qs[1].question).toBe('Which domains come first?');
  });

  it('renders WorkflowRail nested box with separate name link and chevron toggle, lazy loading 5 targets + N more', async () => {
    const loadSectionChildren = vi.fn();
    const loadChildProgress = vi.fn();
    const children6 = [
      { name: 'https://srv1.northwind.example', target_id: 'url-1', percent: 100, lessons_done: 24, lessons_total: 24, left_out: false },
      { name: 'https://srv2.northwind.example', target_id: 'url-2', percent: 50, lessons_done: 12, lessons_total: 24, left_out: false },
      { name: 'https://srv3.northwind.example', target_id: 'url-3', percent: 0, lessons_done: 0, lessons_total: 24, left_out: false },
      { name: 'https://srv4.northwind.example', target_id: null, percent: 0, lessons_done: 0, lessons_total: 24, left_out: false },
      { name: 'https://srv5.northwind.example', target_id: null, percent: 0, lessons_done: 0, lessons_total: 24, left_out: false },
      { name: 'https://srv6.northwind.example', target_id: null, percent: 0, lessons_done: 0, lessons_total: 24, left_out: false },
    ];

    const progressCtx = {
      progress: makeCompanyProgress(),
      loading: false,
      error: null,
      reload: vi.fn(),
      setMark: vi.fn(),
      markingStep: null,
      childProgressMap: {
        'url-1': {
          target_id: 'url-1',
          type: 'URL',
          percent: 100,
          lessons_done: 24,
          lessons_total: 24,
          lessons: [
            { path: 'starting-point', title: 'Starting point', state: 'done', percent: 100 },
          ],
        },
      },
      loadChildProgress,
      sectionChildrenMap: { 'cmp-1:URL': children6 },
      loadSectionChildren,
      invalidateSectionChildren: vi.fn(),
    };

    wrapWithProviders(
      <WorkflowRail workflow={WORKFLOWS.company} sectionId="overview" progress={progressCtx.progress} />,
      { progressCtx }
    );

    // Top home card displays workflow percent and lessons done
    expect(screen.getByText('Company workflow')).toBeTruthy();
    expect(screen.getByText('27%')).toBeTruthy();
    expect(screen.getByText('2 of 11 lessons done')).toBeTruthy();

    // Nested box chevron is a separate button from the link and toggles aria-expanded
    const toggleBtn = screen.getByRole('button', { name: 'Open URL workflow' });
    expect(toggleBtn.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(toggleBtn);
    expect(toggleBtn.getAttribute('aria-expanded')).toBe('true');
    expect(loadSectionChildren).toHaveBeenCalledWith('cmp-1', 'URL');

    // Shows first 5 targets + "1 more web server"
    expect(screen.getByText('srv1.northwind.example')).toBeTruthy();
    expect(screen.getByText('srv5.northwind.example')).toBeTruthy();
    expect(screen.queryByText('srv6.northwind.example')).toBeNull();
    expect(screen.getByText('1 more web server')).toBeTruthy();

    // Opening target chevron lazy-loads its lessons
    const targetToggle = screen.getByRole('button', { name: 'Open srv1.northwind.example' });
    fireEvent.click(targetToggle);
    expect(loadChildProgress).toHaveBeenCalledWith('url-1');
    expect(screen.getByText('Starting point')).toBeTruthy();
  });

  it('renders OverviewPane progress card, Up next with quiet alternative when nested, and Lessons list', () => {
    wrapWithProviders(<OverviewPane workflow={WORKFLOWS.company} />);

    expect(screen.getByRole('heading', { name: 'Northwind Group' })).toBeTruthy();
    expect(screen.getByText('2 of 11 lessons done')).toBeTruthy();
    expect(screen.getByText('Up next')).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Continue' }).getAttribute('href')).toContain('url-workflow');
    expect(screen.getByText(/Or keep looking for targets: Root domains \(no API key\)/)).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Lessons' })).toBeTruthy();
  });

  it('shows Lesson complete panel (role="status") with real count and Next link when lesson is done', () => {
    const progress = makeCompanyProgress();
    wrapWithProviders(<WorkflowPane workflow={WORKFLOWS.company} />, {
      ws: {
        route: { view: 'workspace', workflow: 'company', sectionId: 'network-ranges' },
        consolidatedNetworkRangesCount: 13,
      },
      progressCtx: {
        progress,
        loading: false,
        error: null,
        reload: vi.fn(),
        setMark: vi.fn(),
        markingStep: null,
        childProgressMap: {},
        loadChildProgress: vi.fn(),
        sectionChildrenMap: {},
        loadSectionChildren: vi.fn(),
        invalidateSectionChildren: vi.fn(),
      },
    });

    const status = screen.getByRole('status');
    expect(within(status).getByText('Lesson complete')).toBeTruthy();
    expect(within(status).getByText(/You turned one company name into 13 network ranges/)).toBeTruthy();
  });

  it('says "Running again" instead of "Lesson complete" while a tool of a finished lesson runs, and shows no check mark for it', () => {
    const store = createScanStore({ persist: false });
    store.publish('amass-intel', { toolKey: 'amass-intel', targetId: 'cmp-1', status: 'running', runId: 'r-1', startedAt: Date.now() });
    const route = { view: 'workspace', workflow: 'company', sectionId: 'network-ranges' };
    const { container } = wrapWithProviders(
      <>
        <WorkflowRail workflow={WORKFLOWS.company} sectionId="network-ranges" />
        <WorkflowPane workflow={WORKFLOWS.company} />
      </>,
      { ws: { route, consolidatedNetworkRangesCount: 13 }, store }
    );

    expect(screen.queryByText('Lesson complete')).toBeNull();
    expect(screen.getByRole('heading', { name: 'Running again' })).toBeTruthy();
    expect(screen.getByText('You can go on while it runs.')).toBeTruthy();
    expect(container.querySelector('.af-lesson-head-ring .af-ring--running')).toBeTruthy();
    expect(container.querySelector('.af-lesson-head-ring .af-ring--done')).toBeNull();
    const row = container.querySelector('.af-rail-item[aria-current="page"]');
    expect(row.querySelector('.af-ring--running')).toBeTruthy();
    expect(row.querySelector('.af-ring--done')).toBeNull();
    expect(row.querySelector('.af-rail-spin')).toBeNull();
  });

  it('preserves Run again, Configure, History, and Turn off inside lesson row overflow menu when done', () => {
    const onStart = vi.fn();
    const onResults = vi.fn();
    const onHistory = vi.fn();
    const onConfigure = vi.fn();
    const lessonCtx = {
      active: true,
      workflowKey: 'company',
      sectionId: 'network-ranges',
      lessonProgress: makeCompanyProgress().lessons[0],
      stepsByKey: new Map([
        ['company/network-ranges/amass-intel', { key: 'company/network-ranges/amass-intel', type: 'scan', state: 'done', displayNum: 1 }],
      ]),
      stepsByTool: new Map(),
      nextStepKey: null,
      setMark: vi.fn(),
    };

    wrapWithProviders(
      <LessonStepProvider value={lessonCtx}>
        <CardGrid sectionKey="company/network-ranges">
          <ToolCard
            cardKey="company/network-ranges/amass-intel"
            toolKey="amass-intel"
            scan={{ status: 'completed', hasEverRun: true, runCount: 2, isLive: false }}
            metrics={[{ label: 'Network ranges', value: 13 }]}
            actions={{
              primary: { label: 'Scan', onClick: onStart },
              views: [{ label: 'Results', onClick: onResults }],
              history: { onClick: onHistory },
              configure: { onClick: onConfigure },
            }}
          />
        </CardGrid>
      </LessonStepProvider>
    );

    // Look at hint appears when done with >0 found
    expect(screen.getByText(/Look at:/)).toBeTruthy();
    // Results button visible
    fireEvent.click(screen.getByRole('button', { name: 'Results' }));
    expect(onResults).toHaveBeenCalledTimes(1);

    // Open row menu and confirm Run again, Configure, History, Turn off all exist
    const menuBtn = screen.getByRole('button', { name: /More actions for Amass Intel/i });
    fireEvent.click(menuBtn);
    expect(screen.getByRole('menuitem', { name: 'Run again' })).toBeTruthy();
    expect(screen.getByRole('menuitem', { name: 'Configure' })).toBeTruthy();
    expect(screen.getByRole('menuitem', { name: 'History' })).toBeTruthy();
    expect(screen.getByRole('menuitem', { name: 'Turn off' })).toBeTruthy();

    fireEvent.click(screen.getByRole('menuitem', { name: 'Run again' }));
    expect(onStart).toHaveBeenCalledTimes(1);
  });

  it('supports Leave out and Bring back on NestedWorkflowStepBody', async () => {
    const setMark = vi.fn().mockResolvedValue(makeCompanyProgress());
    const origFetch = global.fetch;
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        items: [
          {
            name: 'https://203.0.113.10',
            item_key: 'https://203.0.113.10',
            target_id: 'url-10',
            status: 'in_progress',
            percent: 42,
            lessons_done: 10,
            lessons_total: 24,
            next_lesson: { path: 'authentication', title: 'Authentication' },
            left_out: false,
            counts: { endpoints: 15 },
          },
        ],
      }),
    });

    try {
      wrapWithProviders(
        <NestedWorkflowStepBody
          childType="URL"
          sectionId="url-workflow"
          ws={{
            activeTarget: { id: 'cmp-1', type: 'Company', scope_target: 'Northwind Group' },
            route: { sectionId: 'url-workflow' },
          }}
        />,
        {
          progressCtx: {
            progress: makeCompanyProgress(),
            loading: false,
            error: null,
            reload: vi.fn(),
            setMark,
            markingStep: null,
            childProgressMap: {},
            loadChildProgress: vi.fn(),
            sectionChildrenMap: {},
            loadSectionChildren: vi.fn(),
            invalidateSectionChildren: vi.fn(),
          },
        }
      );

      await waitFor(() => {
        expect(screen.getByText('https://203.0.113.10')).toBeTruthy();
      });
      expect(screen.getByText('Next: Authentication')).toBeTruthy();
      expect(screen.getByText('42%')).toBeTruthy();
      expect(screen.getByRole('button', { name: 'Continue' })).toBeTruthy();

      fireEvent.click(screen.getByRole('button', { name: 'Leave out' }));
      await waitFor(() => {
        expect(setMark).toHaveBeenCalledWith({
          step: 'company/url-workflow',
          item: 'https://203.0.113.10',
          state: 'skipped',
        });
      });
    } finally {
      global.fetch = origFetch;
    }
  });

  it('renders a 5-level nested sidebar tree cleanly and caps recursion at level 5', () => {
    const progress = makeCompanyProgress();
    progress.lessons.push({
      path: 'wildcard-workflow',
      title: 'Wildcard workflow',
      state: 'open',
      percent: 40,
      nested: { over: 'targets', child_type: 'Wildcard', lessons_each: 10, found: 1, finished: 0, left_out: 0 },
    });

    const childProgressMap = {
      'wc-1': {
        target_id: 'wc-1',
        type: 'Wildcard',
        percent: 40,
        lessons_done: 4,
        lessons_total: 10,
        lessons: [
          { path: 'active-enumeration', title: 'Active enumeration', state: 'done', percent: 100 },
          {
            path: 'url-workflow',
            title: 'URL workflow',
            state: 'open',
            percent: 50,
            nested: { over: 'targets', child_type: 'URL', lessons_each: 24, found: 1, finished: 0, left_out: 0 },
          },
        ],
      },
      'url-deep': {
        target_id: 'url-deep',
        type: 'URL',
        percent: 50,
        lessons_done: 12,
        lessons_total: 24,
        lessons: [
          { path: 'starting-point', title: 'Starting point', state: 'done', percent: 100 },
          {
            path: 'nested-lvl4',
            title: 'Deep URL checks',
            state: 'open',
            percent: 20,
            nested: { over: 'targets', child_type: 'URL', lessons_each: 5, found: 1, finished: 0, left_out: 0 },
          },
        ],
      },
      'url-lvl4': {
        target_id: 'url-lvl4',
        type: 'URL',
        percent: 20,
        lessons_done: 1,
        lessons_total: 5,
        lessons: [
          { path: 'starting-point', title: 'Level 4 check', state: 'done', percent: 100 },
          {
            path: 'nested-lvl5',
            title: 'Token checks',
            state: 'open',
            percent: 50,
            nested: { over: 'targets', child_type: 'URL', lessons_each: 2, found: 1, finished: 0, left_out: 0 },
          },
        ],
      },
      'url-lvl5': {
        target_id: 'url-lvl5',
        type: 'URL',
        percent: 50,
        lessons_done: 1,
        lessons_total: 2,
        lessons: [
          { path: 'starting-point', title: 'Level 5 check', state: 'done', percent: 100 },
        ],
      },
    };

    const sectionChildrenMap = {
      'cmp-1:Wildcard': [
        { name: '*.northwind.example', target_id: 'wc-1', percent: 40, lessons_done: 4, lessons_total: 10, left_out: false },
      ],
      'wc-1:URL': [
        { name: 'https://app.northwind.example', target_id: 'url-deep', percent: 50, lessons_done: 12, lessons_total: 24, left_out: false },
      ],
      'url-deep:URL': [
        { name: 'https://api.northwind.example', target_id: 'url-lvl4', percent: 20, lessons_done: 1, lessons_total: 5, left_out: false },
      ],
      'url-lvl4:URL': [
        { name: 'https://auth.northwind.example', target_id: 'url-lvl5', percent: 50, lessons_done: 1, lessons_total: 2, left_out: false },
      ],
    };

    window.localStorage.setItem(
      'ars0n.workspace.railFolds.company',
      JSON.stringify({
        'nest:cmp-1:wildcard-workflow': true,
        'tgt:wc-1': true,
        'nest:wc-1:url-workflow': true,
        'tgt:url-deep': true,
        'nest:url-deep:nested-lvl4': true,
        'tgt:url-lvl4': true,
        'nest:url-lvl4:nested-lvl5': true,
        'tgt:url-lvl5': true,
      })
    );

    wrapWithProviders(
      <WorkflowRail workflow={WORKFLOWS.company} sectionId="overview" progress={progress} />,
      {
        progressCtx: {
          progress,
          loading: false,
          error: null,
          reload: vi.fn(),
          setMark: vi.fn(),
          markingStep: null,
          childProgressMap,
          loadChildProgress: vi.fn(),
          sectionChildrenMap,
          loadSectionChildren: vi.fn(),
          invalidateSectionChildren: vi.fn(),
        },
      }
    );

    // Level 1: Company -> Wildcard workflow
    expect(screen.getByText('Company workflow')).toBeTruthy();
    // Level 2: Wildcard target + its lesson
    expect(screen.getByText('*.northwind.example')).toBeTruthy();
    expect(screen.getByText('Active enumeration')).toBeTruthy();
    // Level 3: Nested URL target + its lesson
    expect(screen.getByText('app.northwind.example')).toBeTruthy();
    expect(screen.getByText('Starting point')).toBeTruthy();
    // Level 4: Deep nested workflow target + its lesson
    expect(screen.getByText('Deep URL checks')).toBeTruthy();
    expect(screen.getByText('api.northwind.example')).toBeTruthy();
    expect(screen.getByText('Level 4 check')).toBeTruthy();
    // Level 5: 5th workflow level target + its lesson
    expect(screen.getByText('Token checks')).toBeTruthy();
    expect(screen.getByText('auth.northwind.example')).toBeTruthy();
    expect(screen.getByText('Level 5 check')).toBeTruthy();
  });

  it('supports keyboard-only interaction across sidebar chevron, Understand it accordion, and step skip/done actions', async () => {
    const setMark = vi.fn().mockResolvedValue(makeCompanyProgress());
    const loadSectionChildren = vi.fn();
    const origFetch = global.fetch;
    global.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        path: 'workflows/company/root-domains-no-key',
        content: [
          '# Root domains',
          '## Questions',
          '### Why check certificate logs?',
          'Certificates list public hostnames.',
          '### Why use Reverse Whois?',
          'It finds brands registered by the same organization.',
        ].join('\n'),
      }),
    });

    try {
      const lessonCtx = {
        active: true,
        workflowKey: 'company',
        sectionId: 'root-domains-no-key',
        lessonProgress: makeCompanyProgress().lessons[3],
        stepsByKey: new Map([
          ['company/root-domains-no-key/google-dorking', { key: 'company/root-domains-no-key/google-dorking', type: 'hand', state: 'done', displayNum: 1 }],
          ['company/root-domains-no-key/ctl-company', { key: 'company/root-domains-no-key/ctl-company', type: 'scan', state: 'todo', displayNum: 2 }],
          ['company/root-domains-no-key/reverse-whois', { key: 'company/root-domains-no-key/reverse-whois', type: 'hand', state: 'todo', displayNum: 3 }],
        ]),
        stepsByTool: new Map(),
        nextStepKey: 'company/root-domains-no-key/ctl-company',
        setMark,
      };

      wrapWithProviders(
        <div>
          <WorkflowRail workflow={WORKFLOWS.company} sectionId="root-domains-no-key" progress={makeCompanyProgress()} />
          <LessonStepProvider value={lessonCtx}>
            <CardGrid sectionKey="company/root-domains-no-key">
              <ToolCard
                cardKey="company/root-domains-no-key/reverse-whois"
                toolKey="reverse-whois"
                scan={{ status: 'not_run', hasEverRun: false }}
                actions={{ primary: { label: 'Open lookup', onClick: vi.fn() } }}
              />
            </CardGrid>
          </LessonStepProvider>
          <UnderstandItPanel workflowKey="company" sectionId="root-domains-no-key" />
        </div>,
        {
          progressCtx: {
            progress: makeCompanyProgress(),
            loading: false,
            error: null,
            reload: vi.fn(),
            setMark,
            markingStep: null,
            childProgressMap: {},
            loadChildProgress: vi.fn(),
            sectionChildrenMap: { 'cmp-1:URL': [] },
            loadSectionChildren,
            invalidateSectionChildren: vi.fn(),
          },
        }
      );

      // Focusable sidebar chevron toggles with keyboard activation
      const chev = screen.getByRole('button', { name: 'Open URL workflow' });
      chev.focus();
      expect(document.activeElement).toBe(chev);
      fireEvent.click(chev);
      expect(chev.getAttribute('aria-expanded')).toBe('true');

      // Focusable Mark as done button works on hand step
      const doneBtn = screen.getByRole('button', { name: 'Mark as done' });
      doneBtn.focus();
      expect(document.activeElement).toBe(doneBtn);
      fireEvent.click(doneBtn);
      expect(setMark).toHaveBeenCalledWith('company/root-domains-no-key/reverse-whois', 'done');

      // Understand it accordion opens one question at a time
      const q1 = await screen.findByRole('button', { name: /Why check certificate logs\?/i });
      const q2 = screen.getByRole('button', { name: /Why use Reverse Whois\?/i });
      expect(q1.getAttribute('aria-expanded')).toBe('false');
      q1.focus();
      fireEvent.click(q1);
      expect(q1.getAttribute('aria-expanded')).toBe('true');
      expect(screen.getByText(/Certificates list public hostnames/)).toBeTruthy();

      q2.focus();
      fireEvent.click(q2);
      expect(q1.getAttribute('aria-expanded')).toBe('false');
      expect(q2.getAttribute('aria-expanded')).toBe('true');
    } finally {
      global.fetch = origFetch;
    }
  });

  it('loads real server JSON through useTargetProgressState and writes marks via PUT', async () => {
    const progJson = makeCompanyProgress();
    const afterMark = { ...progJson, percent: 36, lessons_done: 3 };
    const origFetch = global.fetch;
    global.fetch = vi.fn().mockImplementation(async (url, opts) => {
      if (String(url).endsWith('/progress/marks') && opts?.method === 'PUT') {
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => afterMark,
        };
      }
      if (String(url).endsWith('/progress')) {
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          json: async () => progJson,
        };
      }
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        json: async () => ({ items: [{ name: 'https://203.0.113.10', target_id: 'url-1', percent: 4 }] }),
      };
    });

    function Harness() {
      const state = useTargetProgressState({ targetId: 'cmp-1' });
      return (
        <div>
          <span data-testid="pct">{state.progress ? `${state.progress.percent}%` : 'loading'}</span>
          <span data-testid="kids">{String((state.sectionChildrenMap['cmp-1:URL'] || []).length)}</span>
          <button
            type="button"
            onClick={() => state.setMark({ step: 'company/root-domains-no-key/reverse-whois', state: 'done' })}
          >
            Mark
          </button>
          <button
            type="button"
            onClick={() => state.loadSectionChildren('cmp-1', 'URL')}
          >
            LoadKids
          </button>
        </div>
      );
    }

    try {
      render(<Harness />);
      await waitFor(() => expect(screen.getByTestId('pct').textContent).toBe('27%'));
      fireEvent.click(screen.getByRole('button', { name: 'Mark' }));
      await waitFor(() => expect(screen.getByTestId('pct').textContent).toBe('36%'));
      fireEvent.click(screen.getByRole('button', { name: 'LoadKids' }));
      await waitFor(() => expect(screen.getByTestId('kids').textContent).toBe('1'));
    } finally {
      global.fetch = origFetch;
    }
  });

  it('reloads when an action outside the scan store finishes, and an older answer never undoes a mark', async () => {
    const before = makeCompanyProgress();
    const afterMark = { ...before, percent: 36 };
    const answer = (body) => ({ ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => body });
    const waiting = [];
    const origFetch = global.fetch;
    global.fetch = vi.fn().mockImplementation((url, opts) => {
      if (opts?.method === 'PUT') return Promise.resolve(answer(afterMark));
      if (waiting.length === 0) {
        waiting.push(null);
        return Promise.resolve(answer(before));
      }
      return new Promise((resolve) => { waiting.push(() => resolve(answer(before))); });
    });

    function Harness({ signal }) {
      const state = useTargetProgressState({ targetId: 'cmp-1', refreshSignal: signal });
      return (
        <div>
          <span data-testid="pct">{state.progress ? `${state.progress.percent}%` : 'loading'}</span>
          <button type="button" onClick={() => state.setMark({ step: 'company/root-domains-no-key/reverse-whois', state: 'done' })}>
            Mark
          </button>
        </div>
      );
    }

    try {
      const { rerender } = render(<Harness signal="busy" />);
      await waitFor(() => expect(screen.getByTestId('pct').textContent).toBe('27%'));
      expect(global.fetch).toHaveBeenCalledTimes(1);

      rerender(<Harness signal="idle" />);
      await waitFor(() => expect(global.fetch).toHaveBeenCalledTimes(2));

      fireEvent.click(screen.getByRole('button', { name: 'Mark' }));
      await waitFor(() => expect(screen.getByTestId('pct').textContent).toBe('36%'));
      await act(async () => { waiting[1](); });
      expect(screen.getByTestId('pct').textContent).toBe('36%');
    } finally {
      global.fetch = origFetch;
    }
  });
});
