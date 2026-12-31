import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup } from '@testing-library/react';
import AppShell from './AppShell';
import { WorkspaceContext } from '../workspace/WorkspaceContext';
import { getWorkflow } from '../workspace/sections';

const hook = vi.hoisted(() => ({ calls: [] }));

vi.mock('../workspace/keyMetrics/useKeyMetrics', () => ({
  default: (ws, workflowDef, sectionId, { enabled }) => {
    hook.calls.push({ workflow: workflowDef?.workflow, sectionId, enabled });
    return enabled
      ? [{ kind: 'subdomains', label: 'Subdomains', value: 1284, side: '', tone: '', active: false, href: '#/x', title: '' }]
      : [];
  },
}));
vi.mock('./WorkflowRail', () => ({ default: () => <nav aria-label="Lessons" /> }));
vi.mock('./HelpPanel', () => ({ default: () => null }));
vi.mock('./SystemNotices', () => ({ default: () => <div data-testid="notices" /> }));
vi.mock('../activity/AiModePage', () => ({ default: () => <p>AI page</p> }));
vi.mock('../workspace/TargetsPage', () => ({ default: () => <p>Targets page</p> }));
vi.mock('../workspace/GlobalScansPage', () => ({ default: () => <p>Global scans page</p> }));

const target = { id: 't1', type: 'Wildcard', scope_target: '*.northwind.example' };
const noop = () => {};
const shell = (route, ws = {}) => (
  <WorkspaceContext.Provider
    value={{
      targetsLoaded: true,
      scopeTargets: [target],
      activeTarget: target,
      activeWorkflowDef: getWorkflow('wildcard'),
      hrefForSection: (id) => `#/wildcard/${id}`,
      setMethodChooserIntent: noop,
      ...ws,
    }}
  >
    <AppShell route={route} navigate={noop} activitySlot={<span />} drawerSlot={<span />}>
      <p>Lesson</p>
    </AppShell>
  </WorkspaceContext.Provider>
);
const lesson = { view: 'workspace', workflow: 'wildcard', sectionId: 'brute-force', targetId: 't1' };
const row = () => screen.queryByRole('group', { name: 'Key metrics' });

beforeEach(() => {
  hook.calls = [];
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('AppShell: the key metrics row', () => {
  it('sits between the target bar and the notices, for the open lesson', () => {
    render(shell(lesson));
    expect(row().previousElementSibling).toHaveClass('af-targetbar');
    expect(row().nextElementSibling).toBe(screen.getByTestId('notices'));
    expect(hook.calls.at(-1)).toEqual({ workflow: 'wildcard', sectionId: 'brute-force', enabled: true });
  });

  it('is there on the Overview', () => {
    render(shell({ ...lesson, sectionId: null }));
    expect(row()).toBeInTheDocument();
    expect(hook.calls.at(-1).sectionId).toBe('overview');
  });

  it('is there exactly when the list of lessons is, and survives a visit to AI mode', () => {
    const { rerender } = render(shell(lesson));
    for (const view of ['targets', 'global-scans', 'ai']) {
      rerender(shell({ view, workflow: null, sectionId: null }));
      expect(hook.calls.at(-1).enabled).toBe(false);
      expect(row()).toBeNull();
      expect(screen.queryByRole('navigation', { name: 'Lessons' })).toBeNull();
    }
    rerender(shell(lesson));
    expect(row()).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Lessons' })).toBeInTheDocument();
  });

  it('is not there before the targets are loaded', () => {
    render(shell(lesson, { targetsLoaded: false }));
    expect(hook.calls.at(-1).enabled).toBe(false);
    expect(row()).toBeNull();
  });
});

describe('AppShell: the height of the target bar', () => {
  it('is measured again when the bar wraps, and dropped in AI mode, which has no bar', () => {
    let height = 61;
    let resized;
    vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function rect() {
      return { height: this.classList.contains('af-targetbar') ? height : 0 };
    });
    vi.stubGlobal('ResizeObserver', class {
      constructor(callback) { this.callback = callback; }
      observe(el) { if (el.classList.contains('af-targetbar')) resized = this.callback; }
      unobserve() {}
      disconnect() {}
    });

    try {
      const { container, rerender } = render(shell(lesson));
      const measured = () => container.querySelector('.af-shell').style.getPropertyValue('--target-bar-h');
      expect(measured()).toBe('61px');
      height = 117;
      resized();
      expect(measured()).toBe('117px');
      rerender(shell({ view: 'ai' }));
      expect(measured()).toBe('');
      rerender(shell(lesson));
      expect(measured()).toBe('117px');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
