import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import Toolbar from './Toolbar';
import TargetBar from './TargetBar';
import { parseHashRoute, serializeHashRoute } from './useHashRoute';
import EmptyWorkspace from '../workspace/EmptyWorkspace';
import AddTargetMethodChooser from '../workspace/AddTargetMethodChooser';
import { ADD_TARGET_METHODS } from '../data/addTargetMethods';
import { TARGET_TYPES } from '../data/targetTypes';
import { computeAutoScanProgress } from '../utils/autoScanProgress';

afterEach(() => {
  cleanup();
});

describe('Area 1a: Hash route grammar', () => {
  it('parses and serializes workspace, targets, tools, global-scans, and knowledge-base views', () => {
    expect(parseHashRoute('#/targets')).toEqual({ view: 'targets', workflow: null, sectionId: null });
    expect(parseHashRoute('#/tools')).toEqual({ view: 'tools', workflow: null, sectionId: null });
    expect(parseHashRoute('#/global-scans')).toEqual({ view: 'global-scans', workflow: null, sectionId: null });
    expect(parseHashRoute('#/knowledge-base')).toEqual({ view: 'knowledge-base', workflow: null, sectionId: null });
    expect(parseHashRoute('#/wildcard/subdomain-scraping')).toEqual({
      view: 'workspace',
      workflow: 'wildcard',
      sectionId: 'subdomain-scraping',
    });
    expect(serializeHashRoute({ view: 'targets' })).toBe('#/targets');
    expect(serializeHashRoute({ view: 'tools' })).toBe('#/tools');
    expect(serializeHashRoute({ view: 'workspace', workflow: 'url', sectionId: 'xss' })).toBe('#/url/xss');
  });
});

describe('Area 1a: Toolbar and Account menu', () => {
  it('renders Tools as a plain link and opens/closes Account menu with keyboard', () => {
    render(
      <Toolbar
        view="tools"
        onOpenNotes={vi.fn()}
        onOpenSettings={vi.fn()}
        onOpenAccountSecurity={vi.fn()}
        onOpenTeamAdmin={vi.fn()}
      />
    );

    const toolsLink = screen.getByRole('link', { name: 'Tools' });
    expect(toolsLink).toHaveAttribute('href', '#/tools');
    expect(toolsLink).toHaveAttribute('aria-current', 'page');
    expect(toolsLink).not.toHaveAttribute('aria-haspopup');

    const acctTrigger = screen.getByRole('button', { name: /Account menu/i });
    fireEvent.keyDown(acctTrigger, { key: 'Enter' });
    expect(screen.getByRole('menu')).toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
  });
});

describe('Area 1a: EmptyWorkspace and AddTargetMethodChooser', () => {
  it('renders the intent cards with generated lines and no coming-soon methods at go-live', () => {
    const onAddTarget = vi.fn();
    const onOpenMethodChooser = vi.fn();

    render(
      <EmptyWorkspace
        onAddTarget={onAddTarget}
        onOpenMethodChooser={onOpenMethodChooser}
      />
    );

    expect(screen.getByRole('heading', { name: 'Start with a scope target' })).toBeInTheDocument();
    expect(screen.getByText('Company · Wildcard · URL')).toBeInTheDocument();
    expect(screen.getByText('.rs0n database · Burp JSON · CSV')).toBeInTheDocument();
    expect(screen.getByText('HackerOne')).toBeInTheDocument();
    expect(screen.queryByText(/coming soon/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Add scope target' }));
    expect(onAddTarget).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: 'Import a file' }));
    expect(onOpenMethodChooser).toHaveBeenCalledWith('file');

    fireEvent.click(screen.getByRole('button', { name: 'Connect a platform' }));
    expect(onOpenMethodChooser).toHaveBeenCalledWith('platform');

    fireEvent.click(screen.getByRole('button', { name: 'Choose a practice site' }));
    expect(onAddTarget).toHaveBeenLastCalledWith({ practice: true });
  });

  it('draws a coming-soon fixture method muted with no button', () => {
    const fixtureMethods = [
      ...ADD_TARGET_METHODS,
      {
        id: 'bugcrowd-fixture',
        name: 'Bugcrowd',
        oneLine: 'Pull programs from Bugcrowd.',
        intent: 'platform',
        formats: [],
        status: 'coming-soon',
        adminOnly: false,
        actionLabel: 'Connect Bugcrowd',
        open: vi.fn(),
      },
    ];

    render(
      <AddTargetMethodChooser
        show
        initialIntent="platform"
        onClose={vi.fn()}
        ws={{}}
        methods={fixtureMethods}
      />
    );

    expect(screen.getByText('Bugcrowd')).toBeInTheDocument();
    expect(screen.getByText('(coming soon)')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Connect Bugcrowd' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Connect HackerOne' })).toBeInTheDocument();
  });

  it('keeps targetTypes and addTargetMethods oneLine within 70 characters ending with a full stop', () => {
    for (const rec of [...TARGET_TYPES, ...ADD_TARGET_METHODS]) {
      expect(rec.oneLine.length).toBeLessThanOrEqual(70);
      expect(rec.oneLine.endsWith('.')).toBe(true);
    }
  });
});

describe('Area 1a: TargetBar Auto scan states and progress', () => {
  it('shows Paused with Resume primary, Configure limits, and Cancel enabled on a limit pause', () => {
    const resume = vi.fn();
    const openConfigure = vi.fn();
    const cancel = vi.fn();

    render(
      <TargetBar
        targetsLoaded
        hasTargets
        activeTarget={{ id: 't1', type: 'Wildcard', scope_target: '*.northwind.example', visibility: 'workspace' }}
        autoScan={{
          status: 'paused',
          pausedReason: 'limit',
          sectionIndex: '3',
          sectionCount: 9,
          label: 'Section 3 of 9: Consolidate and probe, round 1 (httpx)',
          limits: {
            subdomains: { value: 2731, max: 2500, over: true },
            liveServers: { value: 268, max: 500, over: false },
          },
          actions: { start: vi.fn(), pause: vi.fn(), resume, cancel, openHistory: vi.fn(), openConfigure },
        }}
        onSelectTarget={vi.fn()}
        onAddTarget={vi.fn()}
      />
    );

    expect(screen.getByText('Paused')).toBeInTheDocument();
    expect(screen.getByText(/Limit reached: consolidated subdomains 2,731 \/ 2,500 · after section 3 of 9/i)).toBeInTheDocument();
    expect(screen.queryByText('Completed')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Resume' }));
    expect(resume).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: 'Configure limits' }));
    expect(openConfigure).toHaveBeenCalledTimes(1);

    expect(screen.getByRole('button', { name: 'Cancel' })).toBeEnabled();
  });

  it('shows the end of an Auto scan in the bar for ten minutes only', () => {
    const minutes = (n) => Date.now() - n * 60 * 1000;
    const bar = (endedAt) => (
      <TargetBar
        activeTarget={{ id: 't1', type: 'Wildcard', scope_target: '*.example.com' }}
        hasTargets
        autoScan={{ status: 'cancelled', endedAt, actions: {} }}
      />
    );
    const { rerender } = render(bar(minutes(2)));
    expect(screen.getByText('Cancelled')).toBeInTheDocument();
    rerender(bar(minutes(30)));
    expect(screen.queryByText('Cancelled')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Auto scan' })).toBeEnabled();
  });

  it('follows a custom workflow in computeAutoScanProgress', () => {
    const workflow = {
      customWorkflowId: 'wf-1',
      sections: [
        { id: 'subdomain-scraping', parent: null, title: 'Find names', offTools: new Set(['gau']) },
        { id: 'consolidate-round-1', parent: null, title: 'Consolidate and probe, round 1' },
        { id: 'brute-force', parent: 'consolidate-round-1', title: 'Brute force' },
      ],
    };
    const res = computeAutoScanProgress({ currentStep: 'httpx', workflow });

    expect(res.sections.map((s) => `${s.index} ${s.title}`)).toEqual([
      '1 Find names',
      '2 Consolidate and probe, round 1',
      '2.1 Brute force',
    ]);
    expect(res.label).toBe('Section 2 of 3: Consolidate and probe, round 1 (httpx)');
    expect(res.stepCount).toBe(8);
    expect(res.steps.find((s) => s.key === 'gau').skipText).toBe('Skipped: not in this workflow');
    expect(res.steps.find((s) => s.key === 'amass').state).toBe('skipped');
    expect(computeAutoScanProgress({ currentStep: 'httpx' }).sectionCount).toBe(9);
  });

  it('computes section labels and skipped reasons in computeAutoScanProgress', () => {
    const res = computeAutoScanProgress({
      config: {
        amass: true,
        sublist3r: true,
        assetfinder: true,
        gau: false,
        ctl: true,
        subfinder: true,
        consolidate_httpx_round1: true,
        shuffledns: true,
        cewl: true,
        consolidate_httpx_round2: true,
        gospider: true,
        subdomainizer: true,
        consolidate_httpx_round3: true,
        nuclei_screenshot: true,
        metadata: true,
        nuclei: true,
      },
      currentStep: 'httpx_round2',
      turnedOff: new Set(['sublist3r']),
    });

    expect(res.sectionIndex).toBe('3.1.1');
    expect(res.sectionCount).toBe(9);
    expect(res.label).toBe('Section 3.1.1 of 9: Consolidate and probe, round 2 (httpx)');
    expect(res.steps.find((s) => s.key === 'sublist3r').skipText).toBe('Skipped: turned off');
    expect(res.steps.find((s) => s.key === 'gau').skipText).toBe('Skipped: disabled in configuration');
  });
});
