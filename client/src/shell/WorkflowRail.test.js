import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import WorkflowRail from './WorkflowRail';
import { WORKFLOWS } from '../workspace/sections';
import { createScanStore } from '../scan/scanStore';
import ScanStateProvider from '../scan/ScanStateProvider';

function mockMatchMediaWidth(width) {
  window.matchMedia = vi.fn().mockImplementation((query) => {
    const minMatch = query.match(/min-width:\s*(\d+)px/);
    const matches = minMatch ? width >= Number(minMatch[1]) : false;
    return {
      matches,
      media: query,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
    };
  });
}

beforeEach(() => {
  window.localStorage.clear();
  mockMatchMediaWidth(1440);
  Element.prototype.scrollIntoView = vi.fn();
});

afterEach(() => {
  cleanup();
});

describe('WorkflowRail (BUILD-SPEC 1.17 A8 + Nested Workflows)', () => {
  it('marks routed item aria-current="page", renders spinner + danger-text fail icon + count with dotted numbers, and distinguishes chosen vs unchosen needs-setup', () => {
    const store = createScanStore({ persist: false });
    store.publish('subfinder', {
      toolKey: 'subfinder',
      targetId: 't1',
      sectionKey: 'wildcard/subdomain-scraping',
      status: 'running',
      startedAt: Date.now() - 10000,
      hasEverRun: true,
    });
    store.publish('ctl', {
      toolKey: 'ctl',
      targetId: 't1',
      sectionKey: 'wildcard/subdomain-scraping',
      status: 'failed',
      hasEverRun: true,
    });
    store.publish('gau', {
      toolKey: 'gau',
      targetId: 't1',
      sectionKey: 'wildcard/subdomain-scraping',
      status: 'not_run',
      hasEverRun: false,
    });
    store.publish('assetfinder', {
      toolKey: 'assetfinder',
      targetId: 't1',
      sectionKey: 'wildcard/subdomain-scraping',
      status: 'completed',
      hasEverRun: true,
    });

    const lines1292 = Array.from({ length: 1292 }, (_, i) => `s${i}.example.com`).join('\n');
    const ws = {
      mostRecentSubfinderScan: { status: 'pending', result: lines1292 },
      autoScan: { status: 'idle', config: { assetfinder: false, gau: false } },
    };

    const { rerender } = render(
      <ScanStateProvider store={store} targetId="t1">
        <WorkflowRail
          workflow={WORKFLOWS.wildcard}
          sectionId="subdomain-scraping"
          ws={ws}
          needsSetupTools={new Set(['gau'])}
        />
      </ScanStateProvider>
    );

    const subLink = screen.getByRole('link', {
      name: /2 Subdomain scraping Running\. 1 tool failed\. 1,292/i,
    });
    expect(subLink).toHaveAttribute('aria-current', 'page');
    expect(subLink.querySelector('.af-rail-spin')).toBeTruthy();
    expect(subLink.querySelector('.af-rail-fail')).toBeTruthy();
    expect(subLink.querySelector('.af-rail-dot')).toBeNull();
    expect(subLink.textContent).toContain('1,292');
    const activeLink = screen.getByRole('link', { name: /1 Active enumeration/i });
    expect(activeLink.textContent).toContain('-');
    expect(Element.prototype.scrollIntoView).toHaveBeenCalled();

    rerender(
      <ScanStateProvider store={store} targetId="t1">
        <WorkflowRail
          workflow={WORKFLOWS.wildcard}
          sectionId="subdomain-scraping"
          ws={ws}
          needsSetupTools={new Set(['assetfinder'])}
        />
      </ScanStateProvider>
    );
    const updatedLink = screen.getByRole('link', {
      name: /2 Subdomain scraping Running\. 1 tool failed\. 1 tool needs setup\. 1,292/i,
    });
    expect(updatedLink.querySelector('.af-rail-dot')).toBeTruthy();
    expect(updatedLink.textContent).toContain('1,292');
  });

  it('lights Wildcard round 2 spinner at 3.1.1 when Auto scan is on httpx_round2', () => {
    const store = createScanStore({ persist: false });
    const ws = {
      autoScan: { status: 'running', currentStep: 'httpx_round2' },
    };

    render(
      <ScanStateProvider store={store} targetId="t1">
        <WorkflowRail
          workflow={WORKFLOWS.wildcard}
          sectionId="overview"
          ws={ws}
        />
      </ScanStateProvider>
    );

    const round2 = screen.getByRole('link', { name: /3\.1\.1 Consolidate and probe, round 2 Running\./i });
    expect(round2.querySelector('.af-rail-spin')).toBeTruthy();
    const round1 = screen.getByRole('link', { name: /3 Consolidate and probe, round 1/i });
    expect(round1.querySelector('.af-rail-spin')).toBeNull();
    expect(screen.queryByRole('searchbox', { name: 'Find a section' })).toBeNull();
  });

  it('folds URL step 6 attack children, keeps step 5 open, auto-expands on navigation, and filters with Find a section', () => {
    const store = createScanStore({ persist: false });
    store.publish('dalfox', {
      toolKey: 'dalfox',
      targetId: 't1',
      sectionKey: 'url/xss',
      status: 'running',
      startedAt: Date.now() - 5000,
      hasEverRun: true,
    });

    const { rerender } = render(
      <ScanStateProvider store={store} targetId="t1">
        <WorkflowRail workflow={WORKFLOWS.url} sectionId="attack-vectors" ws={{}} />
      </ScanStateProvider>
    );

    // Step 5 children stay open (keepChildrenOpen = true)
    expect(screen.getByRole('link', { name: /5\.3 403 and access bypass/i })).toBeInTheDocument();
    // Step 6 children fold into a single button
    const foldBtn = screen.getByRole('button', { name: /8 attack steps/i });
    expect(foldBtn).toHaveAttribute('aria-expanded', 'false');
    expect(foldBtn.querySelector('.af-rail-spin')).toBeTruthy();
    expect(screen.queryByRole('link', { name: /6\.1 Cross-site scripting/i })).toBeNull();

    // Navigating to #/url/xss auto-opens step 6 children
    rerender(
      <ScanStateProvider store={store} targetId="t1">
        <WorkflowRail workflow={WORKFLOWS.url} sectionId="xss" ws={{}} />
      </ScanStateProvider>
    );
    expect(screen.getByRole('link', { name: /6\.1 Cross-site scripting/i })).toBeInTheDocument();

    // "Find a section" filters by word start preserving dotted tree numbers
    const search = screen.getByRole('searchbox', { name: 'Find a section' });
    fireEvent.change(search, { target: { value: 'inj' } });
    expect(screen.getByRole('link', { name: /6\.2 SQL and NoSQL injection/i })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /6\.3 Command injection and SSTI/i })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Overview/i })).toBeNull();

    // Escape clears filter
    fireEvent.keyDown(search, { key: 'Escape' });
    expect(search).toHaveValue('');
    expect(screen.getByRole('link', { name: /Overview/i })).toBeInTheDocument();
  });

  it('renders locked steps as links with lock reason and screen-reader text', () => {
    const store = createScanStore({ persist: false });
    render(
      <ScanStateProvider store={store} targetId="c1">
        <WorkflowRail
          workflow={WORKFLOWS.company}
          sectionId="network-ranges"
          ws={{}}
          lockedSections={{
            'live-web-servers': { locked: true, needsKey: 'network_ranges', railHint: 'Needs network ranges' },
          }}
        />
      </ScanStateProvider>
    );

    const lockedLink = screen.getByRole('link', {
      name: /1\.1 Live web servers \(on-prem\) locked, needs network ranges/i,
    });
    expect(lockedLink).toHaveClass('af-rail-item--lock');
    expect(lockedLink).toHaveAttribute('href', '#/company/live-web-servers');
  });

  it('switches rail modes across expanded (>=1280), collapsed (960-1279), and strip (<960)', () => {
    const store = createScanStore({ persist: false });

    mockMatchMediaWidth(1024);
    const { unmount } = render(
      <ScanStateProvider store={store} targetId="t1">
        <WorkflowRail workflow={WORKFLOWS.url} sectionId="xss" ws={{}} />
      </ScanStateProvider>
    );
    expect(screen.getByRole('navigation', { name: 'Workflow sections' })).toHaveAttribute('data-mode', 'collapsed');
    expect(screen.queryByRole('searchbox', { name: 'Find a section' })).toBeNull();
    expect(screen.getByRole('link', { name: /6\.1 Cross-site scripting/i })).toBeInTheDocument();
    unmount();

    mockMatchMediaWidth(800);
    render(
      <ScanStateProvider store={store} targetId="t1">
        <WorkflowRail workflow={WORKFLOWS.url} sectionId="xss" ws={{}} />
      </ScanStateProvider>
    );
    expect(screen.getByRole('navigation', { name: 'Workflow sections' })).toHaveAttribute('data-mode', 'strip');
    expect(screen.queryByRole('searchbox', { name: 'Find a section' })).toBeNull();
  });
});
