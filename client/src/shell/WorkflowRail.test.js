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

describe('WorkflowRail (BUILD-SPEC 1.17 A8)', () => {
  it('marks routed item aria-current="page", renders spinner + danger-text fail icon + count with exact accessible name, and distinguishes chosen vs unchosen needs-setup', () => {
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
      name: /02 Subdomain scraping Running\. 1 tool failed\. 1,292/i,
    });
    expect(subLink).toHaveAttribute('aria-current', 'page');
    // Unchosen tool 'gau' must NOT add the needs-setup dot
    expect(subLink.querySelector('.af-rail-spin')).toBeTruthy();
    expect(subLink.querySelector('.af-rail-fail')).toBeTruthy();
    expect(subLink.querySelector('.af-rail-dot')).toBeNull();
    expect(subLink.textContent).toContain('1,292');
    // Null headline on active-enumeration shows '-'
    const activeLink = screen.getByRole('link', { name: /01 Active enumeration/i });
    expect(activeLink.textContent).toContain('-');
    // Current item scrolled into view
    expect(Element.prototype.scrollIntoView).toHaveBeenCalled();

    // Chosen tool 'assetfinder' (hasEverRun: true) adds the warning dot before the count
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
      name: /02 Subdomain scraping Running\. 1 tool failed\. 1 tool needs setup\. 1,292/i,
    });
    expect(updatedLink.querySelector('.af-rail-dot')).toBeTruthy();
    expect(updatedLink.textContent).toContain('1,292');
  });

  it('lights Wildcard round 2 spinner when Auto scan is on httpx_round2', () => {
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

    const round2 = screen.getByRole('link', { name: /05 Consolidate and probe, round 2 Running\./i });
    expect(round2.querySelector('.af-rail-spin')).toBeTruthy();
    const round1 = screen.getByRole('link', { name: /03 Consolidate and probe, round 1/i });
    expect(round1.querySelector('.af-rail-spin')).toBeNull();
    // "Find a section" is hidden for Wildcard (<= 15 sections)
    expect(screen.queryByRole('searchbox', { name: 'Find a section' })).toBeNull();
  });

  it('handles URL groups, rollups, persistence, auto-expand on navigation, and Find a section', () => {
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

    const reconBtn = screen.getByRole('button', { name: /Recon/i });
    const attackBtn = screen.getByRole('button', { name: /Attack tools/i });
    const threatBtn = screen.getByRole('button', { name: /Threat modeling/i });

    expect(reconBtn).toHaveAttribute('aria-expanded', 'true');
    expect(attackBtn).toHaveAttribute('aria-expanded', 'false');
    expect(threatBtn).toHaveAttribute('aria-expanded', 'true');
    // Collapsed Attack tools shows rollup with "12 sections" and running spinner
    expect(attackBtn.textContent).toContain('12 sections');
    expect(attackBtn.querySelector('.af-rail-spin')).toBeTruthy();

    // Toggling Recon persists in ars0n.workspace.railGroups.url
    fireEvent.click(reconBtn);
    expect(reconBtn).toHaveAttribute('aria-expanded', 'false');
    expect(JSON.parse(window.localStorage.getItem('ars0n.workspace.railGroups.url'))).toEqual({
      recon: false,
    });

    // Navigating to #/url/xss opens Attack tools
    rerender(
      <ScanStateProvider store={store} targetId="t1">
        <WorkflowRail workflow={WORKFLOWS.url} sectionId="xss" ws={{}} />
      </ScanStateProvider>
    );
    expect(screen.getByRole('button', { name: /Attack tools/i })).toHaveAttribute('aria-expanded', 'true');

    // "Find a section" filters by word start preserving group display numbers
    const search = screen.getByRole('searchbox', { name: 'Find a section' });
    fireEvent.change(search, { target: { value: 'inj' } });
    expect(screen.getByRole('link', { name: /02 SQL and NoSQL injection/i })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /03 Command injection and SSTI/i })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /Overview/i })).toBeNull();

    // Escape clears filter
    fireEvent.keyDown(search, { key: 'Escape' });
    expect(search).toHaveValue('');
    expect(screen.getByRole('link', { name: /Overview/i })).toBeInTheDocument();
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
    expect(screen.getByRole('link', { name: /Attack tools 01 Cross-site scripting/i })).toBeInTheDocument();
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
