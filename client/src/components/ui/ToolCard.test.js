import React from 'react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import ToolCard, { computeToolTags } from './ToolCard';
import CardGrid from './CardGrid';
import StepList from './StepList';
import { createScanStore } from '../../scan/scanStore';
import ScanStateProvider from '../../scan/ScanStateProvider';
import { useScanActions } from '../../scan/useScanState';
import { ApiError } from '../../utils/apiClient';
import { ToastProvider } from './ToastProvider';

afterEach(() => cleanup());

function makeScan(overrides = {}) {
  return {
    toolKey: 'subfinder',
    name: 'Subfinder',
    status: 'not_run',
    label: 'Not run',
    tone: 'off',
    isLive: false,
    isBusy: false,
    canCancel: false,
    hasEverRun: false,
    runCount: 0,
    ...overrides,
  };
}

describe('ToolCard, RunStrip, StepList, and CardGrid (BUILD-SPEC 2.4-2.11)', () => {
  it('draws name, oneLine, upstream link, computed tags, and fixed More entries from toolKey', () => {
    render(
      <ToolCard
        cardKey="company/root-domains-api-key/securitytrails-company"
        toolKey="securitytrails-company"
        scan={makeScan({ toolKey: 'securitytrails-company', name: 'SecurityTrails' })}
        setup={{ unmet: [{ apiKey: 'securitytrails' }] }}
        disabledReason={{ text: 'Needs a SecurityTrails API key.', link: { label: 'Add key', onClick: vi.fn() }, setup: true }}
        metrics={[{ label: 'Domains', value: null }]}
        actions={{
          primary: { onClick: vi.fn() },
          views: [{ label: 'Results', onClick: vi.fn(), disabled: true }],
          configure: { onClick: vi.fn() },
        }}
      />
    );

    expect(screen.getByRole('heading', { level: 3, name: 'SecurityTrails' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open SecurityTrails website' })).toHaveAttribute('href', 'https://securitytrails.com');
    expect(screen.getByText('API key')).toBeInTheDocument();
    expect(screen.getByText('Needs a SecurityTrails API key.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add key' })).toHaveClass('af-setup-link');
    expect(screen.getByRole('button', { name: 'Scan' })).toBeDisabled();

    // More ends with Open tool website + Turn off
    fireEvent.click(screen.getByRole('button', { name: 'More actions for SecurityTrails' }));
    const items = screen.getAllByRole('menuitem').map((i) => i.textContent.trim());
    expect(items).toEqual(['Open tool website', 'Turn off']);
  });

  it('renders lifecycle states: Running with progress & Cancel, Cancelling with still bar, Failed with View details well, Unrecognized status, Interrupted', () => {
    const onCancel = vi.fn();
    const { rerender } = render(
      <ToolCard
        cardKey="wildcard/subdomain-scraping/subfinder"
        toolKey="subfinder"
        scan={makeScan({
          status: 'running',
          isLive: true,
          isBusy: true,
          canCancel: true,
          startedAt: Date.now() - 125000,
          progress: { done: 3, total: 8, noun: 'Scan' },
          currentItem: 'api.northwind.example',
        })}
        onCancel={onCancel}
        actions={{
          primary: { onClick: vi.fn() },
          views: [{ label: 'Results', onClick: vi.fn() }],
        }}
      />
    );

    expect(screen.getByText('Scan 3 of 8')).toBeInTheDocument();
    expect(screen.getByText('api.northwind.example')).toBeInTheDocument();
    const bar = screen.getByRole('progressbar');
    expect(bar).toHaveAttribute('aria-valuenow', '38');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel Subfinder' }));
    expect(onCancel).toHaveBeenCalledTimes(1);

    // Cancelling (discard kind -> "Results from this run will be discarded.")
    rerender(
      <ToolCard
        cardKey="wildcard/subdomain-scraping/subfinder"
        toolKey="subfinder"
        scan={makeScan({ status: 'cancelling', isLive: true, isBusy: true })}
        actions={{ primary: { onClick: vi.fn() }, views: [{ label: 'Results', onClick: vi.fn() }] }}
      />
    );
    expect(screen.getByText(/Stopping the container\. Results from this run will be discarded\./)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel Subfinder' })).toBeNull();

    // Failed with View details toggle
    rerender(
      <ToolCard
        cardKey="wildcard/subdomain-scraping/ctl"
        toolKey="ctl"
        scan={makeScan({
          toolKey: 'ctl',
          name: 'CTL',
          status: 'failed',
          runId: 'run-42',
          error: { summary: "crt.sh didn't answer within 60 seconds. Try again later.", detail: 'HTTP 504 Gateway Timeout' },
        })}
        actions={{ primary: { onClick: vi.fn() }, views: [{ label: 'Results', onClick: vi.fn() }] }}
      />
    );
    expect(screen.getByText("crt.sh didn't answer within 60 seconds. Try again later.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'View details' }));
    expect(screen.getByText('HTTP 504 Gateway Timeout')).toBeInTheDocument();
    expect(screen.getByText('run-42')).toBeInTheDocument();

    // Unrecognized status maps to Failed with tool-naming callout
    rerender(
      <ToolCard
        cardKey="wildcard/subdomain-scraping/subfinder"
        toolKey="subfinder"
        scan={makeScan({ status: 'failed', unrecognized: 'throttled' })}
        actions={{ primary: { onClick: vi.fn() }, views: [{ label: 'Results', onClick: vi.fn() }] }}
      />
    );
    expect(screen.getByText('Unrecognized status "throttled" from Subfinder.')).toBeInTheDocument();

    // Interrupted is a plain line (not a danger/warning alert callout)
    rerender(
      <ToolCard
        cardKey="wildcard/subdomain-scraping/subfinder"
        toolKey="subfinder"
        scan={makeScan({ status: 'interrupted', durationMs: 125000 })}
        actions={{ primary: { onClick: vi.fn() }, views: [{ label: 'Results', onClick: vi.fn() }] }}
      />
    );
    expect(screen.getByText('Interrupted after 2m 05s: the framework restarted')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('renders contribution fixture states: Not installed, Downloading, Waiting for your OK, Deprecated, and tag priority', () => {
    expect(
      computeToolTags({
        toolRecord: { requires: [{ paidPlan: 'shodan' }, { apiKey: 'shodan' }], stage: 'experimental' },
        unmetRequirements: [{ apiKey: 'shodan' }],
        provenance: 'local',
      })
    ).toEqual(['Paid', 'Local']);

    const { rerender } = render(
      <ToolCard
        cardKey="wildcard/brute-force/shuffledns"
        toolKey="shuffledns"
        scan={makeScan({ toolKey: 'shuffledns' })}
        install={{ state: 'missing', sizeBytes: 412_000_000, onDownload: vi.fn() }}
        actions={{ primary: { onClick: vi.fn() }, views: [{ label: 'Results', onClick: vi.fn(), disabled: true }] }}
      />
    );
    expect(screen.getByText('Tool image not downloaded (412 MB).')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Download' })).toBeInTheDocument();

    rerender(
      <ToolCard
        cardKey="wildcard/brute-force/shuffledns"
        toolKey="shuffledns"
        scan={makeScan({ toolKey: 'shuffledns' })}
        install={{ state: 'downloading', sizeBytes: 38_000_000, doneBytes: 18_000_000, onCancel: vi.fn() }}
        actions={{ primary: { onClick: vi.fn() }, views: [{ label: 'Results', onClick: vi.fn(), disabled: true }] }}
      />
    );
    expect(screen.getByText('Downloading image 18 of 38 MB')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Downloading\u2026/i })).toHaveAttribute('aria-busy', 'true');

    const onApprove = vi.fn();
    const onDecline = vi.fn();
    rerender(
      <ToolCard
        cardKey="wildcard/nuclei/nuclei"
        toolKey="nuclei"
        scan={makeScan({ toolKey: 'nuclei' })}
        approval={{
          startedBy: 'agent',
          reachLine: 'Intrusive: sends test payloads to 318 live web servers.',
          onApprove,
          onDecline,
        }}
        deprecation={{ replacement: 'GAU', onSwitch: vi.fn() }}
        actions={{ primary: { onClick: vi.fn() }, views: [{ label: 'Results', onClick: vi.fn() }] }}
      />
    );
    expect(screen.getByText('Waiting for your OK. Started by AI agent.')).toBeInTheDocument();
    expect(screen.getByText('Intrusive: sends test payloads to 318 live web servers.')).toBeInTheDocument();
    expect(screen.getByText('Deprecated: use GAU instead.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    expect(onApprove).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: 'Decline' }));
    expect(onDecline).toHaveBeenCalledTimes(1);
  });

  it('collapses turned-off cards and loadErrors into CardGrid end rows and expands on demand', () => {
    const onTurnOn = vi.fn();
    render(
      <CardGrid
        sectionKey="wildcard/subdomain-scraping"
        cards={[
          {
            cardKey: 'wildcard/subdomain-scraping/subfinder',
            toolKey: 'subfinder',
            turnedOff: null,
            element: <ToolCard cardKey="wildcard/subdomain-scraping/subfinder" toolKey="subfinder" scan={makeScan()} />,
          },
          {
            cardKey: 'wildcard/subdomain-scraping/sublist3r',
            toolKey: 'sublist3r',
            turnedOff: 'target',
            element: (
              <ToolCard
                cardKey="wildcard/subdomain-scraping/sublist3r"
                toolKey="sublist3r"
                scan={makeScan({ toolKey: 'sublist3r' })}
                turnedOff="target"
                canTurnOn
                onTurnOn={onTurnOn}
              />
            ),
          },
        ]}
        loadErrors={[{ id: 'broken-tool', name: 'Broken tool', detail: 'invalid schema: verb missing' }]}
      />
    );

    expect(screen.getByRole('heading', { name: 'Subfinder' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Passive OSINT' })).toBeNull();
    expect(screen.getByText('1 tool turned off.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    expect(screen.getByRole('heading', { name: 'Passive OSINT' })).toBeInTheDocument();
    expect(screen.getByText('Turned off for this target.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Turn on' }));
    expect(onTurnOn).toHaveBeenCalledWith('sublist3r', 'target');

    expect(screen.getByText("1 tool couldn't load in this version.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Details' }));
    expect(screen.getByText('Broken tool')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show developer details' }));
    expect(screen.getByText('invalid schema: verb missing')).toBeInTheDocument();
  });

  it('StepList collapses done steps when more than 4 steps exist and expands in place', () => {
    const steps = [
      { key: 's1', name: 'Step 1', state: 'done' },
      { key: 's2', name: 'Step 2', state: 'done' },
      { key: 's3', name: 'Step 3', state: 'done' },
      { key: 's4', name: 'Step 4', state: 'current' },
      { key: 's5', name: 'Step 5', state: 'idle' },
    ];
    render(<StepList steps={steps} variant="linear" name="Long pipeline" />);
    expect(screen.queryByText('Step 1')).toBeNull();
    expect(screen.getByText('Step 4')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '3 more steps done' }));
    expect(screen.getByText('Step 1')).toBeInTheDocument();
  });

  it('useScanActions.start handles 409 adopt and 409 acknowledgeable InlineConfirm ("Run anyway")', async () => {
    const store = createScanStore();
    const refresh = vi.fn();
    store.publish('ffuf', {
      toolKey: 'ffuf',
      targetId: 't1',
      status: 'not_run',
      refresh,
    });

    const ffufHandler = vi
      .fn()
      .mockRejectedValueOnce(new ApiError('Large run', 409, { acknowledgeable: true, reason: 'Estimated 48,000 requests.' }))
      .mockResolvedValueOnce({ id: 'fuzz-1' });

    const adoptHandler = vi
      .fn()
      .mockRejectedValueOnce(new ApiError('Already running', 409, { started_at: new Date(Date.now() - 120000).toISOString() }));

    function Harness() {
      const actions = useScanActions('ffuf');
      return (
        <div>
          <button type="button" onClick={() => actions.start(ffufHandler)}>Start Ack</button>
          <button type="button" onClick={() => actions.start(adoptHandler)}>Start Adopt</button>
          {actions.acknowledgePrompt && (
            <div>
              <span>{actions.acknowledgePrompt.title}</span>
              <span>{actions.acknowledgePrompt.reason}</span>
              <button type="button" onClick={actions.confirmAcknowledge}>Run anyway</button>
            </div>
          )}
        </div>
      );
    }

    render(
      <ToastProvider>
        <ScanStateProvider store={store} targetId="t1">
          <Harness />
        </ScanStateProvider>
      </ToastProvider>
    );

    fireEvent.click(screen.getByRole('button', { name: 'Start Ack' }));
    expect(await screen.findByText('Run a large fuzz run?')).toBeInTheDocument();
    expect(screen.getByText('Estimated 48,000 requests.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Run anyway' }));
    await waitFor(() => {
      expect(ffufHandler).toHaveBeenCalledTimes(2);
      expect(ffufHandler).toHaveBeenLastCalledWith({ acknowledge: true });
    });

    // Clear optimistic starting override once the previous run completes
    store.publish('ffuf', { toolKey: 'ffuf', targetId: 't1', status: 'completed', refresh });

    fireEvent.click(screen.getByRole('button', { name: 'Start Adopt' }));
    await waitFor(() => {
      expect(refresh).toHaveBeenCalledTimes(1);
      expect(screen.getByText('Already running')).toBeInTheDocument();
    });
  });
});
