import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import NestedWorkflowStepBody from './NestedWorkflowStepBody';
import { showToast } from '../../components/ui/ToastProvider';

vi.mock('../../components/ui/ToastProvider', async (original) => ({ ...(await original()), showToast: vi.fn() }));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('NestedWorkflowStepBody (Board 4)', () => {
  it('lists Wildcard child targets with filter chips, batch add, Auto scan button, and Open/Add actions', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, opts) => {
      if (String(url).includes('/children?type=Wildcard')) {
        return {
          ok: true,
          json: async () => ({
            items: [
              {
                name: '*.northwind.example',
                target_id: 'w1',
                linked: true,
                status: 'running',
                current_step: 'javascript-discovery',
                counts: { subdomains: 1204, live_servers: 186, findings: 7 },
              },
              {
                name: '*.northwind-pay.example',
                target_id: 'w2',
                linked: false,
                status: 'finished',
                current_step: '',
                counts: { subdomains: 318, live_servers: 64, findings: 3 },
              },
              {
                name: '*.fresh.example',
                target_id: null,
                linked: false,
                status: 'not_added',
                current_step: '',
                counts: {},
              },
            ],
          }),
        };
      }
      if (String(url).includes('/children') && opts?.method === 'POST') {
        return {
          ok: true,
          json: async () => ({ created: ['w3'], reused: [], items: [] }),
        };
      }
      return { ok: true, json: async () => ({}) };
    });

    const selectTarget = vi.fn();
    const openGlobalScansWithTargets = vi.fn();
    const fetchScopeTargets = vi.fn();
    const setSectionChildTargets = vi.fn();

    render(
      <NestedWorkflowStepBody
        childType="Wildcard"
        sectionId="wildcard-workflow"
        ws={{
          activeTarget: { id: 'c1', type: 'Company', scope_target: 'Northwind Group' },
          scopeTargets: [{ id: 'w1', type: 'Wildcard', scope_target: '*.northwind.example' }],
          selectTarget,
          openGlobalScansWithTargets,
          fetchScopeTargets,
          setSectionChildTargets,
        }}
      />
    );

    await waitFor(() => {
      expect(screen.getByText('*.northwind.example')).toBeInTheDocument();
    });

    expect(screen.getByRole('tab', { name: /All 3/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /Not added 1/i })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /Finished 1/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Auto scan these targets' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add 1 wildcard target' })).toBeInTheDocument();
    expect(setSectionChildTargets).toHaveBeenCalled();

    // Auto scan button opens Global scans with added Wildcard targets pre-selected (does not start)
    fireEvent.click(screen.getByRole('button', { name: 'Auto scan these targets' }));
    expect(openGlobalScansWithTargets).toHaveBeenCalledWith(['w1', 'w2']);

    // Filter to Not added
    fireEvent.click(screen.getByRole('tab', { name: /Not added 1/i }));
    expect(screen.getByText('*.fresh.example')).toBeInTheDocument();
    expect(screen.queryByText('*.northwind.example')).toBeNull();

    // Start on a not-added row calls POST /api/scopetarget/c1/children then opens it
    fireEvent.click(screen.getByRole('button', { name: 'Start' }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/scopetarget/c1/children',
        expect.objectContaining({
          method: 'POST',
          body: JSON.stringify({ type: 'Wildcard', values: ['*.fresh.example'] }),
        })
      );
    });
    await waitFor(() => {
      expect(selectTarget).toHaveBeenCalledWith(expect.objectContaining({ id: 'w3', scope_target: '*.fresh.example' }));
    });
  });

  it('shows Finished chip and hides Auto scan button for URL child targets', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      json: async () => ({
        items: [
          {
            name: 'https://app.northwind.example',
            target_id: 'u1',
            linked: true,
            status: 'in_progress',
            percent: 42,
            lessons_done: 10,
            lessons_total: 24,
            next_lesson: { path: 'endpoints', title: 'Consolidate endpoints' },
            counts: { endpoints: 96, attack_vectors: 24, findings: 2 },
          },
        ],
      }),
    });

    render(
      <NestedWorkflowStepBody
        childType="URL"
        sectionId="url-workflow"
        ws={{
          activeTarget: { id: 'w1', type: 'Wildcard', scope_target: '*.northwind.example' },
          scopeTargets: [],
        }}
      />
    );

    await waitFor(() => {
      expect(screen.getByText('https://app.northwind.example')).toBeInTheDocument();
    });
    expect(screen.getByRole('tab', { name: /Finished/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Auto scan these targets/i })).toBeNull();
  });

  it('says how many targets were already added', async () => {
    const answers = [{ created: ['w3'], reused: ['w4', 'w5'] }, { created: [], reused: ['w4'] }];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, opts) => ({
      ok: true,
      json: async () => (opts?.method === 'POST'
        ? answers.shift()
        : { items: [{ name: '*.fresh.example', target_id: null, linked: false, status: 'not_added', counts: {} }] }),
    }));
    render(
      <NestedWorkflowStepBody
        childType="Wildcard"
        sectionId="wildcard-workflow"
        ws={{ activeTarget: { id: 'c1', type: 'Company', scope_target: 'Example' }, scopeTargets: [] }}
      />
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Add 1 wildcard target' }));
    await waitFor(() => expect(showToast).toHaveBeenLastCalledWith(expect.objectContaining({
      title: 'Added 1 wildcard target',
      message: '2 wildcard targets were already added.',
    })));
    fireEvent.click(await screen.findByRole('button', { name: 'Start' }));
    await waitFor(() => expect(showToast).toHaveBeenLastCalledWith(expect.objectContaining({
      title: '*.fresh.example was already added',
    })));
  });
});
