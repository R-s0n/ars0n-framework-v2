import React from 'react';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import StepList from './StepList';
import ScanStateProvider from '../../scan/ScanStateProvider';
import { createScanStore } from '../../scan/scanStore';
import { useScanActions } from '../../scan/useScanState';

function Pipeline() {
  const actions = useScanActions('httpx');
  return (
    <StepList
      name="Pipeline"
      steps={[{ key: 'httpx', name: 'Probe live web servers', toolKey: 'httpx', scan: actions.scan, cancelActions: actions }]}
    />
  );
}

const run = (targetId, runId, ageMs) => ({
  toolKey: 'httpx', targetId, status: 'running', runId, startedAt: Date.now() - ageMs,
});

function setup(ageMs) {
  vi.spyOn(globalThis, 'fetch').mockResolvedValue({ ok: true, json: async () => ({ cancelled: true }) });
  const store = createScanStore({ persist: false });
  store.publish('httpx', run('t-1', 'h-1', ageMs));
  render(
    <ScanStateProvider store={store} targetId="t-1">
      <Pipeline />
    </ScanStateProvider>
  );
  return store;
}

const cancelButton = () => screen.getByRole('button', { name: 'Cancel Probe live web servers' });
const question = () => screen.queryByRole('button', { name: 'Keep running' });

afterEach(() => vi.restoreAllMocks());

describe('Cancel on a pipeline step', () => {
  test('cancels a run that has just started without asking', async () => {
    setup(5000);
    await act(async () => { fireEvent.click(cancelButton()); });
    expect(fetch).toHaveBeenCalledWith('/api/scans/httpx/h-1/cancel', expect.objectContaining({ method: 'POST' }));
  });

  test('asks for an older run and then cancels it', async () => {
    setup(5 * 60 * 1000);
    await act(async () => { fireEvent.click(cancelButton()); });
    expect(fetch).not.toHaveBeenCalled();
    expect(question()).toBeInTheDocument();
    const confirm = screen.getAllByRole('button', { name: /^Cancel / }).find((b) => b !== cancelButton());
    await act(async () => { fireEvent.click(confirm); });
    expect(fetch).toHaveBeenCalledWith('/api/scans/httpx/h-1/cancel', expect.objectContaining({ method: 'POST' }));
  });

  test('the question goes away when another target is opened', async () => {
    const store = setup(5 * 60 * 1000);
    await act(async () => { fireEvent.click(cancelButton()); });
    expect(question()).toBeInTheDocument();
    await act(async () => {
      store.reset('t-2');
      store.publish('httpx', run('t-2', 'h-2', 5 * 60 * 1000));
    });
    expect(cancelButton()).toBeInTheDocument();
    expect(question()).toBeNull();
  });
});
