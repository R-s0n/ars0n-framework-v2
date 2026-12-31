import React from 'react';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import StepList from './StepList';
import ScanStateProvider from '../../scan/ScanStateProvider';
import { createScanStore } from '../../scan/scanStore';
import { useScanActions } from '../../scan/useScanState';
import { LessonStepProvider } from '../../contexts/LessonStepContext';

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

describe('a finished lesson step that runs again', () => {
  const key = 'company/live-web-servers/metadata';
  const lesson = {
    active: true,
    workflowKey: 'company',
    sectionId: 'live-web-servers',
    stepsByKey: new Map([[key, { key, type: 'scan', state: 'done', displayNum: 2 }]]),
    nextStepKey: null,
    setMark: () => {},
  };
  const show = (scan) => render(
    <LessonStepProvider value={lesson}>
      <StepList name="Servers" steps={[{ key, name: 'Capture metadata', meta: '13 servers', scan, action: { label: 'Capture', onClick: () => {} } }]} />
    </LessonStepProvider>
  );

  test('shows that it runs and no check mark, and offers no second start', () => {
    show({ status: 'running', isLive: true, isBusy: true });
    expect(screen.getByRole('img', { name: 'Running' })).toBeInTheDocument();
    expect(screen.queryByRole('img', { name: 'Done' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'More actions for Capture metadata' })).toBeNull();
  });

  test('has its check mark and "Run again" back afterwards', () => {
    show({ status: 'completed', isLive: false, isBusy: false });
    expect(screen.getByRole('img', { name: 'Done' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'More actions for Capture metadata' }));
    expect(screen.getByRole('menuitem', { name: 'Run again' })).toBeInTheDocument();
  });
});

test('a step whose window is opened again and again keeps a button when it is done', () => {
  const key = 'company/consolidate-root-domains/add-wildcard-targets';
  const open = vi.fn();
  render(
    <LessonStepProvider
      value={{
        active: true,
        workflowKey: 'company',
        sectionId: 'consolidate-root-domains',
        stepsByKey: new Map([[key, { key, type: 'auto', state: 'done', displayNum: 3 }]]),
        nextStepKey: null,
        setMark: () => {},
      }}
    >
      <StepList
        name="Root domains"
        steps={[{ key, name: 'Choose wildcard targets', action: { label: 'Choose targets', againLabel: 'Choose more', onClick: open } }]}
      />
    </LessonStepProvider>
  );
  fireEvent.click(screen.getByRole('button', { name: 'Choose more' }));
  expect(open).toHaveBeenCalledTimes(1);
  expect(screen.queryByRole('button', { name: /More actions/ })).toBeNull();
});

test('a step that everything after it needs has no Skip, the others have one', () => {
  const [merge, probe] = ['consolidate', 'investigate'].map((slug) => `company/consolidate-root-domains/${slug}`);
  render(
    <LessonStepProvider
      value={{
        active: true,
        workflowKey: 'company',
        sectionId: 'consolidate-root-domains',
        stepsByKey: new Map([
          [merge, { key: merge, type: 'auto', state: 'todo', required: true, displayNum: 1 }],
          [probe, { key: probe, type: 'scan', state: 'todo', displayNum: 2 }],
        ]),
        nextStepKey: merge,
        setMark: () => {},
      }}
    >
      <StepList
        name="Root domains"
        steps={[
          { key: 'consolidate-company-domains', name: 'Consolidate', action: { label: 'Consolidate', onClick: () => {} } },
          { key: 'investigate', name: 'Investigate', action: { label: 'Probe', onClick: () => {} } },
        ]}
      />
    </LessonStepProvider>
  );
  const [first, second] = screen.getAllByRole('listitem');
  expect(within(first).getByRole('button', { name: 'Consolidate' })).toBeInTheDocument();
  expect(within(first).queryByRole('button', { name: 'Skip' })).toBeNull();
  expect(within(second).getByRole('button', { name: 'Skip' })).toBeInTheDocument();
});

test('step numbering continues monotonically after optional steps and renders disabledReason text', () => {
  const [merge, probe] = ['consolidate', 'investigate'].map(
    (slug) => `company/consolidate-root-domains/${slug}`
  );
  render(
    <LessonStepProvider
      value={{
        active: true,
        workflowKey: 'company',
        sectionId: 'consolidate-root-domains',
        stepsByKey: new Map([
          [merge, { key: merge, type: 'auto', state: 'todo', required: true, displayNum: 1 }],
          [probe, { key: probe, type: 'scan', state: 'todo', displayNum: 2 }],
        ]),
        nextStepKey: merge,
        setMark: () => {},
      }}
    >
      <StepList
        name="Consolidate root domains"
        steps={[
          { key: 'trim-root-domains', name: 'Trim root domains', optional: true, meta: 'Optional trim' },
          { key: 'consolidate-company-domains', name: 'Consolidate', action: { label: 'Consolidate', onClick: () => {} } },
          {
            key: 'investigate',
            name: 'Investigate',
            disabledReason: { text: 'Run Consolidate first: there are no root domains yet.' },
            action: { label: 'Probe', disabled: true, onClick: () => {} },
          },
          {
            key: 'add-wildcard-targets',
            name: 'Choose wildcard targets',
            disabledReason: { text: 'Run Consolidate first: there are no root domains yet.' },
            action: { label: 'Open', disabled: true, onClick: () => {} },
          },
        ]}
      />
    </LessonStepProvider>
  );

  const items = screen.getAllByRole('listitem');
  expect(items).toHaveLength(4);
  expect(within(items[0]).getByText('-')).toBeInTheDocument();
  expect(within(items[1]).getByText('1')).toBeInTheDocument();
  expect(within(items[2]).getByText('2')).toBeInTheDocument();
  expect(within(items[3]).getByText('3')).toBeInTheDocument();
  expect(within(items[3]).queryByText('4')).toBeNull();
  expect(
    within(items[2]).getByText('Run Consolidate first: there are no root domains yet.')
  ).toBeInTheDocument();
});
