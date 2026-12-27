import React from 'react';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { fromVectorStatus } from './adapters';
import { createScanStore } from './scanStore';
import { partialTitle } from './unprovenRun';
import RunHistorySheet, { getRunDuration } from '../components/ui/RunHistorySheet';
import VectorToolConfigModal from '../modals/VectorToolConfigModal';
import VectorToolResultsModal from '../modals/VectorToolResultsModal';
import { VectorScanCard } from '../workspace/url/URLAttackSectionBodies';

// The server decides what a finished attack run proves. The card, the history and the results window
// each showed the stored status instead, so a run that tested nothing was green on all three.
const TARGET = { id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' };
const TOOL = { key: 'dalfox', name: 'Dalfox' };
const NOTHING = {
  id: 'r1', status: 'completed', finding_count: 0, eligible_vectors: 3, completed_vectors: 3,
  created_at: '2026-12-20T10:00:00Z', completed_at: '2026-12-20T10:00:22Z',
  verdict: 'nothing_tested', verdict_reason: 'Out of scope: nothing was sent to a.test. Change the scope rules.',
};
const UNVERIFIED = {
  ...NOTHING, id: 'r2', verdict: 'unverified', error: 'UNTESTED: 1 of 2 vectors could not be tested.',
  verdict_reason: '1 of 2 vectors could not be tested.',
};
const CLEAN = { ...NOTHING, id: 'r3', verdict: 'clean', verdict_reason: undefined };

afterEach(() => cleanup());

const pill = () => document.querySelector('.af-pill');

describe('an attack run that proves nothing', () => {
  test('the card says so, with the reason, and not in green', () => {
    const card = (scan) => {
      cleanup();
      render(<VectorScanCard tool={TOOL} status={{ eligibility: { eligible: 3, total: 3, scan_unit: 'vector' }, scan }} />);
      return pill();
    };
    expect(card(NOTHING)).toHaveTextContent('Nothing tested');
    expect(pill().className).toContain('is-warning');
    expect(screen.getByText('Nothing tested: Out of scope: nothing was sent to a.test.')).toBeInTheDocument();

    expect(card(UNVERIFIED)).toHaveTextContent('Partial');
    expect(screen.getByText('Partial data: 1 of 2 vectors could not be tested.')).toBeInTheDocument();

    expect(card(CLEAN)).toHaveTextContent('Completed');
    expect(card({ ...NOTHING, status: 'running', verdict: 'running' })).toHaveTextContent('Running');
  });

  test('the shared scan state carries the same answer, and drops the label while a new run starts', () => {
    const store = createScanStore();
    store.publish('dalfox', fromVectorStatus({ toolKey: 'dalfox', targetId: TARGET.id, data: { scan: NOTHING } }));
    expect(store.get('dalfox')).toMatchObject({
      status: 'partial', label: 'Nothing tested', statusLabel: 'Nothing tested', tone: 'warning',
      partialReason: 'Out of scope: nothing was sent to a.test.',
    });
    store.setOverride('dalfox', { status: 'running' });
    expect(store.get('dalfox')).toMatchObject({ status: 'running', label: 'Running', statusLabel: null });
  });

  test('history lists it as partial or nothing tested, explains it, and knows how long it took', () => {
    render(<RunHistorySheet show onHide={() => {}} runs={[NOTHING, UNVERIFIED, CLEAN]} tableId="t-unproven" />);
    expect(screen.getByRole('button', { name: /Partial.*2/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Completed.*1/ })).toBeInTheDocument();
    expect(screen.getAllByText('22s')).toHaveLength(3);
    fireEvent.click(screen.getByText('Nothing tested'));
    const panel = screen.getByRole('region', { name: 'Selected run details' });
    expect(within(panel).getByText('Nothing tested')).toBeInTheDocument();
    expect(within(panel).getByText(/Change the scope rules/)).toBeInTheDocument();
  });

  test('a toast does not say that a run which tested nothing finished with data', () => {
    expect(partialTitle('Dalfox', 'Nothing tested')).toBe('Dalfox: nothing tested');
    expect(partialTitle('Nuclei', null)).toBe('Nuclei finished with partial data');
  });

  test('a duration is worked out only from a start and an end that make sense', () => {
    expect(getRunDuration({ execution_time: '45s', created_at: '2026-12-20T10:00:00Z', completed_at: '2026-12-20T11:00:00Z' })).toBe('45s');
    expect(getRunDuration({ created_at: '2026-12-20 10:00:00.5', finished_at: '2026-12-20 10:00:02.5' })).toBe(2000);
    expect(getRunDuration({ created_at: '2026-12-20T10:00:00Z' })).toBeNull();
    expect(getRunDuration({ created_at: '2026-12-20T10:00:10Z', completed_at: '2026-12-20T10:00:00Z' })).toBeNull();
  });

  test('the results window does not call it a clean result', async () => {
    const reply = (body) => Promise.resolve({ ok: true, json: () => Promise.resolve(body) });
    global.fetch = vi.fn((url) => (String(url).endsWith('/status')
      ? reply({ eligibility: { eligible: 3, total: 3 }, scan: NOTHING })
      : reply({ scan_id: 'r1', findings: [], skipped: [], untested: [], scan: NOTHING })));
    render(<VectorToolResultsModal show handleClose={() => {}} activeTarget={TARGET} tool={TOOL} category="xss" />);
    await waitFor(() => expect(screen.getByText(/No findings here does not mean the target is safe/)).toBeInTheDocument());
    expect(screen.queryByText(/finished every vector it was given/)).not.toBeInTheDocument();
    expect(screen.getByText('0 / 3')).toBeInTheDocument();
    expect(pill()).toHaveTextContent('Nothing tested');
  });
});

test('a tool with a list of its own says what it needs, not that the target has no vectors', async () => {
  const reply = (body) => Promise.resolve({ ok: true, json: () => Promise.resolve(body) });
  global.fetch = vi.fn((url) => (String(url).endsWith('/selection')
    ? reply({ total: 0, selected: 0, eligible: 0, vectors: [], target_vectors: 33, needs: 'a JSON Web Token in the captured traffic' })
    : reply({ groups: [], options: {}, settings: {}, eligibility: { total: 0, eligible: 0 } })));
  render(<VectorToolConfigModal show handleClose={() => {}} activeTarget={TARGET} tool={{ key: 'jwt-tool', name: 'jwt_tool' }} category="misc" />);
  await waitFor(() => expect(screen.getByText(
    /None of the 33 attack vectors on this target fits jwt_tool\. It needs a JSON Web Token in the captured traffic\./,
  )).toBeInTheDocument());
  expect(screen.queryByText(/No attack vectors yet/)).not.toBeInTheDocument();
});
