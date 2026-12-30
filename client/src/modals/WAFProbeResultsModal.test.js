import React from 'react';
import { render, screen } from '@testing-library/react';
import { WAFProbeResultsModal } from './WAFProbeResultsModal';

test('a run that stopped names each phase once, in words', async () => {
  global.fetch = vi.fn(async () => ({ ok: false, status: 404 }));
  const phase = { phase: 'burst', rule_id: 'canary_blocked', detail: 'the control request was blocked' };
  render(
    <WAFProbeResultsModal
      show
      handleClose={() => {}}
      activeTarget={{ id: 't-1' }}
      mostRecentWAFProbeScan={{ scan_id: 's-1', status: 'partial', result: JSON.stringify({ run: { status: 'partial', stopped_phases: [phase, phase] } }) }}
    />
  );
  const callout = await screen.findByText(/This run did not finish/);
  expect(callout).toHaveTextContent('Stopped phases: burst (the control request was blocked).');
});

test('a run that reached a limit says which one', async () => {
  global.fetch = vi.fn(async () => ({ ok: false, status: 404 }));
  render(
    <WAFProbeResultsModal
      show
      handleClose={() => {}}
      activeTarget={{ id: 't-1' }}
      mostRecentWAFProbeScan={{ scan_id: 's-1', status: 'partial', result: JSON.stringify({ run: { status: 'partial', limit_reached: 'The limit of 450 requests was reached. Tests left out: 8, listed under Skipped.' } }) }}
    />
  );
  expect(await screen.findByText(/This run did not finish/)).toHaveTextContent('Reason: The limit of 450 requests was reached. Tests left out: 8, listed under Skipped.');
});
