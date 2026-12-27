import React from 'react';
import { render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { GoSpiderResultsModal } from '../../modals/gospiderModals';
import { resultRun } from '../../scan/resultRun';

it('says that a results window shows the last finished run while a new one is queued', () => {
  const done = { id: 'a', status: 'success', created_at: '2026-01-01T10:00:00Z', result: 'one.example.test\ntwo.example.test' };
  const queued = { id: 'b', status: 'pending', created_at: '2026-01-01T11:00:00Z', result: '' };
  render(
    <GoSpiderResultsModal
      showGoSpiderResultsModal
      handleCloseGoSpiderResultsModal={() => {}}
      gospiderResults={resultRun(queued, [queued, done])}
    />
  );
  expect(screen.getByText('The newest run is queued. These are the results of the last finished run.')).toBeInTheDocument();
  expect(screen.getByText('one.example.test')).toBeInTheDocument();
  expect(screen.getByText(/JavaScript discovery . started /)).toBeInTheDocument();
});
