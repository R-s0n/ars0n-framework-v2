import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { DNSxCompanyHistoryModal } from './DNSxCompanyHistoryModal';

const run = (id, result) => ({
  id,
  scan_id: id,
  status: 'success',
  created_at: '2026-01-01T10:00:00Z',
  execution_time: '13s',
  domains: ['example.com'],
  result: JSON.stringify(result),
});

it('counts the records of a run and lists their types, in both stored shapes', () => {
  render(
    <DNSxCompanyHistoryModal
      show
      handleClose={() => {}}
      scans={[
        run('new', { dns_records: [{ type: 'A' }, { type: 'A' }, { type: 'MX' }, { type: 'TXT' }] }),
        run('old', [{ record_type: 'NS' }, { record_type: 'NS' }]),
      ]}
    />
  );
  expect(screen.getByRole('cell', { name: '4' })).toBeInTheDocument();
  expect(screen.getByRole('cell', { name: '2' })).toBeInTheDocument();
  for (const button of screen.getAllByRole('button', { name: 'Show record types and scanned domains' })) {
    fireEvent.click(button);
  }
  expect(screen.getByText('A 2')).toBeInTheDocument();
  expect(screen.getByText('MX 1')).toBeInTheDocument();
  expect(screen.getByText('NS 2')).toBeInTheDocument();
  expect(screen.queryByText('No records')).not.toBeInTheDocument();
});
