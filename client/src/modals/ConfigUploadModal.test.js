import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import ConfigUploadModal from './ConfigUploadModal';

test('the review lists what is not imported and why, and only the rest is sent', async () => {
  global.fetch = vi.fn(async () => ({ ok: true, status: 201, text: async () => '' }));
  render(<ConfigUploadModal show handleClose={() => {}} initialFileType="csv" />);
  const content = 'identifier,asset_type,eligible_for_submission\n'
    + '*.example.com,WILDCARD,true\nstatus.example.com,URL,false\n10.0.0.0/8,CIDR,true\n';
  const file = new File([content], 'scope.csv', { type: 'text/csv' });
  file.text = async () => content;
  fireEvent.change(document.querySelector('input[type="file"]'), { target: { files: [file] } });
  fireEvent.click(screen.getByRole('button', { name: 'Parse and review' }));

  const skipped = within(await screen.findByRole('region', { name: 'Not imported' }));
  expect(skipped.getByText('Not imported (2)')).toBeInTheDocument();
  expect(skipped.getByText('status.example.com')).toBeInTheDocument();
  expect(skipped.getByText(/Not eligible for submission\. \*\.example\.com still covers it/)).toBeInTheDocument();
  expect(skipped.getByText('Asset type CIDR cannot be scanned here.')).toBeInTheDocument();
  expect(screen.getByText(/still covered by a wildcard target below/)).toBeInTheDocument();

  fireEvent.click(screen.getByRole('button', { name: 'Import 1 target' }));
  await waitFor(() => expect(global.fetch).toHaveBeenCalledTimes(1));
  expect(JSON.parse(global.fetch.mock.calls[0][1].body).scope_target).toBe('*.example.com');
});

test('a target that is in the list already is counted apart and is no error', async () => {
  global.fetch = vi.fn(async (url, init) => (JSON.parse(init.body).scope_target === '*.old.example'
    ? { ok: false, status: 409, text: async () => '*.old.example is already in your target list.' }
    : { ok: true, status: 201, text: async () => '' }));
  render(<ConfigUploadModal show handleClose={() => {}} initialFileType="csv" />);
  const content = 'identifier,asset_type,eligible_for_submission\n'
    + '*.old.example,WILDCARD,true\n*.new.example,WILDCARD,true\n';
  const file = new File([content], 'scope.csv', { type: 'text/csv' });
  file.text = async () => content;
  fireEvent.change(document.querySelector('input[type="file"]'), { target: { files: [file] } });
  fireEvent.click(screen.getByRole('button', { name: 'Parse and review' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Import 2 targets' }));
  expect(await screen.findByText(/Imported 1 of 2 targets\. 1 was already in your target list\./)).toBeInTheDocument();
  expect(screen.queryByText(/old\.example/)).toBeNull();
});
