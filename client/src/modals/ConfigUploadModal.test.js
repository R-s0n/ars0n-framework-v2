import React from 'react';
import { fireEvent, render, screen, within } from '@testing-library/react';
import ConfigUploadModal from './ConfigUploadModal';

test('the review says which rules keep the rest out, guesses are not ticked, and the import saves both', async () => {
  const calls = [];
  const rule = { type: 'Wildcard', scope_target: '*.example.com', stored_as: '*.example.com', typed: '!status.example.com', effect: 'deny' };
  global.fetch = vi.fn(async (url, init) => {
    calls.push([url, init && JSON.parse(init.body)]);
    const body = {
      '/api/scope-rules/from-import': { entries: [
        { entry: 'status.example.com', rules: [rule] }, { entry: '192.0.2.0/24', rules: [], problem: 'No rule can hold it.' },
      ] },
      '/api/scopetarget/read': [{ id: 't-1', type: 'Wildcard', scope_target: '*.example.com' }],
    }[url];
    return { ok: true, status: 201, json: async () => body, text: async () => '' };
  });
  render(<ConfigUploadModal show handleClose={() => {}} initialFileType="csv" />);
  const content = 'identifier,asset_type,eligible_for_submission\n'
    + '*.example.com,WILDCARD,true\nstatus.example.com,URL,false\n10.0.0.0/8,CIDR,true\n192.0.2.0/24,CIDR,false\n'
    + '*.guess.*,WILDCARD,true\n';
  const file = new File([content], 'scope.csv', { type: 'text/csv' });
  file.text = async () => content;
  fireEvent.change(document.querySelector('input[type="file"]'), { target: { files: [file] } });
  fireEvent.click(screen.getByRole('button', { name: 'Parse and review' }));

  const skipped = within(await screen.findByRole('region', { name: 'Not imported' }));
  expect(skipped.getByText('Not imported (3)')).toBeInTheDocument();
  expect(skipped.getByText('Not eligible for submission. The rule !status.example.com on *.example.com keeps scans away.')).toBeInTheDocument();
  expect(skipped.getByText('Asset type CIDR cannot be scanned here.')).toBeInTheDocument();
  expect(screen.getByText(/The import also saves 1 scope rule/)).toBeInTheDocument();
  expect(screen.getByText(/cannot become a rule/)).toBeInTheDocument();

  fireEvent.click(screen.getByRole('button', { name: 'Import 1 target' }));
  expect(await screen.findByText(/Saved 1 scope rule\./)).toBeInTheDocument();
  expect(calls.map(([url]) => url)).toEqual([
    '/api/scope-rules/from-import', '/api/scopetarget/add', '/api/scopetarget/read', '/api/scope-rules',
  ]);
  expect(calls[1][1].scope_target).toBe('*.example.com');
  expect(calls[3][1]).toMatchObject({ scope_target_id: 't-1', typed: '!status.example.com' });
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
