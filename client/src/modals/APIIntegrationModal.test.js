import React from 'react';
import { fireEvent, render, screen, within } from '@testing-library/react';
import APIIntegrationModal from './APIIntegrationModal';

test('what the program puts out of scope is not dropped in silence', async () => {
  const asset = (asset_identifier, asset_type, eligible_for_submission) => ({ attributes: { asset_identifier, asset_type, eligible_for_submission } });
  const program = { relationships: { structured_scopes: { data: [
    asset('*.example.com', 'WILDCARD', true), asset('status.example.com', 'URL', false),
  ] } } };
  const rule = { type: 'Wildcard', scope_target: '*.example.com', stored_as: '*.example.com', typed: '!status.example.com', effect: 'deny' };
  global.fetch = vi.fn(async (url) => {
    let body = program;
    if (url.endsWith('/test-key')) body = { success: true };
    if (url === '/api/scope-rules/from-import') body = { entries: [{ entry: 'status.example.com', rules: [rule] }] };
    return { ok: true, status: 200, json: async () => body, text: async () => '' };
  });
  render(<APIIntegrationModal show handleClose={() => {}} />);
  fireEvent.change(screen.getByPlaceholderText('username:token'), { target: { value: 'name:token' } });
  fireEvent.click(screen.getByRole('button', { name: 'Test key' }));
  await screen.findByText('API key is valid.');
  fireEvent.change(screen.getByLabelText('Program handle'), { target: { value: 'example' } });
  fireEvent.click(screen.getByRole('button', { name: 'Search' }));
  const skipped = within(await screen.findByRole('region', { name: 'Not imported' }));
  expect(skipped.getByText(/The rule !status\.example\.com on \*\.example\.com keeps scans away\./)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Import 1 target' })).toBeInTheDocument();
});
