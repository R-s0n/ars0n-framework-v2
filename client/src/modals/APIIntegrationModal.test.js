import React from 'react';
import { fireEvent, render, screen, within } from '@testing-library/react';
import APIIntegrationModal from './APIIntegrationModal';

const json = (status, body) => ({ ok: status === 200, status, headers: new Headers(), json: async () => body, text: async () => '' });
const program = (handle, name) => ({ id: handle, attributes: { handle, name } });
const scope = (asset_type, asset_identifier, eligible_for_submission = true) => ({
  type: 'structured-scope', attributes: { asset_type, asset_identifier, eligible_for_submission },
});

async function open(answer) {
  global.fetch = vi.fn(async (url) => answer(String(url)));
  render(<APIIntegrationModal show handleClose={() => {}} />);
  fireEvent.change(screen.getByPlaceholderText('username:token'), { target: { value: 'me:token' } });
  fireEvent.click(screen.getByRole('button', { name: 'Test key' }));
}

async function search(name) {
  await screen.findByRole('button', { name: 'Key verified' });
  fireEvent.change(screen.getByLabelText('Program handle'), { target: { value: name } });
  fireEvent.click(screen.getByRole('button', { name: 'Search' }));
}

test('a name with a space is looked up in every page of the program list', async () => {
  const fullPage = Array.from({ length: 100 }, (_, i) => program(`other-${i}`, `Other ${i}`));
  await open((url) => {
    if (url.endsWith('/test-key')) return json(200, { success: true });
    if (url.endsWith('/from-import')) {
      return json(200, { entries: [{ entry: 'help.one.example', rules: [{
        type: 'Wildcard', scope_target: '*.one.example', stored_as: '*.one.example', typed: '!help.one.example', effect: 'deny',
      }] }] });
    }
    if (url.includes('programs?')) return json(200, { data: url.endsWith('=1') ? fullPage : [program('example', 'Example Shop')] });
    return url.endsWith('handle=example')
      ? json(200, { relationships: { structured_scopes: { data: [
        scope('WILDCARD', '*.one.example,*.two.example'), scope('WILDCARD', 'shop*.example.com'), scope('URL', 'help.one.example', false),
      ] } } })
      : json(400, { message: 'A HackerOne handle has only letters, numbers, - and _.' });
  });
  await search('example shop');
  expect(await screen.findByRole('button', { name: 'Import 2 targets' })).toBeInTheDocument();
  const skipped = within(screen.getByRole('region', { name: 'Not imported' }));
  expect(skipped.getByText('shop*.example.com')).toBeInTheDocument();
  expect(skipped.getByText('help.one.example')).toBeInTheDocument();
  expect(skipped.getByText(/The rule !help\.one\.example on \*\.one\.example keeps scans away\./)).toBeInTheDocument();
});

test('a limit or a fault of HackerOne is not shown as a wrong key', async () => {
  await open(() => json(429, { success: false, message: 'HackerOne got too many requests. Wait a minute, then try again.' }));
  expect(await screen.findByText(/too many requests/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Key verified' })).toBeNull();
});
