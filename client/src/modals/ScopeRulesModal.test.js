import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import ScopeRulesModal from './ScopeRulesModal';

const TARGET = { id: 't-1', type: 'Wildcard', scope_target: '*.example.com' };
const answer = (status, body) => ({
  ok: status < 300, status, json: async () => body, text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
});
const rule = (id, canonical, more) => ({ id, canonical, sentence: `${canonical} in words`, effect: 'deny', enabled: true, ...more });

test('rules of a parent are shown and cannot be removed here, and a refused removal says why', async () => {
  global.fetch = vi.fn(async (url, init) => (init?.method === 'DELETE'
    ? answer(403, { message: 'You can only view this target.' })
    : answer(200, {
      rules: [rule('r-1', '!old.example.com')],
      inherited_rules: [rule('r-2', '!/logout', { level: 1, from: 'the Company target Example' })],
      boundary: '*.example.com, without !old.example.com',
    })));
  render(<ScopeRulesModal target={TARGET} onHide={() => {}} />);
  expect(await screen.findByText('Set on the Company target Example. Change it there.')).toBeInTheDocument();
  expect(screen.getByText('*.example.com, without !old.example.com')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Remove rule !/logout' })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Remove rule !old.example.com' }));
  expect(await screen.findByText('You can only view this target.')).toBeInTheDocument();
});

// A field that is switched off loses the focus, and the next rule was then typed into nothing.
test('the field stays switched on while a rule is saved', async () => {
  global.fetch = vi.fn(async (url, init) => (init?.method === 'POST' && url === '/api/scope-rules' ? answer(201, {})
    : answer(200, url.endsWith('/preview') ? { ok: false } : { rules: [rule('r-1', '!/logout', { sentence: 'DENY /logout on every host' })] })));
  render(<ScopeRulesModal target={TARGET} onHide={() => {}} />);
  expect(await screen.findByText('/logout on every host')).toBeInTheDocument();
  const input = screen.getByRole('textbox', { name: 'New scope rule' });
  fireEvent.change(input, { target: { value: '!/admin' } });
  fireEvent.keyDown(input, { key: 'Enter' });
  expect(input).toHaveAttribute('readonly');
  expect(input).toBeEnabled();
  await waitFor(() => expect(input).toHaveValue(''));
  await waitFor(() => expect(input).not.toHaveAttribute('readonly'));
});

test('a rule that shuts out the target is stored only after a second look', async () => {
  const posted = [];
  global.fetch = vi.fn(async (url, init) => {
    if (url === '/api/scope-rules') {
      const body = JSON.parse(init.body);
      posted.push(body.confirm_wide);
      return body.confirm_wide === '!example.com' ? answer(201, {})
        : answer(428, 'This rule puts *.example.com out of scope. It has not been saved. To save it anyway, confirm by sending confirm_wide exactly as "!example.com".');
    }
    return answer(200, url.endsWith('/preview') ? { ok: false } : { rules: [] });
  });
  render(<ScopeRulesModal target={TARGET} onHide={() => {}} />);
  const input = screen.getByRole('textbox', { name: 'New scope rule' });
  fireEvent.change(input, { target: { value: '!example.com' } });
  fireEvent.click(screen.getByRole('button', { name: 'Add' }));
  expect(await screen.findByText('This rule puts *.example.com out of scope.')).toBeInTheDocument();
  expect(posted).toEqual(['']);
  fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
  await waitFor(() => expect(posted).toEqual(['', '!example.com']));
  await waitFor(() => expect(input.value).toBe(''));
});
