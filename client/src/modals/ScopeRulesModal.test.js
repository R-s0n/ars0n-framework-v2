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

describe('A URL target', () => {
  const URL_TARGET = { id: 't-2', type: 'URL', scope_target: 'https://app.example.com' };
  const covers = (more) => ({
    rules: [], inherited_rules: [], boundary: 'app.example.com, www.app.example.com, api.example.com',
    legacy_hosts: ['api.example.com', 'www.app.example.com'],
    target_boundary: { host: 'app.example.com', www_host: 'www.app.example.com', whole_domain: false, domain: 'example.com', rules_decide: false },
    ...more,
  });
  const row = (label) => screen.getByText(label).parentElement;

  test('shows what it covers and switches the whole domain', async () => {
    let state = covers();
    const sent = [];
    global.fetch = vi.fn(async (url, init) => {
      if (init?.method === 'PUT') {
        sent.push([url, JSON.parse(init.body)]);
        state = covers({ target_boundary: { ...state.target_boundary, whole_domain: true } });
        return answer(200, {});
      }
      return answer(200, state);
    });
    render(<ScopeRulesModal target={URL_TARGET} onHide={() => {}} />);
    const toggle = await screen.findByRole('checkbox', { name: 'Include the whole domain example.com' });
    expect(toggle).not.toBeChecked();
    expect(toggle).toHaveAccessibleDescription('Other hosts of example.com wait until you open them while recording or allow them.');
    expect(row('Your target')).toHaveTextContent('app.example.com');
    expect(row('With www')).toHaveTextContent('www.app.example.com');
    expect(row('Opened or allowed')).toHaveTextContent(/^Opened or allowedapi\.example\.com$/);
    expect(screen.queryByText('Whole domain')).toBeNull();
    // An allow rule would replace the hosts above, so it is not the example here.
    expect(screen.getByRole('textbox', { name: 'New scope rule' }).placeholder).not.toMatch(/=/);

    fireEvent.click(toggle);
    await waitFor(() => expect(toggle).toBeChecked());
    expect(sent).toEqual([['/api/scope-rules/t-2/whole-domain', { whole_domain: true }]]);
    expect(row('Whole domain')).toHaveTextContent('example.com and every host below it');
  });

  test('says that the hosts and the switch do not count while allow rules decide', async () => {
    global.fetch = vi.fn(async () => answer(200, covers({
      rules: [rule('r-1', '=api.example.com', { effect: 'allow' })], boundary: 'authored scope rules: =api.example.com',
      target_boundary: { ...covers().target_boundary, rules_decide: true },
    })));
    render(<ScopeRulesModal target={URL_TARGET} onHide={() => {}} />);
    expect(await screen.findByText(/The allow rules below decide what is in scope/)).toHaveTextContent(/do not count until those rules are gone/);
    expect(screen.getByText('authored scope rules: =api.example.com')).toBeInTheDocument();
  });

  test('a target without a domain of its own has no switch, and a refusal is shown', async () => {
    let state = covers({ target_boundary: { host: '192.0.2.10', whole_domain: false, rules_decide: false }, legacy_hosts: [] });
    global.fetch = vi.fn(async (url, init) => (init?.method === 'PUT' ? answer(403, { message: 'You can only view this target.' }) : answer(200, state)));
    const { unmount } = render(<ScopeRulesModal target={URL_TARGET} onHide={() => {}} />);
    expect(await screen.findByText('192.0.2.10')).toBeInTheDocument();
    expect(screen.queryByRole('checkbox')).toBeNull();
    unmount();
    state = covers();
    render(<ScopeRulesModal target={URL_TARGET} onHide={() => {}} />);
    fireEvent.click(await screen.findByRole('checkbox', { name: /whole domain/ }));
    expect(await screen.findByText('You can only view this target.')).toBeInTheDocument();
  });

  test('a Wildcard target shows none of it', async () => {
    global.fetch = vi.fn(async () => answer(200, covers({ boundary: 'example.com, *.example.com' })));
    render(<ScopeRulesModal target={TARGET} onHide={() => {}} />);
    expect(await screen.findByText('example.com, *.example.com')).toBeInTheDocument();
    expect(screen.queryByRole('checkbox')).toBeNull();
    expect(screen.queryByText('Your target')).toBeNull();
  });
});
