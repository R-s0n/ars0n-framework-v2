import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, test, vi } from 'vitest';
import { AuthProvider } from '../contexts/AuthContext';
import AddApiKeyModal from './AddApiKeyModal';
import AddAttackVectorModal from './AddAttackVectorModal';
import ClientIdentityPatternsModal from './ClientIdentityPatternsModal';
import DiscretionaryAccessModal from './DiscretionaryAccessModal';
import ManageSessionsModal from './ManageSessionsModal';
import ManualAuthFlowModal from './ManualAuthFlowModal';
import ReverseWhoisModal from './ReverseWhoisModal';
import SettingsModal from './SettingsModal';

const ANSWERS = {
  '/api/authz/identity-patterns/t1': [
    { id: 'p1', name: 'Order id', category: 'parameter' },
    { id: 'p2', name: 'Account id', category: 'parameter' },
  ],
  '/api/authz/dac/t1': [{ id: 'o1', name: 'Board', levels: [] }],
  '/api/auth-flows/t1': [{ id: 'f1', name: 'First login', category: 'login' }],
  '/api/auth-flows/flow/f1/steps': [{ id: 's1', raw_request: 'GET / HTTP/1.1' }],
  '/api/session-tokens/target/t1': [{ id: 'k1', name: 'Admin', token_type: 'cookie', cookie_name: 'sid', token_value: 'abc', has_value: true }],
  '/api/session-keepers/target/t1': { keepers: [] },
  '/api/auth/status': { authenticated: true, user: { id: 'u1', role: 'admin' } },
  '/api/user/settings': { httpx_rate_limit: 150 },
  '/api/oob-webhook': { settings: { provider: '', listening_url: '', results_url: '' } },
  '/api/mcp-config': { enabled: true, max_results: 50 },
};

let failWrites;
beforeEach(() => {
  failWrites = false;
  global.fetch = vi.fn(async (url, init) => {
    const write = init?.method && init.method !== 'GET';
    const body = write ? { id: 'n1' } : ANSWERS[String(url)] ?? [];
    const ok = !(write && failWrites);
    return { ok, status: ok ? 200 : 500, json: async () => body, text: async () => '' };
  });
});

const question = () => screen.queryByRole('region', { name: /^(Save your changes|Discard what you typed)/ });
const escape = () => fireEvent.keyDown(document.activeElement || document.body, { key: 'Escape', code: 'Escape', keyCode: 27 });
const field = (find) => (typeof find === 'function' ? find() : screen.getByLabelText(find));
const button = (name) => screen.findByRole('button', { name });

const onHide = vi.fn();
const props = { show: true, onHide, handleClose: onHide, scopeTargetId: 't1', scopeTargetUrl: 'https://app.test', activeTarget: { id: 't1' } };

// Window, what opens its form, the field, what is typed.
const WINDOWS = [
  ['Client identity patterns', <ClientIdentityPatternsModal {...props} />, 'New pattern', () => document.querySelector('.af-md-detail-pane input'), 'Order id'],
  ['Manual auth flows', <ManualAuthFlowModal {...props} />, 'New flow', () => document.querySelector('.af-md-detail-pane textarea'), 'GET / HTTP/1.1'],
  ['Manage sessions', <ManageSessionsModal {...props} />, 'New token', () => document.querySelector('.af-md-detail-pane input'), 'Admin'],
  ['Discretionary access control', <DiscretionaryAccessModal {...props} />, null, () => screen.getByPlaceholderText('Board, document, project'), 'Workspace'],
  ['Settings', <AuthProvider><SettingsModal {...props} /></AuthProvider>, null, 'httpx rate limit', '160'],
  ['Add an attack vector', <AddAttackVectorModal {...props} />, null, () => document.querySelector('.af-modal-body textarea'), 'GET / HTTP/1.1'],
  ['Add API key', <AddApiKeyModal {...props} />, null, () => document.querySelector('.af-modal-body input[type="password"], .af-modal-body input:not([type="search"]):not([type="radio"])'), 'main'],
  ['Reverse whois lookup', <ReverseWhoisModal {...props} />, null, () => document.querySelector('.af-modal-body textarea, .af-modal-body input'), 'example.com'],
];

describe.each(WINDOWS)('%s', (_title, element, opener, find, text) => {
  beforeEach(async () => {
    onHide.mockClear();
    render(element);
    if (opener) fireEvent.click((await screen.findAllByRole('button', { name: opener }))[0]);
    await waitFor(() => expect(field(find)).toBeTruthy());
  });

  test('closes at once when nothing was typed', () => {
    escape();
    expect(onHide).toHaveBeenCalledTimes(1);
    expect(question()).toBeNull();
  });

  test('asks before it throws typed work away', async () => {
    fireEvent.change(field(find), { target: { value: text } });
    escape();
    expect(onHide).not.toHaveBeenCalled();
    expect(question()).toBeInTheDocument();
    fireEvent.click(await button('Keep editing'));
    expect(field(find)).toHaveValue(text);

    escape();
    fireEvent.click(await button(/^Discard( changes)?$/));
    expect(onHide).toHaveBeenCalledTimes(1);
  });
});

test('another entry is opened only after a question, and typed work can be saved on the way', async () => {
  render(<ClientIdentityPatternsModal {...props} />);
  const name = () => document.querySelector('.af-md-detail-pane input');
  const open = async (title) => fireEvent.click((await screen.findByText(title)).closest('.af-md-item'));
  await open('Order id');
  await open('Account id');
  expect(name()).toHaveValue('Account id');

  fireEvent.change(name(), { target: { value: 'Account number' } });
  await open('Order id');
  expect(name()).toHaveValue('Account number');
  fireEvent.click(await button('Save and switch'));
  await waitFor(() => expect(name()).toHaveValue('Order id'));
  expect(global.fetch).toHaveBeenCalledWith('/api/authz/identity-patterns/id/p2', expect.objectContaining({ method: 'PUT' }));
});

test('a saved token is not typed work any more', async () => {
  onHide.mockClear();
  render(<ManageSessionsModal {...props} />);
  fireEvent.click((await screen.findByText('Admin')).closest('.af-md-item'));
  const name = () => document.querySelector('.af-md-detail-pane input');
  fireEvent.change(name(), { target: { value: 'Owner' } });
  escape();
  fireEvent.click(await button('Save and close'));
  await waitFor(() => expect(onHide).toHaveBeenCalledTimes(1));
  expect(JSON.parse(global.fetch.mock.calls.find(([, init]) => init?.method === 'PUT')[1].body).name).toBe('Owner');
});

test('Settings saves what was changed in every panel, and shows the panel that could not be saved', async () => {
  onHide.mockClear();
  render(<AuthProvider><SettingsModal {...props} /></AuthProvider>);
  fireEvent.change(await screen.findByLabelText('httpx rate limit'), { target: { value: '160' } });
  fireEvent.click(await button('MCP server'));
  fireEvent.click(screen.getAllByRole('checkbox')[0]);
  fireEvent.click(await button('Rate limits'));
  failWrites = true;
  escape();
  fireEvent.click(await button('Save and close'));
  expect(await screen.findByText(/Could not save settings/)).toBeInTheDocument();
  expect(onHide).not.toHaveBeenCalled();

  failWrites = false;
  fireEvent.click(await button('Save and close'));
  await waitFor(() => expect(onHide).toHaveBeenCalledTimes(1));
  const saved = global.fetch.mock.calls.filter(([, init]) => init?.method === 'POST').map(([url]) => url);
  expect(saved.slice(-2)).toEqual(['/api/user/settings', '/api/mcp-config']);
});

// A window with a text field has to say when something was typed in it.
test('every window with text fields passes dirty', () => {
  const NOTHING_TO_LOSE = {
    'AddWildcardTargetsModal.js': 'only a search',
    'AssetListModal.js': 'only a search',
    'ConfigUploadModal.js': 'a file field',
    'ImportModal.js': 'a file field and one address',
    'FuzzComposer.js': 'FFUFConfigModal holds the window',
    'PointersModal.js': 'only a check box',
    'RecordAuthFlowsModal.js': 'a name that is filled in for you',
    'SessionInvestigateModal.js': 'one number',
    'TriageRunModal.js': 'only a search',
  };
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const silent = fs.readdirSync(dir).filter((file) => {
    if (!file.endsWith('.js') || file.includes('.test.')) return false;
    const source = fs.readFileSync(path.join(dir, file), 'utf8');
    return /<(Form\.Control|textarea|input)\b/.test(source)
      && !/\bdirty=|<ConfigureToolSheet\b/.test(source);
  });
  expect(silent.sort()).toEqual(Object.keys(NOTHING_TO_LOSE).sort());
});
