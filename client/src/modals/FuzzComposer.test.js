import React from 'react';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import FuzzComposer from './FuzzComposer';

let isAdmin = true;
vi.mock('../contexts/AuthContext', () => ({ useAuth: () => ({ isAdmin }) }));

const step = {
  id: 's1', name: 'round', enabled: true, raw_request: 'GET /{{p01}} HTTP/1.1\nHost: app.example.com\n\n',
  positions: [{ token: '{{p01}}', role: 'path', wordlist: 'gone' }],
};

describe('FuzzComposer wordlists', () => {
  let lists;
  let calls;
  const reply = (body, status = 200) => ({ ok: status < 300, status, json: async () => body });

  beforeEach(() => {
    isAdmin = true;
    calls = [];
    lists = [
      { id: 'builtin-small', name: 'Small', size: 2500, source: 'builtin' },
      { id: 'u1', name: 'mine.txt', size: 3, source: 'uploaded' },
      { id: 'file:api-paths.txt', name: 'api-paths.txt', size: 12, source: 'folder' },
    ];
    global.fetch = vi.fn(async (url, init) => {
      const path = String(url);
      const method = init?.method || 'GET';
      calls.push({ path, method, body: init?.body });
      if (path === '/api/ffuf-wordlists') return reply(lists);
      if (path === '/api/ffuf-wordlists/upload') {
        const file = init.body.get('wordlist');
        if (file.name === 'empty.txt') return reply({ error: 'wordlist_refused', message: 'This file is empty.' }, 400);
        lists = [...lists, { id: 'u2', name: file.name, size: 2, source: 'uploaded' }];
        return reply({ id: 'u2', name: file.name, size: 2 });
      }
      if (path === '/api/ffuf-wordlists/u1' && method === 'DELETE') {
        lists = lists.filter((w) => w.id !== 'u1');
        return reply({ status: 'success' });
      }
      if (path.endsWith('/flows')) return reply({ flows: [{ id: 'f1', name: 'Default', is_default: true, step_count: 1 }] });
      if (path.includes('/flow?')) return reply({ steps: [step] });
      return reply({});
    });
  });
  afterEach(() => { vi.restoreAllMocks(); });

  const open = async () => {
    render(<FuzzComposer tool="ffuf" targetId="t1" />);
    fireEvent.click(await screen.findByText(/1\. round/));
    return screen.findByLabelText('Wordlist for {{p01}}');
  };

  it('offers each list once, grouped by where it comes from', async () => {
    const select = await open();
    expect(Array.from(select.querySelectorAll('optgroup')).map((g) => [g.label, g.textContent])).toEqual([
      ['Uploaded', 'mine.txt (3)'],
      ['Wordlists folder', 'api-paths.txt (12)'],
      ['Built-in', 'Small (2,500)'],
    ]);
    expect(within(select).getByRole('option', { name: 'Missing list. Choose another one.' })).toBeInTheDocument();
  });

  it('uploads and deletes a list', async () => {
    const select = await open();
    fireEvent.click(screen.getByRole('button', { name: 'Wordlists' }));
    const input = screen.getByLabelText('Wordlist file');
    fireEvent.change(input, { target: { files: [new File([''], 'empty.txt')] } });
    expect(await screen.findByText(/Could not upload empty.txt. This file is empty./)).toBeInTheDocument();

    fireEvent.change(input, { target: { files: [new File(['a\nb'], 'new.txt')] } });
    expect(await screen.findByText(/Uploaded new.txt with 2 words/)).toBeInTheDocument();
    expect(within(select).getByRole('option', { name: 'new.txt (2)' })).toBeInTheDocument();

    // Only an uploaded list can be deleted here.
    expect(screen.queryByRole('button', { name: 'Delete api-paths.txt' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Delete Small' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Delete mine.txt' }));
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Delete wordlist' }));
    expect(await screen.findByText('Deleted mine.txt.')).toBeInTheDocument();
    await waitFor(() => expect(within(select).queryByRole('option', { name: 'mine.txt (3)' })).toBeNull());
  });

  it('does not offer upload or delete to a member', async () => {
    isAdmin = false;
    await open();
    fireEvent.click(screen.getByRole('button', { name: 'Wordlists' }));
    expect(await screen.findByText(/Ask an admin to upload a list/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Upload wordlist' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Delete mine.txt' })).toBeNull();
  });
});
