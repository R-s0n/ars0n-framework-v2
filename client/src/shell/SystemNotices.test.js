import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AuthProvider } from '../contexts/AuthContext';
import SystemNotices from './SystemNotices';
import { uninstallAuthFetchInterceptor } from '../utils/authClient';

const realFetch = window.fetch;

afterEach(() => {
  cleanup();
  uninstallAuthFetchInterceptor();
  window.fetch = realFetch;
});

function renderFor(role, keyStatus) {
  const answers = { keyStatus };
  const json = (body) => new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } });
  const request = vi.fn(async (input) =>
    String(input).includes('/api/encryption-status')
      ? json(answers.keyStatus)
      : json({ setup_required: false, authenticated: true, user: { id: 'u1', role } })
  );
  window.fetch = request;
  const tree = (settingsOpen) => (
    <AuthProvider>
      <SystemNotices settingsOpen={settingsOpen} />
    </AuthProvider>
  );
  const view = render(tree(false));
  const asked = (path) => request.mock.calls.filter(([url]) => String(url).includes(path)).length;
  return { answers, asked, setSettingsOpen: (open) => view.rerender(tree(open)) };
}

const wrongKey = {
  key_loaded: true,
  problem: '',
  unreadable: [
    { kind: 'API key', name: 'Shodan, Primary' },
    { kind: 'Authenticator app', name: 'owner@test.local' },
  ],
};

describe('the encryption key notice', () => {
  it('tells an admin what cannot be read, that it is still there and how to get it back', async () => {
    renderFor('admin', wrongKey);
    const notice = await screen.findByRole('status');
    expect(notice).toHaveTextContent('2 saved secrets cannot be read.');
    expect(notice).toHaveTextContent('They are still in the database. Put the key they were saved with in the .env file as ARS0N_MASTER_KEY and start the framework again.');
    expect(screen.getByRole('link', { name: 'What to do' })).toHaveAttribute('href', '#/docs/security/how-secrets-are-stored');

    fireEvent.click(screen.getByRole('button', { name: 'View list' }));
    expect(screen.getByText('API key: Shodan, Primary')).toBeInTheDocument();
    expect(screen.getByText('Authenticator app: owner@test.local')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Dismiss notice' }));
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('says that nothing can be saved without a key', async () => {
    renderFor('admin', { key_loaded: false, problem: 'x', unreadable: [wrongKey.unreadable[0]] });
    const notice = await screen.findByRole('status');
    expect(notice).toHaveTextContent('The encryption key is missing or cannot be used.');
    expect(notice).toHaveTextContent('No key or password can be saved until this is fixed. 1 saved secret cannot be read. It is still in the database.');
  });

  it('goes away when the secrets were replaced in Settings', async () => {
    const { answers, setSettingsOpen } = renderFor('admin', wrongKey);
    await screen.findByRole('status');
    setSettingsOpen(true);
    answers.keyStatus = { key_loaded: true, problem: '', unreadable: [] };
    setSettingsOpen(false);
    await waitFor(() => expect(screen.queryByRole('status')).not.toBeInTheDocument());
  });

  it('does not ask for a member, who cannot do anything about it', async () => {
    const { asked } = renderFor('member', wrongKey);
    await waitFor(() => expect(asked('/api/auth/status')).toBe(1));
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(asked('/api/encryption-status')).toBe(0);
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });
});
