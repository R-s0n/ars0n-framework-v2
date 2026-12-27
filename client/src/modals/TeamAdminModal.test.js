import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';
import TeamAdminModal from './TeamAdminModal';

vi.mock('../contexts/AuthContext', () => ({
  useAuth: () => ({ user: { id: 'u1', role: 'admin' }, isAdmin: true }),
}));

const USERS = [
  { id: 'u1', email: 'admin@example.com', role: 'admin', totp_enabled: true, disabled: false, created_at: '2026-01-01T00:00:00Z' },
  { id: 'u2', email: 'locked-out@example.com', role: 'member', totp_enabled: true, disabled: false, created_at: '2026-01-01T00:00:00Z' },
  { id: 'u3', email: 'no-totp@example.com', role: 'member', totp_enabled: false, disabled: false, created_at: '2026-01-01T00:00:00Z' },
];

const json = (body, status = 200) => new Response(JSON.stringify(body), { status });

describe('letting a teammate back in', () => {
  let calls;
  let resetAnswer;

  beforeEach(() => {
    calls = [];
    resetAnswer = () => json({ id: 'u2', password: 'ABCD-EFGH-JKLM-NPQR-STUV' });
    vi.stubGlobal('fetch', vi.fn(async (url, init = {}) => {
      if (init.method === 'POST') {
        calls.push(url);
        return resetAnswer();
      }
      if (url === '/api/admin/users') return json({ users: USERS });
      return json({ invites: [], events: [] });
    }));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    cleanup();
  });

  async function choose(email, action) {
    const row = (await screen.findByText(email)).closest('[role="row"], tr');
    fireEvent.click(within(row).getByRole('button', { name: /actions/i }));
    fireEvent.click(await screen.findByText(action));
  }

  it('asks first, then shows the new password once', async () => {
    render(<TeamAdminModal show onHide={() => {}} />);
    await choose('locked-out@example.com', 'Reset password');
    expect(calls).toEqual([]);
    fireEvent.click(await screen.findByRole('button', { name: 'Reset password' }));

    expect(await screen.findByText('ABCD-EFGH-JKLM-NPQR-STUV')).toBeInTheDocument();
    expect(calls).toEqual(['/api/admin/users/u2/reset-password']);
    fireEvent.click(screen.getByRole('button', { name: /Invites/ }));
    fireEvent.click(screen.getByRole('button', { name: /Users/ }));
    expect(screen.queryByText('ABCD-EFGH-JKLM-NPQR-STUV')).toBeNull();
  });

  it('turns two-factor off, and only offers that where it is on', async () => {
    resetAnswer = () => json({ id: 'u2', totp_enabled: false });
    render(<TeamAdminModal show onHide={() => {}} />);
    await choose('locked-out@example.com', 'Reset two-factor');
    fireEvent.click(await screen.findByRole('button', { name: 'Reset two-factor' }));
    await waitFor(() => expect(calls).toEqual(['/api/admin/users/u2/reset-two-factor']));
    expect(await screen.findByText('Two-factor is off for locked-out@example.com.')).toBeInTheDocument();

    await choose('no-totp@example.com', 'Reset password');
    expect(screen.queryByText('Reset two-factor')).toBeNull();
  });

  it('shows the reason when the reset is refused', async () => {
    resetAnswer = () => json({ error: 'not_found', message: 'User not found' }, 404);
    render(<TeamAdminModal show onHide={() => {}} />);
    await choose('locked-out@example.com', 'Reset password');
    fireEvent.click(await screen.findByRole('button', { name: 'Reset password' }));
    expect(await screen.findByText('User not found')).toBeInTheDocument();
  });
});
