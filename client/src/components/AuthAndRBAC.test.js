import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { act, render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import {
  installAuthFetchInterceptor,
  uninstallAuthFetchInterceptor,
  setCSRFToken,
  clearCSRFToken,
  isWebAuthnSupported,
  passkeyBlocker,
} from '../utils/authClient';
import { AuthProvider } from '../contexts/AuthContext';
import AuthGate from './AuthGate';
import SystemNotices from '../shell/SystemNotices';
import Toolbar from '../shell/Toolbar';
import TargetAccessModal from '../modals/TargetAccessModal';

function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

describe('Phase 2B Auth Fetch Interceptor & CSRF', () => {
  const realFetch = window.fetch;

  beforeEach(() => {
    uninstallAuthFetchInterceptor();
    clearCSRFToken();
  });

  afterEach(() => {
    uninstallAuthFetchInterceptor();
    clearCSRFToken();
    window.fetch = realFetch;
    cleanup();
  });

  it('attaches credentials and X-CSRF-Token on mutating /api requests and fires onUnauthorized on 401', async () => {
    const mockBase = vi.fn(async (input) => {
      if (String(input).includes('/api/protected-expired')) {
        return jsonResponse({ error: 'unauthorized' }, 401);
      }
      if (String(input).includes('/api/auth/login')) {
        return jsonResponse({ error: 'invalid_credentials' }, 401);
      }
      return jsonResponse({ ok: true }, 200);
    });
    window.fetch = mockBase;

    const onUnauthorized = vi.fn();
    installAuthFetchInterceptor({ onUnauthorized });
    setCSRFToken('csrf-secret-xyz');

    await window.fetch('/api/scopetarget/add', { method: 'POST', body: '{}' });
    const [, postInit] = mockBase.mock.calls[0];
    expect(postInit.credentials).toBe('include');
    expect(new Headers(postInit.headers).get('X-CSRF-Token')).toBe('csrf-secret-xyz');

    // Legacy mutating GET /api/consolidate-* also gets CSRF header
    await window.fetch('/api/consolidate-subdomains/123', { method: 'GET' });
    const [, consInit] = mockBase.mock.calls[1];
    expect(new Headers(consInit.headers).get('X-CSRF-Token')).toBe('csrf-secret-xyz');

    // Public login 401 must NOT trigger unauthorized logout loop
    await window.fetch('/api/auth/login', { method: 'POST', body: '{}' });
    expect(onUnauthorized).not.toHaveBeenCalled();

    // Protected route 401 triggers onUnauthorized
    await window.fetch('/api/protected-expired', { method: 'GET' });
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it('stays signed in on a 401 that is about something else, and leaves the body readable', async () => {
    const answers = [
      () => jsonResponse({ success: false, message: 'Invalid API credentials' }, 401),
      () => jsonResponse({ error: 'invalid_password', message: 'Current password is incorrect' }, 401),
      () => new Response('Unauthorized', { status: 401 }),
    ];
    const onUnauthorized = vi.fn();
    window.fetch = vi.fn(async () => answers.shift()());
    installAuthFetchInterceptor({ onUnauthorized });

    const keyTest = await window.fetch('/api/api/hackerone/test-key', { method: 'POST', body: '{}' });
    expect(await keyTest.json()).toEqual({ success: false, message: 'Invalid API credentials' });
    await window.fetch('/api/auth/password', { method: 'POST', body: '{}' });
    await window.fetch('/api/other');
    expect(onUnauthorized).not.toHaveBeenCalled();
  });
});

describe('passkeys on an IP address', () => {
  const realLocation = window.location;
  const at = (href) =>
    Object.defineProperty(window, 'location', { configurable: true, value: new URL(href) });

  beforeEach(() => {
    vi.stubGlobal('PublicKeyCredential', function PublicKeyCredential() {});
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: { create: vi.fn(), get: vi.fn() },
    });
  });

  afterEach(() => {
    Object.defineProperty(window, 'location', { configurable: true, value: realLocation });
    delete navigator.credentials;
    vi.unstubAllGlobals();
  });

  it('offers passkeys on a hostname and says where to go from an address', () => {
    at('http://localhost:8080/');
    expect(isWebAuthnSupported()).toBe(true);
    expect(passkeyBlocker()).toBe('');

    at('http://127.0.0.1:8080/');
    expect(isWebAuthnSupported()).toBe(false);
    expect(passkeyBlocker()).toBe('Passkeys need a hostname. Open http://localhost:8080 instead.');

    for (const href of ['https://192.0.2.10/', 'https://[2001:db8::1]/']) {
      at(href);
      expect(isWebAuthnSupported()).toBe(false);
      expect(passkeyBlocker()).toMatch(/by its name instead of its IP address/);
    }

    at('https://ars0n.example.com/');
    expect(passkeyBlocker()).toBe('');
  });
});

describe('Phase 2B AuthGate & RBAC UI', () => {
  const realFetch = window.fetch;

  beforeEach(() => {
    uninstallAuthFetchInterceptor();
    clearCSRFToken();
  });

  afterEach(() => {
    uninstallAuthFetchInterceptor();
    clearCSRFToken();
    window.fetch = realFetch;
    cleanup();
  });

  it('renders First-Run Setup when setup_required is true and displays recovery codes on completion', async () => {
    window.fetch = vi.fn(async (input) => {
      const url = String(input);
      if (url.includes('/api/auth/status')) {
        return jsonResponse({ setup_required: true, authenticated: false, public_mode: false, rp_id: 'localhost' });
      }
      if (url.includes('/api/auth/setup')) {
        return jsonResponse({
          authenticated: true,
          csrf_token: 'new-csrf',
          totp_secret: 'JBSWY3DPEHPK3PXP',
          totp_uri: 'otpauth://totp/Ars0n:admin@test.local?secret=JBSWY3DPEHPK3PXP',
          recovery_codes: ['AAAA-BBBB', 'CCCC-DDDD'],
          user: { id: 'u1', email: 'admin@test.local', display_name: 'Admin', role: 'admin', totp_enabled: false },
        }, 201);
      }
      return jsonResponse({});
    });

    render(
      <AuthProvider>
        <AuthGate>
          <div>WORKSPACE_UNLOCKED</div>
        </AuthGate>
      </AuthProvider>
    );

    await screen.findByText(/Create the admin account/i);
    expect(screen.getByText(/Step 1 of 3: admin account/i)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Setup token/i), { target: { value: 'tok-123' } });
    fireEvent.change(screen.getByLabelText(/^Email$/i), { target: { value: 'admin@test.local' } });
    fireEvent.change(screen.getByLabelText(/^Password/i), { target: { value: 'SuperSecretPass123!' } });
    fireEvent.change(screen.getByLabelText(/Confirm password/i), { target: { value: 'SuperSecretPass123!' } });
    fireEvent.click(screen.getByRole('button', { name: /Create admin account/i }));

    await screen.findByText(/Save your authenticator key and recovery codes/i);
    expect(screen.getByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();
    expect(screen.getByText('AAAA-BBBB')).toBeInTheDocument();
  });

  it('handles login -> MFA step-up -> unlocked workspace', async () => {
    let loginAttempt = 0;
    window.fetch = vi.fn(async (input) => {
      const url = String(input);
      if (url.includes('/api/auth/status')) {
        return jsonResponse({ setup_required: false, authenticated: false, public_mode: true, rp_id: 'ars0n.test' });
      }
      if (url.includes('/api/auth/login')) {
        loginAttempt++;
        if (loginAttempt === 1) {
          return jsonResponse({ error: 'mfa_required', message: 'MFA code required' }, 401);
        }
        return jsonResponse({
          authenticated: true,
          csrf_token: 'csrf-logged-in',
          user: { id: 'u1', email: 'rs0n@test.local', display_name: 'rs0n', role: 'admin', totp_enabled: true },
        }, 200);
      }
      return jsonResponse({});
    });

    render(
      <AuthProvider>
        <AuthGate>
          <div>WORKSPACE_UNLOCKED</div>
        </AuthGate>
      </AuthProvider>
    );

    await screen.findByRole('heading', { name: /Sign in/i });
    fireEvent.change(screen.getByLabelText(/Email/i), { target: { value: 'rs0n@test.local' } });
    fireEvent.change(screen.getByLabelText(/Password/i), { target: { value: 'Correct-Horse-2026!' } });
    fireEvent.click(screen.getByRole('button', { name: /^Sign in$/i }));

    const totpInput = await screen.findByLabelText(/6-digit authenticator code/i);
    fireEvent.change(totpInput, { target: { value: '654321' } });
    fireEvent.click(screen.getByRole('button', { name: /Verify and sign in/i }));

    await screen.findByText('WORKSPACE_UNLOCKED');
  });

  it('hides admin-only Team and Import/Export items for non-admin members in Toolbar', async () => {
    window.fetch = vi.fn(async () =>
      jsonResponse({
        setup_required: false,
        authenticated: true,
        user: { id: 'u2', email: 'collab@test.local', display_name: 'Collab', role: 'member', totp_enabled: false },
      })
    );

    render(
      <AuthProvider>
        <Toolbar
          view="workspace"
          onOpenNotes={() => {}}
          onOpenSettings={() => {}}
          onOpenImport={() => {}}
          onOpenExport={() => {}}
          onOpenAccountSecurity={() => {}}
          onOpenTeamAdmin={() => {}}
        />
      </AuthProvider>
    );

    // Tools is a plain link, never a menu button.
    const toolsLink = screen.getByRole('link', { name: 'Tools' });
    expect(toolsLink).toHaveAttribute('href', '#/tools');
    expect(toolsLink).not.toHaveAttribute('aria-haspopup');

    // Open the account menu once user loads.
    const accountBtn = await screen.findByRole('button', { name: /Account menu, Collab/i });
    fireEvent.click(accountBtn);

    expect(screen.getByText('Collab')).toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: /Team and audit log/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: /Import database/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('menuitem', { name: /Export data/i })).not.toBeInTheDocument();
    expect(screen.getByRole('menuitem', { name: /Account security/i })).toBeInTheDocument();
  });

  it('updates target visibility via TargetAccessModal', async () => {
    let putPayload = null;
    window.fetch = vi.fn(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/scopetarget/t1/access') && (!init || !init.method || init.method === 'GET')) {
        return jsonResponse({
          scope_target_id: 't1',
          visibility: 'workspace',
          creator_email: 'admin@test.local',
          can_manage: true,
          members: [],
        });
      }
      if (url.includes('/api/scopetarget/t1/access') && init?.method === 'PUT') {
        putPayload = JSON.parse(init.body);
        return jsonResponse({ scope_target_id: 't1', visibility: putPayload.visibility });
      }
      if (url.includes('/api/users/collaborators')) {
        return jsonResponse({ users: [{ id: 'u2', email: 'alice@test.local', display_name: 'Alice', role: 'member' }] });
      }
      return jsonResponse({});
    });

    render(
      <TargetAccessModal
        show={true}
        handleClose={() => {}}
        target={{ id: 't1', scope_target: 'https://app.example.com' }}
      />
    );

    const restrictBtn = await screen.findByRole('radio', { name: /Restricted/i });
    fireEvent.click(restrictBtn);

    await waitFor(() => {
      expect(putPayload).toEqual({ visibility: 'restricted' });
    });
  });
});

describe('while the database does not answer', () => {
  const realFetch = window.fetch;
  const text = 'The database is not answering. Try again in a moment.';
  const down = () => jsonResponse({ error: 'database_unavailable', message: text }, 503);
  const member = { id: 'u1', email: 'member@test.local', display_name: 'Member', role: 'member' };
  const signedIn = () => jsonResponse({ setup_required: false, authenticated: true, user: member });
  let answer;

  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    uninstallAuthFetchInterceptor();
    window.fetch = vi.fn(async () => answer());
  });

  afterEach(() => {
    vi.useRealTimers();
    uninstallAuthFetchInterceptor();
    window.fetch = realFetch;
    cleanup();
  });

  const renderApp = () =>
    render(
      <AuthProvider>
        <AuthGate>
          <SystemNotices />
          <input aria-label="Draft" />
        </AuthGate>
      </AuthProvider>
    );

  it('keeps the session and the page, says so, and stops saying it when the database is back', async () => {
    answer = signedIn;
    renderApp();
    fireEvent.change(await screen.findByLabelText('Draft'), { target: { value: 'typed' } });
    expect(screen.queryByText(text)).not.toBeInTheDocument();

    answer = down;
    await act(async () => {
      const res = await window.fetch('/api/scopetarget/read');
      expect((await res.json()).error).toBe('database_unavailable');
    });
    expect(await screen.findByText(text)).toBeInTheDocument();
    await act(() => vi.advanceTimersByTimeAsync(11000));
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(screen.getByLabelText('Draft')).toHaveValue('typed');

    answer = signedIn;
    await act(() => vi.advanceTimersByTimeAsync(6000));
    expect(screen.queryByText(text)).not.toBeInTheDocument();
    expect(screen.getByLabelText('Draft')).toHaveValue('typed');
  });

  it('shows no sign-in form when the page is opened during the outage', async () => {
    answer = down;
    renderApp();
    expect(await screen.findByText(text)).toBeInTheDocument();
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument();

    answer = signedIn;
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByLabelText('Draft')).toBeInTheDocument();
  });

  it('does not call the password wrong', async () => {
    answer = () => jsonResponse({ setup_required: false, authenticated: false });
    renderApp();
    fireEvent.change(await screen.findByLabelText(/email/i), { target: { value: 'member@test.local' } });
    fireEvent.change(screen.getByLabelText(/^password/i), { target: { value: 'correct horse battery' } });
    answer = down;
    fireEvent.click(screen.getByRole('button', { name: /^sign in$/i }));
    expect(await screen.findByText(text)).toBeInTheDocument();
    expect(screen.getByLabelText(/^password/i)).toHaveValue('correct horse battery');
  });
});
