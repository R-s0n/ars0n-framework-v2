import React, { useState, useMemo } from 'react';
import { Form } from 'react-bootstrap';
import { Button, Callout, LoadingState } from './ui';
import { useAuth } from '../contexts/AuthContext';
import { DATABASE_DOWN_TEXT, loginWithPasskey, passkeyBlocker, setCSRFToken } from '../utils/authClient';

function readInviteTokenFromURL() {
  if (typeof window === 'undefined') return '';
  try {
    const params = new URLSearchParams(window.location.search);
    return (params.get('token') || params.get('invite') || '').trim();
  } catch {
    return '';
  }
}

export default function AuthGate({ children }) {
  const {
    loading,
    setupRequired,
    authenticated,
    publicMode,
    authError,
    databaseDown,
    statusKnown,
    refreshStatus,
    completeLogin,
  } = useAuth();

  const initialInviteToken = useMemo(() => readInviteTokenFromURL(), []);
  const isInviteRoute =
    typeof window !== 'undefined' &&
    (window.location.pathname === '/invite' || initialInviteToken !== '');

  const [mode, setMode] = useState(isInviteRoute ? 'invite' : 'login');

  // Login form state
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [mfaStep, setMfaStep] = useState(false);
  const [useRecovery, setUseRecovery] = useState(false);
  const [totpCode, setTotpCode] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');

  // Setup form state
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [setupCompletePayload, setSetupCompletePayload] = useState(null);
  const [setupMfaCode, setSetupMfaCode] = useState('');
  const [setupMfaVerified, setSetupMfaVerified] = useState(false);

  // Invite form state
  const [inviteToken, setInviteToken] = useState(initialInviteToken);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  const passkeyNotice = passkeyBlocker();
  const passkeysAvailable = !passkeyNotice;

  // Somebody who is signed in keeps the page, and what they typed in it, while the status is read again.
  if (loading && !authenticated) {
    return (
      <div className="af-auth-page" data-bs-theme="dark">
        <div className="af-auth-brand">
          <img src="/images/logo.avif" alt="Ars0n Framework" className="af-auth-logo" />
          <LoadingState label="Checking authentication status..." />
        </div>
      </div>
    );
  }

  if (authenticated && !setupCompletePayload) {
    return children;
  }

  // Without the database nobody can sign in, and a sign-in form would look like the session is gone.
  if (databaseDown && !statusKnown) {
    return (
      <div className="af-auth-page" data-bs-theme="dark">
        <div className="af-auth-brand">
          <img src="/images/logo.avif" alt="Ars0n Framework" className="af-auth-logo" />
          <Callout tone="warning" action={{ label: 'Try again', onClick: refreshStatus }}>
            {DATABASE_DOWN_TEXT}
          </Callout>
        </div>
      </div>
    );
  }

  const handleSetupSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    if (password.length < 12) {
      setError('Password must be at least 12 characters long.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch('/api/auth/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          bootstrap_token: bootstrapToken.trim(),
          email: email.trim(),
          display_name: displayName.trim(),
          password,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Initial setup failed.');
        return;
      }
      if (data.csrf_token) {
        setCSRFToken(data.csrf_token);
      }
      setSetupCompletePayload(data);
    } catch (err) {
      setError(err.message || 'Network error during setup.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerifySetupMFA = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const res = await fetch('/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ code: setupMfaCode.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Invalid authenticator code.');
        return;
      }
      setSetupMfaVerified(true);
      if (Array.isArray(data.recovery_codes)) {
        setSetupCompletePayload((prev) => ({ ...prev, recovery_codes: data.recovery_codes }));
      }
      setInfo('Two-factor authentication is now enabled on your admin account.');
    } catch (err) {
      setError(err.message || 'Failed verifying MFA code.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleContinueAfterSetup = async () => {
    const payload = setupCompletePayload;
    setSetupCompletePayload(null);
    completeLogin(payload);
    await refreshStatus();
  };

  const handleLoginSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    setSubmitting(true);
    try {
      const body = {
        email: email.trim(),
        password,
      };
      if (mfaStep) {
        if (useRecovery) {
          body.recovery_code = recoveryCode.trim();
        } else {
          body.totp_code = totpCode.trim();
        }
      }
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (data.error === 'mfa_required') {
          setMfaStep(true);
          setInfo('Enter your 6-digit authenticator code (or a recovery code) to finish signing in.');
          return;
        }
        setError(data.message || 'Sign in failed.');
        return;
      }
      completeLogin(data);
    } catch (err) {
      setError(err.message || 'Network error during sign in.');
    } finally {
      setSubmitting(false);
    }
  };

  const handlePasskeyLogin = async () => {
    setError('');
    setInfo('');
    setSubmitting(true);
    try {
      const data = await loginWithPasskey(email);
      completeLogin(data);
    } catch (err) {
      setError(err.message || 'Passkey sign-in failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleAcceptInviteSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    if (password.length < 12) {
      setError('Password must be at least 12 characters long.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await fetch('/api/auth/accept-invite', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          invite_token: inviteToken.trim(),
          email: email.trim(),
          display_name: displayName.trim(),
          password,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Could not accept invite.');
        return;
      }
      if (typeof window !== 'undefined' && window.location.pathname === '/invite') {
        window.history.replaceState({}, '', '/');
      }
      completeLogin(data);
    } catch (err) {
      setError(err.message || 'Network error accepting invite.');
    } finally {
      setSubmitting(false);
    }
  };

  const copyText = (text) => {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => setInfo('Copied to clipboard.')).catch(() => {});
    }
  };

  return (
    <div data-bs-theme="dark" className="af-auth-page">
      <div className="af-auth-wrap">
        <div className="af-auth-brand">
          <img src="/images/logo.avif" alt="Ars0n Framework" className="af-auth-logo" />
          <h1 className="af-auth-brand-title">Ars0n Framework</h1>
          <div className="af-a5-inline">
            <span className="af-a5-tag">{publicMode ? 'Public mode' : 'Self-hosted'}</span>
          </div>
        </div>

        <main className="af-auth-card">
          {authError && (
            <Callout tone="warning" compact>
              <div className="af-a5-split-head">
                <span>{authError}</span>
                <Button tier="secondary" size="sm" onClick={refreshStatus}>
                  Retry
                </Button>
              </div>
            </Callout>
          )}
          {error && <Callout tone="danger" compact>{error}</Callout>}
          {info && <Callout tone="info" compact>{info}</Callout>}

          {setupCompletePayload ? (
            <div className="af-a5-stack">
              <div className="af-auth-stepper">
                {setupMfaVerified ? 'Step 3 of 3: recovery codes' : 'Step 2 of 3: two-factor authentication'}
              </div>
              <h2 className="af-auth-heading">Save your authenticator key and recovery codes</h2>
              <p className="af-a5-hint mb-0">
                Save your TOTP authenticator key and single-use recovery codes before continuing. You can verify now or later under Account security.
              </p>

              {setupCompletePayload.totp_secret && (
                <div className="af-a5-card">
                  <div className="af-a5-split-head">
                    <span className="af-a5-hint">TOTP secret (Base32)</span>
                    <Button
                      tier="secondary"
                      size="sm"
                      onClick={() => copyText(setupCompletePayload.totp_secret)}
                    >
                      Copy
                    </Button>
                  </div>
                  <pre className="af-a5-well mb-0">{setupCompletePayload.totp_secret}</pre>
                  {setupCompletePayload.totp_uri && (
                    <div className="af-a5-stack" style={{ gap: 'var(--space-1)' }}>
                      <span className="af-a5-hint">otpauth URI</span>
                      <pre className="af-a5-well mb-0">{setupCompletePayload.totp_uri}</pre>
                    </div>
                  )}
                </div>
              )}

              {!setupMfaVerified && (
                <Form onSubmit={handleVerifySetupMFA} className="af-a5-stack">
                  <Form.Label htmlFor="setupMfaCode">6-digit authenticator code (recommended)</Form.Label>
                  <div className="af-a5-inline">
                    <Form.Control
                      id="setupMfaCode"
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      placeholder="123456"
                      value={setupMfaCode}
                      onChange={(e) => setSetupMfaCode(e.target.value)}
                    />
                    <Button
                      type="submit"
                      tier="secondary"
                      size="md"
                      busy={submitting}
                      disabled={submitting || !setupMfaCode.trim()}
                    >
                      Verify
                    </Button>
                  </div>
                </Form>
              )}

              {Array.isArray(setupCompletePayload.recovery_codes) &&
                setupCompletePayload.recovery_codes.length > 0 && (
                  <div className="af-a5-card">
                    <div className="af-a5-split-head">
                      <span className="af-a5-hint">Single-use recovery codes</span>
                      <Button
                        tier="secondary"
                        size="sm"
                        onClick={() => copyText(setupCompletePayload.recovery_codes.join('\n'))}
                      >
                        Copy all
                      </Button>
                    </div>
                    <Callout tone="warning" compact>
                      Shown once. Store these codes somewhere safe.
                    </Callout>
                    <div className="af-a9-recovery-grid">
                      {setupCompletePayload.recovery_codes.map((code) => (
                        <code key={code} className="af-a9-recovery-code">
                          {code}
                        </code>
                      ))}
                    </div>
                  </div>
                )}

              <Button
                tier="primary"
                size="lg"
                className="af-auth-full"
                onClick={handleContinueAfterSetup}
              >
                Continue to workspace
              </Button>
            </div>
          ) : setupRequired ? (
            <Form onSubmit={handleSetupSubmit} className="af-a5-stack">
              <div className="af-auth-stepper">Step 1 of 3: admin account</div>
              <h2 className="af-auth-heading">Create the admin account</h2>
              <p className="af-a5-hint mb-0">
                No accounts exist on this install yet. Create the first administrator to unlock the workspace.
              </p>

              <Form.Group controlId="setupBootstrapToken">
                <Form.Label>Setup token</Form.Label>
                <Form.Control
                  type="text"
                  required
                  autoComplete="off"
                  placeholder="Paste one-time setup token"
                  value={bootstrapToken}
                  onChange={(e) => setBootstrapToken(e.target.value)}
                />
                <div className="af-a5-hint mt-1">
                  Printed once in the API container&apos;s log when the database was first created.
                </div>
              </Form.Group>

              <Form.Group controlId="setupEmail">
                <Form.Label>Email</Form.Label>
                <Form.Control
                  type="email"
                  required
                  autoComplete="username"
                  placeholder="operator@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </Form.Group>

              <Form.Group controlId="setupDisplayName">
                <Form.Label>Display name</Form.Label>
                <Form.Control
                  type="text"
                  autoComplete="name"
                  placeholder="Your name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                />
              </Form.Group>

              <Form.Group controlId="setupPassword">
                <Form.Label>Password (minimum 12 characters)</Form.Label>
                <Form.Control
                  type="password"
                  required
                  minLength={12}
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </Form.Group>

              <Form.Group controlId="setupConfirmPassword">
                <Form.Label>Confirm password</Form.Label>
                <Form.Control
                  type="password"
                  required
                  minLength={12}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                />
              </Form.Group>

              <Button
                type="submit"
                tier="primary"
                size="lg"
                className="af-auth-full"
                busy={submitting}
                disabled={submitting}
              >
                Create admin account
              </Button>
            </Form>
          ) : mode === 'invite' ? (
            <Form onSubmit={handleAcceptInviteSubmit} className="af-a5-stack">
              <h2 className="af-auth-heading">Accept workspace invite</h2>
              <p className="af-a5-hint mb-0">
                Enter the invite token from your instance admin to create your account.
              </p>

              <Form.Group controlId="inviteTokenInput">
                <Form.Label>Invite token</Form.Label>
                <Form.Control
                  type="text"
                  required
                  autoComplete="off"
                  value={inviteToken}
                  onChange={(e) => setInviteToken(e.target.value)}
                  placeholder="Paste invite token"
                />
              </Form.Group>

              <Form.Group controlId="inviteEmailInput">
                <Form.Label>Email</Form.Label>
                <Form.Control
                  type="email"
                  required
                  autoComplete="username"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@example.com"
                />
              </Form.Group>

              <Form.Group controlId="inviteDisplayName">
                <Form.Label>Display name</Form.Label>
                <Form.Control
                  type="text"
                  autoComplete="name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Your name"
                />
              </Form.Group>

              <Form.Group controlId="invitePassword">
                <Form.Label>Password (minimum 12 characters)</Form.Label>
                <Form.Control
                  type="password"
                  required
                  minLength={12}
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </Form.Group>

              <Form.Group controlId="inviteConfirmPassword">
                <Form.Label>Confirm password</Form.Label>
                <Form.Control
                  type="password"
                  required
                  minLength={12}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                />
              </Form.Group>

              <Button
                type="submit"
                tier="primary"
                size="lg"
                className="af-auth-full"
                busy={submitting}
                disabled={submitting}
              >
                Create account and sign in
              </Button>

              <div className="text-center">
                <Button
                  tier="link"
                  size="sm"
                  onClick={() => {
                    setError('');
                    setInfo('');
                    setMode('login');
                  }}
                >
                  Back to sign in
                </Button>
              </div>
            </Form>
          ) : (
            <div className="af-a5-stack">
              <h2 className="af-auth-heading">Sign in</h2>

              {passkeysAvailable && !mfaStep && (
                <>
                  <Button
                    type="button"
                    tier="primary"
                    size="lg"
                    className="af-auth-full"
                    icon="bi-fingerprint"
                    busy={submitting}
                    disabled={submitting}
                    onClick={handlePasskeyLogin}
                  >
                    Sign in with passkey
                  </Button>
                  <div className="af-auth-divider">or sign in with email and password</div>
                </>
              )}
              {passkeyNotice && !mfaStep && <div className="af-a5-hint">{passkeyNotice}</div>}

              <Form onSubmit={handleLoginSubmit} className="af-a5-stack">
                <Form.Group controlId="loginEmail">
                  <Form.Label>Email</Form.Label>
                  <Form.Control
                    type="email"
                    required
                    autoComplete="username webauthn"
                    placeholder="operator@example.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </Form.Group>

                <Form.Group controlId="loginPassword">
                  <Form.Label>Password</Form.Label>
                  <Form.Control
                    type="password"
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </Form.Group>

                {mfaStep && (
                  <div className="af-a5-card">
                    {useRecovery ? (
                      <Form.Group controlId="loginRecoveryCode">
                        <Form.Label>Single-use recovery code</Form.Label>
                        <Form.Control
                          type="text"
                          required
                          autoComplete="off"
                          placeholder="XXXX-XXXX"
                          value={recoveryCode}
                          onChange={(e) => setRecoveryCode(e.target.value)}
                        />
                      </Form.Group>
                    ) : (
                      <Form.Group controlId="loginTotpCode">
                        <Form.Label>6-digit authenticator code</Form.Label>
                        <Form.Control
                          type="text"
                          required
                          inputMode="numeric"
                          autoComplete="one-time-code"
                          placeholder="123456"
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.target.value)}
                        />
                      </Form.Group>
                    )}
                    <div>
                      <Button
                        tier="link"
                        size="sm"
                        onClick={() => setUseRecovery((v) => !v)}
                      >
                        {useRecovery
                          ? 'Use 6-digit authenticator code instead'
                          : 'Use a single-use recovery code instead'}
                      </Button>
                    </div>
                  </div>
                )}

                <Button
                  type="submit"
                  tier={passkeysAvailable && !mfaStep ? 'secondary' : 'primary'}
                  size="lg"
                  className="af-auth-full"
                  busy={submitting}
                  disabled={submitting}
                >
                  {mfaStep ? 'Verify and sign in' : 'Sign in'}
                </Button>

                <div className="text-center">
                  <Button
                    tier="link"
                    size="sm"
                    onClick={() => {
                      setError('');
                      setInfo('');
                      setMode('invite');
                    }}
                  >
                    Have an invite token? Accept invite
                  </Button>
                </div>
              </Form>
            </div>
          )}

          <div className="text-center mt-3">
            <a
              className="af-inline-link"
              href="https://github.com/R-s0n/ars0n-framework-v2/blob/main/server/docs/fix/sign-in.md"
              target="_blank"
              rel="noopener noreferrer"
            >
              Can&apos;t sign in?
            </a>
          </div>
        </main>
      </div>
    </div>
  );
}
