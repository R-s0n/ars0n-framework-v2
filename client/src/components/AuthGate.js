import { useState, useMemo } from 'react';
import { Container, Card, Form, Button, Alert, Spinner, Badge } from 'react-bootstrap';
import { useAuth } from '../contexts/AuthContext';
import { isWebAuthnSupported, loginWithPasskey, setCSRFToken } from '../utils/authClient';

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

  const passkeysAvailable = isWebAuthnSupported();

  if (loading) {
    return (
      <div
        className="d-flex flex-column align-items-center justify-content-center min-vh-100"
        style={{ backgroundColor: '#0b0b0c', color: '#f5f5f5' }}
      >
        <img src="/images/logo.avif" alt="Ars0n Framework" style={{ height: '72px', marginBottom: '16px' }} />
        <Spinner animation="border" variant="danger" />
        <div className="mt-3 text-secondary small">Checking authentication status...</div>
      </div>
    );
  }

  // If setup just completed, keep the recovery-code screen visible until the admin clicks Continue.
  if (authenticated && !setupCompletePayload) {
    return children;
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
    <div
      data-bs-theme="dark"
      className="d-flex align-items-center justify-content-center min-vh-100 py-4"
      style={{ backgroundColor: '#0b0b0c', color: '#f5f5f5' }}
    >
      <Container style={{ maxWidth: '500px' }}>
        <div className="text-center mb-4">
          <img src="/images/logo.avif" alt="Ars0n Framework" style={{ height: '72px', marginBottom: '12px' }} />
          <h3 className="fw-bold mb-1" style={{ letterSpacing: '0.5px' }}>
            <span className="text-danger">Ars0n</span> Framework v2
          </h3>
          <div className="text-secondary small">
            {publicMode ? (
              <Badge bg="danger" className="me-2">PUBLIC MODE</Badge>
            ) : (
              <Badge bg="secondary" className="me-2">SELF-HOSTED</Badge>
            )}
            <span>Authenticated Operator Workspace</span>
          </div>
        </div>

        <Card className="border-secondary shadow-lg" style={{ backgroundColor: '#151518' }}>
          <Card.Body className="p-4">
            {authError && (
              <Alert variant="warning" className="py-2 small d-flex justify-content-between align-items-center">
                <span>{authError}</span>
                <Button size="sm" variant="outline-warning" onClick={refreshStatus}>Retry</Button>
              </Alert>
            )}
            {error && <Alert variant="danger" className="py-2 small">{error}</Alert>}
            {info && <Alert variant="info" className="py-2 small">{info}</Alert>}

            {setupCompletePayload ? (
              <div>
                <h5 className="text-danger mb-2">Initial Admin Created</h5>
                <p className="small text-secondary">
                  Save your TOTP authenticator key and single-use recovery codes before continuing. You can verify TOTP now or later under Account Security.
                </p>

                {setupCompletePayload.totp_secret && (
                  <div className="mb-3 p-3 rounded" style={{ backgroundColor: '#0e0e11', border: '1px solid #2b2b33' }}>
                    <div className="small text-secondary mb-1">TOTP Secret (Base32)</div>
                    <div className="d-flex align-items-center justify-content-between gap-2">
                      <code className="text-warning">{setupCompletePayload.totp_secret}</code>
                      <Button
                        size="sm"
                        variant="outline-light"
                        onClick={() => copyText(setupCompletePayload.totp_secret)}
                      >
                        Copy
                      </Button>
                    </div>
                    {setupCompletePayload.totp_uri && (
                      <div className="mt-2">
                        <div className="small text-secondary">otpauth URI</div>
                        <code className="small text-break text-info">{setupCompletePayload.totp_uri}</code>
                      </div>
                    )}
                  </div>
                )}

                {!setupMfaVerified && (
                  <Form onSubmit={handleVerifySetupMFA} className="mb-3">
                    <Form.Label className="small">Verify 6-digit Authenticator Code (recommended)</Form.Label>
                    <div className="d-flex gap-2">
                      <Form.Control
                        type="text"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        placeholder="123456"
                        value={setupMfaCode}
                        onChange={(e) => setSetupMfaCode(e.target.value)}
                      />
                      <Button type="submit" variant="outline-danger" disabled={submitting || !setupMfaCode.trim()}>
                        Verify
                      </Button>
                    </div>
                  </Form>
                )}

                {Array.isArray(setupCompletePayload.recovery_codes) && setupCompletePayload.recovery_codes.length > 0 && (
                  <div className="mb-3 p-3 rounded" style={{ backgroundColor: '#0e0e11', border: '1px solid #2b2b33' }}>
                    <div className="d-flex justify-content-between align-items-center mb-2">
                      <span className="small text-secondary">Single-Use Recovery Codes</span>
                      <Button
                        size="sm"
                        variant="outline-light"
                        onClick={() => copyText(setupCompletePayload.recovery_codes.join('\n'))}
                      >
                        Copy All
                      </Button>
                    </div>
                    <div className="d-flex flex-wrap gap-2">
                      {setupCompletePayload.recovery_codes.map((code) => (
                        <code key={code} className="px-2 py-1 rounded" style={{ backgroundColor: '#1e1e24' }}>
                          {code}
                        </code>
                      ))}
                    </div>
                  </div>
                )}

                <Button variant="danger" className="w-100" onClick={handleContinueAfterSetup}>
                  Continue to Workspace
                </Button>
              </div>
            ) : setupRequired ? (
              <Form onSubmit={handleSetupSubmit}>
                <h5 className="text-danger mb-2">First-Run Admin Setup</h5>
                <p className="small text-secondary mb-3">
                  No operator accounts exist yet. Copy the one-time Bootstrap Token from the API container startup logs (<code>docker logs ars0n-framework-v2-api-1</code>) to create the initial administrator.
                </p>

                <Form.Group className="mb-3" controlId="setupBootstrapToken">
                  <Form.Label className="small">One-Time Bootstrap Token</Form.Label>
                  <Form.Control
                    type="text"
                    required
                    autoComplete="off"
                    placeholder="Paste 64-char bootstrap token"
                    value={bootstrapToken}
                    onChange={(e) => setBootstrapToken(e.target.value)}
                  />
                </Form.Group>

                <Form.Group className="mb-3" controlId="setupEmail">
                  <Form.Label className="small">Admin Email</Form.Label>
                  <Form.Control
                    type="email"
                    required
                    autoComplete="username"
                    placeholder="operator@example.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </Form.Group>

                <Form.Group className="mb-3" controlId="setupDisplayName">
                  <Form.Label className="small">Display Name</Form.Label>
                  <Form.Control
                    type="text"
                    autoComplete="name"
                    placeholder="Harrison"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                  />
                </Form.Group>

                <Form.Group className="mb-3" controlId="setupPassword">
                  <Form.Label className="small">Password (minimum 12 characters)</Form.Label>
                  <Form.Control
                    type="password"
                    required
                    minLength={12}
                    autoComplete="new-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </Form.Group>

                <Form.Group className="mb-4" controlId="setupConfirmPassword">
                  <Form.Label className="small">Confirm Password</Form.Label>
                  <Form.Control
                    type="password"
                    required
                    minLength={12}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                  />
                </Form.Group>

                <Button type="submit" variant="danger" className="w-100" disabled={submitting}>
                  {submitting ? <Spinner size="sm" animation="border" /> : 'Create Initial Admin Account'}
                </Button>
              </Form>
            ) : mode === 'invite' ? (
              <Form onSubmit={handleAcceptInviteSubmit}>
                <h5 className="text-danger mb-2">Accept Workspace Invite</h5>
                <p className="small text-secondary mb-3">
                  Enter the invite token provided by your instance admin to create your collaborator account.
                </p>

                <Form.Group className="mb-3" controlId="inviteTokenInput">
                  <Form.Label className="small">Invite Token</Form.Label>
                  <Form.Control
                    type="text"
                    required
                    autoComplete="off"
                    value={inviteToken}
                    onChange={(e) => setInviteToken(e.target.value)}
                    placeholder="Paste invite token"
                  />
                </Form.Group>

                <Form.Group className="mb-3" controlId="inviteEmailInput">
                  <Form.Label className="small">Email Address</Form.Label>
                  <Form.Control
                    type="email"
                    required
                    autoComplete="username"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@example.com"
                  />
                </Form.Group>

                <Form.Group className="mb-3" controlId="inviteDisplayName">
                  <Form.Label className="small">Display Name</Form.Label>
                  <Form.Control
                    type="text"
                    autoComplete="name"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Your handle or name"
                  />
                </Form.Group>

                <Form.Group className="mb-3" controlId="invitePassword">
                  <Form.Label className="small">Password (minimum 12 characters)</Form.Label>
                  <Form.Control
                    type="password"
                    required
                    minLength={12}
                    autoComplete="new-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </Form.Group>

                <Form.Group className="mb-4" controlId="inviteConfirmPassword">
                  <Form.Label className="small">Confirm Password</Form.Label>
                  <Form.Control
                    type="password"
                    required
                    minLength={12}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                  />
                </Form.Group>

                <Button type="submit" variant="danger" className="w-100 mb-3" disabled={submitting}>
                  {submitting ? <Spinner size="sm" animation="border" /> : 'Create Account & Sign In'}
                </Button>

                <div className="text-center">
                  <Button
                    variant="link"
                    size="sm"
                    className="text-secondary text-decoration-none"
                    onClick={() => {
                      setError('');
                      setInfo('');
                      setMode('login');
                    }}
                  >
                    Back to Sign In
                  </Button>
                </div>
              </Form>
            ) : (
              <Form onSubmit={handleLoginSubmit}>
                <h5 className="text-danger mb-3">Sign In</h5>

                <Form.Group className="mb-3" controlId="loginEmail">
                  <Form.Label className="small">Email</Form.Label>
                  <Form.Control
                    type="email"
                    required
                    autoComplete="username webauthn"
                    placeholder="operator@example.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </Form.Group>

                <Form.Group className="mb-3" controlId="loginPassword">
                  <Form.Label className="small">Password</Form.Label>
                  <Form.Control
                    type="password"
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </Form.Group>

                {mfaStep && (
                  <div className="mb-3 p-3 rounded" style={{ backgroundColor: '#0e0e11', border: '1px solid #2b2b33' }}>
                    {useRecovery ? (
                      <Form.Group controlId="loginRecoveryCode">
                        <Form.Label className="small">Single-Use Recovery Code</Form.Label>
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
                        <Form.Label className="small">6-Digit Authenticator Code</Form.Label>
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
                    <Button
                      variant="link"
                      size="sm"
                      className="px-0 mt-1 text-secondary text-decoration-none"
                      onClick={() => setUseRecovery((v) => !v)}
                    >
                      {useRecovery ? 'Use 6-digit authenticator code instead' : 'Use a single-use recovery code instead'}
                    </Button>
                  </div>
                )}

                <Button type="submit" variant="danger" className="w-100 mb-2" disabled={submitting}>
                  {submitting ? <Spinner size="sm" animation="border" /> : mfaStep ? 'Verify & Sign In' : 'Sign In'}
                </Button>

                {passkeysAvailable && (
                  <Button
                    type="button"
                    variant="outline-light"
                    className="w-100 mb-3"
                    disabled={submitting}
                    onClick={handlePasskeyLogin}
                  >
                    <i className="bi bi-fingerprint me-2"></i>
                    Sign In with Passkey
                  </Button>
                )}

                <div className="text-center">
                  <Button
                    variant="link"
                    size="sm"
                    className="text-secondary text-decoration-none"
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
            )}
          </Card.Body>
        </Card>
      </Container>
    </div>
  );
}
