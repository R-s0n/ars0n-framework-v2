import { useState, useEffect, useCallback } from 'react';
import { Modal, Tabs, Tab, Button, Form, Alert, Table, Badge, Spinner, InputGroup } from 'react-bootstrap';
import { useAuth } from '../contexts/AuthContext';
import { isWebAuthnSupported, registerPasskey } from '../utils/authClient';

function formatDate(val) {
  if (!val) return '-';
  try {
    return new Date(val).toLocaleString();
  } catch {
    return String(val);
  }
}

export default function AccountSecurityModal({ show, handleClose }) {
  const { user, isAdmin, refreshStatus } = useAuth();
  const [activeTab, setActiveTab] = useState('mfa');
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [busy, setBusy] = useState(false);

  // MFA & password state
  const [enrollData, setEnrollData] = useState(null);
  const [mfaCode, setMfaCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState([]);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  // Passkeys state
  const [passkeys, setPasskeys] = useState([]);
  const [passkeyLabel, setPasskeyLabel] = useState('');

  // Tokens & Extension Pairing state
  const [tokens, setTokens] = useState([]);
  const [tokenName, setTokenName] = useState('');
  const [tokenClientType, setTokenClientType] = useState('mcp');
  const [tokenScopes, setTokenScopes] = useState(['mcp:read', 'mcp:hunt']);
  const [tokenExpiryDays, setTokenExpiryDays] = useState(90);
  const [createdToken, setCreatedToken] = useState(null);
  const [pairCodeData, setPairCodeData] = useState(null);
  const [pairDeviceName, setPairDeviceName] = useState('Chrome Extension');

  // Sessions state
  const [sessions, setSessions] = useState([]);

  const loadSecurityData = useCallback(async () => {
    if (!show) return;
    setError('');
    try {
      const [pkRes, tokRes, sessRes] = await Promise.all([
        fetch('/api/auth/webauthn/credentials'),
        fetch('/api/auth/tokens'),
        fetch('/api/auth/sessions'),
      ]);
      if (pkRes.ok) {
        const d = await pkRes.json();
        setPasskeys(d.credentials || []);
      }
      if (tokRes.ok) {
        const d = await tokRes.json();
        setTokens(d.tokens || []);
      }
      if (sessRes.ok) {
        const d = await sessRes.json();
        setSessions(d.sessions || []);
      }
    } catch (err) {
      setError(err.message || 'Failed loading security settings');
    }
  }, [show]);

  useEffect(() => {
    if (show) {
      setError('');
      setInfo('');
      setCreatedToken(null);
      setPairCodeData(null);
      loadSecurityData();
    }
  }, [show, loadSecurityData]);

  const copyText = (text) => {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => setInfo('Copied to clipboard.')).catch(() => {});
    }
  };

  const handleStartMFAEnroll = async () => {
    setError('');
    setInfo('');
    setBusy(true);
    try {
      const res = await fetch('/api/auth/mfa/enroll', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Failed starting MFA enrollment');
      setEnrollData(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyMFA = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    setBusy(true);
    try {
      const res = await fetch('/api/auth/mfa/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: mfaCode.trim() }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Invalid authenticator code');
      setRecoveryCodes(data.recovery_codes || []);
      setEnrollData(null);
      setMfaCode('');
      setInfo('Two-factor authentication enabled. Other active sessions were terminated for security.');
      await refreshStatus();
      await loadSecurityData();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRegenerateRecovery = async () => {
    setError('');
    setInfo('');
    setBusy(true);
    try {
      const res = await fetch('/api/auth/mfa/recovery-codes', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Failed regenerating recovery codes');
      setRecoveryCodes(data.recovery_codes || []);
      setInfo('New recovery codes generated. Previous recovery codes are now invalid.');
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    if (newPassword.length < 12) {
      setError('New password must be at least 12 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('New passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      const res = await fetch('/api/auth/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Password update failed');
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setInfo('Password updated. Other active sessions were revoked.');
      await loadSecurityData();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRegisterPasskey = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    setBusy(true);
    try {
      await registerPasskey(passkeyLabel || 'Hardware or Device Passkey');
      setPasskeyLabel('');
      setInfo('Passkey registered successfully.');
      await loadSecurityData();
    } catch (err) {
      setError(err.message || 'Passkey registration failed');
    } finally {
      setBusy(false);
    }
  };

  const handleDeletePasskey = async (id) => {
    setError('');
    try {
      const res = await fetch(`/api/auth/webauthn/credentials/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Failed deleting passkey');
      setPasskeys((prev) => prev.filter((p) => p.id !== id));
      setInfo('Passkey removed.');
    } catch (err) {
      setError(err.message);
    }
  };

  const scopeChoicesByClient = {
    mcp: isAdmin ? ['mcp:read', 'mcp:hunt', 'mcp:secrets'] : ['mcp:read', 'mcp:hunt'],
    api: ['api:read', 'api:write'],
    extension: ['targets:read', 'scope_rules:read', 'crawl:write', 'auth_recording:write'],
  };

  const handleClientTypeChange = (nextType) => {
    setTokenClientType(nextType);
    if (nextType === 'mcp') setTokenScopes(['mcp:read', 'mcp:hunt']);
    else if (nextType === 'api') setTokenScopes(['api:read']);
    else setTokenScopes(['targets:read', 'scope_rules:read', 'crawl:write', 'auth_recording:write']);
  };

  const toggleScope = (scope) => {
    setTokenScopes((prev) => (prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]));
  };

  const handleCreateToken = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    setBusy(true);
    try {
      const res = await fetch('/api/auth/tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: tokenName.trim() || `${tokenClientType.toUpperCase()} Token`,
          client_type: tokenClientType,
          scopes: tokenScopes,
          expires_in_days: Number(tokenExpiryDays) || 0,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Failed creating token');
      setCreatedToken(data);
      setTokenName('');
      setInfo('Scoped token created. Copy it now, as it will not be shown again.');
      await loadSecurityData();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeToken = async (id) => {
    setError('');
    try {
      const res = await fetch(`/api/auth/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Failed revoking token');
      setTokens((prev) => prev.filter((t) => t.id !== id));
      setInfo('Token revoked.');
    } catch (err) {
      setError(err.message);
    }
  };

  const handleCreateExtensionPairCode = async () => {
    setError('');
    setInfo('');
    setBusy(true);
    try {
      const res = await fetch('/api/auth/extension/pair-code', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: pairDeviceName.trim() || 'Chrome Extension' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Failed generating pairing code');
      setPairCodeData(data);
      setInfo('Extension pairing code generated (valid for 5 minutes).');
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeSession = async (id) => {
    setError('');
    try {
      const res = await fetch(`/api/auth/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Failed revoking session');
      setSessions((prev) => prev.filter((s) => s.id !== id));
      setInfo('Session revoked.');
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <Modal data-bs-theme="dark" show={show} onHide={handleClose} size="lg" centered>
      <Modal.Header closeButton>
        <Modal.Title className="text-danger">
          <i className="bi bi-shield-lock me-2"></i>
          Account Security &amp; Pairing
          {user && (
            <Badge bg={isAdmin ? 'danger' : 'secondary'} className="ms-2" style={{ fontSize: '0.7rem' }}>
              {user.role.toUpperCase()}
            </Badge>
          )}
        </Modal.Title>
      </Modal.Header>
      <Modal.Body>
        {user && (
          <div className="mb-3 small text-secondary">
            Signed in as <strong className="text-white">{user.display_name || user.email}</strong> ({user.email})
          </div>
        )}
        {error && <Alert variant="danger" className="py-2 small">{error}</Alert>}
        {info && <Alert variant="info" className="py-2 small">{info}</Alert>}

        <Tabs activeKey={activeTab} onSelect={(k) => setActiveTab(k || 'mfa')} className="mb-3">
          <Tab eventKey="mfa" title="MFA & Password">
            <div className="mb-4 p-3 rounded border border-secondary">
              <div className="d-flex justify-content-between align-items-center mb-2">
                <div>
                  <h6 className="mb-0">Two-Factor Authentication (TOTP)</h6>
                  <small className="text-secondary">
                    Status:{' '}
                    {user && user.totp_enabled ? (
                      <Badge bg="success">Enabled</Badge>
                    ) : (
                      <Badge bg="warning" text="dark">Not Enabled</Badge>
                    )}
                  </small>
                </div>
                <div className="d-flex gap-2">
                  <Button size="sm" variant="outline-danger" disabled={busy} onClick={handleStartMFAEnroll}>
                    {user && user.totp_enabled ? 'Rotate TOTP Secret' : 'Set Up TOTP'}
                  </Button>
                  {user && user.totp_enabled && (
                    <Button size="sm" variant="outline-light" disabled={busy} onClick={handleRegenerateRecovery}>
                      Regenerate Recovery Codes
                    </Button>
                  )}
                </div>
              </div>

              {enrollData && (
                <div className="mt-3 p-3 rounded" style={{ backgroundColor: '#101014' }}>
                  <div className="small text-secondary mb-1">Base32 Secret</div>
                  <div className="d-flex gap-2 align-items-center mb-2">
                    <code className="text-warning">{enrollData.secret}</code>
                    <Button size="sm" variant="outline-light" onClick={() => copyText(enrollData.secret)}>Copy</Button>
                  </div>
                  <div className="small text-secondary mb-1">otpauth URI</div>
                  <code className="small text-break d-block mb-3 text-info">{enrollData.uri}</code>
                  <Form onSubmit={handleVerifyMFA}>
                    <InputGroup size="sm">
                      <Form.Control
                        type="text"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        placeholder="Enter 6-digit code to activate"
                        value={mfaCode}
                        onChange={(e) => setMfaCode(e.target.value)}
                      />
                      <Button type="submit" variant="danger" disabled={busy || !mfaCode.trim()}>
                        Verify &amp; Enable
                      </Button>
                    </InputGroup>
                  </Form>
                </div>
              )}

              {recoveryCodes.length > 0 && (
                <div className="mt-3 p-3 rounded" style={{ backgroundColor: '#101014' }}>
                  <div className="d-flex justify-content-between align-items-center mb-2">
                    <strong className="small text-warning">Save These Single-Use Recovery Codes Now</strong>
                    <Button size="sm" variant="outline-light" onClick={() => copyText(recoveryCodes.join('\n'))}>
                      Copy All
                    </Button>
                  </div>
                  <div className="d-flex flex-wrap gap-2">
                    {recoveryCodes.map((c) => (
                      <code key={c} className="px-2 py-1 rounded bg-dark">{c}</code>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="p-3 rounded border border-secondary">
              <h6 className="mb-3">Change Password</h6>
              <Form onSubmit={handleChangePassword}>
                <Form.Group className="mb-2" controlId="acctCurPassword">
                  <Form.Label className="small">Current Password</Form.Label>
                  <Form.Control
                    size="sm"
                    type="password"
                    required
                    autoComplete="current-password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                  />
                </Form.Group>
                <Form.Group className="mb-2" controlId="acctNewPassword">
                  <Form.Label className="small">New Password (min 12 characters)</Form.Label>
                  <Form.Control
                    size="sm"
                    type="password"
                    required
                    minLength={12}
                    autoComplete="new-password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                  />
                </Form.Group>
                <Form.Group className="mb-3" controlId="acctConfirmPassword">
                  <Form.Label className="small">Confirm New Password</Form.Label>
                  <Form.Control
                    size="sm"
                    type="password"
                    required
                    minLength={12}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                  />
                </Form.Group>
                <Button type="submit" size="sm" variant="danger" disabled={busy}>
                  Update Password
                </Button>
              </Form>
            </div>
          </Tab>

          <Tab eventKey="passkeys" title={`Passkeys (${passkeys.length})`}>
            <div className="mb-3 p-3 rounded border border-secondary">
              <h6 className="mb-2">Register a Passkey (YubiKey / Touch ID / Windows Hello)</h6>
              {!isWebAuthnSupported() ? (
                <Alert variant="warning" className="py-2 small mb-0">
                  WebAuthn requires HTTPS or localhost in a supported browser.
                </Alert>
              ) : (
                <Form onSubmit={handleRegisterPasskey}>
                  <InputGroup size="sm">
                    <Form.Control
                      type="text"
                      placeholder="Label (e.g. MacBook Touch ID, YubiKey 5)"
                      value={passkeyLabel}
                      onChange={(e) => setPasskeyLabel(e.target.value)}
                    />
                    <Button type="submit" variant="danger" disabled={busy}>
                      {busy ? <Spinner size="sm" animation="border" /> : 'Register Passkey'}
                    </Button>
                  </InputGroup>
                </Form>
              )}
            </div>

            <Table size="sm" hover responsive className="mb-0 align-middle">
              <thead>
                <tr>
                  <th>Label</th>
                  <th>Created</th>
                  <th>Last Used</th>
                  <th style={{ width: '90px' }}></th>
                </tr>
              </thead>
              <tbody>
                {passkeys.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="text-center text-secondary py-3">
                      No passkeys registered yet.
                    </td>
                  </tr>
                ) : (
                  passkeys.map((pk) => (
                    <tr key={pk.id}>
                      <td>{pk.label || 'Passkey'}</td>
                      <td className="small text-secondary">{formatDate(pk.created_at)}</td>
                      <td className="small text-secondary">{formatDate(pk.last_used_at)}</td>
                      <td className="text-end">
                        <Button size="sm" variant="outline-danger" onClick={() => handleDeletePasskey(pk.id)}>
                          Remove
                        </Button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </Table>
          </Tab>

          <Tab eventKey="tokens" title={`Tokens & Extension (${tokens.length})`}>
            <div className="mb-3 p-3 rounded border border-secondary">
              <h6 className="text-danger mb-2">
                <i className="bi bi-puzzle me-2"></i>
                1-Click Chrome Extension Pairing
              </h6>
              <p className="small text-secondary mb-2">
                Generate a short-lived 5-minute pairing code, then paste it into the Ars0n Chrome Extension under Connection Settings. The extension exchanges it for a least-privilege <code>ars0n_ext_...</code> Bearer token bound to your account.
              </p>
              <InputGroup size="sm" className="mb-2">
                <Form.Control
                  type="text"
                  placeholder="Device label (e.g. Work Laptop Chrome)"
                  value={pairDeviceName}
                  onChange={(e) => setPairDeviceName(e.target.value)}
                />
                <Button variant="danger" disabled={busy} onClick={handleCreateExtensionPairCode}>
                  Generate Pairing Code
                </Button>
              </InputGroup>

              {pairCodeData && (
                <div className="p-2 rounded mt-2" style={{ backgroundColor: '#101014' }}>
                  <div className="d-flex justify-content-between align-items-center gap-2">
                    <code className="text-warning text-break">{pairCodeData.pair_code}</code>
                    <Button size="sm" variant="outline-light" onClick={() => copyText(pairCodeData.pair_code)}>
                      Copy Code
                    </Button>
                  </div>
                  <div className="small text-secondary mt-1">
                    Expires: {formatDate(pairCodeData.expires_at)}
                  </div>
                </div>
              )}
            </div>

            <div className="mb-3 p-3 rounded border border-secondary">
              <h6 className="mb-2">Create Personal Scoped Token (MCP / API)</h6>
              <Form onSubmit={handleCreateToken}>
                <div className="row g-2 mb-2">
                  <div className="col-md-5">
                    <Form.Control
                      size="sm"
                      type="text"
                      placeholder="Token name (e.g. Claude MCP)"
                      value={tokenName}
                      onChange={(e) => setTokenName(e.target.value)}
                    />
                  </div>
                  <div className="col-md-4">
                    <Form.Select
                      size="sm"
                      value={tokenClientType}
                      onChange={(e) => handleClientTypeChange(e.target.value)}
                    >
                      <option value="mcp">MCP Agent (ars0n_mcp_)</option>
                      <option value="api">API Automation (ars0n_api_)</option>
                      <option value="extension">Extension (ars0n_ext_)</option>
                    </Form.Select>
                  </div>
                  <div className="col-md-3">
                    <Form.Control
                      size="sm"
                      type="number"
                      min={1}
                      max={365}
                      value={tokenExpiryDays}
                      onChange={(e) => setTokenExpiryDays(e.target.value)}
                      title="Expiry in days"
                    />
                  </div>
                </div>

                <div className="d-flex flex-wrap gap-3 mb-2">
                  {(scopeChoicesByClient[tokenClientType] || []).map((scope) => (
                    <Form.Check
                      key={scope}
                      type="checkbox"
                      id={`scope-${scope}`}
                      label={<code className="small">{scope}</code>}
                      checked={tokenScopes.includes(scope)}
                      onChange={() => toggleScope(scope)}
                    />
                  ))}
                </div>

                <Button type="submit" size="sm" variant="outline-danger" disabled={busy || tokenScopes.length === 0}>
                  Mint Scoped Token
                </Button>
              </Form>

              {createdToken && (
                <div className="p-2 rounded mt-3" style={{ backgroundColor: '#101014', border: '1px solid #dc3545' }}>
                  <div className="small text-warning mb-1">Copy this token now (shown once):</div>
                  <div className="d-flex justify-content-between align-items-center gap-2">
                    <code className="text-break text-light">{createdToken.token}</code>
                    <Button size="sm" variant="outline-light" onClick={() => copyText(createdToken.token)}>
                      Copy
                    </Button>
                  </div>
                </div>
              )}
            </div>

            <Table size="sm" hover responsive className="mb-0 align-middle">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th>Prefix</th>
                  <th>Scopes</th>
                  <th>Last Used</th>
                  <th style={{ width: '90px' }}></th>
                </tr>
              </thead>
              <tbody>
                {tokens.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="text-center text-secondary py-3">No active tokens.</td>
                  </tr>
                ) : (
                  tokens.map((tok) => (
                    <tr key={tok.id}>
                      <td>{tok.name}</td>
                      <td><Badge bg="secondary">{tok.client_type}</Badge></td>
                      <td className="font-monospace small">{tok.token_prefix}...</td>
                      <td className="small">{(tok.scopes || []).join(', ')}</td>
                      <td className="small text-secondary">{formatDate(tok.last_used_at)}</td>
                      <td className="text-end">
                        <Button size="sm" variant="outline-danger" onClick={() => handleRevokeToken(tok.id)}>
                          Revoke
                        </Button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </Table>
          </Tab>

          <Tab eventKey="sessions" title={`Active Sessions (${sessions.length})`}>
            <Table size="sm" hover responsive className="mb-0 align-middle">
              <thead>
                <tr>
                  <th>IP</th>
                  <th>User Agent</th>
                  <th>Last Seen</th>
                  <th style={{ width: '90px' }}></th>
                </tr>
              </thead>
              <tbody>
                {sessions.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="text-center text-secondary py-3">No active sessions found.</td>
                  </tr>
                ) : (
                  sessions.map((s) => (
                    <tr key={s.id}>
                      <td className="font-monospace small">
                        {s.ip_address || '-'}
                        {s.current && <Badge bg="danger" className="ms-2">Current</Badge>}
                      </td>
                      <td className="small text-secondary text-truncate" style={{ maxWidth: '240px' }} title={s.user_agent}>
                        {s.user_agent || '-'}
                      </td>
                      <td className="small text-secondary">{formatDate(s.last_seen_at)}</td>
                      <td className="text-end">
                        {!s.current && (
                          <Button size="sm" variant="outline-danger" onClick={() => handleRevokeSession(s.id)}>
                            Revoke
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </Table>
          </Tab>
        </Tabs>
      </Modal.Body>
      <Modal.Footer>
        <Button variant="outline-secondary" onClick={handleClose}>Close</Button>
      </Modal.Footer>
    </Modal>
  );
}
