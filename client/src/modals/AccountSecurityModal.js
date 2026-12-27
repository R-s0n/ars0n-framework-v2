import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  InlineConfirm,
  PanelHead,
  standardRowActions,
} from '../components/ui';
import { useAuth } from '../contexts/AuthContext';
import { passkeyBlocker, registerPasskey } from '../utils/authClient';
import { formatCount, formatTimestamp } from '../utils/formatters';

const CLIENT_TYPE_LABELS = {
  extension: 'Browser extension',
  mcp: 'MCP client',
  api: 'Command line',
};

export default function AccountSecurityModal({ show, handleClose, onHide }) {
  const closeFn = onHide || handleClose;
  const { user, isAdmin, refreshStatus } = useAuth();

  const [activeTab, setActiveTab] = useState('mfa');
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [busy, setBusy] = useState(false);

  // MFA & password
  const [enrollData, setEnrollData] = useState(null);
  const [mfaCode, setMfaCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState([]);
  const [confirmRegenRecovery, setConfirmRegenRecovery] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  // Passkeys
  const [passkeys, setPasskeys] = useState([]);
  const [passkeyLabel, setPasskeyLabel] = useState('');
  const [pendingDeletePasskey, setPendingDeletePasskey] = useState(null);

  // Tokens & pairing
  const [tokens, setTokens] = useState([]);
  const [createTokenOpen, setCreateTokenOpen] = useState(false);
  const [tokenName, setTokenName] = useState('');
  const [tokenClientType, setTokenClientType] = useState('mcp');
  const [tokenScopes, setTokenScopes] = useState(['mcp:read', 'mcp:hunt']);
  const [tokenExpiryDays, setTokenExpiryDays] = useState(90);
  const [createdToken, setCreatedToken] = useState(null);
  const [pendingRevokeToken, setPendingRevokeToken] = useState(null);
  const [pairCodeData, setPairCodeData] = useState(null);
  const [pairDeviceName, setPairDeviceName] = useState('Chrome Extension');

  // Active sessions
  const [sessions, setSessions] = useState([]);
  const [pendingRevokeSession, setPendingRevokeSession] = useState(null);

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
      setError(err.message || 'Could not load security settings.');
    }
  }, [show]);

  useEffect(() => {
    if (show) {
      setError('');
      setInfo('');
      setCreatedToken(null);
      setPairCodeData(null);
      setConfirmRegenRecovery(false);
      setPendingDeletePasskey(null);
      setPendingRevokeToken(null);
      setPendingRevokeSession(null);
      loadSecurityData();
    }
  }, [show, loadSecurityData]);

  const copyText = (text) => {
    navigator.clipboard?.writeText?.(text).then(() => setInfo('Copied to clipboard.')).catch(() => {});
  };

  const handleStartMFAEnroll = async () => {
    setError('');
    setInfo('');
    setBusy(true);
    try {
      const res = await fetch('/api/auth/mfa/enroll', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Could not start MFA enrollment.');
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
      if (!res.ok) throw new Error(data.message || 'Invalid authenticator code.');
      setRecoveryCodes(data.recovery_codes || []);
      setEnrollData(null);
      setMfaCode('');
      setInfo('Two-factor authentication enabled. Other active sessions were terminated.');
      await refreshStatus();
      await loadSecurityData();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmRegenRecovery = async () => {
    setError('');
    setInfo('');
    setBusy(true);
    try {
      const res = await fetch('/api/auth/mfa/recovery-codes', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Could not regenerate recovery codes.');
      setRecoveryCodes(data.recovery_codes || []);
      setConfirmRegenRecovery(false);
      setInfo('New recovery codes generated. Previous codes are now invalid.');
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
      if (!res.ok) throw new Error(data.message || 'Password update failed.');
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
      setInfo('Passkey registered.');
      await loadSecurityData();
    } catch (err) {
      setError(err.message || 'Passkey registration failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmDeletePasskey = async () => {
    if (!pendingDeletePasskey) return;
    setBusy(true);
    setError('');
    try {
      const res = await fetch(
        `/api/auth/webauthn/credentials/${encodeURIComponent(pendingDeletePasskey.id)}`,
        { method: 'DELETE' }
      );
      if (!res.ok) throw new Error('Could not remove passkey.');
      setPasskeys((prev) => prev.filter((p) => p.id !== pendingDeletePasskey.id));
      setPendingDeletePasskey(null);
      setInfo('Passkey removed.');
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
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
      if (!res.ok) throw new Error(data.message || 'Could not create token.');
      setCreatedToken(data);
      setTokenName('');
      setCreateTokenOpen(false);
      await loadSecurityData();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmRevokeToken = async () => {
    if (!pendingRevokeToken) return;
    setBusy(true);
    setError('');
    try {
      const res = await fetch(`/api/auth/tokens/${encodeURIComponent(pendingRevokeToken.id)}`, {
        method: 'DELETE',
      });
      if (!res.ok) throw new Error('Could not revoke token.');
      setTokens((prev) => prev.filter((t) => t.id !== pendingRevokeToken.id));
      setPendingRevokeToken(null);
      setInfo('Token revoked.');
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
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
      if (!res.ok) throw new Error(data.message || 'Could not generate pairing code.');
      setPairCodeData(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmRevokeSession = async () => {
    if (!pendingRevokeSession) return;
    setBusy(true);
    setError('');
    try {
      const res = await fetch(
        `/api/auth/sessions/${encodeURIComponent(pendingRevokeSession.id)}`,
        { method: 'DELETE' }
      );
      if (!res.ok) throw new Error('Could not revoke session.');
      setSessions((prev) => prev.filter((s) => s.id !== pendingRevokeSession.id));
      setPendingRevokeSession(null);
      setInfo('Session revoked.');
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const passkeyColumns = useMemo(
    () => [
      { key: 'label', label: 'Label', accessor: (pk) => pk.label || 'Passkey' },
      { key: 'created_at', label: 'Created', type: 'timestamp', render: (pk) => formatTimestamp(pk.created_at) },
      { key: 'last_used_at', label: 'Last used', type: 'timestamp', render: (pk) => (pk.last_used_at ? formatTimestamp(pk.last_used_at) : '-') },
    ],
    []
  );

  const passkeyRowActions = useMemo(
    () =>
      standardRowActions({
        onDelete: (pk) => setPendingDeletePasskey(pk),
        deleteLabel: 'Remove passkey',
      }),
    []
  );

  const tokenColumns = useMemo(
    () => [
      { key: 'name', label: 'Name' },
      {
        key: 'client_type',
        label: 'Client',
        render: (tok) => CLIENT_TYPE_LABELS[tok.client_type] || tok.client_type,
      },
      {
        key: 'created_at',
        label: 'Created',
        type: 'timestamp',
        render: (tok) => (tok.created_at ? formatTimestamp(tok.created_at) : '-'),
      },
      {
        key: 'last_used_at',
        label: 'Last used',
        type: 'timestamp',
        render: (tok) => (tok.last_used_at ? formatTimestamp(tok.last_used_at) : '-'),
      },
    ],
    []
  );

  const tokenRowActions = useMemo(
    () =>
      standardRowActions({
        onDelete: (tok) => setPendingRevokeToken(tok),
        deleteLabel: 'Revoke token',
      }),
    []
  );

  const sessionColumns = useMemo(
    () => [
      {
        key: 'ip_address',
        label: 'IP address',
        type: 'ip',
        render: (s) => (
          <div className="af-a5-inline">
            <code className="af-mono">{s.ip_address || '-'}</code>
            {s.current && <span className="af-a5-tag is-info">Current</span>}
          </div>
        ),
      },
      {
        key: 'user_agent',
        label: 'Browser / Client',
        render: (s) => s.user_agent || '-',
      },
      {
        key: 'last_seen_at',
        label: 'Last seen',
        type: 'timestamp',
        render: (s) => (s.last_seen_at ? formatTimestamp(s.last_seen_at) : '-'),
      },
    ],
    []
  );

  const sessionRowActions = useMemo(
    () => (s) =>
      s.current
        ? []
        : [
            {
              key: 'revoke',
              label: 'Revoke session',
              icon: 'bi-trash',
              tone: 'danger',
              onSelect: () => setPendingRevokeSession(s),
            },
          ],
    []
  );

  const lead = user
    ? `Signed in as ${user.display_name || user.email} (${user.email}) \u00b7 ${isAdmin ? 'Admin' : 'Member'}`
    : 'Manage two-factor authentication, passkeys, tokens, and sessions';

  const railItems = [
    { id: 'mfa', label: 'Two-factor and password' },
    { id: 'passkeys', label: 'Passkeys', count: passkeys.length },
    { id: 'tokens', label: 'Tokens', count: tokens.length },
    { id: 'sessions', label: 'Active sessions', count: sessions.length },
  ];

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="xl"
      bodyFlush
      title="Account security"
      dirty={[mfaCode, currentPassword, newPassword, confirmPassword, passkeyLabel, tokenName]
        .some((text) => text.trim() !== '')}
      lead={lead}
      closeInFooter
      footerMeta="Each panel saves on its own"
    >
      <div className="af-a9-layout">
        <nav className="af-a9-rail" aria-label="Account security sections">
          {railItems.map((item) => {
            const selected = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`af-a9-rail-item${selected ? ' is-selected' : ''}`}
                aria-current={selected ? 'page' : undefined}
                onClick={() => {
                  setActiveTab(item.id);
                  setError('');
                  setInfo('');
                }}
              >
                <span>{item.label}</span>
                {item.count !== undefined && (
                  <span className="af-config-rail-count af-tabular">
                    {formatCount(item.count)}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <section className="af-a9-panel">
          {error && <Callout tone="danger" compact>{error}</Callout>}
          {info && <Callout tone="success" compact>{info}</Callout>}

          {activeTab === 'mfa' && (
            <>
              <PanelHead
                title="Two-factor authentication"
                meta={user?.totp_enabled ? 'Enabled' : 'Not enabled'}
                actions={
                  <>
                    <Button tier="secondary" size="sm" disabled={busy} onClick={handleStartMFAEnroll}>
                      {user?.totp_enabled ? 'Rotate TOTP secret' : 'Set up TOTP'}
                    </Button>
                    {user?.totp_enabled && (
                      <Button
                        tier="secondary"
                        size="sm"
                        disabled={busy}
                        onClick={() => setConfirmRegenRecovery(true)}
                      >
                        Regenerate recovery codes
                      </Button>
                    )}
                  </>
                }
              />

              <InlineConfirm
                open={confirmRegenRecovery}
                tone="danger"
                title="Regenerate recovery codes?"
                body="This invalidates all previously issued recovery codes immediately."
                confirmLabel="Regenerate recovery codes"
                pending={busy}
                pendingLabel="Regenerating…"
                onCancel={() => {
                  if (busy) return;
                  setConfirmRegenRecovery(false);
                }}
                onConfirm={handleConfirmRegenRecovery}
              />

              {enrollData && (
                <div className="af-a5-card">
                  <div className="af-a5-split-head">
                    <strong className="af-a5-card-title">Authenticator setup</strong>
                    <Button tier="secondary" size="sm" onClick={() => copyText(enrollData.secret)}>
                      Copy secret
                    </Button>
                  </div>
                  {user?.totp_enabled && (
                    <div className="af-a5-hint">
                      Your current authenticator keeps working until you verify a code from the new one.
                    </div>
                  )}
                  <pre className="af-a5-well">{enrollData.secret}</pre>
                  <div className="af-a5-hint">otpauth URI</div>
                  <pre className="af-a5-well">{enrollData.uri}</pre>
                  <Form className="af-a5-inline" onSubmit={handleVerifyMFA}>
                    <Form.Control
                      size="sm"
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      style={{ maxWidth: '14rem' }}
                      placeholder="6-digit code"
                      value={mfaCode}
                      onChange={(e) => setMfaCode(e.target.value)}
                    />
                    <Button
                      type="submit"
                      tier="primary"
                      size="sm"
                      busy={busy}
                      disabled={busy || !mfaCode.trim()}
                    >
                      Verify and enable
                    </Button>
                  </Form>
                </div>
              )}

              {recoveryCodes.length > 0 && (
                <div className="af-a5-card">
                  <Callout tone="warning" compact>
                    Shown once. Save these single-use recovery codes before leaving this panel.
                  </Callout>
                  <div className="af-a9-recovery-grid">
                    {recoveryCodes.map((c) => (
                      <code key={c} className="af-a9-recovery-code">{c}</code>
                    ))}
                  </div>
                  <div>
                    <Button tier="secondary" size="sm" onClick={() => copyText(recoveryCodes.join('\n'))}>
                      Copy all codes
                    </Button>
                  </div>
                </div>
              )}

              <PanelHead
                title="Change password"
                lead="Updating your password revokes other active sessions."
              />
              <Form className="af-a5-stack" onSubmit={handleChangePassword}>
                <Form.Group controlId="acctCurPassword">
                  <Form.Label className="af-a5-muted mb-1">Current password</Form.Label>
                  <Form.Control
                    size="sm"
                    type="password"
                    required
                    autoComplete="current-password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                  />
                </Form.Group>
                <Form.Group controlId="acctNewPassword">
                  <Form.Label className="af-a5-muted mb-1">New password (min 12 characters)</Form.Label>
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
                <Form.Group controlId="acctConfirmPassword">
                  <Form.Label className="af-a5-muted mb-1">Confirm new password</Form.Label>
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
                <div className="af-a9-savebar">
                  <Button type="submit" tier="primary" size="md" busy={busy} disabled={busy}>
                    Update password
                  </Button>
                </div>
              </Form>
            </>
          )}

          {activeTab === 'passkeys' && (
            <>
              <PanelHead
                title="Passkeys"
                lead="Sign in with a hardware security key, Touch ID, or Windows Hello."
              />

              {passkeyBlocker() ? (
                <Callout tone="warning" compact>
                  {passkeyBlocker()}
                </Callout>
              ) : (
                <Form className="af-a5-add-bar" onSubmit={handleRegisterPasskey}>
                  <div style={{ flex: '1 1 16rem' }}>
                    <Form.Label htmlFor="af-pk-label" className="af-a5-muted mb-1">
                      Passkey label
                    </Form.Label>
                    <Form.Control
                      id="af-pk-label"
                      size="sm"
                      type="text"
                      placeholder="e.g. MacBook Touch ID, YubiKey 5"
                      value={passkeyLabel}
                      onChange={(e) => setPasskeyLabel(e.target.value)}
                    />
                  </div>
                  <Button type="submit" tier="primary" size="sm" busy={busy} disabled={busy}>
                    Register passkey
                  </Button>
                </Form>
              )}

              <InlineConfirm
                open={Boolean(pendingDeletePasskey)}
                tone="danger"
                title={
                  pendingDeletePasskey
                    ? `Remove passkey "${pendingDeletePasskey.label || 'Passkey'}"?`
                    : ''
                }
                body="This passkey will no longer sign you in."
                confirmLabel="Remove passkey"
                pending={busy}
                pendingLabel="Removing…"
                onCancel={() => {
                  if (busy) return;
                  setPendingDeletePasskey(null);
                }}
                onConfirm={handleConfirmDeletePasskey}
              />

              <DataTable
                columns={passkeyColumns}
                rows={passkeys}
                rowKey={(pk) => String(pk.id)}
                filter={false}
                rowActions={passkeyRowActions}
                persist={false}
                emptyTitle="No passkeys registered"
                emptyDescription="Register a hardware key or device biometric above."
              />
            </>
          )}

          {activeTab === 'tokens' && (
            <>
              <PanelHead
                title="Tokens"
                lead="For clients that act as you: the browser extension, MCP clients and scripts. A token shows only its name after you create it."
                actions={
                  <Button
                    tier="primary"
                    size="sm"
                    icon="bi-plus-lg"
                    onClick={() => setCreateTokenOpen((v) => !v)}
                  >
                    Create a token
                  </Button>
                }
              />

              {createdToken && (
                <div className="af-a5-card">
                  <Callout tone="warning" compact>
                    Shown once. Copy this token now; it cannot be displayed again.
                  </Callout>
                  <pre className="af-a5-well">{createdToken.token}</pre>
                  <div>
                    <Button tier="secondary" size="sm" onClick={() => copyText(createdToken.token)}>
                      Copy token
                    </Button>
                  </div>
                </div>
              )}

              {createTokenOpen && (
                <Form className="af-a5-card" onSubmit={handleCreateToken}>
                  <strong className="af-a5-card-title">Create scoped token</strong>
                  <div className="af-a5-form-grid">
                    <div>
                      <Form.Label className="af-a5-hint mb-1">Name</Form.Label>
                      <Form.Control
                        size="sm"
                        type="text"
                        placeholder="e.g. Claude MCP"
                        value={tokenName}
                        onChange={(e) => setTokenName(e.target.value)}
                      />
                    </div>
                    <div>
                      <Form.Label className="af-a5-hint mb-1">Client</Form.Label>
                      <Form.Select
                        size="sm"
                        value={tokenClientType}
                        onChange={(e) => handleClientTypeChange(e.target.value)}
                      >
                        <option value="mcp">MCP client</option>
                        <option value="api">Command line</option>
                        <option value="extension">Browser extension</option>
                      </Form.Select>
                    </div>
                    <div>
                      <Form.Label className="af-a5-hint mb-1">Expires in (days)</Form.Label>
                      <Form.Control
                        size="sm"
                        type="number"
                        min={1}
                        max={365}
                        value={tokenExpiryDays}
                        onChange={(e) => setTokenExpiryDays(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="af-a5-inline">
                    {(scopeChoicesByClient[tokenClientType] || []).map((scope) => (
                      <Form.Check
                        key={scope}
                        type="checkbox"
                        id={`scope-${scope}`}
                        className="af-a5-muted"
                        label={<code>{scope}</code>}
                        checked={tokenScopes.includes(scope)}
                        onChange={() => toggleScope(scope)}
                      />
                    ))}
                  </div>
                  <div className="af-a5-inline">
                    <Button
                      type="submit"
                      tier="primary"
                      size="sm"
                      busy={busy}
                      disabled={busy || tokenScopes.length === 0}
                    >
                      Create token
                    </Button>
                    <Button tier="link" size="sm" onClick={() => setCreateTokenOpen(false)}>
                      Cancel
                    </Button>
                  </div>
                </Form>
              )}

              <div className="af-a5-card">
                <strong className="af-a5-card-title">Browser extension pairing code</strong>
                <div className="af-a5-hint">
                  Generate a 5-minute pairing code and paste it into the Chrome extension under Connection Settings.
                </div>
                <div className="af-a5-inline">
                  <Form.Control
                    size="sm"
                    style={{ flex: '1 1 14rem' }}
                    placeholder="Device label (e.g. Work Laptop Chrome)"
                    value={pairDeviceName}
                    onChange={(e) => setPairDeviceName(e.target.value)}
                  />
                  <Button
                    tier="secondary"
                    size="sm"
                    busy={busy}
                    disabled={busy}
                    onClick={handleCreateExtensionPairCode}
                  >
                    Generate pairing code
                  </Button>
                </div>
                {pairCodeData && (
                  <div className="af-a5-stack">
                    <Callout tone="warning" compact>
                      Shown once. Expires at {formatTimestamp(pairCodeData.expires_at)}.
                    </Callout>
                    <pre className="af-a5-well">{pairCodeData.pair_code}</pre>
                    <div>
                      <Button tier="secondary" size="sm" onClick={() => copyText(pairCodeData.pair_code)}>
                        Copy code
                      </Button>
                    </div>
                  </div>
                )}
              </div>

              <InlineConfirm
                open={Boolean(pendingRevokeToken)}
                tone="danger"
                title={pendingRevokeToken ? `Revoke token "${pendingRevokeToken.name}"?` : ''}
                body="Clients using this token will lose access immediately."
                confirmLabel="Revoke token"
                pending={busy}
                pendingLabel="Revoking…"
                onCancel={() => {
                  if (busy) return;
                  setPendingRevokeToken(null);
                }}
                onConfirm={handleConfirmRevokeToken}
              />

              <DataTable
                columns={tokenColumns}
                rows={tokens}
                rowKey={(tok) => String(tok.id)}
                filter={false}
                rowActions={tokenRowActions}
                persist={false}
                emptyTitle="No active tokens"
                emptyDescription="Create a token above for MCP clients, scripts, or the browser extension."
              />
            </>
          )}

          {activeTab === 'sessions' && (
            <>
              <PanelHead
                title="Active sessions"
                lead="Browser sessions currently signed in to your account."
              />

              <InlineConfirm
                open={Boolean(pendingRevokeSession)}
                tone="danger"
                title="Revoke this session?"
                body="That browser will be signed out immediately."
                confirmLabel="Revoke session"
                pending={busy}
                pendingLabel="Revoking…"
                onCancel={() => {
                  if (busy) return;
                  setPendingRevokeSession(null);
                }}
                onConfirm={handleConfirmRevokeSession}
              />

              <DataTable
                columns={sessionColumns}
                rows={sessions}
                rowKey={(s) => String(s.id)}
                filter={false}
                rowActions={sessionRowActions}
                persist={false}
                emptyTitle="No active sessions"
                emptyDescription="Only your current session is active."
              />
            </>
          )}
        </section>
      </div>
    </AppModal>
  );
}
