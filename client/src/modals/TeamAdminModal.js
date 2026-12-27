import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  InlineConfirm,
  PanelHead,
} from '../components/ui';
import { useAuth } from '../contexts/AuthContext';
import { formatCount, formatTimestamp } from '../utils/formatters';

export default function TeamAdminModal({ show, handleClose, onHide }) {
  const closeFn = onHide || handleClose;
  const { user, isAdmin } = useAuth();

  const [activeTab, setActiveTab] = useState('users');
  const [users, setUsers] = useState([]);
  const [invites, setInvites] = useState([]);
  const [auditEvents, setAuditEvents] = useState([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  // Invite form
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState('member');
  const [inviteHours, setInviteHours] = useState(72);
  const [createdInvite, setCreatedInvite] = useState(null);

  // The password of a reset, shown once
  const [newPassword, setNewPassword] = useState(null);

  // Confirm state for destructive / privilege actions
  const [pendingAction, setPendingAction] = useState(null);

  // Audit filters
  const [actorFilter, setActorFilter] = useState('');
  const [actionFilter, setActionFilter] = useState('');

  const loadAll = useCallback(async () => {
    if (!show || !isAdmin) return;
    setLoading(true);
    setError('');
    try {
      const [uRes, iRes, aRes] = await Promise.all([
        fetch('/api/admin/users'),
        fetch('/api/admin/invites'),
        fetch('/api/admin/audit-log?limit=150'),
      ]);
      if (uRes.ok) {
        const d = await uRes.json();
        setUsers(d.users || []);
      }
      if (iRes.ok) {
        const d = await iRes.json();
        setInvites(d.invites || []);
      }
      if (aRes.ok) {
        const d = await aRes.json();
        setAuditEvents(d.events || []);
      }
    } catch (err) {
      setError(err.message || 'Could not load team administration data.');
    } finally {
      setLoading(false);
    }
  }, [show, isAdmin]);

  useEffect(() => {
    if (show) {
      setError('');
      setInfo('');
      setCreatedInvite(null);
      setNewPassword(null);
      setPendingAction(null);
      loadAll();
    }
  }, [show, loadAll]);

  const copyText = (text) => {
    navigator.clipboard?.writeText?.(text).then(() => setInfo('Copied to clipboard.')).catch(() => {});
  };

  const handleUpdateUser = async (targetUser, patch) => {
    setBusy(true);
    setError('');
    setInfo('');
    try {
      const res = await fetch(`/api/admin/users/${encodeURIComponent(targetUser.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Could not update user.');
      setInfo(`Updated ${targetUser.email}.`);
      setPendingAction(null);
      await loadAll();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleResetUser = async (targetUser, what) => {
    setBusy(true);
    setError('');
    setInfo('');
    setNewPassword(null);
    try {
      const res = await fetch(`/api/admin/users/${encodeURIComponent(targetUser.id)}/reset-${what}`, {
        method: 'POST',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Could not reset this account.');
      if (data.password) {
        setNewPassword({ email: targetUser.email, password: data.password });
      } else {
        setInfo(`Two-factor is off for ${targetUser.email}.`);
      }
      setPendingAction(null);
      await loadAll();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateInvite = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    setInfo('');
    try {
      const res = await fetch('/api/admin/invites', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: inviteEmail.trim(),
          role: inviteRole,
          expires_hours: Number(inviteHours) || 72,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Could not create invite.');
      setCreatedInvite(data);
      setInviteEmail('');
      await loadAll();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeInvite = async (invite) => {
    setBusy(true);
    setError('');
    try {
      const res = await fetch(`/api/admin/invites/${encodeURIComponent(invite.id)}`, {
        method: 'DELETE',
      });
      if (!res.ok) throw new Error('Could not revoke invite.');
      setInvites((prev) => prev.filter((inv) => inv.id !== invite.id));
      setPendingAction(null);
      setInfo('Invite revoked.');
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmPending = () => {
    if (!pendingAction) return;
    if (pendingAction.kind === 'role') {
      handleUpdateUser(pendingAction.target, { role: pendingAction.nextRole });
    } else if (pendingAction.kind === 'disable') {
      handleUpdateUser(pendingAction.target, { disabled: true });
    } else if (pendingAction.kind === 'reset-password') {
      handleResetUser(pendingAction.target, 'password');
    } else if (pendingAction.kind === 'reset-two-factor') {
      handleResetUser(pendingAction.target, 'two-factor');
    } else if (pendingAction.kind === 'revoke-invite') {
      handleRevokeInvite(pendingAction.invite);
    }
  };

  const userColumns = useMemo(
    () => [
      {
        key: 'email',
        label: 'User',
        accessor: (u) => u.display_name || u.email,
        render: (u) => (
          <div>
            <div>{u.display_name || u.email}</div>
            {u.display_name && <div className="af-a5-hint">{u.email}</div>}
          </div>
        ),
      },
      {
        key: 'role',
        label: 'Role',
        render: (u) => (
          <span className={`af-a5-tag${u.role === 'admin' ? ' is-info' : ''}`}>{u.role}</span>
        ),
      },
      {
        key: 'totp_enabled',
        label: 'MFA',
        accessor: (u) => (u.totp_enabled ? 'TOTP' : 'Off'),
        render: (u) => (
          <span className={`af-a5-tag${u.totp_enabled ? ' is-success' : ''}`}>
            {u.totp_enabled ? 'TOTP' : 'Off'}
          </span>
        ),
      },
      {
        key: 'disabled',
        label: 'Status',
        accessor: (u) => (u.disabled ? 'Disabled' : 'Active'),
        render: (u) => (
          <span className={`af-a5-tag${u.disabled ? ' is-warning' : ' is-success'}`}>
            {u.disabled ? 'Disabled' : 'Active'}
          </span>
        ),
      },
      {
        key: 'created_at',
        label: 'Created',
        type: 'timestamp',
        render: (u) => formatTimestamp(u.created_at),
      },
    ],
    []
  );

  const userRowActions = useCallback(
    (u) => {
      if (user && user.id === u.id) return [];
      const items = [];
      if (u.role === 'admin') {
        items.push({
          key: 'demote',
          label: 'Demote to member',
          tone: 'danger',
          onSelect: () =>
            setPendingAction({
              kind: 'role',
              target: u,
              nextRole: 'member',
              tone: 'danger',
              title: `Demote ${u.email} to member?`,
              body: 'They will lose admin access to workspace settings, users, and database import/export.',
              confirmLabel: 'Demote user',
            }),
        });
      } else {
        items.push({
          key: 'make-admin',
          label: 'Make admin',
          onSelect: () =>
            setPendingAction({
              kind: 'role',
              target: u,
              nextRole: 'admin',
              tone: 'primary',
              title: `Make ${u.email} an admin?`,
              body: 'Admins can manage all users, API keys, MCP secrets, and database exports.',
              confirmLabel: 'Make admin',
            }),
        });
      }
      items.push({
        key: 'reset-password',
        label: 'Reset password',
        onSelect: () =>
          setPendingAction({
            kind: 'reset-password',
            target: u,
            tone: 'danger',
            title: `Reset the password of ${u.email}?`,
            body: 'You get a new password to pass on. Their old password stops working and they are signed out everywhere.',
          }),
      });
      if (u.totp_enabled) {
        items.push({
          key: 'reset-two-factor',
          label: 'Reset two-factor',
          onSelect: () =>
            setPendingAction({
              kind: 'reset-two-factor',
              target: u,
              tone: 'danger',
              title: `Reset two-factor for ${u.email}?`,
              body: 'Their authenticator app and recovery codes stop working and they are signed out everywhere. They can set up a new authenticator after signing in.',
            }),
        });
      }
      if (u.disabled) {
        items.push({
          key: 'enable',
          label: 'Re-enable user',
          onSelect: () => handleUpdateUser(u, { disabled: false }),
        });
      } else {
        items.push({
          key: 'disable',
          label: 'Disable user',
          tone: 'danger',
          onSelect: () =>
            setPendingAction({
              kind: 'disable',
              target: u,
              tone: 'danger',
              title: `Disable ${u.email}?`,
              body: 'Their active sessions will stop working until re-enabled.',
              confirmLabel: 'Disable user',
            }),
        });
      }
      return items;
    },
    [user]
  );

  const inviteColumns = useMemo(
    () => [
      {
        key: 'email',
        label: 'Email lock',
        accessor: (inv) => inv.email || 'Any email',
        render: (inv) => inv.email || <span className="af-cell-muted">Any email</span>,
      },
      {
        key: 'role',
        label: 'Role',
        render: (inv) => <span className="af-a5-tag">{inv.role}</span>,
      },
      {
        key: 'status',
        label: 'Status',
        accessor: (inv) => (inv.used_at ? 'Accepted' : inv.expired ? 'Expired' : 'Pending'),
        render: (inv) => (
          <span
            className={`af-a5-tag${inv.used_at ? ' is-success' : inv.expired ? '' : ' is-info'}`}
          >
            {inv.used_at ? 'Accepted' : inv.expired ? 'Expired' : 'Pending'}
          </span>
        ),
      },
      {
        key: 'expires_at',
        label: 'Expires',
        type: 'timestamp',
        render: (inv) => formatTimestamp(inv.expires_at),
      },
    ],
    []
  );

  const inviteRowActions = useCallback(
    (inv) =>
      inv.used_at
        ? []
        : [
            {
              key: 'revoke',
              label: 'Revoke invite',
              icon: 'bi-trash',
              tone: 'danger',
              onSelect: () =>
                setPendingAction({
                  kind: 'revoke-invite',
                  invite: inv,
                  tone: 'danger',
                  title: `Revoke invite for ${inv.email || 'any email'}?`,
                  body: 'The invite link will stop working immediately.',
                  confirmLabel: 'Revoke invite',
                }),
            },
          ],
    []
  );

  const actorOptions = useMemo(() => {
    const counts = new Map();
    for (const ev of auditEvents) {
      const actor = ev.actor_email || ev.actor_user_id || '';
      if (actor) counts.set(actor, (counts.get(actor) || 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [auditEvents]);

  const actionOptions = useMemo(() => {
    const counts = new Map();
    for (const ev of auditEvents) {
      if (ev.action) counts.set(ev.action, (counts.get(ev.action) || 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [auditEvents]);

  const filteredAuditEvents = useMemo(() => {
    return auditEvents.filter((ev) => {
      const actor = ev.actor_email || ev.actor_user_id || '';
      if (actorFilter && actor !== actorFilter) return false;
      if (actionFilter && ev.action !== actionFilter) return false;
      return true;
    });
  }, [auditEvents, actorFilter, actionFilter]);

  const auditFacets = useMemo(
    () => [
      {
        key: 'actor',
        label: 'Actor',
        kind: 'select',
        value: actorFilter,
        onChange: setActorFilter,
        options: [
          { value: '', label: 'Any actor' },
          ...actorOptions.map(([a, n]) => ({ value: a, label: a, count: n })),
        ],
      },
      {
        key: 'action',
        label: 'Action',
        kind: 'select',
        value: actionFilter,
        onChange: setActionFilter,
        options: [
          { value: '', label: 'Any action' },
          ...actionOptions.map(([a, n]) => ({ value: a, label: a, count: n })),
        ],
      },
    ],
    [actorFilter, actorOptions, actionFilter, actionOptions]
  );

  const auditColumns = useMemo(
    () => [
      {
        key: 'created_at',
        label: 'Time',
        type: 'timestamp',
        render: (ev) => formatTimestamp(ev.created_at),
      },
      {
        key: 'actor',
        label: 'Actor',
        accessor: (ev) => ev.actor_email || ev.actor_user_id || '-',
      },
      {
        key: 'action',
        label: 'Action',
        type: 'text',
        mono: true,
      },
      {
        key: 'resource',
        label: 'Resource',
        accessor: (ev) =>
          ev.resource_type
            ? `${ev.resource_type}${ev.resource_id ? `:${ev.resource_id.slice(0, 8)}` : ''}`
            : '-',
      },
      {
        key: 'ip_address',
        label: 'IP',
        type: 'ip',
      },
    ],
    []
  );

  if (!isAdmin) return null;

  const inviteURL = createdInvite
    ? `${window.location.origin}/invite?token=${encodeURIComponent(createdInvite.invite_token)}`
    : '';

  const railItems = [
    { id: 'users', label: 'Users', count: users.length },
    { id: 'invites', label: 'Invites', count: invites.length },
    { id: 'audit', label: 'Audit log', count: auditEvents.length },
  ];

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="xl"
      bodyFlush
      title="Team and audit log"
      dirty={inviteEmail.trim() !== ''}
      lead="Manage workspace members, collaborator invites, and audit history."
      headerActions={
        <Button
          tier="icon"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh admin data"
          disabled={loading}
          onClick={loadAll}
        />
      }
      closeInFooter
      footerMeta="Each panel saves on its own"
    >
      <div className="af-a9-layout">
        <nav className="af-a9-rail" aria-label="Team administration sections">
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
                  setPendingAction(null);
                  setNewPassword(null);
                }}
              >
                <span>{item.label}</span>
                <span className="af-config-rail-count af-tabular">
                  {formatCount(item.count)}
                </span>
              </button>
            );
          })}
        </nav>

        <section className="af-a9-panel">
          {error && <Callout tone="danger" compact>{error}</Callout>}
          {info && <Callout tone="success" compact>{info}</Callout>}

          <InlineConfirm
            open={Boolean(pendingAction && pendingAction.tone === 'primary')}
            tone="primary"
            title={pendingAction?.title || ''}
            body={pendingAction?.body || ''}
            confirmLabel="Make admin"
            pending={busy}
            onCancel={() => {
              if (busy) return;
              setPendingAction(null);
            }}
            onConfirm={handleConfirmPending}
          />
          <InlineConfirm
            open={Boolean(pendingAction && pendingAction.kind === 'role' && pendingAction.tone === 'danger')}
            tone="danger"
            title={pendingAction?.title || ''}
            body={pendingAction?.body || ''}
            confirmLabel="Demote user"
            pending={busy}
            onCancel={() => {
              if (busy) return;
              setPendingAction(null);
            }}
            onConfirm={handleConfirmPending}
          />
          <InlineConfirm
            open={Boolean(pendingAction && pendingAction.kind === 'disable')}
            tone="danger"
            title={pendingAction?.title || ''}
            body={pendingAction?.body || ''}
            confirmLabel="Disable user"
            pending={busy}
            onCancel={() => {
              if (busy) return;
              setPendingAction(null);
            }}
            onConfirm={handleConfirmPending}
          />
          <InlineConfirm
            open={Boolean(pendingAction && pendingAction.kind === 'reset-password')}
            tone="danger"
            title={pendingAction?.title || ''}
            body={pendingAction?.body || ''}
            confirmLabel="Reset password"
            pending={busy}
            onCancel={() => {
              if (busy) return;
              setPendingAction(null);
            }}
            onConfirm={handleConfirmPending}
          />
          <InlineConfirm
            open={Boolean(pendingAction && pendingAction.kind === 'reset-two-factor')}
            tone="danger"
            title={pendingAction?.title || ''}
            body={pendingAction?.body || ''}
            confirmLabel="Reset two-factor"
            pending={busy}
            onCancel={() => {
              if (busy) return;
              setPendingAction(null);
            }}
            onConfirm={handleConfirmPending}
          />
          <InlineConfirm
            open={Boolean(pendingAction && pendingAction.kind === 'revoke-invite')}
            tone="danger"
            title={pendingAction?.title || ''}
            body={pendingAction?.body || ''}
            confirmLabel="Revoke invite"
            pending={busy}
            onCancel={() => {
              if (busy) return;
              setPendingAction(null);
            }}
            onConfirm={handleConfirmPending}
          />

          {activeTab === 'users' && (
            <>
              <PanelHead
                title="Users"
                lead="Promote or demote admins, disable accounts, and let people back in."
              />
              {newPassword && (
                <div className="af-a5-stack">
                  <Callout tone="warning" compact>
                    Shown once. This is the new password for {newPassword.email}. Ask them to change it after signing in.
                  </Callout>
                  <pre className="af-a5-well">{newPassword.password}</pre>
                  <div>
                    <Button tier="secondary" size="sm" onClick={() => copyText(newPassword.password)}>
                      Copy password
                    </Button>
                  </div>
                </div>
              )}
              <DataTable
                columns={userColumns}
                rows={users}
                rowKey={(u) => String(u.id)}
                filter={false}
                rowActions={userRowActions}
                status={loading ? 'loading' : 'ready'}
                persist={false}
              />
            </>
          )}

          {activeTab === 'invites' && (
            <>
              <PanelHead
                title="Invites"
                lead="Generate single-use invite links for collaborators."
              />

              <Form className="af-a5-card" onSubmit={handleCreateInvite}>
                <div className="af-a5-form-grid">
                  <div>
                    <Form.Label className="af-a5-hint mb-1">Lock to email (optional)</Form.Label>
                    <Form.Control
                      size="sm"
                      type="email"
                      placeholder="teammate@example.com (blank = any email)"
                      value={inviteEmail}
                      onChange={(e) => setInviteEmail(e.target.value)}
                    />
                  </div>
                  <div>
                    <Form.Label className="af-a5-hint mb-1">Role</Form.Label>
                    <Form.Select
                      size="sm"
                      value={inviteRole}
                      onChange={(e) => setInviteRole(e.target.value)}
                    >
                      <option value="member">Member (collaborator)</option>
                      <option value="admin">Admin (full control)</option>
                    </Form.Select>
                  </div>
                  <div>
                    <Form.Label className="af-a5-hint mb-1">Expires (hours)</Form.Label>
                    <Form.Control
                      size="sm"
                      type="number"
                      min={1}
                      max={168}
                      value={inviteHours}
                      onChange={(e) => setInviteHours(e.target.value)}
                    />
                  </div>
                </div>
                <div>
                  <Button type="submit" tier="primary" size="sm" busy={busy} disabled={busy}>
                    Create invite
                  </Button>
                </div>

                {createdInvite && (
                  <div className="af-a5-stack">
                    <Callout tone="warning" compact>
                      Shown once. Share this single-use invite link with your collaborator.
                    </Callout>
                    <pre className="af-a5-well">{inviteURL}</pre>
                    <div>
                      <Button tier="secondary" size="sm" onClick={() => copyText(inviteURL)}>
                        Copy link
                      </Button>
                    </div>
                  </div>
                )}
              </Form>

              <DataTable
                columns={inviteColumns}
                rows={invites}
                rowKey={(inv) => String(inv.id)}
                filter={false}
                rowActions={inviteRowActions}
                status={loading ? 'loading' : 'ready'}
                persist={false}
                emptyTitle="No invites yet"
                emptyDescription="Create an invite link above to onboard teammates."
              />
            </>
          )}

          {activeTab === 'audit' && (
            <>
              <PanelHead
                title="Audit log"
                lead="Select an event to inspect its full metadata."
              />
              <DataTable
                tableId="team-admin-audit-log"
                noun={{ one: 'event', many: 'events' }}
                columns={auditColumns}
                rows={filteredAuditEvents}
                rowKey={(ev) => String(ev.id)}
                filter={{ preset: 'faceted', facets: auditFacets }}
                searchable
                searchPlaceholder="Filter audit log…"
                hasExternalFilters={Boolean(actorFilter || actionFilter)}
                onClearExternalFilters={() => {
                  setActorFilter('');
                  setActionFilter('');
                }}
                exportable
                exportFilename="audit-log"
                status={loading ? 'loading' : 'ready'}
                maxHeight="48vh"
                detail={{
                  render: (ev) => ({
                    title: ev.action || 'Audit event',
                    facts: [
                      { label: 'Time', value: formatTimestamp(ev.created_at) },
                      { label: 'Actor', value: ev.actor_email || ev.actor_user_id || '-' },
                      { label: 'Resource type', value: ev.resource_type || '-' },
                      { label: 'Resource ID', value: ev.resource_id || '-' },
                      { label: 'IP address', value: ev.ip_address || '-' },
                    ],
                    blocks:
                      ev.metadata && Object.keys(ev.metadata).length > 0
                        ? [
                            {
                              kind: 'code',
                              title: 'Metadata',
                              text: JSON.stringify(ev.metadata, null, 2),
                            },
                          ]
                        : [],
                  }),
                }}
                emptyTitle="No audit events recorded"
                emptyDescription="Administrative and authentication events appear here."
              />
            </>
          )}
        </section>
      </div>
    </AppModal>
  );
}
