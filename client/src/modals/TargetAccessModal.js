import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  InlineConfirm,
  LoadingState,
  SegmentedControl,
} from '../components/ui';
import { formatCount } from '../utils/formatters';

export default function TargetAccessModal({ show, handleClose, onHide, target, onUpdated }) {
  const closeFn = onHide || handleClose;

  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  const [access, setAccess] = useState(null);
  const [collaborators, setCollaborators] = useState([]);
  const [selectedUserId, setSelectedUserId] = useState('');
  const [selectedRole, setSelectedRole] = useState('editor');
  const [pendingRemove, setPendingRemove] = useState(null);

  const loadAccess = useCallback(async () => {
    if (!show || !target || !target.id) return;
    setLoading(true);
    setError('');
    try {
      const [accRes, usersRes] = await Promise.all([
        fetch(`/api/scopetarget/${encodeURIComponent(target.id)}/access`),
        fetch('/api/users/collaborators'),
      ]);
      if (!accRes.ok) {
        const d = await accRes.json().catch(() => ({}));
        throw new Error(d.message || 'Could not load target access settings.');
      }
      const accData = await accRes.json();
      setAccess(accData);
      if (usersRes.ok) {
        const uData = await usersRes.json();
        setCollaborators(uData.users || []);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [show, target]);

  useEffect(() => {
    if (show) {
      setInfo('');
      setError('');
      setSelectedUserId('');
      setPendingRemove(null);
      loadAccess();
    }
  }, [show, loadAccess]);

  const handleVisibilityChange = async (nextVis) => {
    if (!target?.id || !access || access.visibility === nextVis) return;
    setSaving(true);
    setError('');
    setInfo('');
    try {
      const res = await fetch(`/api/scopetarget/${encodeURIComponent(target.id)}/access`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ visibility: nextVis }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Could not update visibility.');
      setAccess((prev) => (prev ? { ...prev, visibility: nextVis } : prev));
      setInfo(`Target visibility updated to ${nextVis}.`);
      onUpdated?.();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const handleAddMember = async (e) => {
    e.preventDefault();
    if (!target?.id || !selectedUserId) return;
    setSaving(true);
    setError('');
    setInfo('');
    try {
      const res = await fetch(`/api/scopetarget/${encodeURIComponent(target.id)}/members`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ user_id: selectedUserId, access_role: selectedRole }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Could not add collaborator.');
      setSelectedUserId('');
      setInfo('Collaborator access updated.');
      await loadAccess();
      onUpdated?.();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const handleChangeMemberRole = useCallback(
    async (member, nextRole) => {
      if (!target?.id) return;
      setSaving(true);
      setError('');
      try {
        const res = await fetch(`/api/scopetarget/${encodeURIComponent(target.id)}/members`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ user_id: member.user_id, access_role: nextRole }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.message || 'Could not update role.');
        setInfo(`Updated ${member.email} to ${nextRole}.`);
        await loadAccess();
      } catch (err) {
        setError(err.message);
      } finally {
        setSaving(false);
      }
    },
    [target, loadAccess]
  );

  const handleConfirmRemove = async () => {
    if (!target?.id || !pendingRemove) return;
    setSaving(true);
    setError('');
    try {
      const res = await fetch(
        `/api/scopetarget/${encodeURIComponent(target.id)}/members/${encodeURIComponent(pendingRemove.user_id)}`,
        { method: 'DELETE' }
      );
      if (!res.ok) throw new Error('Could not remove collaborator.');
      setInfo(`Removed ${pendingRemove.email}.`);
      setPendingRemove(null);
      await loadAccess();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const canManage = Boolean(access && access.can_manage);
  const members = useMemo(() => access?.members || [], [access]);

  const columns = useMemo(() => {
    const base = [
      {
        key: 'email',
        label: 'Collaborator',
        accessor: (m) => m.display_name || m.email,
        render: (m) => (
          <div>
            <div>{m.display_name || m.email}</div>
            {m.display_name && <div className="af-a5-hint">{m.email}</div>}
          </div>
        ),
      },
      {
        key: 'access_role',
        label: 'Access role',
        render: (m) =>
          canManage ? (
            <Form.Select
              size="sm"
              aria-label={`Access role for ${m.email}`}
              style={{ maxWidth: '10rem' }}
              value={m.access_role}
              disabled={saving}
              onChange={(e) => handleChangeMemberRole(m, e.target.value)}
            >
              <option value="viewer">Viewer</option>
              <option value="editor">Editor</option>
              <option value="owner">Owner</option>
            </Form.Select>
          ) : (
            <span className="af-a5-tag">{m.access_role}</span>
          ),
      },
    ];
    if (canManage) {
      base.push({
        key: 'actions',
        label: 'Action',
        sortable: false,
        align: 'right',
        render: (m) => (
          <Button
            tier="secondary"
            size="sm"
            disabled={saving}
            onClick={() => setPendingRemove(m)}
          >
            Remove
          </Button>
        ),
      });
    }
    return base;
  }, [canManage, saving, handleChangeMemberRole]);

  const footerMeta = access
    ? `${access.visibility === 'restricted' ? 'Restricted' : 'Workspace shared'} \u00b7 ${formatCount(members.length)} ${members.length === 1 ? 'member' : 'members'}`
    : null;

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="lg"
      title="Manage target access"
      lead={target?.scope_target || 'Control who can view or scan this scope target'}
      closeInFooter
      footerMeta={footerMeta}
    >
      <div className="af-a5-stack">
        {error && <Callout tone="danger" compact>{error}</Callout>}
        {info && <Callout tone="info" compact>{info}</Callout>}

        {loading || !access ? (
          <LoadingState label="Loading target access\u2026" />
        ) : (
          <>
            <div className="af-a5-card">
              <div className="af-a5-card-head">
                <div>
                  <strong className="af-a5-card-title">Visibility</strong>
                  <div className="af-a5-hint">
                    Creator: {access.creator_email || 'Workspace admin'}
                  </div>
                </div>
                <span className={`af-a5-tag${access.visibility === 'restricted' ? ' is-warning' : ' is-success'}`}>
                  {access.visibility === 'restricted' ? 'Restricted' : 'Workspace shared'}
                </span>
              </div>

              <SegmentedControl
                ariaLabel="Target visibility"
                value={access.visibility}
                onChange={handleVisibilityChange}
                disabled={!canManage || saving}
                options={[
                  { value: 'workspace', label: 'Workspace (all members)' },
                  { value: 'restricted', label: 'Restricted (listed members & admins)' },
                ]}
              />

              {!canManage && (
                <div className="af-a5-hint">
                  Only the target creator or an instance admin can change visibility or members.
                </div>
              )}
            </div>

            {canManage && (
              <Form className="af-a5-add-bar" onSubmit={handleAddMember}>
                <div style={{ flex: '2 1 14rem' }}>
                  <Form.Label htmlFor="af-target-access-user" className="af-a5-muted mb-1">
                    Collaborator
                  </Form.Label>
                  <Form.Select
                    id="af-target-access-user"
                    size="sm"
                    value={selectedUserId}
                    onChange={(e) => setSelectedUserId(e.target.value)}
                  >
                    <option value="">Select teammate\u2026</option>
                    {collaborators.map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.display_name ? `${u.display_name} (${u.email})` : u.email}
                      </option>
                    ))}
                  </Form.Select>
                </div>
                <div style={{ flex: '1 1 10rem' }}>
                  <Form.Label htmlFor="af-target-access-role" className="af-a5-muted mb-1">
                    Access role
                  </Form.Label>
                  <Form.Select
                    id="af-target-access-role"
                    size="sm"
                    value={selectedRole}
                    onChange={(e) => setSelectedRole(e.target.value)}
                  >
                    <option value="editor">Editor (read &amp; scan)</option>
                    <option value="viewer">Viewer (read only)</option>
                    <option value="owner">Owner (manage access)</option>
                  </Form.Select>
                </div>
                <Button
                  type="submit"
                  tier="primary"
                  size="sm"
                  busy={saving}
                  busyLabel="Saving\u2026"
                  disabled={!selectedUserId || saving}
                >
                  Save access
                </Button>
              </Form>
            )}

            <InlineConfirm
              open={Boolean(pendingRemove)}
              tone="danger"
              title={pendingRemove ? `Remove ${pendingRemove.email}?` : ''}
              body="They will lose explicit access to this scope target."
              confirmLabel="Remove collaborator"
              pending={saving}
              pendingLabel="Removing\u2026"
              onCancel={() => {
                if (saving) return;
                setPendingRemove(null);
              }}
              onConfirm={handleConfirmRemove}
            />

            <div className="af-a5-stack">
              <strong className="af-a5-card-title">
                Explicit target members ({formatCount(members.length)})
              </strong>
              <DataTable
                columns={columns}
                rows={members}
                rowKey={(m) => String(m.user_id)}
                filter={false}
                maxHeight="20rem"
                persist={false}
                emptyTitle="No explicit collaborators yet"
                emptyDescription="Add a teammate above to grant target-specific access."
              />
            </div>
          </>
        )}
      </div>
    </AppModal>
  );
}
