import { useState, useEffect, useCallback } from 'react';
import { Modal, Tabs, Tab, Button, Form, Alert, Table, Badge, Spinner } from 'react-bootstrap';
import { useAuth } from '../contexts/AuthContext';

function formatDate(val) {
  if (!val) return '-';
  try {
    return new Date(val).toLocaleString();
  } catch {
    return String(val);
  }
}

export default function TeamAdminModal({ show, handleClose }) {
  const { user, isAdmin } = useAuth();
  const [activeTab, setActiveTab] = useState('users');
  const [users, setUsers] = useState([]);
  const [invites, setInvites] = useState([]);
  const [auditEvents, setAuditEvents] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  // Invite creation form
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState('member');
  const [inviteHours, setInviteHours] = useState(72);
  const [createdInvite, setCreatedInvite] = useState(null);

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
      setError(err.message || 'Failed loading admin data');
    } finally {
      setLoading(false);
    }
  }, [show, isAdmin]);

  useEffect(() => {
    if (show) {
      setError('');
      setInfo('');
      setCreatedInvite(null);
      loadAll();
    }
  }, [show, loadAll]);

  const copyText = (text) => {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => setInfo('Copied to clipboard.')).catch(() => {});
    }
  };

  const handleUpdateUser = async (targetUser, patch) => {
    setError('');
    setInfo('');
    try {
      const res = await fetch(`/api/admin/users/${encodeURIComponent(targetUser.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Failed updating user');
      setInfo(`Updated ${targetUser.email}.`);
      await loadAll();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleCreateInvite = async (e) => {
    e.preventDefault();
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
      if (!res.ok) throw new Error(data.message || 'Failed creating invite');
      setCreatedInvite(data);
      setInviteEmail('');
      setInfo('Invite link generated. Copy and share it with your collaborator.');
      await loadAll();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleDeleteInvite = async (id) => {
    setError('');
    try {
      const res = await fetch(`/api/admin/invites/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (!res.ok) throw new Error('Failed revoking invite');
      setInvites((prev) => prev.filter((inv) => inv.id !== id));
      setInfo('Invite revoked.');
    } catch (err) {
      setError(err.message);
    }
  };

  if (!isAdmin) return null;

  const inviteURL = createdInvite
    ? `${window.location.origin}/invite?token=${encodeURIComponent(createdInvite.invite_token)}`
    : '';

  return (
    <Modal data-bs-theme="dark" show={show} onHide={handleClose} size="xl" centered>
      <Modal.Header closeButton>
        <Modal.Title className="text-danger">
          <i className="bi bi-people-fill me-2"></i>
          Team &amp; Workspace Administration
        </Modal.Title>
      </Modal.Header>
      <Modal.Body>
        {error && <Alert variant="danger" className="py-2 small">{error}</Alert>}
        {info && <Alert variant="info" className="py-2 small">{info}</Alert>}

        <Tabs activeKey={activeTab} onSelect={(k) => setActiveTab(k || 'users')} className="mb-3">
          <Tab eventKey="users" title={`Users (${users.length})`}>
            <Table size="sm" hover responsive className="align-middle mb-0">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Role</th>
                  <th>MFA</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th className="text-end">Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <div className="fw-semibold">{u.display_name || u.email}</div>
                      <div className="small text-secondary">{u.email}</div>
                    </td>
                    <td>
                      <Badge bg={u.role === 'admin' ? 'danger' : 'secondary'}>{u.role}</Badge>
                    </td>
                    <td>
                      {u.totp_enabled ? (
                        <Badge bg="success">TOTP</Badge>
                      ) : (
                        <Badge bg="secondary">Off</Badge>
                      )}
                    </td>
                    <td>
                      {u.disabled ? (
                        <Badge bg="warning" text="dark">Disabled</Badge>
                      ) : (
                        <Badge bg="success">Active</Badge>
                      )}
                    </td>
                    <td className="small text-secondary">{formatDate(u.created_at)}</td>
                    <td className="text-end">
                      <div className="d-inline-flex gap-2">
                        <Button
                          size="sm"
                          variant="outline-light"
                          disabled={user && user.id === u.id}
                          onClick={() => handleUpdateUser(u, { role: u.role === 'admin' ? 'member' : 'admin' })}
                        >
                          {u.role === 'admin' ? 'Demote to Member' : 'Make Admin'}
                        </Button>
                        <Button
                          size="sm"
                          variant={u.disabled ? 'outline-success' : 'outline-danger'}
                          disabled={user && user.id === u.id}
                          onClick={() => handleUpdateUser(u, { disabled: !u.disabled })}
                        >
                          {u.disabled ? 'Re-enable' : 'Disable'}
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Tab>

          <Tab eventKey="invites" title={`Invites (${invites.length})`}>
            <div className="mb-3 p-3 rounded border border-secondary">
              <h6 className="mb-2">Generate Collaborator Invite</h6>
              <Form onSubmit={handleCreateInvite}>
                <div className="row g-2 align-items-end">
                  <div className="col-md-5">
                    <Form.Label className="small">Lock to Email (optional)</Form.Label>
                    <Form.Control
                      size="sm"
                      type="email"
                      placeholder="teammate@example.com (blank = any email)"
                      value={inviteEmail}
                      onChange={(e) => setInviteEmail(e.target.value)}
                    />
                  </div>
                  <div className="col-md-3">
                    <Form.Label className="small">Role</Form.Label>
                    <Form.Select size="sm" value={inviteRole} onChange={(e) => setInviteRole(e.target.value)}>
                      <option value="member">Member (collaborator)</option>
                      <option value="admin">Admin (full control)</option>
                    </Form.Select>
                  </div>
                  <div className="col-md-2">
                    <Form.Label className="small">Expires (hrs)</Form.Label>
                    <Form.Control
                      size="sm"
                      type="number"
                      min={1}
                      max={168}
                      value={inviteHours}
                      onChange={(e) => setInviteHours(e.target.value)}
                    />
                  </div>
                  <div className="col-md-2">
                    <Button type="submit" size="sm" variant="danger" className="w-100">
                      Create Invite
                    </Button>
                  </div>
                </div>
              </Form>

              {createdInvite && (
                <div className="mt-3 p-2 rounded" style={{ backgroundColor: '#101014', border: '1px solid #dc3545' }}>
                  <div className="small text-warning mb-1">Share this single-use invite link (shown once):</div>
                  <div className="d-flex justify-content-between align-items-center gap-2">
                    <code className="small text-break text-light">{inviteURL}</code>
                    <Button size="sm" variant="outline-light" onClick={() => copyText(inviteURL)}>
                      Copy Link
                    </Button>
                  </div>
                </div>
              )}
            </div>

            <Table size="sm" hover responsive className="align-middle mb-0">
              <thead>
                <tr>
                  <th>Email Lock</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Expires</th>
                  <th className="text-end">Action</th>
                </tr>
              </thead>
              <tbody>
                {invites.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-center text-secondary py-3">No invites yet.</td>
                  </tr>
                ) : (
                  invites.map((inv) => (
                    <tr key={inv.id}>
                      <td>{inv.email || <span className="text-secondary">Any email</span>}</td>
                      <td><Badge bg={inv.role === 'admin' ? 'danger' : 'secondary'}>{inv.role}</Badge></td>
                      <td>
                        {inv.used_at ? (
                          <Badge bg="success">Accepted</Badge>
                        ) : inv.expired ? (
                          <Badge bg="secondary">Expired</Badge>
                        ) : (
                          <Badge bg="info">Pending</Badge>
                        )}
                      </td>
                      <td className="small text-secondary">{formatDate(inv.expires_at)}</td>
                      <td className="text-end">
                        {!inv.used_at && (
                          <Button size="sm" variant="outline-danger" onClick={() => handleDeleteInvite(inv.id)}>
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

          <Tab eventKey="audit" title={`Audit Log (${auditEvents.length})`}>
            <div className="d-flex justify-content-end mb-2">
              <Button size="sm" variant="outline-light" onClick={loadAll} disabled={loading}>
                {loading ? <Spinner size="sm" animation="border" /> : 'Refresh Log'}
              </Button>
            </div>
            <div style={{ maxHeight: '55vh', overflowY: 'auto' }}>
              <Table size="sm" hover responsive className="align-middle mb-0">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Resource</th>
                    <th>IP</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {auditEvents.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="text-center text-secondary py-3">No audit events recorded yet.</td>
                    </tr>
                  ) : (
                    auditEvents.map((ev) => (
                      <tr key={ev.id}>
                        <td className="small text-secondary text-nowrap">{formatDate(ev.created_at)}</td>
                        <td className="small">{ev.actor_email || ev.actor_user_id || '-'}</td>
                        <td><code className="small text-warning">{ev.action}</code></td>
                        <td className="small text-secondary">
                          {ev.resource_type}{ev.resource_id ? `:${ev.resource_id.slice(0, 8)}` : ''}
                        </td>
                        <td className="font-monospace small">{ev.ip_address || '-'}</td>
                        <td className="small text-secondary text-break" style={{ maxWidth: '240px' }}>
                          {ev.metadata && Object.keys(ev.metadata).length > 0 ? JSON.stringify(ev.metadata) : '-'}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </Table>
            </div>
          </Tab>
        </Tabs>
      </Modal.Body>
      <Modal.Footer>
        <Button variant="outline-secondary" onClick={handleClose}>Close</Button>
      </Modal.Footer>
    </Modal>
  );
}
