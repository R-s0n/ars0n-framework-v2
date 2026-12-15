import { useState, useEffect, useCallback } from 'react';
import { Modal, Button, Form, Alert, Table, Badge, Spinner } from 'react-bootstrap';

export default function TargetAccessModal({ show, handleClose, target, onUpdated }) {
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  const [access, setAccess] = useState(null);
  const [collaborators, setCollaborators] = useState([]);
  const [selectedUserId, setSelectedUserId] = useState('');
  const [selectedRole, setSelectedRole] = useState('editor');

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
        throw new Error(d.message || 'Failed loading target access settings');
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
      loadAccess();
    }
  }, [show, loadAccess]);

  const handleVisibilityChange = async (nextVis) => {
    if (!target || !target.id) return;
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
      if (!res.ok) throw new Error(data.message || 'Failed updating visibility');
      setAccess((prev) => (prev ? { ...prev, visibility: nextVis } : prev));
      setInfo(`Target visibility updated to ${nextVis}.`);
      if (typeof onUpdated === 'function') onUpdated();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const handleAddMember = async (e) => {
    e.preventDefault();
    if (!target || !target.id || !selectedUserId) return;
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
      if (!res.ok) throw new Error(data.message || 'Failed adding collaborator');
      setSelectedUserId('');
      setInfo('Collaborator access updated.');
      await loadAccess();
      if (typeof onUpdated === 'function') onUpdated();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const handleChangeMemberRole = async (member, nextRole) => {
    if (!target || !target.id) return;
    setSaving(true);
    setError('');
    try {
      const res = await fetch(`/api/scopetarget/${encodeURIComponent(target.id)}/members`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ user_id: member.user_id, access_role: nextRole }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Failed updating role');
      setInfo(`Updated ${member.email} to ${nextRole}.`);
      await loadAccess();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const handleRemoveMember = async (member) => {
    if (!target || !target.id) return;
    setSaving(true);
    setError('');
    try {
      const res = await fetch(
        `/api/scopetarget/${encodeURIComponent(target.id)}/members/${encodeURIComponent(member.user_id)}`,
        { method: 'DELETE' }
      );
      if (!res.ok) throw new Error('Failed removing collaborator');
      setInfo(`Removed ${member.email}.`);
      await loadAccess();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const canManage = Boolean(access && access.can_manage);

  return (
    <Modal data-bs-theme="dark" show={show} onHide={handleClose} size="lg" centered>
      <Modal.Header closeButton>
        <Modal.Title className="text-danger">
          <i className="bi bi-lock-fill me-2"></i>
          Target Access: <span className="text-white font-monospace">{target?.scope_target || ''}</span>
        </Modal.Title>
      </Modal.Header>
      <Modal.Body>
        {error && <Alert variant="danger" className="py-2 small">{error}</Alert>}
        {info && <Alert variant="info" className="py-2 small">{info}</Alert>}

        {loading || !access ? (
          <div className="text-center py-4">
            <Spinner animation="border" variant="danger" />
          </div>
        ) : (
          <>
            <div className="mb-3 p-3 rounded border border-secondary">
              <div className="d-flex justify-content-between align-items-center mb-2">
                <div>
                  <h6 className="mb-1">Visibility</h6>
                  <div className="small text-secondary">
                    Creator: <strong className="text-light">{access.creator_email || 'Workspace Admin'}</strong>
                  </div>
                </div>
                <Badge bg={access.visibility === 'restricted' ? 'danger' : 'success'}>
                  {access.visibility === 'restricted' ? 'Restricted (Invite Only)' : 'Workspace Shared'}
                </Badge>
              </div>

              <div className="d-flex gap-2 mt-2">
                <Button
                  size="sm"
                  variant={access.visibility === 'workspace' ? 'danger' : 'outline-secondary'}
                  disabled={!canManage || saving}
                  onClick={() => handleVisibilityChange('workspace')}
                >
                  Workspace (All Team Members)
                </Button>
                <Button
                  size="sm"
                  variant={access.visibility === 'restricted' ? 'danger' : 'outline-secondary'}
                  disabled={!canManage || saving}
                  onClick={() => handleVisibilityChange('restricted')}
                >
                  Restricted (Creator, Listed Members &amp; Admins)
                </Button>
              </div>
              {!canManage && (
                <div className="small text-secondary mt-2">
                  Only the target creator or an instance admin can change visibility or members.
                </div>
              )}
            </div>

            {canManage && (
              <div className="mb-3 p-3 rounded border border-secondary">
                <h6 className="mb-2">Add or Update Collaborator</h6>
                <Form onSubmit={handleAddMember}>
                  <div className="row g-2">
                    <div className="col-md-6">
                      <Form.Select
                        size="sm"
                        value={selectedUserId}
                        onChange={(e) => setSelectedUserId(e.target.value)}
                      >
                        <option value="">Select teammate...</option>
                        {collaborators.map((u) => (
                          <option key={u.id} value={u.id}>
                            {u.display_name ? `${u.display_name} (${u.email})` : u.email}
                          </option>
                        ))}
                      </Form.Select>
                    </div>
                    <div className="col-md-3">
                      <Form.Select
                        size="sm"
                        value={selectedRole}
                        onChange={(e) => setSelectedRole(e.target.value)}
                      >
                        <option value="editor">Editor (read &amp; scan)</option>
                        <option value="viewer">Viewer (read only)</option>
                        <option value="owner">Owner (manage access)</option>
                      </Form.Select>
                    </div>
                    <div className="col-md-3">
                      <Button
                        type="submit"
                        size="sm"
                        variant="danger"
                        className="w-100"
                        disabled={!selectedUserId || saving}
                      >
                        Save Access
                      </Button>
                    </div>
                  </div>
                </Form>
              </div>
            )}

            <h6 className="mb-2">Explicit Target Members ({(access.members || []).length})</h6>
            <Table size="sm" hover responsive className="align-middle mb-0">
              <thead>
                <tr>
                  <th>Collaborator</th>
                  <th>Access Role</th>
                  {canManage && <th className="text-end">Action</th>}
                </tr>
              </thead>
              <tbody>
                {(access.members || []).length === 0 ? (
                  <tr>
                    <td colSpan={canManage ? 3 : 2} className="text-center text-secondary py-3">
                      No explicit collaborators listed yet.
                    </td>
                  </tr>
                ) : (
                  (access.members || []).map((m) => (
                    <tr key={m.user_id}>
                      <td>
                        <div className="fw-semibold">{m.display_name || m.email}</div>
                        <div className="small text-secondary">{m.email}</div>
                      </td>
                      <td>
                        {canManage ? (
                          <Form.Select
                            size="sm"
                            style={{ maxWidth: '140px' }}
                            value={m.access_role}
                            disabled={saving}
                            onChange={(e) => handleChangeMemberRole(m, e.target.value)}
                          >
                            <option value="viewer">Viewer</option>
                            <option value="editor">Editor</option>
                            <option value="owner">Owner</option>
                          </Form.Select>
                        ) : (
                          <Badge bg="secondary">{m.access_role}</Badge>
                        )}
                      </td>
                      {canManage && (
                        <td className="text-end">
                          <Button
                            size="sm"
                            variant="outline-danger"
                            disabled={saving}
                            onClick={() => handleRemoveMember(m)}
                          >
                            Remove
                          </Button>
                        </td>
                      )}
                    </tr>
                  ))
                )}
              </tbody>
            </Table>
          </>
        )}
      </Modal.Body>
      <Modal.Footer>
        <Button variant="outline-secondary" onClick={handleClose}>Close</Button>
      </Modal.Footer>
    </Modal>
  );
}
