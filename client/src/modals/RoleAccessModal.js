import { useState, useEffect, useCallback, useMemo } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  EmptyState,
  InlineConfirm,
  LoadingState,
} from '../components/ui';
import { countOf } from '../utils/formatters';

// Role based access control, modelled as a grid: roles down one axis, actions across the other,
// one verdict per cell.
//
// The whole reason this screen exists is the third value. An application that greys out a button
// looks identical whether the role was simply never granted the action or whether the action must
// never be reachable by that role under any circumstances. Only the second one is a finding, so
// the operator has to state which it is before testing, not after. Everything below is built to
// make that distinction impossible to miss.

const CELL_ORDER = ['can_do', 'cannot_do', 'forbidden_to_do'];

// Forbidden To Do is deliberately the loudest thing on the screen. Can Do uses the quiet blue info
// tone because a permitted action is the boring case, Can Not Do is grey because it is the default,
// and Forbidden To Do is solid red with a brighter outline because it is the only cell whose
// violation is worth writing up.
const VALUE_META = {
  can_do: {
    label: 'Can Do',
    short: 'CAN',
    bg: 'var(--info-bg)',
    color: 'var(--info-text)',
    border: 'transparent',
    weight: 500,
  },
  cannot_do: {
    label: 'Can Not Do',
    short: 'CANNOT',
    bg: 'var(--surface-raised)',
    color: 'var(--text-secondary)',
    border: 'var(--border-subtle)',
    weight: 400,
  },
  forbidden_to_do: {
    label: 'Forbidden To Do',
    short: 'FORBIDDEN',
    bg: 'var(--red)',
    color: 'var(--red-fg)',
    border: 'var(--rbac-forbidden-border)',
    weight: 700,
  },
};

// A cell with no row in the matrix has not been recorded yet. That is not the same statement as
// "this role cannot do this", and drawing it as a verdict would mean an untouched grid reads as a
// finished model. It gets its own washed out look and its own label.
const UNSET_META = {
  label: 'Not recorded',
  short: '-',
  bg: 'transparent',
  color: 'var(--text-tertiary)',
  border: 'var(--surface-raised)',
  weight: 400,
};

const cellKey = (roleId, actionId) => `${roleId}|${actionId}`;

// Roles and actions both default sort_order to 0 in the schema, so ordering has to fall back to
// the order the server sent rather than pretending the column is populated.
function bySortOrder(list) {
  return list
    .map((item, index) => ({ item, index }))
    .sort((a, b) => {
      const ao = Number.isFinite(a.item.sort_order) ? a.item.sort_order : 0;
      const bo = Number.isFinite(b.item.sort_order) ? b.item.sort_order : 0;
      if (ao !== bo) return ao - bo;
      return a.index - b.index;
    })
    .map((x) => x.item);
}

const RoleAccessModal = ({ show, handleClose, scopeTargetId }) => {
  const [roles, setRoles] = useState([]);
  const [actions, setActions] = useState([]);
  const [matrix, setMatrix] = useState([]);

  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // Only the cells the operator actually touched. This is what gets sent, and its size is what the
  // pending counter reports, so a save can never quietly rewrite a cell nobody looked at.
  const [pending, setPending] = useState({});

  const [newRole, setNewRole] = useState('');
  const [newAction, setNewAction] = useState('');
  const [editing, setEditing] = useState(null); // { kind: 'role' | 'action', id, value }
  const [selected, setSelected] = useState(null); // { roleId, actionId }

  const fetchAll = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/authz/rbac/${scopeTargetId}`);
      if (!res.ok) throw new Error(`Request failed (${res.status})`);
      const data = await res.json();
      setRoles(bySortOrder(Array.isArray(data.roles) ? data.roles : []));
      setActions(bySortOrder(Array.isArray(data.actions) ? data.actions : []));
      setMatrix(Array.isArray(data.matrix) ? data.matrix : []);
    } catch (e) {
      console.error('[RoleAccess] fetchAll failed:', e);
      setError(`Could not load the role matrix: ${e.message}`);
      setRoles([]);
      setActions([]);
      setMatrix([]);
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (show && scopeTargetId) fetchAll();
    if (!show) {
      setPending({});
      setEditing(null);
      setSelected(null);
      setNewRole('');
      setNewAction('');
      setError('');
      setNotice('');
    }
  }, [show, scopeTargetId, fetchAll]);

  const saved = useMemo(() => {
    const map = {};
    matrix.forEach((c) => {
      // recorded comes from updated_at, not from the cell being present.
      //
      // The server sends a DENSE matrix: every role crossed with every action, with cells nobody
      // has touched carrying cannot_do and a null updated_at. So "the key is missing" never happens
      // against the real server, and keying the not-recorded state off a missing key made the
      // washed-out cell, its legend entry and its select option all unreachable. The distinction
      // is still worth drawing, because a role deliberately marked cannot_do and one nobody has
      // considered yet are different states to an operator, so it is driven off the field the
      // server actually provides for it.
      map[cellKey(c.role_id, c.action_id)] = {
        value: c.value,
        notes: c.notes || '',
        recorded: c.updated_at != null,
      };
    });
    return map;
  }, [matrix]);

  const cellState = useCallback((roleId, actionId) => {
    const key = cellKey(roleId, actionId);
    if (pending[key]) return { ...pending[key], dirty: true, recorded: true };
    if (saved[key]) return { ...saved[key], dirty: false };
    // Only reachable if the server ever stops sending a dense matrix. Kept so a sparse response
    // degrades to "not recorded" rather than to a crash.
    return { value: null, notes: '', dirty: false, recorded: false };
  }, [pending, saved]);

  const pendingCount = Object.keys(pending).length;

  // Writing a cell back to exactly what the server already holds removes it from the batch rather
  // than queueing a write that changes nothing. Without this, cycling a cell three times back to
  // where it started would still count as a pending change and still be sent.
  const setCell = useCallback((roleId, actionId, value, notes) => {
    const key = cellKey(roleId, actionId);
    setPending((prev) => {
      const base = saved[key];
      const nextNotes = notes !== undefined ? notes : (prev[key] ? prev[key].notes : (base ? base.notes : ''));
      if (base && base.value === value && (base.notes || '') === (nextNotes || '')) {
        const copy = { ...prev };
        delete copy[key];
        return copy;
      }
      return { ...prev, [key]: { role_id: roleId, action_id: actionId, value, notes: nextNotes || '' } };
    });
  }, [saved]);

  // Click cycles forward, shift click cycles back. A blank cell always lands on Can Do first: there
  // is no way to send "not recorded" through the matrix endpoint, so blank is a starting state the
  // cycle leaves rather than a value it can return to.
  const cycleCell = (roleId, actionId, backwards) => {
    const current = cellState(roleId, actionId);
    let next;
    if (!current.value) {
      next = backwards ? CELL_ORDER[CELL_ORDER.length - 1] : CELL_ORDER[0];
    } else {
      const i = CELL_ORDER.indexOf(current.value);
      const step = backwards ? -1 : 1;
      next = CELL_ORDER[(i + step + CELL_ORDER.length) % CELL_ORDER.length];
    }
    setSelected({ roleId, actionId });
    setCell(roleId, actionId, next);
  };

  const saveMatrix = async () => {
    if (pendingCount === 0 || !scopeTargetId) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const res = await fetch(`/api/authz/rbac/${scopeTargetId}/matrix`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cells: Object.values(pending) }),
      });
      if (!res.ok) throw new Error((await res.text()) || `Save failed (${res.status})`);
      const count = pendingCount;
      setPending({});
      await fetchAll();
      setNotice(`${countOf(count, 'cells')} saved.`);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  // ---- roles and actions --------------------------------------------------

  const addItem = async (kind, name) => {
    const trimmed = name.trim();
    if (!trimmed || !scopeTargetId) return;
    setBusy(true);
    setError('');
    try {
      const list = kind === 'role' ? roles : actions;
      const res = await fetch(`/api/authz/rbac/${scopeTargetId}/${kind}s`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: trimmed, description: '', sort_order: list.length }),
      });
      if (!res.ok) throw new Error((await res.text()) || `Create failed (${res.status})`);
      if (kind === 'role') setNewRole(''); else setNewAction('');
      await fetchAll();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const renameItem = async () => {
    if (!editing) return;
    const { kind, id, value } = editing;
    const list = kind === 'role' ? roles : actions;
    const item = list.find((x) => x.id === id);
    setEditing(null);
    if (!item || !value.trim() || value.trim() === item.name) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/authz/rbac/${kind}/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: value.trim(),
          description: item.description || '',
          sort_order: Number.isFinite(item.sort_order) ? item.sort_order : 0,
        }),
      });
      if (!res.ok) throw new Error((await res.text()) || `Rename failed (${res.status})`);
      await fetchAll();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const [pendingDeleteItem, setPendingDeleteItem] = useState(null);

  const confirmDeleteItem = async () => {
    if (!pendingDeleteItem) return;
    const { kind, item } = pendingDeleteItem;
    setBusy(true);
    try {
      const res = await fetch(`/api/authz/rbac/${kind}/${item.id}`, { method: 'DELETE' });
      if (!res.ok) throw new Error((await res.text()) || `Delete failed (${res.status})`);
      setPending((prev) => {
        const copy = {};
        Object.entries(prev).forEach(([k, v]) => {
          const stale = kind === 'role' ? v.role_id === item.id : v.action_id === item.id;
          if (!stale) copy[k] = v;
        });
        return copy;
      });
      setSelected(null);
      setPendingDeleteItem(null);
      await fetchAll();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  // sort_order defaults to 0 on every row, so swapping two values is a no-op that looks like a bug.
  // Renumbering the whole list from its new displayed order is the only move that actually sticks.
  const moveItem = async (kind, index, delta) => {
    const list = kind === 'role' ? roles : actions;
    const target = index + delta;
    if (target < 0 || target >= list.length) return;
    const reordered = [...list];
    const [lifted] = reordered.splice(index, 1);
    reordered.splice(target, 0, lifted);

    if (kind === 'role') setRoles(reordered); else setActions(reordered);

    setBusy(true);
    try {
      await Promise.all(reordered.map((item, i) => {
        if ((Number.isFinite(item.sort_order) ? item.sort_order : 0) === i) return Promise.resolve();
        return fetch(`/api/authz/rbac/${kind}/${item.id}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name: item.name, description: item.description || '', sort_order: i }),
        });
      }));
      await fetchAll();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  // ---- rendering ----------------------------------------------------------

  const forbiddenCount = useMemo(() => {
    let n = 0;
    roles.forEach((r) => actions.forEach((a) => {
      if (cellState(r.id, a.id).value === 'forbidden_to_do') n += 1;
    }));
    return n;
  }, [roles, actions, cellState]);

  const selectedInfo = useMemo(() => {
    if (!selected) return null;
    const role = roles.find((r) => r.id === selected.roleId);
    const action = actions.find((a) => a.id === selected.actionId);
    if (!role || !action) return null;
    return { role, action, ...cellState(role.id, action.id) };
  }, [selected, roles, actions, cellState]);

  const renderNameCell = (kind, item, index, list) => {
    const isEditing = editing && editing.kind === kind && editing.id === item.id;
    if (isEditing) {
      return (
        <Form.Control
          size="sm"
          autoFocus
          value={editing.value}
          onChange={(e) => setEditing({ ...editing, value: e.target.value })}
          onBlur={renameItem}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              renameItem();
            }
            if (e.key === 'Escape') setEditing(null);
          }}
        />
      );
    }
    return (
      <div className="af-a5-split-head" style={{ gap: 'var(--space-1)' }}>
        <span
          role="button"
          tabIndex={0}
          style={{ minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
          title={item.description ? `${item.name}: ${item.description}` : `${item.name} (click to rename)`}
          onClick={() => setEditing({ kind, id: item.id, value: item.name })}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              setEditing({ kind, id: item.id, value: item.name });
            }
          }}
        >
          {item.name}
        </span>
        <span className="af-a5-inline" style={{ flexShrink: 0, gap: '2px' }}>
          <button
            type="button"
            className="af-ui-btn af-ui-btn--ghost af-ui-btn--sm"
            aria-label={`Move ${item.name} earlier`}
            disabled={index === 0 || busy}
            onClick={() => moveItem(kind, index, -1)}
          >
            <i className={`bi ${kind === 'role' ? 'bi-arrow-up' : 'bi-arrow-left'}`} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="af-ui-btn af-ui-btn--ghost af-ui-btn--sm"
            aria-label={`Move ${item.name} later`}
            disabled={index === list.length - 1 || busy}
            onClick={() => moveItem(kind, index, 1)}
          >
            <i className={`bi ${kind === 'role' ? 'bi-arrow-down' : 'bi-arrow-right'}`} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="af-ui-btn af-ui-btn--ghost af-ui-btn--sm"
            aria-label={`Delete ${kind} ${item.name}`}
            disabled={busy}
            onClick={() => setPendingDeleteItem({ kind, item })}
          >
            <i className="bi bi-trash" aria-hidden="true" />
          </button>
        </span>
      </div>
    );
  };

  const renderCellControl = (role, action) => {
    const state = cellState(role.id, action.id);
    const meta = state.value && state.recorded !== false ? VALUE_META[state.value] : UNSET_META;
    const isSelected = selected && selected.roleId === role.id && selected.actionId === action.id;
    return (
      <button
        type="button"
        onClick={(e) => cycleCell(role.id, action.id, e.shiftKey)}
        title={`${role.name} / ${action.name}: ${meta.label}. Click to cycle, shift-click to go back.`}
        style={{
          width: '100%',
          minWidth: '7rem',
          backgroundColor: meta.bg,
          color: meta.color,
          fontWeight: meta.weight,
          border: `1px solid ${meta.border}`,
          outline: isSelected ? '2px solid var(--info-icon)' : 'none',
          borderRadius: 'var(--radius-sm)',
          padding: '4px 6px',
          fontSize: 'var(--font-size-12)',
          letterSpacing: state.value === 'forbidden_to_do' ? '0.04em' : 'normal',
          position: 'relative',
          cursor: 'pointer',
        }}
      >
        {state.value === 'forbidden_to_do' && <i className="bi bi-shield-exclamation me-1" aria-hidden="true" />}
        {meta.short}
        {state.dirty && (
          <span
            title="Unsaved"
            aria-label="Unsaved"
            style={{
              position: 'absolute',
              top: '2px',
              right: '3px',
              width: '6px',
              height: '6px',
              borderRadius: '50%',
              backgroundColor: 'var(--warning-icon)',
            }}
          />
        )}
        {state.notes && <i className="bi bi-sticky-fill ms-1" aria-hidden="true" />}
      </button>
    );
  };

  const matrixColumns = useMemo(() => {
    const cols = [
      {
        key: 'role',
        label: 'Role / Action',
        sticky: 'start',
        sortable: false,
        render: (role) => {
          const idx = roles.findIndex((r) => r.id === role.id);
          return renderNameCell('role', role, idx, roles);
        },
      },
      ...actions.map((action, idx) => ({
        key: `action_${action.id}`,
        label: action.name,
        headerRender: () => renderNameCell('action', action, idx, actions),
        sortable: false,
        render: (role) => renderCellControl(role, action),
      })),
    ];
    return cols;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [roles, actions, editing, busy, selected, cellState]);

  const leadParts = [
    `${roles.length} ${roles.length === 1 ? 'role' : 'roles'}`,
    `${actions.length} ${actions.length === 1 ? 'action' : 'actions'}`,
    `${forbiddenCount} forbidden`,
  ];
  if (pendingCount > 0) {
    leadParts.push(`${pendingCount} unsaved ${pendingCount === 1 ? 'cell' : 'cells'}`);
  }

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="full"
      surface="workspace"
      bodyFlush
      title="Role-based access control"
      lead={leadParts.join(' \u00b7 ')}
      dirty={pendingCount > 0}
      dirtySubject="Role-based access control"
      onSave={async () => {
        await saveMatrix();
        return true;
      }}
      onDiscard={() => setPending({})}
      headerActions={
        scopeTargetId ? (
          <>
            <Button
              tier="primary"
              size="sm"
              busy={busy}
              disabled={busy || pendingCount === 0}
              onClick={saveMatrix}
            >
              {pendingCount === 0
                ? 'Save changes'
                : `Save ${pendingCount} ${pendingCount === 1 ? 'change' : 'changes'}`}
            </Button>
            <Button
              tier="secondary"
              size="sm"
              disabled={busy || pendingCount === 0}
              onClick={() => setPending({})}
            >
              Discard
            </Button>
            <Button
              tier="ghost"
              size="sm"
              icon="bi-arrow-clockwise"
              disabled={loading || busy}
              onClick={fetchAll}
              aria-label="Reload matrix"
            />
          </>
        ) : null
      }
    >
      {!scopeTargetId ? (
        <div className="af-a6-scroll">
          <EmptyState icon="bi-grid-3x3" title="No scope target selected" body="Select a URL scope target first." />
        </div>
      ) : (
        <div className="af-a6-body">
          <div className="af-a6-bar">
            <div className="af-a5-inline">
              <Form.Control
                size="sm"
                aria-label="Add role"
                placeholder="Add role (e.g. viewer, editor, billing admin)"
                value={newRole}
                onChange={(e) => setNewRole(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    addItem('role', newRole);
                  }
                }}
                style={{ width: '17rem' }}
              />
              <Button
                tier="secondary"
                size="sm"
                icon="bi-plus-lg"
                disabled={busy || !newRole.trim()}
                onClick={() => addItem('role', newRole)}
              >
                Add role
              </Button>
              <Form.Control
                size="sm"
                aria-label="Add action"
                placeholder="Add action (e.g. delete invoice)"
                value={newAction}
                onChange={(e) => setNewAction(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    addItem('action', newAction);
                  }
                }}
                style={{ width: '17rem' }}
              />
              <Button
                tier="secondary"
                size="sm"
                icon="bi-plus-lg"
                disabled={busy || !newAction.trim()}
                onClick={() => addItem('action', newAction)}
              >
                Add action
              </Button>
            </div>
          </div>

          <div className="af-a6-scroll">
            {error && <Callout tone="danger" compact>{error}</Callout>}
            {notice && <Callout tone="info" compact>{notice}</Callout>}

            <InlineConfirm
              open={Boolean(pendingDeleteItem)}
              tone="danger"
              title={
                pendingDeleteItem
                  ? `Delete ${pendingDeleteItem.kind} "${pendingDeleteItem.item.name}"?`
                  : ''
              }
              body={
                pendingDeleteItem
                  ? `Every cell in its ${pendingDeleteItem.kind === 'role' ? 'row' : 'column'} goes with it. This action cannot be undone.`
                  : ''
              }
              confirmLabel={`Delete ${pendingDeleteItem?.kind || 'item'}`}
              pending={busy}
              pendingLabel="Deleting..."
              onCancel={() => setPendingDeleteItem(null)}
              onConfirm={confirmDeleteItem}
            />

            <div className="af-a5-card">
              <div className="af-a5-inline">
                {CELL_ORDER.map((v) => (
                  <span key={v} className="af-a5-inline">
                    <span
                      style={{
                        backgroundColor: VALUE_META[v].bg,
                        color: VALUE_META[v].color,
                        border: `1px solid ${VALUE_META[v].border}`,
                        fontWeight: VALUE_META[v].weight,
                        borderRadius: 'var(--radius-sm)',
                        padding: '2px 8px',
                        fontSize: 'var(--font-size-12)',
                      }}
                    >
                      {v === 'forbidden_to_do' && <i className="bi bi-shield-exclamation me-1" aria-hidden="true" />}
                      {VALUE_META[v].short}
                    </span>
                    <span className="af-a5-hint">{VALUE_META[v].label}</span>
                  </span>
                ))}
                <span className="af-a5-hint">Click a cell to cycle, shift-click to step back.</span>
              </div>
            </div>

            {loading ? (
              <LoadingState label="Loading access matrix..." />
            ) : roles.length === 0 || actions.length === 0 ? (
              <EmptyState
                icon="bi-grid-3x3"
                title="Add at least one role and one action"
                body="Roles represent who is asking; actions represent the operations the application decides about."
              />
            ) : (
              <DataTable
                tableId="rbac-matrix"
                rows={roles}
                columns={matrixColumns}
                rowKey={(r) => r.id}
                columnCap={matrixColumns.length}
                filter={false}
              />
            )}

            {selectedInfo && (
              <div className="af-a5-card">
                <div className="af-a5-field-grid">
                  <div>
                    <div className="af-a5-hint">Selected cell</div>
                    <strong>
                      {selectedInfo.role.name} / {selectedInfo.action.name}
                    </strong>
                  </div>
                  <Form.Group>
                    <Form.Label htmlFor="rbac-cell-verdict">Verdict</Form.Label>
                    <Form.Select
                      id="rbac-cell-verdict"
                      size="sm"
                      value={selectedInfo.value || ''}
                      onChange={(e) => setCell(selectedInfo.role.id, selectedInfo.action.id, e.target.value)}
                    >
                      <option value="" disabled>Not recorded</option>
                      {CELL_ORDER.map((v) => (
                        <option key={v} value={v}>{VALUE_META[v].label}</option>
                      ))}
                    </Form.Select>
                  </Form.Group>
                  <Form.Group>
                    <Form.Label htmlFor="rbac-cell-note">Note</Form.Label>
                    <Form.Control
                      id="rbac-cell-note"
                      size="sm"
                      placeholder="Where this was confirmed, which account proved it, what the UI does"
                      value={selectedInfo.notes}
                      onChange={(e) =>
                        setCell(
                          selectedInfo.role.id,
                          selectedInfo.action.id,
                          selectedInfo.value || 'cannot_do',
                          e.target.value
                        )
                      }
                    />
                  </Form.Group>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </AppModal>
  );
};

export default RoleAccessModal;
