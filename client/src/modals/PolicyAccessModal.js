import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  EmptyState,
  InlineConfirm,
  LoadingState,
  MasterDetail,
  PanelHead,
  SegmentedControl,
} from '../components/ui';
import { formatCount, matchesQuery } from '../utils/formatters';

const VALUES = [
  { value: 'allow', label: 'Allow' },
  { value: 'deny', label: 'Deny' },
  { value: 'unset', label: 'Unset' },
];

const VALUE_SET = new Set(VALUES.map((v) => v.value));

const EMPTY_ENTITY_FORM = { name: '', description: '', notes: '' };
const EMPTY_PERMISSION_FORM = { id: null, key: '', name: '', description: '' };
const EMPTY_INSTANCE_FORM = { id: null, name: '', subject: '', description: '', notes: '' };

function slugKey(name) {
  return String(name || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function orderPermissions(list) {
  return [...(list || [])].sort((a, b) => {
    const sa = a.sort_order == null ? 0 : a.sort_order;
    const sb = b.sort_order == null ? 0 : b.sort_order;
    if (sa !== sb) return sa - sb;
    return String(a.created_at || '').localeCompare(String(b.created_at || ''));
  });
}

function settingsOf(instance) {
  if (!instance) return {};
  const out = {};
  (instance.settings || []).forEach((s) => {
    out[s.permission_id] = { value: s.value || 'unset', notes: s.notes || '' };
  });
  return out;
}

export default function PolicyAccessModal({ show, handleClose, onHide, scopeTargetId }) {
  const closeFn = onHide || handleClose;

  const [entities, setEntities] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [selectedEntityId, setSelectedEntityId] = useState(null);
  const [selectedInstanceId, setSelectedInstanceId] = useState(null);

  const [entityForm, setEntityForm] = useState(EMPTY_ENTITY_FORM);
  const [renamingEntity, setRenamingEntity] = useState(false);
  const [renameDraft, setRenameDraft] = useState('');
  const renameGuard = useRef(null);

  const [permissionForm, setPermissionForm] = useState(EMPTY_PERMISSION_FORM);
  const [keyTouched, setKeyTouched] = useState(false);
  const [instanceForm, setInstanceForm] = useState(EMPTY_INSTANCE_FORM);

  const [pendingDelete, setPendingDelete] = useState(null); // { kind: 'entity'|'permission'|'instance', item }

  const [draft, setDraft] = useState({ instanceId: null, values: {} });
  const [dirty, setDirty] = useState(false);

  const selectedEntity = useMemo(
    () => entities.find((e) => e.id === selectedEntityId) || null,
    [entities, selectedEntityId]
  );

  const permissions = useMemo(
    () => orderPermissions(selectedEntity ? selectedEntity.permissions : []),
    [selectedEntity]
  );

  const instances = useMemo(
    () => (selectedEntity && Array.isArray(selectedEntity.instances) ? selectedEntity.instances : []),
    [selectedEntity]
  );

  const selectedInstance = useMemo(
    () => instances.find((i) => i.id === selectedInstanceId) || null,
    [instances, selectedInstanceId]
  );

  const fetchPolicy = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/authz/policy/${scopeTargetId}`);
      const data = res.ok ? await res.json() : [];
      const list = Array.isArray(data) ? data : [];
      setEntities(list);
      setSelectedEntityId((prev) =>
        prev && list.some((e) => e.id === prev) ? prev : (list[0] ? list[0].id : null)
      );
    } catch (e) {
      setError(`Could not load policy entities: ${e.message}`);
      setEntities([]);
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (show && scopeTargetId) fetchPolicy();
    if (!show) {
      setSelectedEntityId(null);
      setSelectedInstanceId(null);
      setEntityForm(EMPTY_ENTITY_FORM);
      setPermissionForm(EMPTY_PERMISSION_FORM);
      setInstanceForm(EMPTY_INSTANCE_FORM);
      setPendingDelete(null);
      setRenamingEntity(false);
      setSearchQuery('');
      setDraft({ instanceId: null, values: {} });
      setDirty(false);
      setError('');
      setNotice('');
    }
  }, [show, scopeTargetId, fetchPolicy]);

  useEffect(() => {
    setSelectedInstanceId(null);
    setPermissionForm(EMPTY_PERMISSION_FORM);
    setKeyTouched(false);
    setInstanceForm(EMPTY_INSTANCE_FORM);
    setRenamingEntity(false);
    setPendingDelete(null);
  }, [selectedEntityId]);

  useEffect(() => {
    if (!selectedInstance) {
      setDraft({ instanceId: null, values: {} });
      setDirty(false);
      return;
    }
    const stored = settingsOf(selectedInstance);
    setDraft((prev) => {
      const keep = prev.instanceId === selectedInstance.id ? prev.values : {};
      const values = {};
      permissions.forEach((p) => {
        values[p.id] = keep[p.id] || stored[p.id] || { value: 'unset', notes: '' };
      });
      return { instanceId: selectedInstance.id, values };
    });
    if (draft.instanceId !== selectedInstance.id) setDirty(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedInstance, permissions]);

  const send = async (url, method, body) => {
    const res = await fetch(url, {
      method,
      headers: body ? { 'Content-Type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) throw new Error((await res.text()) || `Request failed (${res.status})`);
    return res.json().catch(() => ({}));
  };

  const run = async (fn, successNotice) => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await fn();
      if (successNotice) setNotice(successNotice);
      return true;
    } catch (e) {
      setError(e.message);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const createEntity = (e) => {
    if (e) e.preventDefault();
    if (!entityForm.name.trim()) return;
    run(async () => {
      const created = await send(`/api/authz/policy/${scopeTargetId}`, 'POST', {
        name: entityForm.name.trim(),
        description: entityForm.description,
        notes: entityForm.notes,
      });
      setEntityForm(EMPTY_ENTITY_FORM);
      await fetchPolicy();
      if (created && created.id) setSelectedEntityId(created.id);
    }, 'Entity created. Enumerate its permissions next.');
  };

  const startRename = (entity) => {
    renameGuard.current = entity.id;
    setRenamingEntity(true);
    setRenameDraft(entity.name || '');
  };

  const cancelRename = () => {
    renameGuard.current = null;
    setRenamingEntity(false);
  };

  const commitRename = (entity) => {
    if (renameGuard.current !== entity.id) return;
    renameGuard.current = null;
    const name = renameDraft.trim();
    setRenamingEntity(false);
    if (!name || name === entity.name) return;
    run(async () => {
      await send(`/api/authz/policy/entity/${entity.id}`, 'PUT', {
        name,
        description: entity.description || '',
        notes: entity.notes || '',
      });
      await fetchPolicy();
    });
  };

  const savePermission = () => {
    const name = permissionForm.name.trim();
    if (!name || !selectedEntity) return;
    run(async () => {
      const key = permissionForm.key.trim() || slugKey(name);
      if (permissionForm.id) {
        const existing = permissions.find((p) => p.id === permissionForm.id);
        await send(`/api/authz/policy/permission/${permissionForm.id}`, 'PUT', {
          key,
          name,
          description: permissionForm.description,
          sort_order: existing && existing.sort_order != null ? existing.sort_order : 0,
        });
      } else {
        await send(`/api/authz/policy/entity/${selectedEntity.id}/permissions`, 'POST', {
          key,
          name,
          description: permissionForm.description,
          sort_order: permissions.length,
        });
      }
      setPermissionForm(EMPTY_PERMISSION_FORM);
      setKeyTouched(false);
      await fetchPolicy();
    });
  };

  const movePermission = (index, delta) => {
    const target = index + delta;
    if (target < 0 || target >= permissions.length) return;
    run(async () => {
      const reordered = [...permissions];
      const [moved] = reordered.splice(index, 1);
      reordered.splice(target, 0, moved);
      for (let i = 0; i < reordered.length; i += 1) {
        const p = reordered[i];
        if (p.sort_order === i) continue;
        // eslint-disable-next-line no-await-in-loop
        await send(`/api/authz/policy/permission/${p.id}`, 'PUT', {
          key: p.key,
          name: p.name,
          description: p.description || '',
          sort_order: i,
        });
      }
      await fetchPolicy();
    });
  };

  const saveInstance = () => {
    const name = instanceForm.name.trim();
    if (!name || !selectedEntity) return;
    run(async () => {
      const body = {
        name,
        subject: instanceForm.subject,
        description: instanceForm.description,
        notes: instanceForm.notes,
      };
      if (instanceForm.id) {
        await send(`/api/authz/policy/instance/${instanceForm.id}`, 'PUT', body);
      } else {
        const created = await send(`/api/authz/policy/entity/${selectedEntity.id}/instances`, 'POST', body);
        if (created && created.id) setSelectedInstanceId(created.id);
      }
      setInstanceForm(EMPTY_INSTANCE_FORM);
      await fetchPolicy();
    });
  };

  const handleConfirmDelete = () => {
    if (!pendingDelete) return;
    const { kind, item } = pendingDelete;
    run(async () => {
      if (kind === 'entity') {
        await send(`/api/authz/policy/entity/${item.id}`, 'DELETE', null);
        if (selectedEntityId === item.id) setSelectedEntityId(null);
      } else if (kind === 'permission') {
        await send(`/api/authz/policy/permission/${item.id}`, 'DELETE', null);
        if (permissionForm.id === item.id) setPermissionForm(EMPTY_PERMISSION_FORM);
      } else if (kind === 'instance') {
        await send(`/api/authz/policy/instance/${item.id}`, 'DELETE', null);
        if (selectedInstanceId === item.id) setSelectedInstanceId(null);
        if (instanceForm.id === item.id) setInstanceForm(EMPTY_INSTANCE_FORM);
      }
      setPendingDelete(null);
      await fetchPolicy();
    });
  };

  const setCell = useCallback((permissionId, patch) => {
    setDraft((prev) => ({
      instanceId: prev.instanceId,
      values: {
        ...prev.values,
        [permissionId]: { ...(prev.values[permissionId] || { value: 'unset', notes: '' }), ...patch },
      },
    }));
    setDirty(true);
  }, []);

  const saveSettings = async () => {
    if (!selectedInstance) return true;
    return run(async () => {
      const settings = permissions.map((p) => {
        const cell = draft.values[p.id] || { value: 'unset', notes: '' };
        return { permission_id: p.id, value: cell.value, notes: cell.notes };
      });
      await send(`/api/authz/policy/instance/${selectedInstance.id}/settings`, 'PUT', { settings });
      setDirty(false);
      await fetchPolicy();
    }, 'Settings saved.');
  };

  const discardSettings = useCallback(() => {
    if (!selectedInstance) {
      setDirty(false);
      return;
    }
    const stored = settingsOf(selectedInstance);
    const values = {};
    permissions.forEach((p) => {
      values[p.id] = stored[p.id] || { value: 'unset', notes: '' };
    });
    setDraft({ instanceId: selectedInstance.id, values });
    setDirty(false);
  }, [selectedInstance, permissions]);

  const tally = useMemo(() => {
    const counts = { allow: 0, deny: 0, unset: 0 };
    permissions.forEach((p) => {
      const cell = draft.values[p.id];
      const v = cell && VALUE_SET.has(cell.value) ? cell.value : 'unset';
      counts[v] += 1;
    });
    return counts;
  }, [permissions, draft]);

  const filteredEntities = useMemo(() => {
    const q = searchQuery.trim();
    if (!q) return entities;
    return entities.filter((e) => matchesQuery(`${e.name || ''} ${e.description || ''}`, q));
  }, [entities, searchQuery]);

  const settingsColumns = useMemo(
    () => [
      {
        key: 'name',
        label: 'Permission',
        sortable: false,
        render: (p) => (
          <div>
            <div title={p.description || p.name}>{p.name}</div>
            <code className="af-a5-hint af-mono">{p.key}</code>
          </div>
        ),
      },
      {
        key: 'value',
        label: 'Value',
        sortable: false,
        render: (p) => {
          const cell = draft.values[p.id] || { value: 'unset', notes: '' };
          return (
            <SegmentedControl
              label={`Setting for ${p.name}`}
              size="sm"
              value={cell.value}
              onChange={(val) => setCell(p.id, { value: val })}
              options={VALUES}
            />
          );
        },
      },
      {
        key: 'notes',
        label: 'Note',
        sortable: false,
        render: (p) => {
          const cell = draft.values[p.id] || { value: 'unset', notes: '' };
          return (
            <Form.Control
              size="sm"
              aria-label={`Note for ${p.name}`}
              placeholder="What this looked like in the UI"
              value={cell.notes}
              onChange={(e) => setCell(p.id, { notes: e.target.value })}
            />
          );
        },
      },
    ],
    [draft.values, setCell]
  );

  const deleteConfirmCopy = useMemo(() => {
    if (!pendingDelete) return { title: '', body: '', label: 'Delete' };
    if (pendingDelete.kind === 'entity') {
      return {
        title: `Delete entity "${pendingDelete.item.name}"?`,
        body: "This can't be undone. Its permissions and instances go with it.",
        label: 'Delete entity',
      };
    }
    if (pendingDelete.kind === 'permission') {
      return {
        title: `Delete permission "${pendingDelete.item.name}"?`,
        body: "This can't be undone. Any instance settings for it go with it.",
        label: 'Delete permission',
      };
    }
    return {
      title: `Delete instance "${pendingDelete.item.name}"?`,
      body: "This can't be undone. Its recorded permission settings go with it.",
      label: 'Delete instance',
    };
  }, [pendingDelete]);

  const footerMeta = `${formatCount(entities.length)} ${entities.length === 1 ? 'entity' : 'entities'}${dirty ? ' \u00b7 Unsaved settings' : ''}`;

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="xl"
      bodyFlush
      title="Policy-based access control"
      lead="Model entities, permissions, and explicit Allow / Deny / Unset instances"
      dirty={dirty}
      onSaveFromGuard={saveSettings}
      onDiscardFromGuard={discardSettings}
      guardDescription="This instance has permission settings that haven't been saved."
      closeInFooter
      footerMeta={footerMeta}
    >
      {!scopeTargetId ? (
        <div className="af-md-empty-wrap">
          <EmptyState title="No scope target selected" description="Select a scope target first." />
        </div>
      ) : loading && entities.length === 0 ? (
        <div className="af-md-empty-wrap">
          <LoadingState label="Loading policy entities\u2026" />
        </div>
      ) : (
        <MasterDetail
          listWidth="17rem"
          thirdWidth="30rem"
          items={filteredEntities}
          itemKey={(e) => String(e.id)}
          selectedKey={selectedEntityId ? String(selectedEntityId) : null}
          onSelect={(_, entity) => setSelectedEntityId(entity.id)}
          dirty={dirty}
          onSaveBeforeSwitch={saveSettings}
          onDiscardBeforeSwitch={discardSettings}
          guardDescription="This instance has permission settings that haven't been saved."
          listAriaLabel="Policy entities"
          listHead={{
            title: 'Entities',
            count: entities.length,
            emptyText: 'No entities yet.',
          }}
          filter={{
            query: searchQuery,
            onQueryChange: setSearchQuery,
            placeholder: 'Filter entities\u2026',
            total: entities.length,
            shown: filteredEntities.length,
          }}
          listFooter={
            <Form className="af-a5-stack" onSubmit={createEntity}>
              <Form.Control
                size="sm"
                placeholder="New entity name"
                value={entityForm.name}
                disabled={busy}
                onChange={(e) => setEntityForm({ ...entityForm, name: e.target.value })}
              />
              <div className="af-a5-inline">
                <Form.Control
                  size="sm"
                  style={{ flex: '1 1 6rem' }}
                  placeholder="Description (optional)"
                  value={entityForm.description}
                  disabled={busy}
                  onChange={(e) => setEntityForm({ ...entityForm, description: e.target.value })}
                />
                <Button
                  type="submit"
                  tier="primary"
                  size="sm"
                  disabled={busy || !entityForm.name.trim()}
                >
                  Add
                </Button>
              </div>
            </Form>
          }
          renderItem={(e) => (
            <>
              <div className="af-md-item-title-row">
                <span className="af-md-item-title">{e.name}</span>
                <div className="af-a5-inline">
                  <span className="af-a5-tag af-tabular" title="Permissions">
                    {(e.permissions || []).length}
                  </span>
                  <span className="af-a5-tag af-tabular" title="Instances">
                    {(e.instances || []).length}
                  </span>
                </div>
              </div>
              {e.description && <span className="af-md-item-meta">{e.description}</span>}
            </>
          )}
          empty={{
            title: entities.length === 0 ? 'No policy entities yet' : 'Select an entity',
            description:
              'An entity is what permissions attach to: a project, workspace, API key, or service account.',
          }}
          detail={
            selectedEntity ? (
              <div className="af-a5-stack">
                <PanelHead
                  title={
                    renamingEntity ? (
                      <Form.Control
                        size="sm"
                        autoFocus
                        value={renameDraft}
                        onChange={(e) => setRenameDraft(e.target.value)}
                        onBlur={() => commitRename(selectedEntity)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') { e.preventDefault(); commitRename(selectedEntity); }
                          if (e.key === 'Escape') cancelRename();
                        }}
                      />
                    ) : (
                      selectedEntity.name
                    )
                  }
                  lead="Permissions on this entity, ordered as the application presents them."
                  actions={
                    <>
                      {!renamingEntity && (
                        <Button
                          tier="secondary"
                          size="sm"
                          disabled={busy}
                          onClick={() => startRename(selectedEntity)}
                        >
                          Rename
                        </Button>
                      )}
                      <Button
                        tier="secondary"
                        size="sm"
                        disabled={busy}
                        onClick={() => setPendingDelete({ kind: 'entity', item: selectedEntity })}
                      >
                        Delete entity
                      </Button>
                    </>
                  }
                />

                {error && <Callout tone="danger" compact>{error}</Callout>}
                {notice && <Callout tone="info" compact>{notice}</Callout>}

                <InlineConfirm
                  open={Boolean(pendingDelete)}
                  tone="danger"
                  title={deleteConfirmCopy.title}
                  body={deleteConfirmCopy.body}
                  confirmLabel={`Delete ${String(deleteConfirmCopy.label || '').replace(/^Delete\s+/i, '')}`}
                  pending={busy}
                  pendingLabel="Deleting\u2026"
                  onCancel={() => {
                    if (busy) return;
                    setPendingDelete(null);
                  }}
                  onConfirm={handleConfirmDelete}
                />

                <div className="af-a5-card">
                  <strong className="af-a5-card-title">
                    {permissionForm.id ? 'Edit permission' : 'Add permission'}
                  </strong>
                  <div className="af-a5-form-grid">
                    <Form.Control
                      size="sm"
                      placeholder="Permission name"
                      value={permissionForm.name}
                      onChange={(e) => setPermissionForm({ ...permissionForm, name: e.target.value })}
                    />
                    <Form.Control
                      size="sm"
                      className="af-mono"
                      placeholder={
                        permissionForm.name && !keyTouched
                          ? slugKey(permissionForm.name)
                          : 'key'
                      }
                      value={permissionForm.key}
                      onChange={(e) => {
                        setKeyTouched(true);
                        setPermissionForm({ ...permissionForm, key: e.target.value });
                      }}
                    />
                  </div>
                  <Form.Control
                    size="sm"
                    placeholder="What this permission lets the holder do"
                    value={permissionForm.description}
                    onChange={(e) => setPermissionForm({ ...permissionForm, description: e.target.value })}
                  />
                  <div className="af-a5-inline">
                    <Button
                      tier="primary"
                      size="sm"
                      disabled={busy || !permissionForm.name.trim()}
                      onClick={savePermission}
                    >
                      {permissionForm.id ? 'Save permission' : 'Add permission'}
                    </Button>
                    {permissionForm.id && (
                      <Button
                        tier="link"
                        size="sm"
                        disabled={busy}
                        onClick={() => {
                          setPermissionForm(EMPTY_PERMISSION_FORM);
                          setKeyTouched(false);
                        }}
                      >
                        Cancel
                      </Button>
                    )}
                  </div>
                </div>

                {permissions.length === 0 ? (
                  <div className="af-a5-muted">
                    No permissions yet. Add them one by one in the order the application shows them.
                  </div>
                ) : (
                  <div className="af-a5-stack">
                    {permissions.map((p, idx) => (
                      <div key={p.id} className="af-a5-card">
                        <div className="af-a5-split-head">
                          <div>
                            <div>{p.name}</div>
                            <code className="af-a5-hint af-mono">{p.key}</code>
                          </div>
                          <div className="af-a5-inline">
                            <Button
                              tier="icon"
                              size="sm"
                              icon="bi-arrow-up"
                              aria-label={`Move ${p.name} up`}
                              disabled={idx === 0 || busy}
                              onClick={() => movePermission(idx, -1)}
                            />
                            <Button
                              tier="icon"
                              size="sm"
                              icon="bi-arrow-down"
                              aria-label={`Move ${p.name} down`}
                              disabled={idx === permissions.length - 1 || busy}
                              onClick={() => movePermission(idx, 1)}
                            />
                            <Button
                              tier="secondary"
                              size="sm"
                              disabled={busy}
                              onClick={() => {
                                setKeyTouched(true);
                                setPermissionForm({
                                  id: p.id,
                                  key: p.key || '',
                                  name: p.name || '',
                                  description: p.description || '',
                                });
                              }}
                            >
                              Edit
                            </Button>
                            <Button
                              tier="secondary"
                              size="sm"
                              disabled={busy}
                              onClick={() => setPendingDelete({ kind: 'permission', item: p })}
                            >
                              Delete
                            </Button>
                          </div>
                        </div>
                        {p.description && <div className="af-a5-hint">{p.description}</div>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : null
          }
          third={
            selectedEntity ? (
              <div className="af-a5-stack">
                <strong className="af-a5-card-title">
                  Instances of {selectedEntity.name} ({formatCount(instances.length)})
                </strong>

                <div className="af-a5-card">
                  <div className="af-a5-form-grid">
                    <Form.Control
                      size="sm"
                      placeholder="Instance name"
                      value={instanceForm.name}
                      onChange={(e) => setInstanceForm({ ...instanceForm, name: e.target.value })}
                    />
                    <Form.Control
                      size="sm"
                      placeholder="Subject (who holds it)"
                      value={instanceForm.subject}
                      onChange={(e) => setInstanceForm({ ...instanceForm, subject: e.target.value })}
                    />
                  </div>
                  <Form.Control
                    size="sm"
                    placeholder="Notes: how this instance was configured"
                    value={instanceForm.notes}
                    onChange={(e) => setInstanceForm({ ...instanceForm, notes: e.target.value })}
                  />
                  <div className="af-a5-inline">
                    <Button
                      tier="primary"
                      size="sm"
                      disabled={busy || !instanceForm.name.trim()}
                      onClick={saveInstance}
                    >
                      {instanceForm.id ? 'Save instance' : 'Add instance'}
                    </Button>
                    {instanceForm.id && (
                      <Button
                        tier="link"
                        size="sm"
                        disabled={busy}
                        onClick={() => setInstanceForm(EMPTY_INSTANCE_FORM)}
                      >
                        Cancel
                      </Button>
                    )}
                  </div>
                </div>

                {instances.length === 0 ? (
                  <div className="af-a5-muted">No instances recorded yet.</div>
                ) : (
                  <div className="af-md-items">
                    {instances.map((inst) => {
                      const active = inst.id === selectedInstanceId;
                      const configuredCount = (inst.settings || []).filter(
                        (s) => s.value && s.value !== 'unset'
                      ).length;
                      return (
                        <div
                          key={inst.id}
                          className={`af-md-item${active ? ' is-selected' : ''}`}
                          onClick={() => setSelectedInstanceId(inst.id)}
                          role="button"
                          tabIndex={0}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              setSelectedInstanceId(inst.id);
                            }
                          }}
                        >
                          <div className="af-md-item-title-row">
                            <span className="af-md-item-title">{inst.name}</span>
                            <div className="af-a5-inline" onClick={(e) => e.stopPropagation()}>
                              <span className="af-a5-tag af-tabular">
                                {configuredCount}/{permissions.length}
                              </span>
                              <Button
                                tier="icon"
                                size="sm"
                                icon="bi-pencil"
                                aria-label={`Edit ${inst.name}`}
                                onClick={() =>
                                  setInstanceForm({
                                    id: inst.id,
                                    name: inst.name || '',
                                    subject: inst.subject || '',
                                    description: inst.description || '',
                                    notes: inst.notes || '',
                                  })
                                }
                              />
                              <Button
                                tier="icon"
                                size="sm"
                                icon="bi-trash"
                                aria-label={`Delete ${inst.name}`}
                                onClick={() => setPendingDelete({ kind: 'instance', item: inst })}
                              />
                            </div>
                          </div>
                          {inst.subject && <span className="af-md-item-meta">{inst.subject}</span>}
                        </div>
                      );
                    })}
                  </div>
                )}

                {selectedInstance && (
                  <div className="af-a5-stack">
                    <div className="af-a5-split-head">
                      <strong className="af-a5-card-title">
                        {selectedInstance.name} configuration
                      </strong>
                      <div className="af-a5-inline">
                        <span className="af-a5-tag is-success">{tally.allow} allow</span>
                        <span className="af-a5-tag is-danger">{tally.deny} deny</span>
                        <span className="af-a5-tag">{tally.unset} unset</span>
                      </div>
                    </div>

                    <div className="af-a5-hint">
                      Unset is not Deny. Deny records an explicit refusal; Unset falls through to the application default.
                    </div>

                    {permissions.length === 0 ? (
                      <div className="af-a5-muted">Add permissions to this entity first.</div>
                    ) : (
                      <>
                        <DataTable
                          columns={settingsColumns}
                          rows={permissions}
                          rowKey={(p) => String(p.id)}
                          filter={false}
                          maxHeight="22rem"
                          density="compact"
                          persist={false}
                        />
                        <div className="af-a5-inline">
                          <Button
                            tier="primary"
                            size="sm"
                            busy={busy}
                            busyLabel="Saving\u2026"
                            disabled={busy || !dirty}
                            onClick={saveSettings}
                          >
                            Save settings
                          </Button>
                          <span className="af-a5-hint">
                            {dirty
                              ? 'Unsaved changes. Saving writes every row including Unset.'
                              : 'Saved.'}
                          </span>
                        </div>
                      </>
                    )}
                  </div>
                )}
              </div>
            ) : (
              <div className="af-a5-muted">Select an entity to record instances of it.</div>
            )
          }
        />
      )}
    </AppModal>
  );
}
