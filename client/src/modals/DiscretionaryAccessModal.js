import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  EmptyState,
  InlineConfirm,
  LoadingState,
  MasterDetail,
  PanelHead,
} from '../components/ui';
import { stableSerialize } from '../components/ui/useConfigDraft';
import { formatCount, matchesQuery } from '../utils/formatters';

function byRankDesc(levels) {
  return [...levels].sort((a, b) => {
    const ar = Number.isFinite(a.rank) ? a.rank : 0;
    const br = Number.isFinite(b.rank) ? b.rank : 0;
    if (ar !== br) return br - ar;
    return String(a.name || '').localeCompare(String(b.name || ''));
  });
}

function grantableNames(level, levels) {
  const fromServer = level.grantable_levels || level.can_grant_levels;
  if (Array.isArray(fromServer)) {
    return fromServer.map((g) => (typeof g === 'string' ? g : (g && g.name))).filter(Boolean);
  }
  if (level.can_grant === false) return [];
  const ceiling = level.grant_ceiling_rank;
  if (ceiling === null || ceiling === undefined || ceiling === '') {
    return levels.map((l) => l.name);
  }
  return levels
    .filter((l) => (Number.isFinite(l.rank) ? l.rank : 0) <= Number(ceiling))
    .map((l) => l.name);
}

export default function DiscretionaryAccessModal({ show, handleClose, onHide, scopeTargetId }) {
  const closeFn = onHide || handleClose;

  const [objects, setObjects] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedObjectId, setSelectedObjectId] = useState(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [newObjectName, setNewObjectName] = useState('');
  const [renaming, setRenaming] = useState(false);
  const [renameValue, setRenameValue] = useState('');
  const [pendingDeleteObject, setPendingDeleteObject] = useState(null);
  const [pendingDeleteLevel, setPendingDeleteLevel] = useState(null);

  const [drafts, setDrafts] = useState({});
  const [newLevel, setNewLevel] = useState({ name: '', rank: '', description: '' });

  const fetchObjects = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/authz/dac/${scopeTargetId}`);
      if (!res.ok) throw new Error(`Request failed (${res.status})`);
      const data = await res.json();
      const list = Array.isArray(data) ? data : [];
      setObjects(list);
      setSelectedObjectId((prev) =>
        prev && list.some((o) => o.id === prev) ? prev : (list[0] ? list[0].id : null)
      );
    } catch (e) {
      setError(`Could not load discretionary objects: ${e.message}`);
      setObjects([]);
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (show && scopeTargetId) fetchObjects();
    if (!show) {
      setSelectedObjectId(null);
      setNewObjectName('');
      setRenaming(false);
      setRenameValue('');
      setPendingDeleteObject(null);
      setPendingDeleteLevel(null);
      setSearchQuery('');
      setDrafts({});
      setNewLevel({ name: '', rank: '', description: '' });
      setError('');
      setNotice('');
    }
  }, [show, scopeTargetId, fetchObjects]);

  const selectedObject = useMemo(
    () => objects.find((o) => o.id === selectedObjectId) || null,
    [objects, selectedObjectId]
  );

  const levels = useMemo(
    () => byRankDesc(Array.isArray(selectedObject?.levels) ? selectedObject.levels : []),
    [selectedObject]
  );

  const ceilingOptions = useMemo(() => {
    const seen = new Set();
    const out = [];
    levels.forEach((l) => {
      const r = Number.isFinite(l.rank) ? l.rank : 0;
      if (seen.has(r)) return;
      seen.add(r);
      out.push({ rank: r, name: l.name });
    });
    return out;
  }, [levels]);

  const createObject = async (e) => {
    if (e) e.preventDefault();
    const name = newObjectName.trim();
    if (!name || !scopeTargetId) return false;
    setBusy(true);
    setError('');
    try {
      const res = await fetch(`/api/authz/dac/${scopeTargetId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, description: '', notes: '' }),
      });
      if (!res.ok) throw new Error((await res.text()) || `Create failed (${res.status})`);
      const created = await res.json();
      setNewObjectName('');
      await fetchObjects();
      if (created && created.id) setSelectedObjectId(created.id);
      return true;
    } catch (e2) {
      setError(e2.message);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const updateObject = async (object, patch) => {
    setBusy(true);
    try {
      const res = await fetch(`/api/authz/dac/object/${object.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: object.name,
          description: object.description || '',
          notes: object.notes || '',
          ...patch,
        }),
      });
      if (!res.ok) throw new Error((await res.text()) || `Update failed (${res.status})`);
      await fetchObjects();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const confirmDeleteObject = async () => {
    if (!pendingDeleteObject) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/authz/dac/object/${pendingDeleteObject.id}`, { method: 'DELETE' });
      if (!res.ok) throw new Error((await res.text()) || `Delete failed (${res.status})`);
      if (selectedObjectId === pendingDeleteObject.id) setSelectedObjectId(null);
      setNotice(`Deleted ${pendingDeleteObject.name}.`);
      setPendingDeleteObject(null);
      await fetchObjects();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const commitObjectRename = async () => {
    const value = renameValue.trim();
    setRenaming(false);
    if (!selectedObject || !value || value === selectedObject.name) return;
    await updateObject(selectedObject, { name: value });
  };

  const draftFor = (level) => ({
    name: level.name,
    rank: String(Number.isFinite(level.rank) ? level.rank : 0),
    description: level.description || '',
    ...(drafts[level.id] || {}),
  });

  const setDraft = (levelId, patch) =>
    setDrafts((prev) => ({
      ...prev,
      [levelId]: { ...(prev[levelId] || {}), ...patch },
    }));

  const putLevel = async (level, body) => {
    setBusy(true);
    setError('');
    try {
      const res = await fetch(`/api/authz/dac/level/${level.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error((await res.text()) || `Update failed (${res.status})`);
      setDrafts((prev) => {
        const copy = { ...prev };
        delete copy[level.id];
        return copy;
      });
      await fetchObjects();
      return true;
    } catch (e) {
      setError(e.message);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const updateLevel = (level, patch) => {
    const d = draftFor(level);
    const parsedRank = parseInt(d.rank, 10);
    return putLevel(level, {
      name: d.name.trim() || level.name,
      rank: Number.isFinite(parsedRank) ? parsedRank : 0,
      grant_ceiling_rank: level.grant_ceiling_rank,
      can_grant: level.can_grant !== false,
      description: d.description,
      ...patch,
    });
  };

  const createLevel = async () => {
    const name = newLevel.name.trim();
    if (!name || !selectedObject) return false;
    const parsed = parseInt(newLevel.rank, 10);
    const highest = levels.reduce((m, l) => Math.max(m, Number.isFinite(l.rank) ? l.rank : 0), -1);
    const rank = Number.isFinite(parsed) ? parsed : highest + 1;
    setBusy(true);
    setError('');
    try {
      const res = await fetch(`/api/authz/dac/object/${selectedObject.id}/levels`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name,
          rank,
          grant_ceiling_rank: rank,
          can_grant: true,
          description: newLevel.description,
        }),
      });
      if (!res.ok) throw new Error((await res.text()) || `Create failed (${res.status})`);
      setNewLevel({ name: '', rank: '', description: '' });
      await fetchObjects();
      setNotice(`Added ${name} at rank ${rank}, granting up to itself.`);
      return true;
    } catch (e) {
      setError(e.message);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const confirmDeleteLevel = async () => {
    if (!pendingDeleteLevel) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/authz/dac/level/${pendingDeleteLevel.id}`, { method: 'DELETE' });
      if (!res.ok) throw new Error((await res.text()) || `Delete failed (${res.status})`);
      setPendingDeleteLevel(null);
      await fetchObjects();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const moveLevel = async (index, delta) => {
    const target = index + delta;
    if (target < 0 || target >= levels.length) return;
    const a = levels[index];
    const b = levels[target];
    const aRank = Number.isFinite(a.rank) ? a.rank : 0;
    const bRank = Number.isFinite(b.rank) ? b.rank : 0;
    const aNew = aRank === bRank ? (delta < 0 ? bRank + 1 : bRank - 1) : bRank;
    const bNew = aRank === bRank ? bRank : aRank;
    const carry = (level, oldRank, newRank) =>
      level.grant_ceiling_rank === oldRank ? newRank : level.grant_ceiling_rank;

    setBusy(true);
    setError('');
    try {
      await Promise.all([
        fetch(`/api/authz/dac/level/${a.id}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: a.name,
            rank: aNew,
            grant_ceiling_rank: carry(a, aRank, aNew),
            can_grant: a.can_grant !== false,
            description: a.description || '',
          }),
        }),
        fetch(`/api/authz/dac/level/${b.id}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: b.name,
            rank: bNew,
            grant_ceiling_rank: carry(b, bRank, bNew),
            can_grant: b.can_grant !== false,
            description: b.description || '',
          }),
        }),
      ]);
      await fetchObjects();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const filteredObjects = useMemo(() => {
    const q = searchQuery.trim();
    if (!q) return objects;
    return objects.filter((o) => matchesQuery(`${o.name || ''} ${o.description || ''}`, q));
  }, [objects, searchQuery]);

  const changedLevels = objects
    .flatMap((o) => (Array.isArray(o.levels) ? o.levels : []))
    .filter((level) => drafts[level.id] && stableSerialize(draftFor(level)) !== stableSerialize({
      name: level.name,
      rank: String(Number.isFinite(level.rank) ? level.rank : 0),
      description: level.description || '',
    }));
  const newLevelTyped = Object.values(newLevel).some((v) => v.trim() !== '');
  // Leaving a level's field saves it, so while that runs there is nothing left to ask about.
  const dirty = (changedLevels.length > 0 && !busy) || newLevelTyped || newObjectName.trim() !== '';
  const saveTyped = async () => {
    for (const level of changedLevels) {
      // eslint-disable-next-line no-await-in-loop
      if (!await updateLevel(level)) return false;
    }
    if (newLevelTyped && !await createLevel()) return false;
    return newObjectName.trim() === '' || createObject();
  };

  const footerMeta = `${formatCount(objects.length)} ${objects.length === 1 ? 'object' : 'objects'}`;

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="xl"
      bodyFlush
      title="Discretionary access control"
      lead="Model grant ladders and escalation ceilings per object"
      headerActions={
        <Button
          tier="icon"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Reload discretionary objects"
          disabled={loading || busy}
          onClick={fetchObjects}
        />
      }
      closeInFooter
      footerMeta={footerMeta}
      dirty={dirty}
      onSaveFromGuard={saveTyped}
      guardBlockedReason={newLevelTyped && !newLevel.name.trim() ? 'Give the new level a name to save it.' : null}
    >
      {!scopeTargetId ? (
        <div className="af-md-empty-wrap">
          <EmptyState title="No scope target selected" description="Select a scope target first." />
        </div>
      ) : loading && objects.length === 0 ? (
        <div className="af-md-empty-wrap">
          <LoadingState label="Loading discretionary access objects…" />
        </div>
      ) : (
        <MasterDetail
          items={filteredObjects}
          itemKey={(o) => String(o.id)}
          selectedKey={selectedObjectId ? String(selectedObjectId) : null}
          onSelect={(_, o) => {
            setSelectedObjectId(o.id);
            setRenaming(false);
            setPendingDeleteObject(null);
            setPendingDeleteLevel(null);
          }}
          listAriaLabel="Discretionary objects"
          listHead={{
            title: 'Objects',
            count: objects.length,
            emptyText: 'No objects recorded yet.',
          }}
          filter={{
            query: searchQuery,
            onQueryChange: setSearchQuery,
            placeholder: 'Filter objects\u2026',
            total: objects.length,
            shown: filteredObjects.length,
          }}
          listFooter={
            <Form className="af-a5-inline" onSubmit={createObject}>
              <Form.Control
                size="sm"
                style={{ flex: '1 1 8rem' }}
                placeholder="Board, document, project"
                value={newObjectName}
                onChange={(e) => setNewObjectName(e.target.value)}
              />
              <Button
                type="submit"
                tier="primary"
                size="sm"
                disabled={busy || !newObjectName.trim()}
              >
                Add
              </Button>
            </Form>
          }
          renderItem={(o) => (
            <>
              <div className="af-md-item-title-row">
                <span className="af-md-item-title">{o.name}</span>
                <span className="af-a5-tag af-tabular">
                  {Array.isArray(o.levels) ? o.levels.length : 0}
                </span>
              </div>
              {o.description && <span className="af-md-item-meta">{o.description}</span>}
            </>
          )}
          empty={{
            title: objects.length === 0 ? 'No objects yet' : 'Select an object',
            description:
              'An object is whatever access is held over and then passed on: a board, workspace, or shared document.',
          }}
          detail={
            selectedObject ? (
              <div className="af-a5-stack">
                <PanelHead
                  title={
                    renaming ? (
                      <Form.Control
                        size="sm"
                        autoFocus
                        value={renameValue}
                        onChange={(e) => setRenameValue(e.target.value)}
                        onBlur={commitObjectRename}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') { e.preventDefault(); commitObjectRename(); }
                          if (e.key === 'Escape') { e.stopPropagation(); setRenaming(false); }
                        }}
                      />
                    ) : (
                      selectedObject.name
                    )
                  }
                  lead="Levels ordered most powerful first. A level may grant anything at or below its ceiling."
                  actions={
                    <>
                      {!renaming && (
                        <Button
                          tier="secondary"
                          size="sm"
                          disabled={busy}
                          onClick={() => {
                            setRenaming(true);
                            setRenameValue(selectedObject.name);
                          }}
                        >
                          Rename
                        </Button>
                      )}
                      <Button
                        tier="secondary"
                        size="sm"
                        disabled={busy}
                        onClick={() => setPendingDeleteObject(selectedObject)}
                      >
                        Delete object
                      </Button>
                    </>
                  }
                />

                {error && <Callout tone="danger" compact>{error}</Callout>}
                {notice && <Callout tone="info" compact>{notice}</Callout>}

                <InlineConfirm
                  open={Boolean(pendingDeleteObject)}
                  tone="danger"
                  title={pendingDeleteObject ? `Delete "${pendingDeleteObject.name}"?` : ''}
                  body="This can't be undone. Every level recorded under it goes with it."
                  confirmLabel="Delete object"
                  pending={busy}
                  pendingLabel="Deleting…"
                  onCancel={() => {
                    if (busy) return;
                    setPendingDeleteObject(null);
                  }}
                  onConfirm={confirmDeleteObject}
                />

                <InlineConfirm
                  open={Boolean(pendingDeleteLevel)}
                  tone="danger"
                  title={pendingDeleteLevel ? `Delete level "${pendingDeleteLevel.name}"?` : ''}
                  body="This can't be undone."
                  confirmLabel="Delete level"
                  pending={busy}
                  pendingLabel="Deleting…"
                  onCancel={() => {
                    if (busy) return;
                    setPendingDeleteLevel(null);
                  }}
                  onConfirm={confirmDeleteLevel}
                />

                <div className="af-a5-form-grid">
                  <div>
                    <Form.Label htmlFor="af-dac-desc" className="af-a5-muted mb-1">Description</Form.Label>
                    <Form.Control
                      id="af-dac-desc"
                      size="sm"
                      placeholder="What this object is in the application"
                      defaultValue={selectedObject.description || ''}
                      key={`desc-${selectedObject.id}`}
                      onBlur={(e) => {
                        if (e.target.value !== (selectedObject.description || '')) {
                          updateObject(selectedObject, { description: e.target.value });
                        }
                      }}
                    />
                  </div>
                  <div>
                    <Form.Label htmlFor="af-dac-notes" className="af-a5-muted mb-1">Notes</Form.Label>
                    <Form.Control
                      id="af-dac-notes"
                      size="sm"
                      placeholder="Which endpoint issues invites and which account was used"
                      defaultValue={selectedObject.notes || ''}
                      key={`notes-${selectedObject.id}`}
                      onBlur={(e) => {
                        if (e.target.value !== (selectedObject.notes || '')) {
                          updateObject(selectedObject, { notes: e.target.value });
                        }
                      }}
                    />
                  </div>
                </div>

                {levels.length === 0 ? (
                  <div className="af-a5-muted">
                    No levels yet. Start with the level the creator gets, then add the ones it can invite.
                  </div>
                ) : (
                  <div className="af-a5-stack">
                    {levels.map((level, index) => {
                      const d = draftFor(level);
                      const canGrant = level.can_grant !== false;
                      const rank = Number.isFinite(level.rank) ? level.rank : 0;
                      const ceiling = level.grant_ceiling_rank;
                      const unbounded = canGrant && (ceiling === null || ceiling === undefined || ceiling === '');
                      const grantable = grantableNames(level, levels);
                      const grantableSet = new Set(grantable);
                      const blocked = levels.map((l) => l.name).filter((n) => !grantableSet.has(n));
                      const grantsAbove =
                        canGrant &&
                        (unbounded
                          ? levels.some((l) => (Number.isFinite(l.rank) ? l.rank : 0) > rank)
                          : Number(ceiling) > rank);

                      return (
                        <div key={level.id} className="af-a5-card">
                          <div className="af-a5-form-grid">
                            <div>
                              <Form.Label className="af-a5-hint mb-1">Level</Form.Label>
                              <Form.Control
                                size="sm"
                                value={d.name}
                                onChange={(e) => setDraft(level.id, { name: e.target.value })}
                                onBlur={() => {
                                  if (d.name.trim() && d.name !== level.name) updateLevel(level, {});
                                }}
                                onKeyDown={(e) => { if (e.key === 'Enter') e.currentTarget.blur(); }}
                              />
                            </div>
                            <div>
                              <Form.Label className="af-a5-hint mb-1">Rank</Form.Label>
                              <Form.Control
                                size="sm"
                                type="number"
                                value={d.rank}
                                onChange={(e) => setDraft(level.id, { rank: e.target.value })}
                                onBlur={() => {
                                  if (String(rank) !== d.rank) updateLevel(level, {});
                                }}
                                onKeyDown={(e) => { if (e.key === 'Enter') e.currentTarget.blur(); }}
                              />
                            </div>
                            <div>
                              <Form.Label className="af-a5-hint mb-1">Grant ceiling</Form.Label>
                              <Form.Select
                                size="sm"
                                disabled={!canGrant}
                                value={ceiling === null || ceiling === undefined ? '' : String(ceiling)}
                                onChange={(e) =>
                                  updateLevel(level, {
                                    grant_ceiling_rank:
                                      e.target.value === '' ? null : parseInt(e.target.value, 10),
                                  })
                                }
                              >
                                <option value="">No ceiling recorded</option>
                                {ceilingOptions.map((o) => (
                                  <option key={o.rank} value={String(o.rank)}>
                                    up to {o.name} (rank {o.rank})
                                  </option>
                                ))}
                              </Form.Select>
                            </div>
                          </div>

                          <div className="af-a5-split-head">
                            <Form.Check
                              type="switch"
                              id={`dac-can-grant-${level.id}`}
                              className="af-a5-muted"
                              label="Can grant"
                              checked={canGrant}
                              onChange={(e) => updateLevel(level, { can_grant: e.target.checked })}
                            />
                            <div className="af-a5-inline">
                              <Button
                                tier="icon"
                                size="sm"
                                icon="bi-arrow-up"
                                aria-label={`Promote ${level.name}`}
                                disabled={index === 0 || busy}
                                onClick={() => moveLevel(index, -1)}
                              />
                              <Button
                                tier="icon"
                                size="sm"
                                icon="bi-arrow-down"
                                aria-label={`Demote ${level.name}`}
                                disabled={index === levels.length - 1 || busy}
                                onClick={() => moveLevel(index, 1)}
                              />
                              <Button
                                tier="secondary"
                                size="sm"
                                disabled={busy}
                                onClick={() => setPendingDeleteLevel(level)}
                              >
                                Delete
                              </Button>
                            </div>
                          </div>

                          <div className="af-a5-inline">
                            <span className="af-a5-hint">{level.name} may create:</span>
                            {!canGrant ? (
                              <span className="af-a5-hint">nothing (cannot hand out access)</span>
                            ) : grantable.length === 0 ? (
                              <span className="af-a5-hint">nothing at or below the ceiling</span>
                            ) : (
                              grantable.map((n) => (
                                <span key={n} className="af-a5-tag is-success">{n}</span>
                              ))
                            )}
                          </div>

                          {blocked.length > 0 && (
                            <div className="af-a5-inline">
                              <span className="af-a5-hint">Must not create:</span>
                              {blocked.map((n) => (
                                <span key={n} className="af-a5-tag is-danger">{n}</span>
                              ))}
                              <span className="af-a5-hint">a grant here is an escalation</span>
                            </div>
                          )}

                          {unbounded && (
                            <Callout tone="warning" compact>
                              No ceiling recorded, so this level is treated as able to hand out any level. Pin the ceiling before testing.
                            </Callout>
                          )}
                          {grantsAbove && !unbounded && (
                            <Callout tone="warning" compact>
                              This level can grant above its own rank. Record why the application allows it.
                            </Callout>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                <div className="af-a5-card">
                  <strong className="af-a5-card-title">Add level</strong>
                  <div className="af-a5-form-grid">
                    <div>
                      <Form.Label htmlFor="af-dac-new-name" className="af-a5-hint mb-1">Name</Form.Label>
                      <Form.Control
                        id="af-dac-new-name"
                        size="sm"
                        placeholder="admin, editor, viewer"
                        value={newLevel.name}
                        onChange={(e) => setNewLevel({ ...newLevel, name: e.target.value })}
                        onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); createLevel(); } }}
                      />
                    </div>
                    <div>
                      <Form.Label htmlFor="af-dac-new-rank" className="af-a5-hint mb-1">Rank</Form.Label>
                      <Form.Control
                        id="af-dac-new-rank"
                        size="sm"
                        type="number"
                        placeholder={String(
                          levels.reduce((m, l) => Math.max(m, Number.isFinite(l.rank) ? l.rank : 0), -1) + 1
                        )}
                        value={newLevel.rank}
                        onChange={(e) => setNewLevel({ ...newLevel, rank: e.target.value })}
                      />
                    </div>
                    <div>
                      <Form.Label htmlFor="af-dac-new-desc" className="af-a5-hint mb-1">Description</Form.Label>
                      <Form.Control
                        id="af-dac-new-desc"
                        size="sm"
                        placeholder="What this level can do with the object"
                        value={newLevel.description}
                        onChange={(e) => setNewLevel({ ...newLevel, description: e.target.value })}
                      />
                    </div>
                  </div>
                  <div className="af-a5-inline">
                    <Button
                      tier="primary"
                      size="sm"
                      busy={busy}
                      busyLabel="Adding…"
                      disabled={busy || !newLevel.name.trim()}
                      onClick={createLevel}
                    >
                      Add level
                    </Button>
                    <span className="af-a5-hint">
                      Starts able to hand out its own level and nothing higher.
                    </span>
                  </div>
                </div>
              </div>
            ) : null
          }
        />
      )}
    </AppModal>
  );
}
