import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  EmptyState,
  ErrorBanner,
  InlineConfirm,
  LoadingState,
  MasterDetail,
  PanelHead,
  useUnsavedGuard,
} from '../components/ui';
import { formatCount, formatRelativeTime, formatTimestamp, matchesQuery } from '../utils/formatters';

const NEW_NOTE_ID = '__new__';

function sortByUpdated(list) {
  return [...list].sort((a, b) => new Date(b.updated_at) - new Date(a.updated_at));
}

export default function NotesModal({ show, handleClose, onHide, scopeTargets, activeTarget }) {
  const closeFn = onHide || handleClose;

  const [targetId, setTargetId] = useState('');
  const [notes, setNotes] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedId, setSelectedId] = useState(null);
  const [title, setTitle] = useState('');
  const [content, setContent] = useState('');
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState('');
  const [loadError, setLoadError] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);

  const targets = useMemo(() => (Array.isArray(scopeTargets) ? scopeTargets : []), [scopeTargets]);

  const isNew = selectedId === NEW_NOTE_ID;
  const selectedNote = useMemo(
    () => (isNew ? null : notes.find((n) => n.id === selectedId) || null),
    [notes, selectedId, isNew]
  );

  const isDirty = useMemo(() => {
    if (isNew) return title.trim() !== '' || content !== '';
    if (!selectedNote) return false;
    return title !== (selectedNote.title || '') || content !== (selectedNote.content || '');
  }, [isNew, selectedNote, title, content]);

  const prevShow = useRef(false);
  useEffect(() => {
    if (show && !prevShow.current) {
      setTargetId(activeTarget?.id || '');
      setSelectedId(null);
      setTitle('');
      setContent('');
      setSearchQuery('');
      setError('');
      setConfirmDelete(false);
    }
    prevShow.current = show;
  }, [show, activeTarget]);

  const fetchNotes = useCallback(async (id) => {
    setLoadError('');
    if (!id) {
      setNotes([]);
      return;
    }
    setLoading(true);
    try {
      const res = await fetch(`/api/notes/${id}`);
      if (!res.ok) throw new Error(`Could not load notes for this target (${res.status}).`);
      const data = await res.json();
      setNotes(sortByUpdated(Array.isArray(data?.notes) ? data.notes : []));
    } catch (e) {
      setLoadError(e.message);
      setNotes([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (show) fetchNotes(targetId);
  }, [show, targetId, fetchNotes]);

  const handleSave = useCallback(async () => {
    const trimmed = title.trim();
    if (!targetId) {
      setError('Select a scope target before saving.');
      return false;
    }
    if (!trimmed) {
      setError('A note needs a title before it can be saved.');
      return false;
    }
    setSaving(true);
    setError('');
    try {
      const res = isNew
        ? await fetch('/api/notes', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ scope_target_id: targetId, title: trimmed, content }),
          })
        : await fetch(`/api/notes/${selectedId}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ title: trimmed, content }),
          });
      if (res.status === 404) {
        await fetchNotes(targetId);
        throw new Error(
          'This note no longer exists on the server. Your text is still here; save it as a new note.'
        );
      }
      if (!res.ok) throw new Error(`Save failed (${res.status}).`);
      const saved = await res.json();
      setNotes((prev) => sortByUpdated([saved, ...prev.filter((n) => n.id !== saved.id)]));
      setSelectedId(saved.id);
      setTitle(saved.title || '');
      setContent(saved.content || '');
      return true;
    } catch (e) {
      setError(e.message);
      return false;
    } finally {
      setSaving(false);
    }
  }, [title, content, targetId, isNew, selectedId, fetchNotes]);

  const discardCurrentEdits = useCallback(() => {
    setError('');
    if (isNew) {
      setSelectedId(null);
      setTitle('');
      setContent('');
    } else if (selectedNote) {
      setTitle(selectedNote.title || '');
      setContent(selectedNote.content || '');
    }
  }, [isNew, selectedNote]);

  const targetSwitchGuard = useUnsavedGuard({
    dirty: isDirty,
    onSave: handleSave,
    onDiscard: discardCurrentEdits,
    description: `"${title.trim() || 'Untitled note'}" has edits that haven't been saved.`,
    saveLabel: 'Save and switch',
    discardLabel: 'Discard changes',
    keepLabel: 'Keep editing',
  });

  const handleTargetChange = (nextTargetId) => {
    targetSwitchGuard.request(() => {
      setTargetId(nextTargetId);
      setSelectedId(null);
      setTitle('');
      setContent('');
      setSearchQuery('');
      setConfirmDelete(false);
      setError('');
    });
  };

  const handleSelectNote = (key, note) => {
    setConfirmDelete(false);
    setError('');
    if (key === NEW_NOTE_ID) return;
    setSelectedId(note.id);
    setTitle(note.title || '');
    setContent(note.content || '');
  };

  const handleCreateNew = () => {
    setConfirmDelete(false);
    setError('');
    setSelectedId(NEW_NOTE_ID);
    setTitle('');
    setContent('');
  };

  const handleDeleteConfirmed = async () => {
    if (isNew) {
      setConfirmDelete(false);
      setSelectedId(null);
      setTitle('');
      setContent('');
      return;
    }
    if (!selectedNote) return;
    setDeleting(true);
    try {
      const res = await fetch(`/api/notes/${selectedNote.id}`, { method: 'DELETE' });
      if (!res.ok && res.status !== 404) throw new Error(`Delete failed (${res.status}).`);
      setNotes((prev) => prev.filter((n) => n.id !== selectedNote.id));
      setSelectedId(null);
      setTitle('');
      setContent('');
    } catch (e) {
      setError(e.message);
    } finally {
      setDeleting(false);
      setConfirmDelete(false);
    }
  };

  const handleEditorKeyDown = (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      if (isDirty && !saving) handleSave();
    }
  };

  const filteredItems = useMemo(() => {
    const q = searchQuery.trim();
    const base = q
      ? notes.filter((n) => matchesQuery(`${n.title || ''} ${n.content || ''}`, q))
      : notes;
    if (!isNew) return base;
    return [{ id: NEW_NOTE_ID, title: title.trim(), updated_at: null }, ...base];
  }, [notes, searchQuery, isNew, title]);

  const activeTargetObj = useMemo(
    () => targets.find((t) => String(t.id) === String(targetId)) || null,
    [targets, targetId]
  );

  const hasSelection = isNew || Boolean(selectedNote);
  const footerMeta = targetId
    ? `${formatCount(notes.length)} ${notes.length === 1 ? 'note' : 'notes'}${isDirty ? ' \u00b7 Unsaved changes' : ''}`
    : 'Select a scope target';

  return (
    <AppModal
      show={show}
      onHide={() => {
        setSelectedId(null);
        setTitle('');
        setContent('');
        closeFn?.();
      }}
      size="xl"
      bodyFlush
      title="Notes"
      lead={activeTargetObj ? `${activeTargetObj.scope_target} \u00b7 Ctrl+S saves` : 'Target notes'}
      dirty={isDirty}
      onSaveFromGuard={handleSave}
      onDiscardFromGuard={discardCurrentEdits}
      guardDescription={`"${title.trim() || 'Untitled note'}" has edits that haven't been saved.`}
      closeInFooter
      footerMeta={footerMeta}
      tools={
        <div className="af-a5-inline" style={{ width: '100%' }}>
          <Form.Label htmlFor="af-notes-scope-target" className="af-a5-muted mb-0">
            Scope target
          </Form.Label>
          <Form.Select
            id="af-notes-scope-target"
            size="sm"
            style={{ maxWidth: '28rem' }}
            value={targetId}
            onChange={(e) => handleTargetChange(e.target.value)}
          >
            <option value="">Select a scope target…</option>
            {targets.map((t) => (
              <option key={t.id} value={t.id}>
                [{t.type}] {t.scope_target}
              </option>
            ))}
          </Form.Select>
        </div>
      }
    >
      {targetSwitchGuard.node && <div className="af-md-guard-wrap">{targetSwitchGuard.node}</div>}
      {loadError && !loading && (
        <div className="af-md-guard-wrap">
          <ErrorBanner error={loadError} onRetry={() => fetchNotes(targetId)} compact className="mb-0" />
        </div>
      )}

      {!targetId ? (
        <div className="af-md-empty-wrap">
          <EmptyState
            title="Choose a scope target"
            description="Select a scope target above to read and write its notes."
          />
        </div>
      ) : loading ? (
        <div className="af-md-empty-wrap">
          <LoadingState label="Loading notes…" />
        </div>
      ) : (
        <MasterDetail
          items={filteredItems}
          itemKey={(n) => String(n.id)}
          selectedKey={selectedId}
          onSelect={handleSelectNote}
          dirty={isDirty}
          onSaveBeforeSwitch={handleSave}
          onDiscardBeforeSwitch={discardCurrentEdits}
          guardDescription={`"${title.trim() || 'Untitled note'}" has edits that haven't been saved.`}
          listAriaLabel="Notes"
          listHead={{
            title: 'Notes',
            count: notes.length,
            createLabel: 'New note',
            onCreate: handleCreateNew,
            emptyText: searchQuery.trim()
              ? 'No notes match this filter.'
              : loadError
                ? 'Notes did not load.'
                : 'No notes for this target yet.',
          }}
          filter={{
            query: searchQuery,
            onQueryChange: setSearchQuery,
            placeholder: 'Filter notes\u2026',
            total: notes.length,
            shown: filteredItems.length - (isNew ? 1 : 0),
          }}
          renderItem={(n, { selected, dirty: itemDirty }) => (
            <>
              <div className="af-md-item-title-row">
                <span className="af-md-item-title">{n.title || 'Untitled note'}</span>
                {selected && itemDirty && <span className="af-a5-tag is-warning">Unsaved</span>}
              </div>
              <span className="af-md-item-meta">
                {n.id === NEW_NOTE_ID
                  ? 'Not saved yet'
                  : (formatRelativeTime(n.updated_at) || formatTimestamp(n.updated_at))}
              </span>
            </>
          )}
          empty={{
            title: loadError ? 'Notes did not load' : notes.length === 0 ? 'No notes yet' : 'Select a note',
            description: loadError
              ? 'Your saved notes are not shown here. Try again to load them.'
              : notes.length === 0
                ? 'Start a note to record observations, credentials, or leads for this target.'
                : 'Select a note from the list or start a new one.',
            action: (
              <Button tier="primary" size="md" onClick={handleCreateNew}>
                New note
              </Button>
            ),
          }}
          detail={
            hasSelection ? (
              <div className="af-a5-stack" onKeyDown={handleEditorKeyDown}>
                <PanelHead
                  title={isNew ? 'New note' : (selectedNote?.title || 'Untitled note')}
                  meta={
                    isNew
                      ? 'Unsaved draft'
                      : `Last saved ${formatTimestamp(selectedNote?.updated_at)}${isDirty ? ' \u00b7 Unsaved changes' : ''}`
                  }
                  actions={
                    <>
                      <Button
                        tier="primary"
                        size="sm"
                        busy={saving}
                        busyLabel="Saving…"
                        disabled={saving || !isDirty}
                        onClick={handleSave}
                      >
                        Save
                      </Button>
                      <Button
                        tier="secondary"
                        size="sm"
                        disabled={deleting || saving}
                        onClick={() => setConfirmDelete(true)}
                      >
                        {isNew ? 'Discard' : 'Delete'}
                      </Button>
                    </>
                  }
                />

                {error && <Callout tone="danger" compact>{error}</Callout>}

                <InlineConfirm
                  open={confirmDelete && isNew}
                  tone="danger"
                  title="Discard this unsaved note?"
                  body="Nothing in this draft has been written to the database."
                  confirmLabel="Discard note"
                  pending={deleting}
                  pendingLabel="Deleting…"
                  onCancel={() => {
                    if (deleting) return;
                    setConfirmDelete(false);
                  }}
                  onConfirm={handleDeleteConfirmed}
                />
                <InlineConfirm
                  open={confirmDelete && !isNew}
                  tone="danger"
                  title={`Delete "${selectedNote?.title || 'Untitled note'}"?`}
                  body="This can't be undone."
                  confirmLabel="Delete note"
                  pending={deleting}
                  pendingLabel="Deleting…"
                  onCancel={() => {
                    if (deleting) return;
                    setConfirmDelete(false);
                  }}
                  onConfirm={handleDeleteConfirmed}
                />

                <div className="af-a5-stack">
                  <div>
                    <Form.Label htmlFor="af-note-title" className="af-a5-muted mb-1">
                      Title
                    </Form.Label>
                    <Form.Control
                      id="af-note-title"
                      placeholder="Note title"
                      value={title}
                      onChange={(e) => setTitle(e.target.value)}
                    />
                  </div>
                  <div>
                    <Form.Label htmlFor="af-note-content" className="af-a5-muted mb-1">
                      Content
                    </Form.Label>
                    <Form.Control
                      id="af-note-content"
                      as="textarea"
                      rows={16}
                      placeholder="Write your note here…"
                      value={content}
                      onChange={(e) => setContent(e.target.value)}
                    />
                  </div>
                  <div className="af-a5-hint">Press Ctrl+S (or Cmd+S) to save.</div>
                </div>
              </div>
            ) : null
          }
        />
      )}
    </AppModal>
  );
}
