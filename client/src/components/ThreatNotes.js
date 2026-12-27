import { useState } from 'react';
import { Button, Callout, FormField, Spin } from './ui';
import { formatExactTime } from '../utils/formatters';

// Ad hoc notes on ONE threat: what the operator worked out while reading and testing it.
//
// WHY IT LIVES IN THE ACCORDION BODY AND NOT IN THE THREAT MODEL MODAL. That modal is the AUTHORING
// form - it owns an isEditing state and a Save button that writes the whole threat through a
// full-replace PUT. A note is written while READING and TESTING, which is what this accordion is:
// it is already where the flow links, the severity badges and the TESTED? buttons live. A second
// independent Save inside the authoring form would invite clicking the wrong one and losing the form.
//
// WHY IT SITS BETWEEN THE FLOW LINKS AND THE VERDICT ROW. Order of thought: the evidence (which
// flows demonstrate this), then the operator's own reasoning about it, then the verdict. The verdict
// row must stay last and immediately findable at the bottom, which is also why this block is
// COLLAPSED BY DEFAULT - an expanded notes list on every threat would push the buttons people click
// most off the bottom of a body that already runs one-sentence, summary, steps, impact and controls.
//
// COLLAPSED ALSO MEANS UNFETCHED. The list route is keyed by threat_id with no bulk form, so the
// alternative to lazy loading is one request per threat: 193 of them on the live target to draw
// blocks nobody opened. The consequence has to be accepted rather than worked around: the toggle
// cannot show a count until the notes have been read, so it says "Notes" and gains "(n)" afterwards.
// It must never say "0 notes" before the read, because that is an assertion, not a placeholder.

// The new-note form is the same one editor as an edit, held under a sentinel id so "one editor open
// at a time" covers adding too. Without it, an add form and an edit form could be open together and
// the Save button under each would be ambiguous about which draft it belonged to.
const ADDING = '__new__';

// "3d ago" answers the only question the list asks of a timestamp, which is whether this note is
// current. The exact time stays one hover away. Anything unparseable prints nothing at all rather
// than the string "Invalid Date", which reads like a corrupted note.
const relativeTime = (value) => {
  const t = Date.parse(value);
  if (!Number.isFinite(t)) return '';
  const seconds = Math.round((Date.now() - t) / 1000);
  if (seconds < 45) return 'just now';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(t).toISOString().slice(0, 10);
};

// How much body text is shown before the row offers to expand. A note is unbounded prose and several
// long ones stacked inside an accordion body would bury the threat they are about.
const PREVIEW_CHARS = 320;

// Presentational, like ThreatFlowLinks: every read and every write is the caller's, and each writer
// must resolve TRUTHY ON SUCCESS. That return value is the only thing that decides whether a draft
// may be thrown away, and a failed save that cleared the editor would destroy the paragraph the
// operator just wrote.
//
// `loaded` is a separate prop from `notes` on purpose. An empty array cannot distinguish "nothing has
// been read yet" from "this threat genuinely has no notes", and `error` is the third case again -
// three sentences that must never collapse into one.
const ThreatNotes = ({
  threat,
  notes = [],
  loaded = false,
  loading = false,
  error = '',
  actionError = '',
  busy = false,
  onOpen,
  onCreate,
  onUpdate,
  onDelete,
}) => {
  const threatId = threat && threat.id;
  const [open, setOpen] = useState(false);
  // Which note is being edited, or ADDING. One at a time, for the same reason ThreatFlowLinks keeps
  // one note editor: this block is nested inside an accordion body that already carries the threat's
  // whole write-up, and several open textareas would bury it.
  const [editing, setEditing] = useState('');
  const [title, setTitle] = useState('');
  const [content, setContent] = useState('');
  // Set once the operator has tried to save, so the missing-title message appears in response to an
  // action rather than nagging at an empty form the moment it opens.
  const [triedSave, setTriedSave] = useState(false);
  // Which note has been asked to be deleted. Inline rather than a modal: a dialog stacked over an
  // accordion body is more friction than this deserves, and the second click is the whole point -
  // there is no restore anywhere in this application.
  const [confirmId, setConfirmId] = useState('');
  // Which note bodies the operator has expanded past the preview, keyed by the note's own id and
  // never by index, so a list that reorders after a save cannot expand a different note.
  const [expanded, setExpanded] = useState({});

  const titleMissing = title.trim() === '';

  const closeEditor = () => {
    setEditing('');
    setTitle('');
    setContent('');
    setTriedSave(false);
  };

  const toggle = () => {
    const next = !open;
    setOpen(next);
    // Read on the FIRST open only. Re-reading on every collapse and expand would be a request per
    // click for a list nothing else on the page writes. A failed read leaves `loaded` false, so
    // re-opening after a failure retries, which is the retry path.
    if (next && !loaded && !loading && onOpen) onOpen(threatId);
  };

  const startAdd = () => {
    setEditing(ADDING);
    setTitle('');
    setContent('');
    setTriedSave(false);
    setConfirmId('');
  };

  const startEdit = (note) => {
    setEditing(String(note.id));
    setTitle(String(note.title || ''));
    setContent(String(note.content || ''));
    setTriedSave(false);
    setConfirmId('');
  };

  const save = async () => {
    setTriedSave(true);
    // Validated inline. The title is what the note is findable by later, and a wall of "Untitled
    // note" rows is a list you cannot read, so an empty one is refused rather than defaulted.
    if (titleMissing) return;
    const trimmed = title.trim();
    let ok = false;
    if (editing === ADDING) {
      if (!onCreate) return;
      ok = await onCreate(threatId, trimmed, content);
    } else {
      if (!onUpdate) return;
      // Both fields, because the editor loaded both and the operator saw both. The server preserves
      // an omitted key rather than blanking it, so sending content explicitly is what makes clearing
      // a body possible at all.
      ok = await onUpdate(threatId, editing, { title: trimmed, content });
    }
    if (ok) closeEditor();
  };

  const remove = async (note) => {
    if (!onDelete) return;
    const ok = await onDelete(threatId, note.id);
    if (ok) {
      setConfirmId('');
      if (editing === String(note.id)) closeEditor();
    }
  };

  const editor = (
    <div className="af-threat-row-main is-form">
      <FormField label="Title" error={triedSave && titleMissing ? 'Enter a title.' : null}>
        {(field) => (
          <input {...field} type="text" className="af-rq-field w-100" value={title} onChange={(e) => setTitle(e.target.value)} />
        )}
      </FormField>
      <FormField label="Note" hint="You can leave this empty.">
        {(field) => (
          <textarea {...field} rows={4} className="af-rq-field" value={content} onChange={(e) => setContent(e.target.value)} />
        )}
      </FormField>
      <div className="af-rq-line">
        <Button tier="secondary" size="sm" busy={busy} busyLabel="Saving" onClick={save}>
          {editing === ADDING ? 'Save note' : 'Save changes'}
        </Button>
        <Button tier="ghost" size="sm" disabled={busy} onClick={closeEditor}>Cancel</Button>
      </div>
    </div>
  );

  const renderNote = (note) => {
    const id = String(note.id);
    if (editing === id) return <div key={id} className="af-threat-row">{editor}</div>;
    const body = String(note.content == null ? '' : note.content);
    const long = body.length > PREVIEW_CHARS;
    return (
      <div key={id} className="af-threat-row">
        <div className="af-threat-row-main">
          <div className="af-rq-line">
            <span className="af-rq-name">{note.title}</span>
            <span className="af-rq-meta" title={formatExactTime(note.updated_at, { empty: '' })}>
              Changed {relativeTime(note.updated_at)}
            </span>
          </div>
          {body && (
            <p className="af-threat-text">
              {long && !expanded[id] ? `${body.slice(0, PREVIEW_CHARS)}...` : body}
            </p>
          )}
          {long && (
            <div>
              <Button tier="link" size="sm" onClick={() => setExpanded((prev) => ({ ...prev, [id]: !prev[id] }))}>
                {expanded[id] ? 'Show less' : 'Show more'}
              </Button>
            </div>
          )}
        </div>
        {confirmId === id ? (
          <div className="af-rq-line is-tight">
            <span className="af-rq-meta">This cannot be undone.</span>
            <Button tier="danger" size="sm" disabled={busy} onClick={() => remove(note)}>Delete note</Button>
            <Button tier="ghost" size="sm" disabled={busy} onClick={() => setConfirmId('')}>Keep</Button>
          </div>
        ) : (
          <>
            {/* Off while another note is open, because opening this one would throw that text away. */}
            {onUpdate && (
              <Button
                tier="ghost"
                size="sm"
                disabled={busy || editing !== ''}
                title={editing !== '' ? 'Save or cancel the open note first.' : undefined}
                onClick={() => startEdit(note)}
              >
                Edit
              </Button>
            )}
            {onDelete && (
              <Button tier="ghost" size="sm" disabled={busy} onClick={() => setConfirmId(id)}>Delete</Button>
            )}
          </>
        )}
      </div>
    );
  };

  return (
    <div className="af-threat-section">
      <div className="af-rq-line">
        <Button
          tier="ghost"
          size="sm"
          className="af-threat-toggle"
          icon={open ? 'bi-chevron-down' : 'bi-chevron-right'}
          onClick={toggle}
          aria-expanded={open}
        >
          {/* No number before the notes were read, because "0" would be wrong. */}
          Notes{loaded ? ` (${notes.length})` : ''}
        </Button>
        {loading && <Spin size={14} />}
        {/* Not while a note is open, because a new one would throw that text away. */}
        {open && onCreate && editing === '' && (
          <Button tier="secondary" size="sm" className="af-rq-end" icon="bi-plus-lg" disabled={busy} onClick={startAdd}>
            Add note
          </Button>
        )}
      </div>

      {open && (
        <>
          {editing === ADDING && <div className="af-threat-row">{editor}</div>}
          {actionError && <Callout tone="danger" compact>{actionError}</Callout>}
          {/* A failed read must not look like "no notes". */}
          {error && (
            <Callout tone="warning" compact action={{ label: 'Try again', disabled: loading, onClick: () => onOpen && onOpen(threatId) }}>
              The notes could not be read. {error}
            </Callout>
          )}
          {!error && loaded && notes.length === 0 && editing !== ADDING && <p className="af-rq-text">No notes yet.</p>}
          {!error && loaded && notes.map(renderNote)}
        </>
      )}
    </div>
  );
};

export default ThreatNotes;
