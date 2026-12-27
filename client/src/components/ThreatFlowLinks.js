import { useMemo, useState } from 'react';
import { Button, Callout } from './ui';
import { countOf, formatAbsoluteTime } from '../utils/formatters';
import { flowKindOf, givenFlowName } from '../utils/flowNames';

// The flows that show one threat, inside the body of that threat: it is where somebody asks which
// requests prove it.
//
// A detected flow was recorded, so its requests were really sent. The steps of a built flow may never
// have been sent. The two are told apart, because they do not prove the same.
const KINDS = {
  detected: { label: 'Detected', hint: 'Recorded requests, so they were really sent.' },
  built: { label: 'Built', hint: 'Steps from the request flow builder. They may never have been sent.' },
};

// How many requests or steps a row is worth, using the same fallback the flow list uses:
// step_count is omitempty and absent on a flow with no steps, and BuiltFlowSummaries sets
// request_count to the same number, so the two never disagree. Only when BOTH are missing is the
// count unknown, and then nothing is printed rather than a zero that would read as "empty flow".
const flowSize = (flow) => {
  const n = Number.isFinite(Number(flow && flow.step_count))
    ? Number(flow.step_count)
    : Number(flow && flow.request_count);
  return Number.isFinite(n) && n >= 0 ? n : null;
};

// What to call a flow on screen, and what is known about it. link.flow_name is a chosen name or the
// placeholder of the server, and helps when the flow is not in the list any more.
export const describeFlow = (flow, link) => {
  const kind = flowKindOf(flow || link);
  const name = givenFlowName(flow) || givenFlowName({ name: link && link.flow_name });
  const label = String((flow && flow.label) || '').trim();
  const size = flow ? flowSize(flow) : null;
  return {
    id: String((flow && flow.id) || (link && link.flow_id) || ''),
    kind,
    title: name || label || 'Flow without a name',
    detail: name ? label : '',
    named: Boolean(name),
    // The placeholder of the server is sent for deleted flows too, so it does not count as known.
    known: Boolean(flow) || Boolean(name),
    facts: [
      flow && flow.host ? String(flow.host) : '',
      size === null ? '' : countOf(size, kind === 'built' ? 'steps' : 'requests'),
      flow ? formatAbsoluteTime(flow.started_at, { empty: '' }) : '',
    ].filter(Boolean),
  };
};

// One line in the list. The name or the request comes first, then what tells similar flows apart.
export const flowOptionLabel = (flow) => {
  const d = describeFlow(flow, null);
  return [d.title, d.detail, ...d.facts].filter(Boolean).join(', ');
};

// Does this flow match what the operator typed into the picker's filter?
//
// A SUBSTRING, CASE-INSENSITIVE, OVER THE THREE FIELDS A FLOW IS RECOGNISED BY: the name somebody
// gave it, the request line that roots it, and the host. Deliberately NOT the Request Flows modal's
// query grammar - that grammar matches CAPTURES ("status >= 400"), a built flow has no captures to
// match, and needing to learn a language to find one row out of two hundred is the problem, not the
// solution.
export const flowMatchesFilter = (flow, needle) => {
  const q = String(needle == null ? '' : needle).trim().toLowerCase();
  if (!q) return true;
  if (!flow) return false;
  return [flow.name, flow.label, flow.host]
    .some((v) => String(v == null ? '' : v).toLowerCase().includes(q));
};

// What a "map this flow" write should actually do, given what the SERVER currently holds.
//
// THE CREATE ENDPOINT IS AN UPSERT THAT OVERWRITES THE NOTE - `DO UPDATE SET note = EXCLUDED.note` -
// so mapping a flow that is already mapped silently destroys the sentence explaining why it was
// mapped. Measured against the live API, one note-less POST turned a stored note into nothing.
//
// `links` MUST BE A FRESH SERVER READ, not the rendered list. The picker only offers flows that are
// not already linked, so a create can only ever land on an existing row when the rendered list did
// not know about it - a second tab, or a read that predates the other write. Resolving the note from
// the rendered list therefore resolves it to '' in exactly the case that matters, which is the wipe
// it was supposed to prevent.
//
// Returns 'skip' when the mapping already exists (the operator asked for it to be mapped, it is, and
// re-sending could only change the note), 'unknown' when the read failed, and 'create' otherwise.
export const linkWriteAction = (links, threatId, flowId) => {
  if (!Array.isArray(links)) return 'unknown';
  return links.some((l) => l
    && String(l.threat_id) === String(threatId)
    && String(l.flow_id) === String(flowId)) ? 'skip' : 'create';
};

// onLink(threatId, flowId) -> truthy on success, onUnlink(threatId, flowId), and
// onSetNote(threatId, flowId, note) -> truthy on success. onSetNote is optional and the note
// controls are hidden without it, so a caller that has no writer never offers a control that cannot
// work. The note write goes through the SAME create endpoint as onLink, which upserts, so the caller
// owns the rule that adding a link must not blank a note that is already there.
const ThreatFlowLinks = ({
  threat,
  links = [],
  flowsById = {},
  flows = [],
  flowsTotal = 0,
  flowsLoading = false,
  flowsError = '',
  linksError = '',
  actionError = '',
  busy = false,
  onLink,
  onUnlink,
  onSetNote,
}) => {
  const [pick, setPick] = useState('');
  const [filter, setFilter] = useState('');
  // Which link's note is open for editing, keyed by flow id, and the text as typed. One at a time:
  // this sits inside an accordion body that already carries severity, scenarios and test status, and
  // several open editors would bury the threat itself.
  const [noteFor, setNoteFor] = useState('');
  const [noteDraft, setNoteDraft] = useState('');
  const threatId = threat && threat.id;
  const needle = filter.trim();

  const linkedIds = useMemo(() => new Set(links.map((l) => String(l.flow_id))), [links]);

  // Everything not already mapped, before the filter. Kept separate from the filtered set because
  // "nothing left to map" and "nothing matches what you typed" are different sentences and the
  // picker has to be able to say which one is true.
  const freeFlows = useMemo(
    () => flows.filter((f) => f && f.id && !linkedIds.has(String(f.id))),
    [flows, linkedIds]
  );

  const matching = useMemo(
    () => freeFlows.filter((f) => flowMatchesFilter(f, needle)),
    [freeFlows, needle]
  );

  // Built flows first, then detected, matching the order the flows endpoint itself returns them in
  // and the order the Request Flows modal lists them: an editable artefact you assembled on purpose
  // is the likelier answer to "what demonstrates this" than the hundredth recorded navigation.
  const options = useMemo(() => ({
    built: matching.filter((f) => flowKindOf(f) === 'built'),
    detected: matching.filter((f) => flowKindOf(f) !== 'built'),
  }), [matching]);

  const optionCount = matching.length;

  // A CHOICE IS ONLY VALID WHILE IT IS STILL ON SCREEN. Narrowing the filter after picking would
  // otherwise leave the previous selection attached to the button while the list no longer shows it,
  // and mapping a flow the operator can no longer see is a mapping nobody asked for. An id that no
  // longer matches counts as no choice at all.
  const pickable = pick && matching.some((f) => String(f.id) === pick) ? pick : '';

  const add = async () => {
    if (!pickable || !onLink) return;
    const ok = await onLink(threatId, pickable);
    // Cleared only on success, so a failed add leaves the choice in place to retry rather than
    // making the operator find the flow again.
    if (ok) setPick('');
  };

  const openNote = (link) => {
    setNoteFor(String(link.flow_id));
    setNoteDraft(String(link.note || ''));
  };

  const saveNote = async (link) => {
    if (!onSetNote) return;
    const ok = await onSetNote(threatId, link.flow_id, noteDraft.trim());
    // Closed only on success. A failed save keeps the typed text on screen instead of throwing away
    // the sentence the operator just wrote.
    if (ok) setNoteFor('');
  };

  return (
    <div className="af-threat-section">
      <div className="af-rq-line">
        <span className="af-threat-field-label m-0">Flows that show this threat</span>
        {links.length > 0 && <span className="af-rq-meta">{links.length}</span>}
      </div>

      {/* A failed read must not look like "no flows". */}
      {linksError && <Callout tone="warning" compact>The linked flows could not be read. {linksError}</Callout>}
      {!linksError && links.length === 0 && <p className="af-rq-text">No flow is linked yet.</p>}
      {!linksError && links.map((link) => {
        const d = describeFlow(flowsById[String(link.flow_id)], link);
        const kind = KINDS[d.kind] || KINDS.detected;
        const editing = noteFor === String(link.flow_id);
        return (
          <div key={link.id || `${link.threat_id}:${link.flow_id}`} className="af-threat-row">
            <div className="af-threat-row-main">
              <div className="af-rq-line is-tight">
                <span className={`af-rq-clip ${d.named ? 'af-rq-name' : 'af-rq-mono'}`} title={d.id}>{d.title}</span>
                <span className="af-tag" title={kind.hint}>{kind.label}</span>
              </div>
              {(d.detail || d.facts.length > 0) && (
                <div className="af-rq-line af-rq-meta">
                  {[d.detail, ...d.facts].filter(Boolean).map((fact) => <span key={fact}>{fact}</span>)}
                </div>
              )}
              {!d.known && (
                <p className="af-rq-warn m-0">This flow is not in the list of flows. It was deleted, or it is an older one.</p>
              )}
              {editing ? (
                <>
                  <textarea
                    rows={2}
                    className="af-rq-field"
                    value={noteDraft}
                    onChange={(e) => setNoteDraft(e.target.value)}
                    placeholder="Why this flow shows the threat"
                    aria-label="Why this flow shows the threat"
                  />
                  <div className="af-rq-line">
                    <Button tier="secondary" size="sm" busy={busy} busyLabel="Saving" onClick={() => saveNote(link)}>
                      Save note
                    </Button>
                    <Button tier="ghost" size="sm" disabled={busy} onClick={() => setNoteFor('')}>Cancel</Button>
                    {link.note && <span className="af-rq-meta">Save it empty to remove the note.</span>}
                  </div>
                </>
              ) : link.note && <p className="af-threat-text">{link.note}</p>}
            </div>
            {!editing && onSetNote && (
              <Button tier="ghost" size="sm" disabled={busy} onClick={() => openNote(link)}>
                {link.note ? 'Edit note' : 'Add note'}
              </Button>
            )}
            <Button
              tier="ghost"
              size="sm"
              disabled={busy}
              onClick={() => onUnlink && onUnlink(threatId, link.flow_id)}
              title="Removes the link and its note. The flow stays."
            >
              Remove
            </Button>
          </div>
        );
      })}

      {actionError && <Callout tone="danger" compact>{actionError}</Callout>}

      {flowsError ? (
        <Callout tone="warning" compact>The flows could not be read, so none can be linked now. {flowsError}</Callout>
      ) : (
        <div className="af-rq-line">
          {(freeFlows.length > 1 || needle) && (
            <input
              type="search"
              className="af-rq-field af-threat-find"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Find by name, request or host"
              aria-label="Find a flow to link"
              disabled={busy || flowsLoading}
            />
          )}
          <select
            className="af-filter-select af-threat-pick"
            aria-label="Flow to link"
            value={pickable}
            disabled={busy || flowsLoading || optionCount === 0}
            onChange={(e) => setPick(e.target.value)}
          >
            <option value="">
              {flowsLoading
                ? 'Loading flows'
                : freeFlows.length === 0
                  ? (flows.length === 0 ? 'No flows on this target' : 'Every flow is already linked')
                  : optionCount === 0
                    ? `No flow matches "${needle}"`
                    : 'Pick a flow'}
            </option>
            {options.built.length > 0 && (
              <optgroup label={`Built flows (${options.built.length})`}>
                {options.built.map((f) => <option key={f.id} value={f.id}>{flowOptionLabel(f)}</option>)}
              </optgroup>
            )}
            {options.detected.length > 0 && (
              <optgroup label={`Detected flows (${options.detected.length})`}>
                {options.detected.map((f) => <option key={f.id} value={f.id}>{flowOptionLabel(f)}</option>)}
              </optgroup>
            )}
          </select>
          <Button tier="secondary" size="sm" disabled={!pickable} busy={busy} busyLabel="Linking" onClick={add}>
            Link flow
          </Button>
          {needle && freeFlows.length > 0 && (
            <span className="af-rq-meta">{optionCount} of {countOf(freeFlows.length, 'flows')} match</span>
          )}
          {/* A flow that was never loaded looks the same as one that the search hides. */}
          {flowsTotal > flows.length && (
            <span className="af-rq-meta">
              This list holds the newest {flows.length} of {flowsTotal} flows.
            </span>
          )}
        </div>
      )}
    </div>
  );
};

export default ThreatFlowLinks;
