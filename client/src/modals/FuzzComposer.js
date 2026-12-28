import React, {
  forwardRef,
  useState,
  useEffect,
  useCallback,
  useImperativeHandle,
  useMemo,
  useRef,
} from 'react';
import { Form } from 'react-bootstrap';
import {
  Button,
  Callout,
  DataTable,
  InlineConfirm,
  LoadingState,
  StatusPill,
} from '../components/ui';
import { countOf, formatCount } from '../utils/formatters';
import { useAuth } from '../contexts/AuthContext';

const WORDLIST_GROUPS = [
  ['uploaded', 'Uploaded'],
  ['folder', 'Wordlists folder'],
  ['builtin', 'Built-in'],
];

const ENCODERS = ['', 'urlencode', 'b64encode', 'hexencode'];

const MODE_HELP = {
  clusterbomb: 'Tries every combination of all lists. Two lists of 2,500 words make 6.25 million requests.',
  pitchfork: 'Takes the first entry of every list, then the second, and so on. All lists must have the same length.',
  sniper: 'Changes one position at a time and keeps the others at their normal value. Uses one word list.',
};

const BLANK_REQUEST = 'GET / HTTP/1.1\nHost: example.com\nAccept: */*\n\n';

const FLOW_PURPOSES = [
  ['content-discovery', 'Content discovery (path)'],
  ['name-enumeration', 'Hidden name enumeration'],
  ['value-fuzzing', 'Value fuzzing'],
  ['identifier-enumeration', 'Identifier enumeration'],
  ['auth-bruteforce', 'Credential / token attacks'],
  ['vhost-discovery', 'Virtual host discovery'],
  ['custom', 'Custom'],
];

export const FuzzComposer = forwardRef(function FuzzComposer(
  { tool, targetId, onRunStateChange, onRunControlChange, hideFooterRunButton = false },
  ref
) {
  const [endpoints, setEndpoints] = useState([]);
  const [steps, setSteps] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [draft, setDraft] = useState('');
  const [draftUnsaved, setDraftUnsaved] = useState(false);
  const [preview, setPreview] = useState(null);
  const { isAdmin } = useAuth();
  const [wordlists, setWordlists] = useState([]);
  const [wordlistsOpen, setWordlistsOpen] = useState(false);
  const [wordlistBusy, setWordlistBusy] = useState(false);
  const [wordlistNote, setWordlistNote] = useState(null);
  const [wordlistToDelete, setWordlistToDelete] = useState(null);
  const wordlistFileRef = useRef(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [run, setRun] = useState(null);
  const [flows, setFlows] = useState([]);
  const [flowId, setFlowId] = useState('');
  const [creatingFlow, setCreatingFlow] = useState(false);
  const [newFlowName, setNewFlowName] = useState('');
  const [newFlowPurpose, setNewFlowPurpose] = useState('content-discovery');
  const [largeRunPrompt, setLargeRunPrompt] = useState(null);
  const rawRef = useRef(null);

  const selected = steps.find((s) => s.id === selectedId) || null;
  const selectedFlow = flows.find((f) => f.id === flowId) || null;
  const isRunning = Boolean(run && run.status === 'running');

  useEffect(() => {
    onRunControlChange?.({
      running: isRunning,
      canRun: !busy && steps.length > 0 && !isRunning,
      unsaved: draftUnsaved,
    });
  }, [busy, steps.length, isRunning, draftUnsaved, onRunControlChange]);

  const loadFlows = useCallback(async () => {
    if (!targetId) return [];
    try {
      const res = await fetch(`/api/fuzz/${targetId}/flows`);
      if (res.ok) {
        const list = (await res.json()).flows || [];
        setFlows(list);
        return list;
      }
    } catch (err) {
      setError(`Could not load the flows: ${err.message}`);
    }
    return [];
  }, [targetId]);

  const loadFlow = useCallback(
    async (fid) => {
      if (!targetId) return [];
      const useFid = fid !== undefined ? fid : flowId;
      try {
        const q = useFid ? `&flow_id=${encodeURIComponent(useFid)}` : '';
        const res = await fetch(`/api/fuzz/${targetId}/flow?tool=${tool}${q}`);
        if (res.ok) {
          const data = await res.json();
          setSteps(data.steps || []);
          return data.steps || [];
        }
      } catch (err) {
        setError(`Could not load the flow: ${err.message}`);
      }
      return [];
    },
    [targetId, tool, flowId]
  );

  const loadWordlists = useCallback(async () => {
    try {
      const res = await fetch('/api/ffuf-wordlists');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const list = await res.json();
      setWordlists(Array.isArray(list) ? list : []);
    } catch (err) {
      setError(`Could not load the wordlists: ${err.message}`);
    }
  }, []);

  const uploadWordlist = async (file) => {
    if (!file) return;
    setWordlistBusy(true);
    setWordlistNote(null);
    try {
      const form = new FormData();
      form.append('wordlist', file);
      const res = await fetch('/api/ffuf-wordlists/upload', { method: 'POST', body: form });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.message || (res.status === 413
          ? 'This file is too large. Copy it into the wordlists folder instead.'
          : `HTTP ${res.status}`));
      }
      await loadWordlists();
      setWordlistNote({
        tone: 'success',
        text: `Uploaded ${data.name} with ${formatCount(data.size)} ${data.size === 1 ? 'word' : 'words'}. You can choose it for a position now.`,
      });
    } catch (err) {
      setWordlistNote({ tone: 'danger', text: `Could not upload ${file.name}. ${err.message}` });
    } finally {
      setWordlistBusy(false);
      if (wordlistFileRef.current) wordlistFileRef.current.value = '';
    }
  };

  const deleteWordlist = async () => {
    const list = wordlistToDelete;
    setWordlistBusy(true);
    setWordlistNote(null);
    try {
      const res = await fetch(`/api/ffuf-wordlists/${encodeURIComponent(list.id)}`, { method: 'DELETE' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
      await loadWordlists();
      setWordlistNote({ tone: 'success', text: `Deleted ${list.name}.` });
    } catch (err) {
      setWordlistNote({ tone: 'danger', text: `Could not delete ${list.name}. ${err.message}` });
    } finally {
      setWordlistToDelete(null);
      setWordlistBusy(false);
    }
  };

  useEffect(() => {
    if (!targetId) return;
    (async () => {
      setLoading(true);
      try {
        const [epRes, , flowList] = await Promise.all([
          fetch(`/api/fuzz/${targetId}/endpoints`),
          loadWordlists(),
          loadFlows(),
        ]);
        if (epRes.ok) setEndpoints((await epRes.json()).endpoints || []);
        const def = flowList.find((f) => f.is_default) || flowList[0];
        const initialFid = def ? def.id : '';
        setFlowId(initialFid);
        await loadFlow(initialFid);
      } finally {
        setLoading(false);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetId]);

  useEffect(() => {
    if (selected) setDraft(selected.raw_request || '');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId]);

  const loadPreview = useCallback(async (stepId) => {
    if (!stepId) return;
    try {
      const res = await fetch(`/api/fuzz/steps/${stepId}/preview`);
      if (res.ok) setPreview(await res.json());
    } catch {
      // advisory
    }
  }, []);

  useEffect(() => {
    if (selectedId) loadPreview(selectedId);
  }, [selectedId, loadPreview]);

  const saveStep = useCallback(
    async (stepId, body, reload = true) => {
      setBusy(true);
      try {
        const res = await fetch(`/api/fuzz/steps/${stepId}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        if (!res.ok) {
          const e = await res.json().catch(() => ({}));
          setError(e.message || 'That change could not be saved.');
          return null;
        }
        const updated = await res.json();
        if (reload) {
          await loadFlow();
          await loadPreview(stepId);
        }
        return updated;
      } catch (err) {
        setError(`That change could not be saved: ${err.message}`);
        return null;
      } finally {
        setBusy(false);
      }
    },
    [loadFlow, loadPreview]
  );

  // The request saves itself when its field is left, and when the window closes over it.
  const saveDraft = async () => {
    if (!selected || draft === (selected.raw_request || '')) {
      setDraftUnsaved(false);
      return true;
    }
    const saved = Boolean(await saveStep(selected.id, { raw_request: draft }));
    setDraftUnsaved(!saved);
    return saved;
  };

  const addStep = async (body) => {
    setBusy(true);
    setError('');
    try {
      const res = await fetch(`/api/fuzz/${targetId}/steps`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tool, flow_id: flowId, ...body }),
      });
      if (!res.ok) {
        const e = await res.json().catch(() => ({}));
        setError(e.message || 'Could not add that step.');
        return;
      }
      const step = await res.json();
      await loadFlow();
      await loadFlows();
      setSelectedId(step.id);
      setDraft(step.raw_request || '');
    } catch (err) {
      setError(`Could not add that step: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const removeStep = async (id) => {
    await fetch(`/api/fuzz/steps/${id}`, { method: 'DELETE' });
    const remaining = await loadFlow();
    await loadFlows();
    if (selectedId === id) setSelectedId(remaining.length ? remaining[0].id : null);
  };

  const switchFlow = async (fid) => {
    if (!fid || fid === flowId) return;
    setFlowId(fid);
    setSelectedId(null);
    setPreview(null);
    setError('');
    setLargeRunPrompt(null);
    await loadFlow(fid);
  };

  const createFlow = async () => {
    const name = newFlowName.trim();
    if (!name) return;
    setBusy(true);
    setError('');
    try {
      const res = await fetch(`/api/fuzz/${targetId}/flows`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, purpose: newFlowPurpose }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Could not create that flow.');
        return;
      }
      setCreatingFlow(false);
      setNewFlowName('');
      await loadFlows();
      await switchFlow(data.id);
    } catch (err) {
      setError(`Could not create that flow: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const move = async (id, delta) => {
    const order = steps.map((s) => s.id);
    const i = order.indexOf(id);
    const j = i + delta;
    if (i < 0 || j < 0 || j >= order.length) return;
    [order[i], order[j]] = [order[j], order[i]];
    setBusy(true);
    await fetch(`/api/fuzz/${targetId}/steps/reorder`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ step_ids: order }),
    });
    await loadFlow();
    setBusy(false);
  };

  const markPosition = () => {
    const el = rawRef.current;
    if (!el || !selectedId) return;
    const used = new Set(
      (draft.match(/\{\{p(\d{1,2})\}\}/g) || []).map((t) => parseInt(t.replace(/\D/g, ''), 10))
    );
    let n = 1;
    while (used.has(n)) n += 1;
    const token = `{{p${String(n).padStart(2, '0')}}}`;
    const start = el.selectionStart ?? draft.length;
    const end = el.selectionEnd ?? start;
    const next = draft.slice(0, start) + token + draft.slice(end);
    const restingValue = draft.slice(start, end);
    setDraft(next);
    saveStep(selectedId, {
      raw_request: next,
      positions: [{ token, resting_value: restingValue, wordlist: 'builtin-small' }],
    });
  };

  const setPosition = useCallback(
    (token, patch) => {
      if (!selected) return;
      const positions = (selected.positions || []).map((p) =>
        p.token === token ? { ...p, ...patch } : p
      );
      saveStep(selected.id, { raw_request: draft, positions });
    },
    [selected, draft, saveStep]
  );

  const pollRun = useCallback(
    (runId) => {
      const tick = async () => {
        try {
          const res = await fetch(`/api/fuzz/runs/${runId}`);
          if (!res.ok) return;
          const data = await res.json();
          setRun(data);
          if (['running', 'pending'].includes(data.status)) {
            setTimeout(tick, 3000);
          } else if (onRunStateChange) {
            onRunStateChange(false);
          }
        } catch {
          // retry next poll
        }
      };
      setTimeout(tick, 1500);
    },
    [onRunStateChange]
  );

  const runFlow = useCallback(
    async (acknowledge = false) => {
      setBusy(true);
      setError('');
      setLargeRunPrompt(null);
      try {
        const res = await fetch(`/api/fuzz/${targetId}/run`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tool, flow_id: flowId, acknowledge }),
        });
        const data = await res.json().catch(() => ({}));
        if (res.status === 409 && data.acknowledgeable) {
          setLargeRunPrompt(data.reason || 'This run generates a large number of requests.');
          return;
        }
        if (!res.ok) {
          setError(data.message || data.reason || 'The flow could not start.');
          return;
        }
        setRun({ id: data.run_id, status: 'running', steps_done: 0, steps_total: data.steps });
        if (onRunStateChange) onRunStateChange(true);
        pollRun(data.run_id);
      } catch (err) {
        setError(`The flow could not start: ${err.message}`);
      } finally {
        setBusy(false);
      }
    },
    [targetId, tool, flowId, onRunStateChange, pollRun]
  );

  useImperativeHandle(
    ref,
    () => ({
      runFlow: () => runFlow(false),
      saveDraft,
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [runFlow, selected, draft]
  );

  const positionColumns = useMemo(
    () => [
      {
        key: 'token',
        label: 'Position',
        type: 'code',
        sortable: false,
        render: (p) => <code className="af-mono">{p.token}</code>,
      },
      { key: 'role', label: 'Where', type: 'text', sortable: false },
      {
        key: 'wordlist',
        label: 'Wordlist',
        type: 'text',
        sortable: false,
        render: (p) => (
          <Form.Select
            size="sm"
            aria-label={`Wordlist for ${p.token}`}
            value={p.wordlist || ''}
            disabled={busy}
            onChange={(e) => setPosition(p.token, { wordlist: e.target.value })}
          >
            <option value="">Choose a wordlist</option>
            {p.wordlist && !wordlists.some((w) => w.id === p.wordlist) && (
              <option value={p.wordlist}>Missing list. Choose another one.</option>
            )}
            {WORDLIST_GROUPS.map(([source, title]) => {
              const group = wordlists.filter((w) => w.source === source);
              return group.length > 0 && (
                <optgroup key={source} label={title}>
                  {group.map((w) => (
                    <option key={w.id} value={w.id}>
                      {w.name}{w.size ? ` (${formatCount(w.size)})` : ''}
                    </option>
                  ))}
                </optgroup>
              );
            })}
          </Form.Select>
        ),
      },
      {
        key: 'encoder',
        label: 'Encoder',
        type: 'text',
        sortable: false,
        render: (p) => (
          <Form.Select
            size="sm"
            aria-label={`Encoder for ${p.token}`}
            value={p.encoder || ''}
            disabled={busy}
            onChange={(e) => setPosition(p.token, { encoder: e.target.value })}
          >
            {ENCODERS.map((x) => (
              <option key={x} value={x}>{x || 'none'}</option>
            ))}
          </Form.Select>
        ),
      },
      {
        key: 'resting_value',
        label: 'Resting value',
        type: 'text',
        sortable: false,
        render: (p) => (
          <Form.Control
            size="sm"
            aria-label={`Resting value for ${p.token}`}
            value={p.resting_value || ''}
            disabled={busy}
            onChange={(e) => setPosition(p.token, { resting_value: e.target.value })}
          />
        ),
      },
    ],
    [busy, wordlists, setPosition]
  );

  const wordlistColumns = useMemo(
    () => [
      { key: 'name', label: 'Name', type: 'text' },
      {
        key: 'size',
        label: 'Words',
        type: 'count',
        render: (w) => (w.size ? formatCount(w.size) : 'Not counted'),
      },
      {
        key: 'source',
        label: 'From',
        type: 'text',
        render: (w) => (WORDLIST_GROUPS.find(([source]) => source === w.source) || ['', ''])[1],
      },
      ...(isAdmin ? [{
        key: 'actions',
        label: '',
        type: 'text',
        sortable: false,
        render: (w) => w.source === 'uploaded' && (
          <Button
            tier="link"
            size="sm"
            aria-label={`Delete ${w.name}`}
            disabled={wordlistBusy}
            onClick={() => setWordlistToDelete(w)}
          >
            Delete
          </Button>
        ),
      }] : []),
    ],
    [isAdmin, wordlistBusy]
  );

  if (loading) {
    return (
      <div className="af-a6-scroll">
        <LoadingState label="Loading fuzz composer..." />
      </div>
    );
  }

  const rendered = preview && preview.rendered;

  return (
    <div className="af-a6-body">
      <div className="af-a6-bar">
        <div className="af-a5-inline">
          <span className="af-a5-hint">Flow</span>
          {!creatingFlow ? (
            <>
              <Form.Select
                size="sm"
                aria-label="Scan flow"
                style={{ width: '20rem' }}
                value={flowId}
                disabled={busy}
                onChange={(e) => switchFlow(e.target.value)}
              >
                {flows.length === 0 && <option value="">No flows yet</option>}
                {flows.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.name}{f.is_default ? ' (default)' : ''} &middot; {f.step_count} {f.step_count === 1 ? 'step' : 'steps'}
                  </option>
                ))}
              </Form.Select>
              {selectedFlow?.purpose && (
                <span className="af-a5-tag">{selectedFlow.purpose}</span>
              )}
              <Button
                tier="secondary"
                size="sm"
                disabled={busy}
                onClick={() => {
                  setCreatingFlow(true);
                  setNewFlowName('');
                }}
              >
                New flow
              </Button>
            </>
          ) : (
            <>
              <Form.Control
                size="sm"
                style={{ width: '14rem' }}
                autoFocus
                placeholder="New flow name"
                value={newFlowName}
                onChange={(e) => setNewFlowName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') createFlow();
                  if (e.key === 'Escape') {
                    setCreatingFlow(false);
                    setNewFlowName('');
                  }
                }}
              />
              <Form.Select
                size="sm"
                style={{ width: '16rem' }}
                value={newFlowPurpose}
                onChange={(e) => setNewFlowPurpose(e.target.value)}
              >
                {FLOW_PURPOSES.map(([k, label]) => (
                  <option key={k} value={k}>{label}</option>
                ))}
              </Form.Select>
              <Button tier="primary" size="sm" disabled={busy || !newFlowName.trim()} onClick={createFlow}>
                Create flow
              </Button>
              <Button
                tier="link"
                size="sm"
                onClick={() => {
                  setCreatingFlow(false);
                  setNewFlowName('');
                }}
              >
                Cancel
              </Button>
            </>
          )}
        </div>

        {run && (
          <div className="af-a5-inline">
            <StatusPill status={run.status} />
            <span className="af-a5-hint af-tabular">
              {run.status === 'running'
                ? `Step ${run.steps_done + 1} of ${run.steps_total}`
                : countOf(run.findings_new || 0, 'new findings')}
            </span>
          </div>
        )}
      </div>

      {error && (
        <div style={{ padding: 'var(--space-2) var(--space-4) 0' }}>
          <Callout tone="danger" compact>{error}</Callout>
        </div>
      )}

      {largeRunPrompt && (
        <div style={{ padding: 'var(--space-2) var(--space-4) 0' }}>
          <InlineConfirm
            open
            tone="primary"
            title="Start large fuzz run?"
            body={largeRunPrompt}
            confirmLabel="Run anyway"
            pending={busy}
            onCancel={() => setLargeRunPrompt(null)}
            onConfirm={() => runFlow(true)}
          />
        </div>
      )}

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: '17rem minmax(0, 1fr) 18rem',
          flex: '1 1 auto',
          minHeight: 0,
          overflow: 'hidden',
        }}
      >
        {/* LEFT: Seed endpoints */}
        <section
          style={{
            display: 'flex',
            flexDirection: 'column',
            minHeight: 0,
            borderRight: '1px solid var(--border-hairline)',
            backgroundColor: 'var(--surface-panel)',
          }}
        >
          <div className="af-a6-pane-head">
            <span>Endpoints ({formatCount(endpoints.length)})</span>
            <Button
              tier="link"
              size="sm"
              disabled={busy}
              onClick={() =>
                addStep({ raw_request: BLANK_REQUEST, scheme: 'https', name: 'blank request' })
              }
            >
              Blank
            </Button>
          </div>
          <div style={{ flex: 1, overflowY: 'auto' }}>
            {endpoints.length === 0 ? (
              <div style={{ padding: 'var(--space-3)' }} className="af-a5-hint">
                No valid endpoints yet. Run Consolidate and Investigate first, or start from a blank request.
              </div>
            ) : (
              endpoints.map((e) => (
                <button
                  key={e.id}
                  type="button"
                  className="af-md-item"
                  title={e.url}
                  onClick={() => addStep({ seed_endpoint_id: e.id, name: e.path.slice(0, 40) })}
                >
                  <div className="af-a5-inline">
                    <span className="af-a5-tag">{e.method}</span>
                    <code className="af-mono" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {e.path}
                    </code>
                  </div>
                  <div className="af-a5-hint">{e.host}</div>
                </button>
              ))
            )}
          </div>
        </section>

        {/* CENTER: Request editor */}
        <section style={{ display: 'flex', flexDirection: 'column', minHeight: 0, overflow: 'hidden' }}>
          <div className="af-a6-pane-head">
            <span>Request editor</span>
            <div className="af-a5-inline">
              <Button
                tier="secondary"
                size="sm"
                aria-expanded={wordlistsOpen}
                onClick={() => {
                  if (!wordlistsOpen) loadWordlists();
                  setWordlistNote(null);
                  setWordlistsOpen(!wordlistsOpen);
                }}
              >
                Wordlists
              </Button>
              {selected && (
                <Button tier="secondary" size="sm" disabled={busy} onClick={markPosition}>
                  Mark position
                </Button>
              )}
            </div>
          </div>
          <div className="af-a6-scroll">
            {wordlistsOpen && (
              <div className="af-a5-stack" role="region" aria-label="Wordlists">
                <div className="af-a5-split-head">
                  <span className="af-a5-hint">
                    {isAdmin
                      ? 'Upload a text file with one word on each line, up to 64 MB. Files ending in .txt that you copy into the wordlists folder are listed too.'
                      : 'Ask an admin to upload a list, or to copy a .txt file into the wordlists folder.'}
                  </span>
                  {isAdmin && (
                    <Button
                      tier="primary"
                      size="sm"
                      busy={wordlistBusy && !wordlistToDelete}
                      busyLabel="Uploading\u2026"
                      onClick={() => wordlistFileRef.current?.click()}
                    >
                      Upload wordlist
                    </Button>
                  )}
                </div>
                <input
                  ref={wordlistFileRef}
                  type="file"
                  accept=".txt,text/plain"
                  aria-label="Wordlist file"
                  style={{ display: 'none' }}
                  onChange={(e) => uploadWordlist(e.target.files?.[0])}
                />
                {wordlistNote && <Callout tone={wordlistNote.tone} compact>{wordlistNote.text}</Callout>}
                <InlineConfirm
                  open={Boolean(wordlistToDelete)}
                  title={`Delete ${wordlistToDelete?.name || 'this wordlist'}?`}
                  body="Rounds that use this list will not run until you choose another one. This cannot be undone."
                  confirmLabel="Delete wordlist"
                  pending={wordlistBusy}
                  onCancel={() => setWordlistToDelete(null)}
                  onConfirm={deleteWordlist}
                />
                <DataTable
                  tableId="ffuf-wordlists"
                  rows={wordlists}
                  columns={wordlistColumns}
                  rowKey={(w) => w.id}
                  filter={false}
                />
              </div>
            )}
            {!selected ? (
              <div className="af-a5-hint">
                Pick an endpoint on the left to start a round from what the application sent, or add a blank request.
              </div>
            ) : (
              <>
                <div className="af-a5-inline">
                  <Form.Control
                    size="sm"
                    style={{ maxWidth: '18rem' }}
                    aria-label="Round name"
                    value={selected.name || ''}
                    placeholder="Round name"
                    onChange={(e) =>
                      setSteps((prev) =>
                        prev.map((s) => (s.id === selected.id ? { ...s, name: e.target.value } : s))
                      )
                    }
                    onBlur={(e) => saveStep(selected.id, { name: e.target.value })}
                  />
                  <Form.Select
                    size="sm"
                    aria-label="Fuzzing mode"
                    style={{ width: '11rem' }}
                    value={selected.ffuf_mode || 'clusterbomb'}
                    onChange={(e) => saveStep(selected.id, { ffuf_mode: e.target.value })}
                  >
                    <option value="clusterbomb">clusterbomb</option>
                    <option value="pitchfork">pitchfork</option>
                    <option value="sniper">sniper</option>
                  </Form.Select>
                </div>

                <div className="af-a5-hint">{MODE_HELP[selected.ffuf_mode || 'clusterbomb']}</div>

                <Form.Control
                  as="textarea"
                  ref={rawRef}
                  rows={14}
                  aria-label="Raw HTTP request"
                  className="af-mono"
                  value={draft}
                  onChange={(e) => setDraft(e.target.value)}
                  onBlur={saveDraft}
                />

                <div className="af-a5-hint">
                  Select the text you want to replace, then click Mark position. The selected text becomes the resting value sniper sends while fuzzing another position.
                </div>

                {(selected.positions || []).length > 0 && (
                  <DataTable
                    tableId="ffuf-positions"
                    rows={selected.positions}
                    columns={positionColumns}
                    rowKey={(p) => p.token}
                    columnCap={5}
                    filter={false}
                  />
                )}

                {rendered && (
                  <div className="af-a5-stack">
                    {(rendered.errors || []).map((errMsg, i) => (
                      <Callout key={i} tone="danger" compact>{errMsg}</Callout>
                    ))}
                    {(rendered.warnings || []).map((wn, i) => (
                      <Callout key={i} tone="warning" compact>{wn}</Callout>
                    ))}
                    <div className="af-a5-hint af-tabular">
                      Host <code className="af-mono">{rendered.host}</code> &middot;{' '}
                      <strong>{formatCount(rendered.estimated_requests)}</strong> requests
                    </div>
                    <pre className="af-a5-well">{rendered.command}</pre>
                  </div>
                )}
              </>
            )}
          </div>
        </section>

        {/* RIGHT: Scan flow rounds */}
        <section
          style={{
            display: 'flex',
            flexDirection: 'column',
            minHeight: 0,
            borderLeft: '1px solid var(--border-hairline)',
            backgroundColor: 'var(--surface-panel)',
          }}
        >
          <div className="af-a6-pane-head">
            <span>Scan flow ({formatCount(steps.length)})</span>
          </div>
          <div style={{ flex: 1, overflowY: 'auto' }}>
            {steps.length === 0 ? (
              <div style={{ padding: 'var(--space-3)' }} className="af-a5-hint">
                Nothing in the flow yet. Rounds run in this order, one after another.
              </div>
            ) : (
              steps.map((s, i) => (
                <div
                  key={s.id}
                  className={`af-md-item${s.id === selectedId ? ' is-selected' : ''}`}
                  style={{ opacity: s.enabled ? 1 : 0.55 }}
                  onClick={() => setSelectedId(s.id)}
                >
                  <div className="af-a5-split-head">
                    <strong>
                      {i + 1}. {s.name || 'Unnamed round'}
                    </strong>
                  </div>
                  <div className="af-a5-hint">
                    {s.ffuf_mode || 'clusterbomb'} &middot; {countOf((s.positions || []).length, 'positions')}
                  </div>
                  <div className="af-a5-inline mt-1">
                    <Button
                      tier="link"
                      size="sm"
                      disabled={busy || i === 0}
                      onClick={(e) => {
                        e.stopPropagation();
                        move(s.id, -1);
                      }}
                    >
                      Up
                    </Button>
                    <Button
                      tier="link"
                      size="sm"
                      disabled={busy || i === steps.length - 1}
                      onClick={(e) => {
                        e.stopPropagation();
                        move(s.id, 1);
                      }}
                    >
                      Down
                    </Button>
                    <Button
                      tier="link"
                      size="sm"
                      disabled={busy}
                      onClick={(e) => {
                        e.stopPropagation();
                        saveStep(s.id, { enabled: !s.enabled });
                      }}
                    >
                      {s.enabled ? 'Disable' : 'Enable'}
                    </Button>
                    <Button
                      tier="link"
                      size="sm"
                      disabled={busy}
                      onClick={(e) => {
                        e.stopPropagation();
                        removeStep(s.id);
                      }}
                    >
                      Remove
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>

          {!hideFooterRunButton && (
            <div style={{ padding: 'var(--space-3)', borderTop: '1px solid var(--border-hairline)' }}>
              {run && (run.steps || []).some((st) => st.status === 'skipped_out_of_scope') && (
                <Callout tone="warning" compact className="mb-2">
                  A step was skipped, because its host is not in scope.
                </Callout>
              )}
              <Button
                tier="primary"
                size="md"
                busy={isRunning}
                disabled={busy || steps.length === 0 || isRunning}
                onClick={() => runFlow(false)}
              >
                {isRunning ? 'Running...' : `Run ${tool} flow`}
              </Button>
            </div>
          )}
        </section>
      </div>
    </div>
  );
});

export default FuzzComposer;
