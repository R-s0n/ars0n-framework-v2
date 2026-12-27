import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  EmptyState,
  HttpStatusCode,
  InlineConfirm,
  LoadingState,
  MasterDetail,
  PanelHead,
  StatusPill,
  Tabs,
} from '../components/ui';
import AuthFlowReplayResult from './AuthFlowReplayResult';
import { countOf } from '../utils/formatters';

// Records a real authentication against the target with the browser extension, and reviews what
// was already captured.
//
// The framework never drives the browser here. The operator opens the recording, logs in by hand
// with their own credentials, MFA device, and mailbox, and the extension streams every request it
// sees into the open recording. That is the only way a flow ends up with the headers, cookies, and
// anti-CSRF values the application actually issued, which is exactly what a synthesised login
// request never has.

const CATEGORIES = [
  { value: 'register', label: 'Register' },
  { value: 'login', label: 'Login' },
  { value: 'mfa_otp', label: 'MFA/OTP' },
  { value: 'magic_link', label: 'Magic Link' },
  { value: 'reset', label: 'Reset' },
];

const CATEGORY_LABELS = CATEGORIES.reduce((acc, c) => ({ ...acc, [c.value]: c.label }), {});

// The extension heartbeats every few seconds while a recording is open. If nothing has been heard
// for this long the recording row is still 'active' in the database but no browser is feeding it,
// which is the state that makes an operator sit and watch a counter that will never move.
const STALE_AFTER_MS = 30000;

// How long joining may take before the window says what to check. The extension answers within a second
// when it is installed and paired here.
const JOIN_WARNING_AFTER_MS = 8000;

// The recording row is stamped again as soon as an extension records into it.
export function recordingJoined(recording) {
  if (!recording) return false;
  if (recording.request_count > 0) return true;
  return new Date(recording.last_seen_at).getTime() > new Date(recording.started_at).getTime();
}

// The extension's content script is on this page and passes the message on.
const FRAMEWORK_MESSAGE = '__ars0n_framework__';
function askExtensionToJoin(scopeTargetId) {
  window.postMessage(
    { __ars0n: FRAMEWORK_MESSAGE, action: 'joinAuthRecording', scopeTargetId },
    window.location.origin
  );
}

// Requests the browser makes on its own account. Excluding them is the single biggest cleanup on a
// recording: a login page pulls in dozens of images and bundles that have nothing to do with the
// auth exchange, and every one of them would otherwise become a replayed step.
const NOISE_RESOURCE_TYPES = ['image', 'font', 'stylesheet', 'script', 'media', 'other'];

function statusVariant(status) {
  if (!status) return 'secondary';
  if (status >= 200 && status < 300) return 'success';
  if (status >= 300 && status < 400) return 'info';
  if (status >= 400 && status < 500) return 'warning';
  return 'danger';
}

function formatWhen(value) {
  if (!value) return '';
  try {
    return new Date(value).toLocaleString();
  } catch (_) {
    return '';
  }
}

function msSince(value) {
  if (!value) return Infinity;
  const t = new Date(value).getTime();
  if (Number.isNaN(t)) return Infinity;
  return Date.now() - t;
}

// A flow row does not carry the request itself, only the raw text of it. The list wants a
// "POST https://host/login" summary, so pull the request line and the Host header back out.
function summariseRawRequest(raw) {
  if (!raw) return { method: '', url: '' };
  const lines = String(raw).split(/\r?\n/);
  const requestLine = (lines[0] || '').trim().split(/\s+/);
  const method = requestLine[0] || '';
  const target = requestLine[1] || '';
  let host = '';
  for (let i = 1; i < lines.length; i++) {
    if (!lines[i].trim()) break; // header block ends at the first blank line
    const match = /^host:\s*(.+)$/i.exec(lines[i]);
    if (match) { host = match[1].trim(); break; }
  }
  if (/^https?:\/\//i.test(target)) return { method, url: target };
  return { method, url: host ? `${host}${target}` : target };
}

const RecordAuthFlowsModal = ({ show, handleClose, scopeTargetId, scopeTargetUrl }) => {
  const [activeTab, setActiveTab] = useState('login');

  const [flows, setFlows] = useState([]);
  const [recordings, setRecordings] = useState([]);
  const [loadingList, setLoadingList] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState('');

  const [activeRecording, setActiveRecording] = useState(null);
  const [recordName, setRecordName] = useState('');
  const [joinError, setJoinError] = useState('');

  // One selection covers both kinds of row, because a flow and the recording it came from are
  // never open at the same time and the detail pane can only show one of them.
  const [selection, setSelection] = useState(null); // { kind: 'flow' | 'recording', id }
  const [steps, setSteps] = useState([]);
  const [requests, setRequests] = useState([]);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [previewId, setPreviewId] = useState(null);
  const [replay, setReplay] = useState(null); // { flowId, before: { stepId: status } }
  const selectedIdRef = useRef(null);

  const pollRef = useRef(null);
  // The id of a recording the operator just stopped, so a poll that was already in flight cannot
  // resolve afterwards and briefly resurrect it as active. Cleared when a new recording starts.
  const justStoppedIdRef = useRef(null);

  const tabLabel = CATEGORY_LABELS[activeTab] || activeTab;

  const fetchLists = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoadingList(true);
    setError('');
    try {
      const [flowRes, recRes] = await Promise.all([
        fetch(`/api/auth-flows/${scopeTargetId}`),
        fetch(`/api/auth-recording/target/${scopeTargetId}`),
      ]);
      const flowData = flowRes.ok ? await flowRes.json() : [];
      const recData = recRes.ok ? await recRes.json() : [];
      setFlows(Array.isArray(flowData) ? flowData : []);
      setRecordings(Array.isArray(recData) ? recData : []);
      if (!flowRes.ok && !recRes.ok) setError('Could not load auth flows or recordings from the framework.');
    } catch (e) {
      setError('Could not reach the framework: ' + e.message);
    } finally {
      setLoadingList(false);
    }
  }, [scopeTargetId]);

  const fetchActive = useCallback(async () => {
    if (!scopeTargetId) return;
    try {
      const res = await fetch(`/api/auth-recording/active/${scopeTargetId}`);
      if (!res.ok) return; // a transient failure keeps the last known state so Stop does not vanish
      const data = await res.json();
      // The endpoint answers 200 with {recording:null, error:...} on a transient DB error rather than
      // hiding it behind a non-200. Treat that exactly like a dropped poll and keep the last known
      // state, or the live-recording banner vanishes on a blip the server deliberately reported.
      if (data && data.error) return;
      const rec = data && data.recording ? data.recording : null;
      // Ignore a poll that resolves after Stop and still names the recording we just stopped.
      if (rec && justStoppedIdRef.current && rec.id === justStoppedIdRef.current) return;
      setActiveRecording(rec);
    } catch (_) {
      // Same reasoning: a dropped poll is not evidence that the recording ended.
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (!show) {
      setSelection(null);
      selectedIdRef.current = null;
      setReplay(null);
      setSteps([]);
      setRequests([]);
      setPreviewId(null);
      setNotice('');
      return;
    }
    fetchLists();
    fetchActive();
  }, [show, fetchLists, fetchActive]);

  // The extension writes straight into the framework, so the only way this window learns that
  // another request was captured is to ask. Polling stops with the modal.
  useEffect(() => {
    if (!show || !scopeTargetId) return undefined;
    pollRef.current = setInterval(fetchActive, 3000);
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
      pollRef.current = null;
    };
  }, [show, scopeTargetId, fetchActive]);

  // Every poll brings a new row, so this asks again until the extension has joined.
  const joined = recordingJoined(activeRecording);
  useEffect(() => {
    if (!show || !activeRecording || joined) return;
    askExtensionToJoin(scopeTargetId);
  }, [show, activeRecording, joined, scopeTargetId]);

  useEffect(() => {
    if (!show) return undefined;
    const onAnswer = (event) => {
      const data = event.data;
      if (event.source !== window || !data || data.__ars0n !== FRAMEWORK_MESSAGE) return;
      if (data.action !== 'joinAuthRecordingResult') return;
      setJoinError(data.error || '');
      if (data.joined) fetchActive();
    };
    window.addEventListener('message', onAnswer);
    return () => window.removeEventListener('message', onAnswer);
  }, [show, fetchActive]);

  // Default the recording name per tab, but never stomp on a name the operator is typing.
  useEffect(() => {
    setRecordName((prev) => (prev.trim() ? prev : `${CATEGORY_LABELS[activeTab] || activeTab} recording`));
  }, [activeTab]); // eslint-disable-line react-hooks/exhaustive-deps

  const loadFlowSteps = useCallback(async (flowId) => {
    setLoadingDetail(true);
    try {
      const res = await fetch(`/api/auth-flows/flow/${flowId}/steps`);
      const data = res.ok ? await res.json() : [];
      setSteps(Array.isArray(data) ? data : []);
    } catch (e) {
      setSteps([]);
      setError('Could not load flow steps: ' + e.message);
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  const loadRecordingRequests = useCallback(async (recordingId) => {
    setLoadingDetail(true);
    try {
      const res = await fetch(`/api/auth-recording/${recordingId}/requests`);
      const data = res.ok ? await res.json() : [];
      setRequests(Array.isArray(data) ? data : []);
    } catch (e) {
      setRequests([]);
      setError('Could not load recorded requests: ' + e.message);
    } finally {
      setLoadingDetail(false);
    }
  }, []);

  const select = (kind, id) => {
    setSelection({ kind, id });
    selectedIdRef.current = id;
    setReplay(null);
    setPreviewId(null);
    setSteps([]);
    setRequests([]);
    if (kind === 'flow') loadFlowSteps(id);
    else loadRecordingRequests(id);
  };

  const replayFlow = async (flowId) => {
    setBusy('replay');
    setError('');
    setNotice('');
    setReplay(null);
    const before = Object.fromEntries(steps.map((s) => [s.id, s.response_status]));
    try {
      const res = await fetch(`/api/auth-flows/flow/${flowId}/replay`, { method: 'POST' });
      if (!res.ok) {
        setError((await res.text()) || `Could not replay the flow (${res.status})`);
        return;
      }
      const data = await res.json();
      if (selectedIdRef.current !== flowId) return; // another flow was opened while this one ran
      setSteps(Array.isArray(data) ? data : []);
      setReplay({ flowId, before });
    } catch (e) {
      setError('Could not replay the flow: ' + e.message);
    } finally {
      setBusy('');
    }
  };

  const startRecording = async () => {
    if (!scopeTargetId) return;
    setBusy('start');
    setError('');
    setNotice('');
    setJoinError('');
    justStoppedIdRef.current = null; // a new recording is expected to appear as active
    try {
      const res = await fetch('/api/auth-recording/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scope_target_id: scopeTargetId,
          name: recordName.trim() || `${tabLabel} recording`,
          category: activeTab,
          base_url: scopeTargetUrl || '',
        }),
      });
      if (!res.ok) {
        setError((await res.text()) || `Could not start the recording (${res.status})`);
        return;
      }
      await fetchActive();
    } catch (e) {
      setError('Could not start the recording: ' + e.message);
    } finally {
      setBusy('');
    }
  };

  const stopRecording = async () => {
    if (!activeRecording) return;
    setBusy('stop');
    setError('');
    justStoppedIdRef.current = activeRecording.id; // so an in-flight poll cannot resurrect it
    try {
      const res = await fetch('/api/auth-recording/stop', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recording_id: activeRecording.id }),
      });
      if (!res.ok) {
        setError((await res.text()) || `Could not stop the recording (${res.status})`);
        return;
      }
      const result = await res.json();
      setActiveRecording(null);
      await fetchLists();
      // Stopping imports the recording, so drop the operator on whatever it produced rather than
      // making them hunt for it in the list.
      if (result && result.auth_flow_id) {
        select('flow', result.auth_flow_id);
        setNotice(`Recording stopped with ${countOf(result.request_count || 0, 'requests')} captured, and imported as a flow.`);
      } else {
        if (result && result.recording_id) select('recording', result.recording_id);
        setNotice(`Recording stopped with ${countOf(result && result.request_count ? result.request_count : 0, 'requests')} captured.`);
      }
    } catch (e) {
      setError('Could not stop the recording: ' + e.message);
    } finally {
      setBusy('');
    }
  };

  const [pendingDelete, setPendingDelete] = useState(null);
  const [listFilter, setListFilter] = useState('');

  const confirmDeleteFlow = async (flowId) => {
    setBusy('delete-flow');
    try {
      const res = await fetch(`/api/auth-flows/flow/${flowId}`, { method: 'DELETE' });
      if (!res.ok) {
        setError(`Could not delete the flow (${res.status})`);
        return;
      }
      setPendingDelete(null);
      setSelection(null);
      setSteps([]);
      await fetchLists();
      setNotice('Flow deleted. The recording it came from is untouched, so it can be imported again.');
    } catch (e) {
      setError('Could not delete the flow: ' + e.message);
    } finally {
      setBusy('');
    }
  };

  const confirmDeleteRecording = async (recordingId) => {
    setBusy('delete-recording');
    try {
      const res = await fetch(`/api/auth-recording/${recordingId}`, { method: 'DELETE' });
      if (!res.ok) {
        setError(`Could not delete the recording (${res.status})`);
        return;
      }
      setPendingDelete(null);
      setSelection(null);
      setRequests([]);
      await fetchLists();
      setNotice('Recording deleted. Any flow already imported from it stays.');
    } catch (e) {
      setError('Could not delete the recording: ' + e.message);
    } finally {
      setBusy('');
    }
  };

  // Include state lives on the server because the import reads it there. The local list is only
  // updated once the write is confirmed, so a failed PATCH cannot leave the checkbox lying about
  // what will be imported.
  const patchIncluded = async (ids, included) => {
    if (!selection || selection.kind !== 'recording' || ids.length === 0) return;
    setBusy('include');
    try {
      const res = await fetch(`/api/auth-recording/${selection.id}/requests`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ids, included }),
      });
      if (!res.ok) { setError(`Could not update the request selection (${res.status})`); return; }
      const idSet = new Set(ids);
      setRequests((prev) => prev.map((r) => (idSet.has(r.id) ? { ...r, included } : r)));
    } catch (e) {
      setError('Could not update the request selection: ' + e.message);
    } finally {
      setBusy('');
    }
  };

  const dropStaticAssets = () => {
    const ids = requests
      .filter((r) => r.included && NOISE_RESOURCE_TYPES.includes(String(r.resource_type || '').toLowerCase()))
      .map((r) => r.id);
    if (ids.length === 0) {
      setNotice('Nothing to drop, no included request looks like a static asset.');
      return;
    }
    patchIncluded(ids, false);
  };

  const reimportRecording = async (recording) => {
    setBusy('import');
    setError('');
    try {
      const res = await fetch(`/api/auth-recording/${recording.id}/import`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: recording.name, category: recording.category }),
      });
      if (!res.ok) { setError((await res.text()) || `Import failed (${res.status})`); return; }
      const result = await res.json();
      await fetchLists();
      if (result && result.auth_flow_id) select('flow', result.auth_flow_id);
      setNotice(`Imported ${countOf(result && result.steps ? result.steps : 0, 'steps')} from the included requests.`);
    } catch (e) {
      setError('Import failed: ' + e.message);
    } finally {
      setBusy('');
    }
  };

  const tabFlows = useMemo(
    () => flows.filter((f) => f.category === activeTab),
    [flows, activeTab]
  );
  const tabRecordings = useMemo(
    () => recordings.filter((r) => r.category === activeTab),
    [recordings, activeTab]
  );

  const selectedFlow = selection && selection.kind === 'flow'
    ? flows.find((f) => f.id === selection.id) || null : null;
  const selectedRecording = selection && selection.kind === 'recording'
    ? recordings.find((r) => r.id === selection.id) || null : null;

  const recordingStale = joined && msSince(activeRecording.last_seen_at) > STALE_AFTER_MS;
  const activeInAnotherTab = activeRecording && activeRecording.category !== activeTab;
  const includedCount = requests.filter((r) => r.included).length;

  const combinedListItems = useMemo(() => {
    const q = listFilter.trim().toLowerCase();
    const list = [
      ...tabFlows.map((f) => ({
        key: `flow:${f.id}`,
        kind: 'flow',
        id: f.id,
        name: f.name,
        raw: f,
      })),
      ...tabRecordings.map((r) => ({
        key: `recording:${r.id}`,
        kind: 'recording',
        id: r.id,
        name: r.name,
        raw: r,
      })),
    ];
    if (!q) return list;
    return list.filter((item) => String(item.name || '').toLowerCase().includes(q));
  }, [tabFlows, tabRecordings, listFilter]);

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="full"
      surface="workspace"
      bodyFlush
      title="Record auth flows"
      lead={scopeTargetUrl || 'Capture live authentication flows with the browser extension'}
      headerActions={
        scopeTargetId ? (
          activeRecording ? (
            <Button
              tier="danger"
              size="sm"
              busy={busy === 'stop'}
              disabled={busy === 'stop'}
              onClick={stopRecording}
            >
              Stop recording
            </Button>
          ) : (
            <Button
              tier="primary"
              size="sm"
              busy={busy === 'start'}
              disabled={busy === 'start'}
              onClick={startRecording}
            >
              Start recording
            </Button>
          )
        ) : null
      }
    >
      {!scopeTargetId ? (
        <div className="af-a6-scroll">
          <EmptyState icon="bi-record-circle" title="No scope target selected" body="Select a URL scope target first." />
        </div>
      ) : (
        <div className="af-a6-body">
          <div className="af-a6-bar" style={{ paddingBottom: 0, paddingTop: 'var(--space-2)' }}>
            <Tabs
              tabs={CATEGORIES.map((c) => {
                const flowCount = flows.filter((f) => f.category === c.value).length;
                const recCount = recordings.filter((r) => r.category === c.value && !r.auth_flow_id).length;
                return { id: c.value, label: c.label, count: flowCount + recCount };
              })}
              active={activeTab}
              onChange={(val) => {
                setActiveTab(val);
                setSelection(null);
                setPendingDelete(null);
                setSteps([]);
                setRequests([]);
              }}
            />
          </div>

          <div className="af-a6-bar">
            {activeRecording ? (
              <div className="af-a5-split-head" style={{ width: '100%' }}>
                <div className="af-a5-inline">
                  <StatusPill status="running" label="Recording" />
                  <strong>{activeRecording.name}</strong>
                  <span className="af-a5-hint">
                    {CATEGORY_LABELS[activeRecording.category] || activeRecording.category}
                    {activeRecording.started_at ? ` \u00b7 started ${formatWhen(activeRecording.started_at)}` : ''}
                  </span>
                </div>
                <div className="af-a5-inline">
                  <span className="af-a5-hint af-tabular">
                    <strong>{activeRecording.request_count || 0}</strong> requests captured
                  </span>
                  <Button
                    tier="danger"
                    size="sm"
                    busy={busy === 'stop'}
                    disabled={busy === 'stop'}
                    onClick={stopRecording}
                  >
                    Stop recording
                  </Button>
                </div>
              </div>
            ) : (
              <div className="af-a5-inline" style={{ width: '100%' }}>
                <Form.Control
                  size="sm"
                  aria-label="Recording name"
                  value={recordName}
                  onChange={(e) => setRecordName(e.target.value)}
                  placeholder={`${tabLabel} recording`}
                  style={{ maxWidth: '22rem' }}
                />
                <Button
                  tier="primary"
                  size="sm"
                  busy={busy === 'start'}
                  disabled={busy === 'start'}
                  onClick={startRecording}
                >
                  Start recording
                </Button>
                <span className="af-a5-hint">
                  Opens a {tabLabel} recording for the browser extension on {scopeTargetUrl || 'this target'}.
                </span>
              </div>
            )}
          </div>

          {(error || notice || activeRecording) && (
            <div style={{ padding: 'var(--space-2) var(--space-4) 0' }} className="af-a5-stack">
              {error && <Callout tone="danger" compact>{error}</Callout>}
              {notice && <Callout tone="info" compact>{notice}</Callout>}
              {activeRecording && !joined && (
                <Callout tone={joinError || msSince(activeRecording.started_at) > JOIN_WARNING_AFTER_MS ? 'warning' : 'info'} compact>
                  {joinError || (msSince(activeRecording.started_at) > JOIN_WARNING_AFTER_MS
                    ? 'The extension has not joined yet. Check that it is installed in this browser and paired with this address, then reload this page.'
                    : 'Waiting for the extension. Do not sign in yet.')}
                </Callout>
              )}
              {joined && !recordingStale && (
                <Callout tone="info" compact>
                  The extension is capturing. Sign in to the target in this browser now.
                </Callout>
              )}
              {recordingStale && (
                <Callout tone="warning" compact>
                  The extension has not checked in for over {Math.round(STALE_AFTER_MS / 1000)} seconds. Check that it is enabled on this target.
                </Callout>
              )}
              {activeInAnotherTab && (
                <Callout tone="info" compact>
                  The active recording belongs to {CATEGORY_LABELS[activeRecording.category] || activeRecording.category}. Stop it before starting a {tabLabel.toLowerCase()} recording.
                </Callout>
              )}
            </div>
          )}

          <MasterDetail
            items={combinedListItems}
            itemKey={(item) => item.key}
            selectedKey={selection ? `${selection.kind}:${selection.id}` : null}
            onSelect={(_, item) => {
              setPendingDelete(null);
              select(item.kind, item.id);
            }}
            listHead={{
              title: `${tabLabel} flows and recordings`,
              emptyText: listFilter.trim()
                ? 'No flows or recordings match this filter.'
                : `Nothing captured for ${tabLabel.toLowerCase()} yet. Record one above, or write the requests by hand in Manual auth flows.`,
              extraActions: (
                <Button tier="ghost" size="sm" icon="bi-arrow-clockwise" onClick={fetchLists} disabled={loadingList} aria-label="Refresh list" />
              ),
            }}
            filter={{
              query: listFilter,
              onQueryChange: setListFilter,
              placeholder: 'Filter flows and recordings...',
            }}
            renderItem={(item) => {
              if (item.kind === 'flow') {
                const f = item.raw;
                const source = f.source || (f.recording_id ? 'recorded' : 'manual');
                return (
                  <div className="af-a5-stack" style={{ gap: '2px' }}>
                    <div className="af-a5-split-head">
                      <strong>{f.name}</strong>
                      <span className="af-a5-tag">{f.step_count || 0} steps</span>
                    </div>
                    <div className="af-a5-hint">
                      flow ({source}) &middot; {formatWhen(f.created_at)}
                    </div>
                  </div>
                );
              }
              const r = item.raw;
              return (
                <div className="af-a5-stack" style={{ gap: '2px' }}>
                  <div className="af-a5-split-head">
                    <strong>{r.name}</strong>
                    <span className="af-a5-tag">{r.request_count || 0} req</span>
                  </div>
                  <div className="af-a5-hint">
                    recording ({r.status || 'stopped'}) &middot; {r.auth_flow_id ? 'imported' : 'not imported'}
                  </div>
                </div>
              );
            }}
            detail={
              <div className="af-a6-scroll">
                {loadingList && combinedListItems.length === 0 ? (
                  <LoadingState label="Loading flows and recordings..." />
                ) : !selection ? (
                  <EmptyState
                    icon="bi-record-circle"
                    title="Select a flow or recording"
                    body="Choose a flow to review its ordered steps, or a recording to choose which captured requests become steps."
                  />
                ) : loadingDetail ? (
                  <LoadingState label="Loading details..." />
                ) : selection.kind === 'flow' ? (
                  <div className="af-a5-stack">
                    <PanelHead
                      title={selectedFlow ? selectedFlow.name : 'Flow'}
                      lead={`${steps.length} ${steps.length === 1 ? 'step' : 'steps'} · Replay sends them to the target again, in this order`}
                      actions={
                        <div className="af-a5-inline">
                          <Button
                            tier="primary"
                            size="sm"
                            busy={busy === 'replay'}
                            disabled={busy === 'replay' || steps.length === 0}
                            onClick={() => replayFlow(selection.id)}
                          >
                            Replay
                          </Button>
                          <Button
                            tier="secondary"
                            size="sm"
                            disabled={busy === 'delete-flow' || busy === 'replay'}
                            onClick={() => setPendingDelete({ kind: 'flow', id: selection.id })}
                          >
                            Delete flow
                          </Button>
                        </div>
                      }
                    />

                    <InlineConfirm
                      open={pendingDelete?.kind === 'flow' && pendingDelete.id === selection.id}
                      tone="danger"
                      title="Delete this auth flow?"
                      body="This deletes the flow and all of its steps. The recording it came from stays untouched."
                      confirmLabel="Delete flow"
                      pending={busy === 'delete-flow'}
                      pendingLabel="Deleting..."
                      onCancel={() => setPendingDelete(null)}
                      onConfirm={() => confirmDeleteFlow(selection.id)}
                    />

                    {steps.some((s) => s.interaction && s.interaction.kind !== 'none') && (
                      <Callout tone="info" compact>
                        This login needs something from you, such as a code. Replay cannot ask for it. Refresh a
                        session that is linked to this flow instead.
                      </Callout>
                    )}
                    {replay && replay.flowId === selection.id && selectedFlow && (
                      <AuthFlowReplayResult steps={steps} flow={selectedFlow} scopeTargetId={scopeTargetId} />
                    )}

                    {steps.length === 0 ? (
                      <span className="af-a5-hint">This flow has no steps.</span>
                    ) : (
                      steps.map((s) => {
                        const summary = summariseRawRequest(s.raw_request);
                        const before = replay && replay.before[s.id];
                        const location = replay && s.response_headers && (s.response_headers.Location || [])[0];
                        return (
                          <div key={s.id} className="af-a5-card">
                            <div className="af-a5-split-head">
                              <div className="af-a5-inline">
                                <span className="af-a5-tag">#{s.step_order}</span>
                                <span className="af-a5-tag">{summary.method || '?'}</span>
                                <code className="af-mono" style={{ wordBreak: 'break-all' }}>
                                  {summary.url || '(unparsed request)'}
                                </code>
                              </div>
                              <div className="af-a5-inline">
                                {replay && s.response_time_ms > 0 && (
                                  <span className="af-a5-hint">{Math.round(s.response_time_ms)} ms</span>
                                )}
                                {s.response_status ? (
                                  <HttpStatusCode code={s.response_status} />
                                ) : (
                                  <span className="af-a5-hint">-</span>
                                )}
                                {before > 0 && before !== s.response_status && (
                                  <span className="af-a5-hint">was {before}</span>
                                )}
                              </div>
                            </div>
                            {s.name && <div className="af-a5-hint">{s.name}</div>}
                            {location && <div className="af-a5-hint">Redirects to {location}</div>}
                            {(s.issued || []).length > 0 && (
                              <div className="af-a5-hint">Gave out {s.issued.map((v) => v.name).join(', ')}</div>
                            )}
                            {(s.substituted || []).length > 0 && (
                              <div className="af-a5-hint">Filled in {s.substituted.join(', ')} from an earlier step</div>
                            )}
                            {(s.captured || []).map((c) => (
                              c.matched
                                ? <div key={c.name} className="af-a5-hint">Kept {c.name} for later steps</div>
                                : <Callout key={c.name} tone="warning" compact>{c.name} was not found in the answer. {c.problem}</Callout>
                            ))}
                            {s.error && <Callout tone="danger" compact>{s.error}</Callout>}
                          </div>
                        );
                      })
                    )}
                  </div>
                ) : (
                  <div className="af-a5-stack">
                    <PanelHead
                      title={selectedRecording ? selectedRecording.name : 'Recording'}
                      lead={`${includedCount} of ${requests.length} requests included`}
                      actions={
                        <div className="af-a5-inline">
                          <Button
                            tier="secondary"
                            size="sm"
                            disabled={busy === 'include'}
                            onClick={dropStaticAssets}
                          >
                            Drop static assets
                          </Button>
                          <Button
                            tier="primary"
                            size="sm"
                            busy={busy === 'import'}
                            disabled={busy === 'import' || includedCount === 0 || !selectedRecording}
                            onClick={() => selectedRecording && reimportRecording(selectedRecording)}
                          >
                            Re-import
                          </Button>
                          <Button
                            tier="secondary"
                            size="sm"
                            disabled={busy === 'delete-recording'}
                            onClick={() => setPendingDelete({ kind: 'recording', id: selection.id })}
                          >
                            Delete
                          </Button>
                        </div>
                      }
                    />

                    <InlineConfirm
                      open={pendingDelete?.kind === 'recording' && pendingDelete.id === selection.id}
                      tone="danger"
                      title="Delete this recording?"
                      body="This deletes the recording and every request captured in it. Any flow already imported stays."
                      confirmLabel="Delete recording"
                      pending={busy === 'delete-recording'}
                      pendingLabel="Deleting..."
                      onCancel={() => setPendingDelete(null)}
                      onConfirm={() => confirmDeleteRecording(selection.id)}
                    />

                    <div className="af-a5-hint">
                      Only checked requests become steps when you click Re-import. Click a row to inspect the captured raw request.
                    </div>

                    {requests.length === 0 ? (
                      <span className="af-a5-hint">No requests captured in this recording.</span>
                    ) : (
                      <>
                        <div className="af-a5-stack" style={{ maxHeight: '22rem', overflowY: 'auto' }}>
                          {requests.map((req) => (
                            <div
                              key={req.id}
                              className={`af-a5-card${previewId === req.id ? ' is-selected' : ''}`}
                              style={{ cursor: 'pointer', padding: 'var(--space-2) var(--space-3)' }}
                              onClick={() => setPreviewId(previewId === req.id ? null : req.id)}
                            >
                              <div className="af-a5-split-head">
                                <div className="af-a5-inline">
                                  <Form.Check
                                    type="checkbox"
                                    checked={!!req.included}
                                    onChange={() => patchIncluded([req.id], !req.included)}
                                    onClick={(e) => e.stopPropagation()}
                                    aria-label={`Include ${req.method} ${req.url}`}
                                  />
                                  <span className="af-a5-tag">#{req.seq}</span>
                                  <span className="af-a5-tag">{req.method}</span>
                                  <code className="af-mono" style={{ wordBreak: 'break-all' }}>
                                    {req.url}
                                  </code>
                                </div>
                                <div className="af-a5-inline">
                                  {req.resource_type && <span className="af-a5-hint">{req.resource_type}</span>}
                                  {req.response_status ? (
                                    <HttpStatusCode code={req.response_status} />
                                  ) : (
                                    <span className="af-a5-hint">-</span>
                                  )}
                                </div>
                              </div>
                            </div>
                          ))}
                        </div>

                        <div className="af-a5-stack">
                          <strong className="af-a5-card-title">Raw request</strong>
                          {!previewId ? (
                            <span className="af-a5-hint">
                              Click a row above to inspect headers, cookies, and body.
                            </span>
                          ) : (
                            <pre className="af-a5-well" style={{ maxHeight: '14rem', overflowY: 'auto' }}>
                              {(requests.find((r) => r.id === previewId) || {}).raw_request || '(nothing captured)'}
                            </pre>
                          )}
                        </div>
                      </>
                    )}
                  </div>
                )}
              </div>
            }
          />
        </div>
      )}
    </AppModal>
  );
};

export default RecordAuthFlowsModal;
