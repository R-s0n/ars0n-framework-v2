import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  EmptyState,
  FilterBar,
  LoadingState,
} from '../components/ui';
import { formatCount, matchesQuery } from '../utils/formatters';

const TYPE_LABEL = {
  header: 'Header',
  cookie: 'Cookie',
  api_key: 'API Key',
  bearer: 'Bearer',
  query: 'Query parameter',
};

const REJECTED_STATUSES = new Set([
  'expired',
  'not_honoured',
  'invalid',
  'unauthorized',
  'rejected',
  'failed',
  'login_failed',
  'revoked',
]);

// The flow a refresh replays: the dedicated refresh flow when there is one, else the login flow.
const refreshFlowOf = (t) => t.refresh_flow_id || t.auth_flow_id || '';

function statusTagTone(status) {
  const s = String(status || '').toLowerCase();
  if (!s) return '';
  if (s === 'valid' || s === 'ok' || s === 'active' || s === 'refreshed' || s === 'success') return 'is-success';
  if (s === 'companion') return 'is-info';
  if (REJECTED_STATUSES.has(s)) return 'is-danger';
  if (
    s === 'needs_input' ||
    s === 'no_token_found' ||
    s === 'replay_failed' ||
    s === 'no_flow' ||
    s === 'error' ||
    s === 'unknown' ||
    s === 'inconclusive'
  ) {
    return 'is-warning';
  }
  return '';
}

function refreshInputPlaceholder(inputKind) {
  switch (String(inputKind || '').toLowerCase()) {
    case 'otp':
    case 'totp':
      return '6-digit code';
    case 'password':
      return 'password';
    case 'url':
      return 'the URL you landed on';
    case 'token':
      return 'token';
    default:
      return 'value';
  }
}

function isExpired(t) {
  if (t.expires_at) {
    const exp = new Date(t.expires_at).getTime();
    if (!Number.isNaN(exp) && exp <= Date.now()) return true;
  }
  return REJECTED_STATUSES.has(String(t.last_validation_status || '').toLowerCase());
}

function credentialForWire(t) {
  if (t.token_value) return t.token_value;
  return t.has_value === true ? '<the stored credential>' : '<no value stored>';
}

export function wireSummary(t) {
  const shown = credentialForWire(t);
  const prefix = t.value_prefix || '';
  switch (t.token_type) {
    case 'bearer':
      return `Authorization: Bearer ${shown}`;
    case 'api_key':
      return `${t.header_name || 'X-API-Key'}: ${prefix}${shown}`;
    case 'cookie':
      return `Cookie: ${t.cookie_name || 'session'}=${shown}`;
    case 'query':
      return `?${t.param_name || 'token'}=${shown}`;
    case 'header':
    default:
      return `${t.header_name || 'Authorization'}: ${prefix}${shown}`;
  }
}

function whenText(iso) {
  if (!iso) return 'never';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'never' : d.toLocaleString();
}

export default function RefreshSessionModal({
  show,
  handleClose,
  onHide,
  onManageSessions = null,
  scopeTargetId,
  scopeTargetUrl,
}) {
  const closeFn = onHide || handleClose;

  const [tokens, setTokens] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [rowBusy, setRowBusy] = useState({});
  const [results, setResults] = useState({});
  const [refreshInput, setRefreshInput] = useState({});
  const [flowClass, setFlowClass] = useState({});
  const [pasteFor, setPasteFor] = useState(null);
  const [pasteText, setPasteText] = useState('');
  const [recaptureFor, setRecaptureFor] = useState(null);
  const [recaptureSince, setRecaptureSince] = useState(null);
  const [events, setEvents] = useState({});
  const [expanded, setExpanded] = useState({});
  const [bulk, setBulk] = useState('');
  const [bulkProgress, setBulkProgress] = useState('');

  const targetHost = useMemo(() => {
    if (!scopeTargetUrl) return '';
    try {
      return new URL(scopeTargetUrl.includes('://') ? scopeTargetUrl : `https://${scopeTargetUrl}`).host;
    } catch {
      return String(scopeTargetUrl).replace(/^https?:\/\//, '').split('/')[0];
    }
  }, [scopeTargetUrl]);

  const fetchTokens = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/session-tokens/target/${scopeTargetId}`);
      const data = res.ok ? await res.json() : [];
      setTokens(Array.isArray(data) ? data : []);
    } catch (e) {
      setError(`Could not load session tokens: ${e.message}`);
      setTokens([]);
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (show && scopeTargetId) fetchTokens();
    if (!show) {
      setResults({});
      setEvents({});
      setExpanded({});
      setSearchQuery('');
      setError('');
      setNotice('');
      setBulk('');
      setBulkProgress('');
      setRefreshInput({});
      setFlowClass({});
      setPasteFor(null);
      setPasteText('');
      setRecaptureFor(null);
      setRecaptureSince(null);
    }
  }, [show, scopeTargetId, fetchTokens]);

  useEffect(() => {
    if (!show) return;
    const flowIds = [...new Set(tokens.map(refreshFlowOf).filter(Boolean))];
    flowIds.forEach(async (fid) => {
      if (flowClass[fid]) return;
      try {
        const res = await fetch(`/api/auth-flows/flow/${fid}/refresh-classification`);
        if (res.ok) {
          const data = await res.json();
          setFlowClass((prev) => ({ ...prev, [fid]: data }));
        }
      } catch {
        // Optional classification hint
      }
    });
  }, [show, tokens]); // eslint-disable-line react-hooks/exhaustive-deps

  const markBusy = (id, what) => setRowBusy((prev) => ({ ...prev, [id]: what }));
  const clearBusy = (id) =>
    setRowBusy((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });

  const loadEvents = useCallback(async (id) => {
    try {
      const res = await fetch(`/api/session-tokens/${id}/events`);
      const data = res.ok ? await res.json() : [];
      setEvents((prev) => ({ ...prev, [id]: Array.isArray(data) ? data : [] }));
    } catch {
      setEvents((prev) => ({ ...prev, [id]: [] }));
    }
  }, []);

  const toggleExpanded = (id) => {
    const willOpen = !expanded[id];
    setExpanded((prev) => ({ ...prev, [id]: !prev[id] }));
    if (willOpen && !events[id]) loadEvents(id);
  };

  const toggleActive = async (t) => {
    const nextActive = !(t.is_active !== false);
    markBusy(t.id, 'activate');
    setError('');
    try {
      const res = await fetch(`/api/session-tokens/${t.id}/activate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ active: nextActive }),
      });
      if (!res.ok) throw new Error((await res.text()) || `Request failed (${res.status})`);
      await fetchTokens();
    } catch (e) {
      setError(e.message);
    } finally {
      clearBusy(t.id);
    }
  };

  const validateToken = useCallback(
    async (id) => {
      markBusy(id, 'validate');
      try {
        const res = await fetch(`/api/session-tokens/${id}/validate`, { method: 'POST' });
        if (!res.ok) throw new Error((await res.text()) || `Validate failed (${res.status})`);
        const data = await res.json();
        setResults((prev) => ({ ...prev, [id]: { kind: 'validate', ...data } }));
        if (events[id]) await loadEvents(id);
        return data;
      } catch (e) {
        setResults((prev) => ({ ...prev, [id]: { kind: 'validate', status: 'error', detail: e.message } }));
        return { status: 'error', detail: e.message };
      } finally {
        clearBusy(id);
      }
    },
    [events, loadEvents]
  );

  const refreshToken = useCallback(
    async (id) => {
      markBusy(id, 'refresh');
      try {
        const res = await fetch(`/api/session-tokens/${id}/refresh`, { method: 'POST' });
        if (!res.ok) {
          const raw = await res.text();
          let msg = raw || `Refresh failed (${res.status})`;
          try { const j = JSON.parse(raw); msg = j.detail || j.message || msg; } catch { /* keep raw */ }
          setResults((prev) => ({ ...prev, [id]: { kind: 'refresh', status: 'error', detail: msg } }));
          return { status: 'error', detail: msg };
        }
        const data = await res.json();
        setResults((prev) => ({ ...prev, [id]: { kind: 'refresh', ...data } }));
        if (events[id]) await loadEvents(id);
        return data;
      } catch (e) {
        setResults((prev) => ({ ...prev, [id]: { kind: 'refresh', status: 'error', detail: e.message } }));
        return { status: 'error', detail: e.message };
      } finally {
        clearBusy(id);
      }
    },
    [events, loadEvents]
  );

  const provideRefreshInput = useCallback(
    async (id, runId, value, stepId) => {
      markBusy(id, 'refresh');
      try {
        const res = await fetch(`/api/session-refresh-runs/${runId}/input`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(stepId ? { value, step_id: stepId } : { value }),
        });
        const raw = await res.text();
        let data;
        try { data = JSON.parse(raw); } catch { data = { status: 'error', detail: raw }; }
        if (!res.ok) data = { kind: 'refresh', status: 'error', detail: data.error || data.detail || raw };
        setResults((prev) => ({ ...prev, [id]: { kind: 'refresh', ...data } }));
        setRefreshInput((prev) => ({ ...prev, [id]: '' }));
        if (data.status !== 'needs_input') {
          if (events[id]) await loadEvents(id);
          await fetchTokens();
        }
        return data;
      } catch (e) {
        setResults((prev) => ({ ...prev, [id]: { kind: 'refresh', status: 'error', detail: e.message } }));
        return { status: 'error', detail: e.message };
      } finally {
        clearBusy(id);
      }
    },
    [events, loadEvents, fetchTokens]
  );

  const pasteFreshValue = async (tokenId) => {
    const raw = pasteText.trim();
    if (!raw) return;
    markBusy(tokenId, 'refresh');
    setError('');
    try {
      const res = await fetch(`/api/session-tokens/target/${scopeTargetId}/parse`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ raw }),
      });
      const body = await res.text();
      if (!res.ok) {
        let msg = body || `Paste failed (${res.status})`;
        try { const j = JSON.parse(body); msg = j.error || j.detail || msg; } catch { /* keep raw */ }
        setError(msg);
        return;
      }
      let count = 0;
      try { const j = JSON.parse(body); count = (j.tokens || []).length; } catch { /* ignore */ }
      setPasteFor(null);
      setPasteText('');
      await fetchTokens();
      setNotice(`Updated ${count || ''} token values from the paste.`);
    } catch (e) {
      setError(`Paste failed: ${e.message}`);
    } finally {
      clearBusy(tokenId);
    }
  };

  const recaptureSession = async (tokenId, since) => {
    markBusy(tokenId, 'refresh');
    setError('');
    try {
      const res = await fetch(`/api/session-tokens/${tokenId}/refresh-recapture`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(since ? { since } : {}),
      });
      const raw = await res.text();
      let data;
      try { data = JSON.parse(raw); } catch { data = { status: 'error', detail: raw }; }
      if (!res.ok) {
        setError(data.error || data.detail || `Re-capture failed (${res.status})`);
        return;
      }
      setResults((prev) => ({ ...prev, [tokenId]: { kind: 'refresh', ...data } }));
      if (data.status === 'recaptured') {
        setRecaptureFor(null);
        setRecaptureSince(null);
        if (events[tokenId]) await loadEvents(tokenId);
        await fetchTokens();
      }
    } catch (e) {
      setError(`Re-capture failed: ${e.message}`);
    } finally {
      clearBusy(tokenId);
    }
  };

  const toggleAutoRefresh = async (id, next) => {
    markBusy(id, 'autorefresh');
    setError('');
    try {
      const res = await fetch(`/api/session-tokens/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ auto_refresh: next }),
      });
      if (!res.ok) {
        setError((await res.text()) || `Could not change auto-refresh (${res.status})`);
        return;
      }
      await fetchTokens();
    } catch (e) {
      setError(`Could not change auto-refresh: ${e.message}`);
    } finally {
      clearBusy(id);
    }
  };

  const validateOne = async (id) => {
    setError('');
    await validateToken(id);
    await fetchTokens();
  };

  const refreshOne = async (id) => {
    setError('');
    await refreshToken(id);
    await fetchTokens();
  };

  const validateAll = async () => {
    if (tokens.length === 0) return;
    setBulk('validate');
    setError('');
    setNotice('');
    let valid = 0;
    let bad = 0;
    for (let i = 0; i < tokens.length; i += 1) {
      setBulkProgress(`Validating ${i + 1} of ${tokens.length}: ${tokens[i].name}`);
      // eslint-disable-next-line no-await-in-loop
      const out = await validateToken(tokens[i].id);
      if (statusTagTone(out && out.status) === 'is-success') valid += 1;
      else bad += 1;
    }
    setBulkProgress('');
    setBulk('');
    await fetchTokens();
    setNotice(`Validated ${tokens.length} tokens: ${valid} still good, ${bad} not.`);
  };

  const staleTokens = useMemo(() => tokens.filter(isExpired), [tokens]);

  const refreshAllExpired = async () => {
    const eligible = staleTokens.filter(refreshFlowOf);
    const skipped = staleTokens.length - eligible.length;
    if (eligible.length === 0) {
      setNotice(
        skipped > 0
          ? `${skipped} tokens look expired but have no auth flow linked. Link a login flow in Manage Sessions or paste a fresh value.`
          : 'Nothing is expired. Validate first if you want a fresh verdict.'
      );
      return;
    }
    setBulk('refresh');
    setError('');
    setNotice('');
    let ok = 0;
    let needsInputCount = 0;
    for (let i = 0; i < eligible.length; i += 1) {
      setBulkProgress(`Refreshing ${i + 1} of ${eligible.length}: ${eligible[i].name}`);
      // eslint-disable-next-line no-await-in-loop
      const out = await refreshToken(eligible[i].id);
      if (out && out.status === 'needs_input') {
        needsInputCount += 1;
        if (out.run_id) {
          try {
            // eslint-disable-next-line no-await-in-loop
            await fetch(`/api/session-refresh-runs/${out.run_id}/cancel`, { method: 'POST' });
          } catch {
            // Ignore cancel failure
          }
        }
        setResults((prev) => {
          const n = { ...prev };
          delete n[eligible[i].id];
          return n;
        });
      } else if (out && out.new_value_set) {
        ok += 1;
      }
    }
    setBulkProgress('');
    setBulk('');
    await fetchTokens();
    setNotice(
      `Replayed ${eligible.length} flows, ${ok} produced a new token value.` +
        (needsInputCount > 0 ? ` ${needsInputCount} need a code - refresh those individually.` : '') +
        (skipped > 0 ? ` ${skipped} skipped with no flow linked.` : '')
    );
  };

  const captureOAuthTokens = async () => {
    setBulk('capture_oauth');
    setError('');
    setNotice('');
    try {
      const res = await fetch(`/api/session-tokens/target/${scopeTargetId}/capture-oauth`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      const raw = await res.text();
      let data;
      try { data = JSON.parse(raw); } catch { data = { detail: raw }; }
      if (!res.ok) {
        setError(data.error || data.detail || `Capture failed (${res.status})`);
        return;
      }
      await fetchTokens();
      setNotice(
        data.detail ||
          (data.status === 'captured' ? 'Captured OAuth tokens.' : 'No OAuth tokens found in the corpus.')
      );
    } catch (e) {
      setError(`Capture failed: ${e.message}`);
    } finally {
      setBulk('');
    }
  };

  const filteredTokens = useMemo(() => {
    const q = searchQuery.trim();
    if (!q) return tokens;
    return tokens.filter((t) =>
      matchesQuery(`${t.name || ''} ${wireSummary(t)} ${t.auth_flow_name || ''} ${t.last_validation_status || ''}`, q)
    );
  }, [tokens, searchQuery]);

  const eventColumns = useMemo(
    () => [
      {
        key: 'created_at',
        label: 'When',
        sortable: false,
        render: (ev) => whenText(ev.created_at),
      },
      { key: 'kind', label: 'Kind', sortable: false },
      {
        key: 'status',
        label: 'Status',
        sortable: false,
        render: (ev) => (
          <span className={`af-a5-tag ${statusTagTone(ev.status)}`.trim()}>{ev.status}</span>
        ),
      },
      {
        key: 'detail',
        label: 'Detail',
        sortable: false,
        wrap: true,
        render: (ev) => (
          <div className="af-a5-stack">
            {ev.detail && <div>{ev.detail}</div>}
            {ev.evidence && (
              <pre className="af-a5-well">
                {typeof ev.evidence === 'string' ? ev.evidence : JSON.stringify(ev.evidence, null, 2)}
              </pre>
            )}
          </div>
        ),
      },
    ],
    []
  );

  const activeCount = tokens.filter((t) => t.is_active !== false).length;
  const anyBusy = bulk !== '' || Object.keys(rowBusy).length > 0;
  const footerMeta = `${formatCount(tokens.length)} ${tokens.length === 1 ? 'token' : 'tokens'} \u00b7 ${formatCount(activeCount)} active`;

  const renderResult = (id) => {
    const r = results[id];
    if (!r) return null;
    return (
      <div className="af-a5-card">
        <div className="af-a5-inline">
          <span className={`af-a5-tag ${statusTagTone(r.status)}`.trim()}>
            {r.kind === 'refresh' ? 'refresh' : 'validate'}: {r.status || 'no status'}
          </span>
          {r.kind === 'refresh' && r.status !== 'needs_input' && (
            <span className={`af-a5-tag${r.new_value_set ? ' is-success' : ''}`}>
              {r.new_value_set ? 'new value stored' : 'value unchanged'}
            </span>
          )}
        </div>
        {r.detail && <div className="af-a5-muted">{r.detail}</div>}
        {r.status === 'needs_input' && r.input_request && r.run_id && (
          <div className="af-a5-stack">
            <div className="af-a5-inline">
              {r.input_request.no_value ? (
                <Button
                  tier="primary"
                  size="sm"
                  busy={rowBusy[id] === 'refresh'}
                  disabled={anyBusy}
                  onClick={() => provideRefreshInput(id, r.run_id, '', r.input_request.step_id)}
                >
                  Continue
                </Button>
              ) : (
                <>
                  <Form.Control
                    size="sm"
                    autoFocus
                    type={r.input_request.input_kind === 'password' ? 'password' : 'text'}
                    placeholder={refreshInputPlaceholder(r.input_request.input_kind)}
                    value={refreshInput[id] || ''}
                    disabled={anyBusy}
                    onChange={(e) => setRefreshInput((prev) => ({ ...prev, [id]: e.target.value }))}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && (refreshInput[id] || '').trim()) {
                        provideRefreshInput(
                          id,
                          r.run_id,
                          (refreshInput[id] || '').trim(),
                          r.input_request.step_id
                        );
                      }
                    }}
                    style={{ maxWidth: r.input_request.input_kind === 'url' ? '26rem' : '16rem' }}
                  />
                  <Button
                    tier="primary"
                    size="sm"
                    disabled={anyBusy || !(refreshInput[id] || '').trim()}
                    onClick={() =>
                      provideRefreshInput(
                        id,
                        r.run_id,
                        (refreshInput[id] || '').trim(),
                        r.input_request.step_id
                      )
                    }
                  >
                    Submit
                  </Button>
                </>
              )}
              <Button
                tier="secondary"
                size="sm"
                disabled={anyBusy}
                onClick={async () => {
                  try {
                    await fetch(`/api/session-refresh-runs/${r.run_id}/cancel`, { method: 'POST' });
                  } catch {
                    // Clear box regardless
                  } finally {
                    setResults((prev) => {
                      const n = { ...prev };
                      delete n[id];
                      return n;
                    });
                  }
                }}
              >
                Cancel
              </Button>
            </div>
            <div className="af-a5-hint">
              The refresh replayed up to this step and is holding a live session; enter the value to continue.
            </div>
          </div>
        )}
        {r.evidence && (
          <pre className="af-a5-well">
            {typeof r.evidence === 'string' ? r.evidence : JSON.stringify(r.evidence, null, 2)}
          </pre>
        )}
      </div>
    );
  };

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="xl"
      title="Refresh sessions"
      dirty={[pasteText, ...Object.values(refreshInput)].some((text) => String(text || '').trim() !== '')}
      lead={targetHost || 'Validate active credentials and renew expired sessions'}
      headerActions={
        <Button
          tier="icon"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Reload tokens"
          disabled={loading || anyBusy}
          onClick={fetchTokens}
        />
      }
      closeInFooter
      footerMeta={footerMeta}
    >
      {!scopeTargetId ? (
        <EmptyState title="No scope target selected" description="Select a scope target first." />
      ) : (
        <div className="af-a5-stack">
          {error && <Callout tone="danger" compact>{error}</Callout>}
          {notice && <Callout tone="info" compact>{notice}</Callout>}

          <FilterBar
            preset="simple"
            noun={{ one: 'token', many: 'tokens' }}
            query={searchQuery}
            onQueryChange={setSearchQuery}
            placeholder="Filter tokens…"
            total={tokens.length}
            shown={filteredTokens.length}
            extraActions={
              <>
                <Button
                  tier="primary"
                  size="sm"
                  busy={bulk === 'validate'}
                  busyLabel="Validating…"
                  disabled={anyBusy || tokens.length === 0}
                  onClick={validateAll}
                >
                  Validate all
                </Button>
                <Button
                  tier="secondary"
                  size="sm"
                  busy={bulk === 'refresh'}
                  busyLabel="Refreshing…"
                  disabled={anyBusy || tokens.length === 0}
                  onClick={refreshAllExpired}
                >
                  Refresh all expired ({formatCount(staleTokens.length)})
                </Button>
                <Button
                  tier="secondary"
                  size="sm"
                  busy={bulk === 'capture_oauth'}
                  busyLabel="Capturing…"
                  disabled={anyBusy}
                  onClick={captureOAuthTokens}
                >
                  Capture OAuth tokens
                </Button>
              </>
            }
          />

          {bulkProgress && (
            <Callout tone="info" compact>
              {bulkProgress}. Running one at a time so the target does not see a burst of logins.
            </Callout>
          )}

          <div className="af-a5-hint">
            Active tokens are attached to tool requests. Switching one off leaves it stored but unused.
          </div>

          {loading && tokens.length === 0 ? (
            <LoadingState label="Loading session tokens…" />
          ) : tokens.length === 0 ? (
            <EmptyState
              title="No session tokens yet"
              description="Add a token or paste a cookie under Manage sessions first. Then you can check and refresh it here."
              action={onManageSessions ? (
                <Button tier="primary" size="sm" onClick={onManageSessions}>
                  Manage sessions
                </Button>
              ) : null}
            />
          ) : (
            <div className="af-a5-stack">
              {filteredTokens.map((t) => {
                const stale = isExpired(t);
                const active = t.is_active !== false;
                const busyWhat = rowBusy[t.id];
                const wireLine = wireSummary(t);
                const evList = events[t.id];

                return (
                  <div key={t.id} className="af-a5-card">
                    <div className="af-a5-split-head">
                      <div className="af-a5-inline">
                        <Form.Check
                          type="switch"
                          id={`active-${t.id}`}
                          checked={active}
                          disabled={anyBusy}
                          onChange={() => toggleActive(t)}
                          title={active ? 'Active. Tools are sending this token.' : 'Off. Tools ignore this token.'}
                        />
                        <div>
                          <strong>{t.name}</strong>
                          <div className="af-a5-hint">
                            {TYPE_LABEL[t.token_type] || t.token_type}
                            {' \u00b7 '}
                            {t.scope_domains?.length > 0
                              ? t.scope_domains.join(', ')
                              : `${targetHost || 'target domain'} only`}
                          </div>
                        </div>
                      </div>

                      <div className="af-a5-inline">
                        <span className={`af-a5-tag ${statusTagTone(t.last_validation_status)}`.trim()}>
                          {t.last_validation_status || 'never checked'}
                        </span>
                        {stale && <span className="af-a5-tag is-danger">expired</span>}
                      </div>
                    </div>

                    <div className="af-a5-well" title={wireLine}>
                      {wireLine}
                    </div>

                    <div className="af-a5-split-head">
                      <div className="af-a5-stack">
                        <div className="af-a5-hint">
                          Checked {whenText(t.last_validated_at)}
                          {t.expires_at ? ` \u00b7 Expires ${whenText(t.expires_at)}` : ''}
                        </div>
                        {t.refresh_flow_id && (
                          <div className="af-a5-hint">
                            Refresh via {t.refresh_strategy || 'flow'}
                            {t.refresh_transport ? ` (${t.refresh_transport === 'browser_only' ? 'browser only' : t.refresh_transport})` : ''}
                          </div>
                        )}
                        {refreshFlowOf(t) ? (
                          <div className="af-a5-inline">
                            <span className="af-a5-hint">
                              Flow: {t.auth_flow_name || (t.refresh_flow_id ? 'refresh flow' : 'linked')}
                            </span>
                            {flowClass[refreshFlowOf(t)] && flowClass[refreshFlowOf(t)].kind !== 'replay' && (
                              <>
                                <span className="af-a5-tag is-warning">
                                  {flowClass[refreshFlowOf(t)].kind === 'browser_only'
                                    ? 'browser-only'
                                    : 'needs your input'}
                                </span>
                                <span className="af-a5-hint">{flowClass[refreshFlowOf(t)].note}</span>
                              </>
                            )}
                            {flowClass[refreshFlowOf(t)] && flowClass[refreshFlowOf(t)].kind === 'replay' && (
                              <Form.Check
                                type="switch"
                                id={`auto-refresh-${t.id}`}
                                className="af-a5-hint"
                                checked={t.auto_refresh === true}
                                disabled={anyBusy}
                                onChange={(e) => toggleAutoRefresh(t.id, e.target.checked)}
                                label={`auto-refresh${t.auto_refresh && !t.last_refreshed_at ? ' (arms after first manual refresh)' : ''}`}
                              />
                            )}
                          </div>
                        ) : (
                          <div className="af-a5-hint">
                            No flow linked; refresh by pasting a fresh value.
                          </div>
                        )}
                        {t.auto_refresh_stopped && <Callout tone="warning">{t.auto_refresh_stopped}</Callout>}
                      </div>

                      <div className="af-a5-inline">
                        <Button
                          tier="secondary"
                          size="sm"
                          busy={busyWhat === 'validate'}
                          disabled={anyBusy}
                          onClick={() => validateOne(t.id)}
                        >
                          Test
                        </Button>
                        <Button
                          tier="secondary"
                          size="sm"
                          busy={busyWhat === 'refresh'}
                          disabled={anyBusy || !refreshFlowOf(t)}
                          onClick={() => refreshOne(t.id)}
                        >
                          Refresh
                        </Button>
                        <Button
                          tier="secondary"
                          size="sm"
                          disabled={anyBusy}
                          onClick={() => {
                            const opening = recaptureFor !== t.id;
                            setRecaptureFor(opening ? t.id : null);
                            setRecaptureSince(opening ? new Date().toISOString() : null);
                          }}
                        >
                          Browser
                        </Button>
                        <Button
                          tier="secondary"
                          size="sm"
                          disabled={anyBusy}
                          onClick={() => {
                            setPasteFor(pasteFor === t.id ? null : t.id);
                            setPasteText('');
                          }}
                        >
                          Paste
                        </Button>
                        <Button
                          tier="secondary"
                          size="sm"
                          disabled={anyBusy}
                          onClick={() => toggleExpanded(t.id)}
                        >
                          {expanded[t.id] ? 'Hide history' : 'History'}
                        </Button>
                      </div>
                    </div>

                    {recaptureFor === t.id && (
                      <div className="af-a5-card">
                        <div className="af-a5-muted">
                          Refresh from your live browser (for OAuth, federated, or Cloudflare sessions):
                        </div>
                        <ol className="af-drawer-md-list">
                          <li>In your browser with the extension recording, log in or reload an authenticated page.</li>
                          <li>Return here and click Pull latest session. Only captures after opening this panel are used.</li>
                        </ol>
                        <div className="af-a5-inline">
                          <Button
                            tier="primary"
                            size="sm"
                            busy={busyWhat === 'refresh'}
                            disabled={anyBusy}
                            onClick={() => recaptureSession(t.id, recaptureSince)}
                          >
                            Pull latest session
                          </Button>
                          <Button
                            tier="link"
                            size="sm"
                            disabled={anyBusy}
                            onClick={() => {
                              setRecaptureFor(null);
                              setRecaptureSince(null);
                            }}
                          >
                            Cancel
                          </Button>
                        </div>
                      </div>
                    )}

                    {pasteFor === t.id && (
                      <div className="af-a5-card">
                        <div className="af-a5-muted">
                          Paste a fresh <code>Cookie</code> header (or <code>Set-Cookie</code> / <code>Authorization</code>) from your logged-in browser.
                        </div>
                        <Form.Control
                          as="textarea"
                          rows={3}
                          className="af-mono"
                          placeholder="Cookie: __Host-app_session=...; other=..."
                          value={pasteText}
                          disabled={anyBusy}
                          onChange={(e) => setPasteText(e.target.value)}
                        />
                        <div className="af-a5-inline">
                          <Button
                            tier="primary"
                            size="sm"
                            busy={busyWhat === 'refresh'}
                            disabled={anyBusy || !pasteText.trim()}
                            onClick={() => pasteFreshValue(t.id)}
                          >
                            Update from paste
                          </Button>
                          <Button
                            tier="link"
                            size="sm"
                            disabled={anyBusy}
                            onClick={() => {
                              setPasteFor(null);
                              setPasteText('');
                            }}
                          >
                            Cancel
                          </Button>
                        </div>
                      </div>
                    )}

                    {t.last_validation_detail && !results[t.id] && (
                      <div className="af-a5-hint">{t.last_validation_detail}</div>
                    )}

                    {renderResult(t.id)}

                    {expanded[t.id] && (
                      <div className="af-a5-stack">
                        <div className="af-a5-split-head">
                          <strong className="af-a5-muted">Event history</strong>
                          <Button
                            tier="secondary"
                            size="sm"
                            disabled={anyBusy}
                            onClick={() => loadEvents(t.id)}
                          >
                            Reload history
                          </Button>
                        </div>
                        {!evList ? (
                          <LoadingState label="Loading event history…" />
                        ) : (
                          <DataTable
                            columns={eventColumns}
                            rows={evList}
                            rowKey={(ev, idx) => String(ev.id || idx)}
                            filter={false}
                            maxHeight="16rem"
                            density="compact"
                            persist={false}
                            emptyTitle="No history yet"
                            emptyDescription="Test validity or refresh to record an event."
                          />
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </AppModal>
  );
}
