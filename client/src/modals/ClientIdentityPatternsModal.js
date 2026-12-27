import React, { useCallback, useEffect, useMemo, useState } from 'react';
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
  useTypedForm,
} from '../components/ui';
import { formatCount, matchesQuery } from '../utils/formatters';

const CATEGORIES = [
  { value: 'parameter', label: 'Parameter', tone: 'is-danger' },
  { value: 'signed_token', label: 'Signed token', tone: 'is-warning' },
  { value: 'user_context_object', label: 'User context object', tone: '' },
];

const CATEGORY_META = CATEGORIES.reduce((acc, c) => { acc[c.value] = c; return acc; }, {});

const GUIDANCE = {
  parameter: {
    summary:
      'The object or user id is a client-controlled value carried in the request (URL path, query string, body field, or GraphQL variable) and the server trusts it to choose the object. This is the strongest IDOR shape: testing it is changing the value and re-sending.',
    recognize:
      'An id visible in the request that changes when you open a different object: /accounts/8412/invoices, ?user_id=8412, {"orderId":"8412"}, or a GraphQL variable. If you can see it and edit it, it is a parameter.',
    variants: [
      'REST numeric auto-increment id (sequential, trivially enumerable - highest value).',
      'UUID / GUID (not guessable; needs the id leaked elsewhere first).',
      'Hashid / slug / short code (sometimes reversible; often leak-dependent).',
      'GraphQL variable id, or a Relay global id (base64 of "Type:123" - decode, change, re-encode).',
      'Composite key (tenantId + objectId) where the server checks only one half.',
      'Mass assignment: an id in a write body (owner_id, account_id) that redirects the write to another tenant.',
    ],
    how_to_test: [
      "Capture the request as account A, swap the id to account B's object, resend, and read the body: a 200 with B's data is the finding; a 200 of nulls or your own data is not.",
      'Sequential ids: walk them (id-1, id+1) to confirm cross-account reach and scale.',
      'High-entropy ids (UUID/40-hex): first prove the id is obtainable (leaked in another response, URL, referrer, or log).',
      'Try deleting the param, sending an array, or type-juggling (string vs int) to slip the check.',
    ],
    trap:
      'Read the body, never just the status. The classic false hit is a 200 that returns your own data, an empty object, or a soft-404 served as 200.',
  },
  signed_token: {
    summary:
      'The identity is carried inside a token the client holds whose integrity is cryptographically protected: a JWT, a signed or encrypted cookie, an HMAC-signed value, or a bearer/API key. The id cannot be moved until the token protection is defeated.',
    recognize:
      'A JWT (three base64url segments split by dots), a framework session cookie carrying value.signature, an Authorization: Bearer header, or a request parameter accompanied by an HMAC.',
    variants: [
      'JWT alg:none (strip the signature) - the server accepts an unsigned token.',
      'JWT algorithm confusion: re-sign an RS256 token as HS256 using the public key as the HMAC key.',
      'Weak or leaked HMAC secret, or kid header path-traversal / SQLi.',
      'Signature simply not verified by the backend.',
      'Signed/encrypted cookie whose secret is disclosed.',
      'Opaque/bearer token that is predictable, long-lived, or replayable across accounts.',
    ],
    how_to_test: [
      'Decode the token, change the identity claim (sub, user_id, tenant), and resend as-is; if accepted, verification is broken.',
      'Try alg:none and RS256->HS256 confusion; try a known or guessed secret.',
      "Replay another account's captured token verbatim to test binding and expiry.",
      'If the signature genuinely holds and no key is forgeable, pivot to another identifier on the same endpoint.',
    ],
    trap:
      "A decodable token is not a vulnerability on its own. Confirm the signature is unchecked or forgeable, and diff the response body rather than trusting status codes.",
  },
  user_context_object: {
    summary:
      'The identity is not in the request payload at all. The server derives the acting user from ambient context (session cookie lookup, SSO / OAuth2 / OIDC claims, mTLS cert, API-gateway-injected header, or tenant context).',
    recognize:
      'The private read carries no id for its subject; the same bytes return different data purely because of the session cookie; responses describe "you" (isSelf:true, /me).',
    variants: [
      'Session cookie resolved server-side to the user (opaque session store).',
      'OAuth2 / OIDC / SAML claims read from the validated token server-side.',
      'mTLS client certificate mapped to an identity.',
      'API-gateway-injected identity header (X-User-Id, X-Tenant-Id) the backend trusts.',
      'Multi-tenant/org context derived from the host or the session.',
    ],
    how_to_test: [
      'Look for a sibling operation that does take a target id (a report, an admin view) and test that one.',
      'If identity rides in a gateway-injected header, try setting that header directly against the backend.',
      'Test tenant/org scoping by changing org or tenant hints.',
      'Test session fixation, confusion, and token-to-target binding.',
    ],
    trap:
      'Usually unexploitable for direct IDOR. Record the dead end as server_side so time goes to movable identifiers.',
  },
};

const LOCATIONS = [
  { value: '', label: 'Not recorded' },
  { value: 'query', label: 'Query parameter' },
  { value: 'path', label: 'Path segment' },
  { value: 'body', label: 'Body field' },
  { value: 'header', label: 'Header' },
  { value: 'cookie', label: 'Cookie' },
  { value: 'token_claim', label: 'Token claim' },
  { value: 'server_side', label: 'Server side only' },
];

const LOCATION_LABEL = LOCATIONS.reduce((acc, l) => { acc[l.value] = l.label; return acc; }, {});

const EMPTY_FORM = {
  id: null,
  name: '',
  category: 'parameter',
  description: '',
  raw_request: '',
  identifier_location: '',
  identifier_name: '',
  identifier_value: '',
  notes: '',
};

const RAW_REQUEST_PLACEHOLDER = `GET /api/v1/accounts/8412/invoices HTTP/1.1
Host: app.example.com
Cookie: session=...
Accept: application/json

`;

const NEW_DRAFT_KEY = '__new_pattern__';

function hostFromUrl(u) {
  if (!u) return '';
  try {
    return new URL(u.includes('://') ? u : `https://${u}`).host;
  } catch {
    return String(u).replace(/^https?:\/\//, '').split('/')[0];
  }
}

function buildRawResponse(p) {
  if (!p || (!p.response_status && !p.response_body)) return '';
  const lines = [`HTTP/1.1 ${p.response_status || 0}`];
  const headers = p.response_headers;
  if (headers && typeof headers === 'object') {
    Object.entries(headers).forEach(([k, v]) => {
      lines.push(`${k}: ${Array.isArray(v) ? v.join(', ') : v}`);
    });
  }
  lines.push('');
  if (p.response_body) lines.push(p.response_body);
  return lines.join('\n');
}

function CategoryGuidance({ category }) {
  const g = GUIDANCE[category];
  const meta = CATEGORY_META[category];
  if (!g || !meta) return null;
  return (
    <div className="af-a5-card">
      <div className="af-a5-inline">
        <span className={`af-a5-tag ${meta.tone}`.trim()}>{meta.label}</span>
        <span className="af-a5-hint">How this identity shape is attacked</span>
      </div>
      <div className="af-a5-muted">{g.summary}</div>

      <div className="af-a5-stack">
        <div>
          <strong className="af-a5-hint">Recognise it</strong>
          <div className="af-a5-muted">{g.recognize}</div>
        </div>
        <div>
          <strong className="af-a5-hint">Variants across stacks</strong>
          <ul className="af-drawer-md-list">
            {g.variants.map((v, i) => <li key={i}>{v}</li>)}
          </ul>
        </div>
        <div>
          <strong className="af-a5-hint">How to test it for IDOR</strong>
          <ul className="af-drawer-md-list">
            {g.how_to_test.map((v, i) => <li key={i}>{v}</li>)}
          </ul>
        </div>
        <div>
          <strong className="af-a5-hint">Biggest false-positive trap</strong>
          <div className="af-a5-muted">{g.trap}</div>
        </div>
      </div>
    </div>
  );
}

export default function ClientIdentityPatternsModal({
  show,
  handleClose,
  onHide,
  scopeTargetId,
  scopeTargetUrl,
}) {
  const closeFn = onHide || handleClose;

  const [patterns, setPatterns] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [replayingId, setReplayingId] = useState(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [form, setForm, { dirty, load: loadForm, revert }] = useTypedForm(EMPTY_FORM);
  const [selectedId, setSelectedId] = useState(null);
  const [draftMode, setDraftMode] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [replayInfo, setReplayInfo] = useState({});

  const targetHost = useMemo(() => hostFromUrl(scopeTargetUrl), [scopeTargetUrl]);

  const selectedPattern = useMemo(
    () => patterns.find((p) => p.id === selectedId) || null,
    [patterns, selectedId]
  );

  const fetchPatterns = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/authz/identity-patterns/${scopeTargetId}`);
      const data = res.ok ? await res.json() : [];
      setPatterns(Array.isArray(data) ? data : []);
    } catch (e) {
      setError(`Could not load identity patterns: ${e.message}`);
      setPatterns([]);
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (show && scopeTargetId) {
      fetchPatterns();
    }
    if (!show) {
      loadForm(EMPTY_FORM);
      setSelectedId(null);
      setDraftMode(false);
      setConfirmDelete(false);
      setReplayInfo({});
      setSearchQuery('');
      setError('');
      setNotice('');
    }
  }, [show, scopeTargetId, fetchPatterns, loadForm]);

  const setField = (patch) => setForm((prev) => ({ ...prev, ...patch }));

  const newPattern = () => {
    loadForm(EMPTY_FORM);
    setSelectedId(null);
    setDraftMode(true);
    setConfirmDelete(false);
    setError('');
    setNotice('');
  };

  const editPattern = (p) => {
    setSelectedId(p.id);
    setDraftMode(false);
    setConfirmDelete(false);
    loadForm({
      id: p.id,
      name: p.name || '',
      category: CATEGORY_META[p.category] ? p.category : 'parameter',
      description: p.description || '',
      raw_request: p.raw_request || '',
      identifier_location: p.identifier_location || '',
      identifier_name: p.identifier_name || '',
      identifier_value: p.identifier_value || '',
      notes: p.notes || '',
    });
    setError('');
    setNotice('');
  };

  const canSave = form.name.trim() !== '' && form.category !== '';
  const panelOpen = draftMode || Boolean(selectedId);

  const savePattern = async () => {
    if (!canSave || !scopeTargetId) return false;
    setBusy(true);
    setError('');
    setNotice('');
    const body = {
      name: form.name.trim(),
      category: form.category,
      description: form.description,
      raw_request: form.raw_request,
      identifier_location: form.identifier_location,
      identifier_name: form.identifier_name,
      identifier_value: form.identifier_value,
      notes: form.notes,
    };
    try {
      const url = form.id
        ? `/api/authz/identity-patterns/id/${form.id}`
        : `/api/authz/identity-patterns/${scopeTargetId}`;
      const res = await fetch(url, {
        method: form.id ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error((await res.text()) || `Request failed (${res.status})`);
      const created = await res.json();
      await fetchPatterns();
      if (!form.id && created && created.id) {
        loadForm((prev) => ({ ...prev, id: created.id }));
        setSelectedId(created.id);
        setDraftMode(false);
        setNotice('Pattern saved. Replay it to attach the response the target gives right now.');
      } else {
        loadForm((prev) => prev);
        setNotice('Pattern updated.');
      }
      return true;
    } catch (e) {
      setError(e.message);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const confirmDeletePattern = async () => {
    if (!selectedId) return;
    setBusy(true);
    setError('');
    try {
      const res = await fetch(`/api/authz/identity-patterns/id/${selectedId}`, { method: 'DELETE' });
      if (!res.ok) throw new Error((await res.text()) || `Delete failed (${res.status})`);
      setPatterns((prev) => prev.filter((p) => p.id !== selectedId));
      setReplayInfo((prev) => {
        const next = { ...prev };
        delete next[selectedId];
        return next;
      });
      loadForm(EMPTY_FORM);
      setSelectedId(null);
      setDraftMode(false);
      setConfirmDelete(false);
      setNotice('Pattern deleted.');
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const replayPattern = async (p) => {
    setReplayingId(p.id);
    setError('');
    try {
      const res = await fetch(`/api/authz/identity-patterns/id/${p.id}/replay`, { method: 'POST' });
      if (!res.ok) throw new Error((await res.text()) || `Replay failed (${res.status})`);
      const result = await res.json();
      const previousStatus = p.response_status || 0;
      setPatterns((prev) => prev.map((row) => (row.id === p.id ? { ...row, ...result } : row)));
      if (result.replay_error) {
        setSelectedId(p.id);
        setDraftMode(false);
        throw new Error(`The request got no answer: ${result.replay_error}. The stored response was not changed.`);
      }
      setReplayInfo((prev) => ({
        ...prev,
        [p.id]: {
          at: new Date(),
          previousStatus,
          status: result.response_status || 0,
          timeMs: result.response_time_ms || 0,
          changed: previousStatus !== 0 && previousStatus !== (result.response_status || 0),
        },
      }));
      setSelectedId(p.id);
      setDraftMode(false);
    } catch (e) {
      setError(e.message);
    } finally {
      setReplayingId(null);
    }
  };

  const filteredGroups = useMemo(() => {
    const q = searchQuery.trim();
    const visible = q
      ? patterns.filter((p) =>
          matchesQuery(
            `${p.name || ''} ${p.identifier_name || ''} ${p.identifier_value || ''} ${p.category || ''}`,
            q
          )
        )
      : patterns;

    const groups = [];
    if (draftMode) {
      groups.push({
        key: 'draft',
        label: 'Unsaved draft',
        items: [{ id: NEW_DRAFT_KEY, name: form.name.trim() || 'New pattern', isDraft: true }],
      });
    }
    for (const c of CATEGORIES) {
      const rows = visible.filter(
        (p) => (CATEGORY_META[p.category] ? p.category : 'parameter') === c.value
      );
      if (rows.length > 0) {
        groups.push({ key: c.value, label: c.label, items: rows });
      }
    }
    return groups;
  }, [patterns, searchQuery, draftMode, form.name]);

  const rawResponse = buildRawResponse(selectedPattern);
  const selectedReplay = selectedId ? replayInfo[selectedId] : null;
  const footerMeta = `${formatCount(patterns.length)} ${patterns.length === 1 ? 'pattern' : 'patterns'} saved`;

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="xl"
      bodyFlush
      title="Client identity patterns"
      lead={targetHost || 'Record how the application identifies callers'}
      headerActions={
        <Button
          tier="icon"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh patterns"
          disabled={loading || busy}
          onClick={fetchPatterns}
        />
      }
      closeInFooter
      footerMeta={footerMeta}
      dirty={dirty}
      onSaveFromGuard={savePattern}
      guardBlockedReason={canSave ? null : 'Give the pattern a name to save it.'}
    >
      {!scopeTargetId ? (
        <div className="af-md-empty-wrap">
          <EmptyState title="No scope target selected" description="Select a scope target first." />
        </div>
      ) : loading && patterns.length === 0 ? (
        <div className="af-md-empty-wrap">
          <LoadingState label="Loading identity patterns…" />
        </div>
      ) : (
        <MasterDetail
          groups={filteredGroups}
          itemKey={(p) => String(p.id)}
          selectedKey={draftMode ? NEW_DRAFT_KEY : (selectedId ? String(selectedId) : null)}
          onSelect={(key, item) => {
            if (key !== NEW_DRAFT_KEY) editPattern(item);
          }}
          dirty={dirty}
          onSaveBeforeSwitch={savePattern}
          onDiscardBeforeSwitch={revert}
          guardBlockedReason={canSave ? null : 'Give the pattern a name to save it.'}
          listAriaLabel="Identity patterns"
          listHead={{
            title: 'Patterns',
            count: patterns.length,
            createLabel: 'New pattern',
            onCreate: newPattern,
            createDisabled: busy,
            emptyText: 'No patterns recorded yet.',
          }}
          filter={{
            query: searchQuery,
            onQueryChange: setSearchQuery,
            placeholder: 'Filter patterns\u2026',
            total: patterns.length,
          }}
          renderItem={(p) =>
            p.isDraft ? (
              <>
                <div className="af-md-item-title-row">
                  <span className="af-md-item-title">{p.name}</span>
                  <span className="af-a5-tag is-info">Unsaved</span>
                </div>
                <span className="af-md-item-meta">Fill in details and save</span>
              </>
            ) : (
              <>
                <div className="af-md-item-title-row">
                  <span className="af-md-item-title">{p.name}</span>
                  {p.response_status ? (
                    <HttpStatusCode code={p.response_status} />
                  ) : (
                    <span className="af-a5-tag">Not sent</span>
                  )}
                </div>
                <span className="af-md-item-meta af-mono">
                  {p.identifier_name || p.identifier_value || LOCATION_LABEL[p.identifier_location] || 'No identifier recorded'}
                </span>
              </>
            )
          }
          empty={{
            title: patterns.length === 0 ? 'No identity patterns yet' : 'Select a pattern',
            description:
              'Record one request per way this application works out who is asking, then classify which of the three shapes it is.',
            action: (
              <Button tier="primary" size="md" onClick={newPattern}>
                New pattern
              </Button>
            ),
          }}
          detail={
            panelOpen ? (
              <div className="af-a5-stack">
                <PanelHead
                  title={form.id ? (form.name || 'Edit pattern') : 'New pattern'}
                  actions={
                    <>
                      <Button
                        tier="primary"
                        size="sm"
                        busy={busy}
                        busyLabel="Saving…"
                        disabled={busy || !canSave}
                        onClick={savePattern}
                      >
                        {form.id ? 'Save pattern' : 'Create pattern'}
                      </Button>
                      {form.id && (
                        <Button
                          tier="secondary"
                          size="sm"
                          busy={replayingId === form.id}
                          busyLabel="Replaying…"
                          disabled={replayingId === form.id || !form.raw_request}
                          onClick={() => selectedPattern && replayPattern(selectedPattern)}
                        >
                          Replay
                        </Button>
                      )}
                      {form.id && (
                        <Button
                          tier="secondary"
                          size="sm"
                          disabled={busy}
                          onClick={() => setConfirmDelete(true)}
                        >
                          Delete
                        </Button>
                      )}
                    </>
                  }
                />

                {error && <Callout tone="danger" compact>{error}</Callout>}
                {notice && <Callout tone="info" compact>{notice}</Callout>}

                <InlineConfirm
                  open={confirmDelete}
                  tone="danger"
                  title={`Delete "${form.name || 'this pattern'}"?`}
                  body="This can't be undone."
                  confirmLabel="Delete pattern"
                  pending={busy}
                  pendingLabel="Deleting…"
                  onCancel={() => {
                    if (busy) return;
                    setConfirmDelete(false);
                  }}
                  onConfirm={confirmDeletePattern}
                />

                <div className="af-a5-form-grid">
                  <div>
                    <Form.Label htmlFor="af-cip-name" className="af-a5-muted mb-1">Name</Form.Label>
                    <Form.Control
                      id="af-cip-name"
                      size="sm"
                      placeholder="e.g. Invoice fetch by account id"
                      value={form.name}
                      onChange={(e) => setField({ name: e.target.value })}
                    />
                  </div>
                  <div>
                    <Form.Label htmlFor="af-cip-cat" className="af-a5-muted mb-1">Category</Form.Label>
                    <Form.Select
                      id="af-cip-cat"
                      size="sm"
                      value={form.category}
                      onChange={(e) => setField({ category: e.target.value })}
                    >
                      {CATEGORIES.map((c) => (
                        <option key={c.value} value={c.value}>{c.label}</option>
                      ))}
                    </Form.Select>
                  </div>
                </div>

                <CategoryGuidance category={form.category} />

                <div>
                  <Form.Label htmlFor="af-cip-desc" className="af-a5-muted mb-1">Description</Form.Label>
                  <Form.Control
                    id="af-cip-desc"
                    size="sm"
                    placeholder="What the server does with this to decide who the caller is"
                    value={form.description}
                    onChange={(e) => setField({ description: e.target.value })}
                  />
                </div>

                <div>
                  <Form.Label htmlFor="af-cip-raw" className="af-a5-muted mb-1">Raw HTTP request</Form.Label>
                  <Form.Control
                    id="af-cip-raw"
                    as="textarea"
                    rows={8}
                    className="af-mono"
                    placeholder={RAW_REQUEST_PLACEHOLDER}
                    value={form.raw_request}
                    onChange={(e) => setField({ raw_request: e.target.value })}
                  />
                  <div className="af-a5-hint mt-1">
                    One real request, as it went out. Replay sends these bytes back to measure the response.
                  </div>
                </div>

                <div className="af-a5-form-grid">
                  <div>
                    <Form.Label htmlFor="af-cip-loc" className="af-a5-muted mb-1">Identifier location</Form.Label>
                    <Form.Select
                      id="af-cip-loc"
                      size="sm"
                      value={form.identifier_location}
                      onChange={(e) => setField({ identifier_location: e.target.value })}
                    >
                      {LOCATIONS.map((l) => (
                        <option key={l.value || 'blank'} value={l.value}>{l.label}</option>
                      ))}
                    </Form.Select>
                  </div>
                  <div>
                    <Form.Label htmlFor="af-cip-idname" className="af-a5-muted mb-1">Identifier name</Form.Label>
                    <Form.Control
                      id="af-cip-idname"
                      size="sm"
                      placeholder="account_id, sub, X-User-Id"
                      value={form.identifier_name}
                      onChange={(e) => setField({ identifier_name: e.target.value })}
                    />
                  </div>
                  <div>
                    <Form.Label htmlFor="af-cip-idval" className="af-a5-muted mb-1">Identifier value</Form.Label>
                    <Form.Control
                      id="af-cip-idval"
                      size="sm"
                      className="af-mono"
                      placeholder="8412"
                      value={form.identifier_value}
                      onChange={(e) => setField({ identifier_value: e.target.value })}
                    />
                  </div>
                </div>

                <div>
                  <Form.Label htmlFor="af-cip-notes" className="af-a5-muted mb-1">Notes</Form.Label>
                  <Form.Control
                    id="af-cip-notes"
                    size="sm"
                    placeholder="Which account this was captured as and what happened when the value was moved"
                    value={form.notes}
                    onChange={(e) => setField({ notes: e.target.value })}
                  />
                </div>

                {selectedPattern && (
                  <div className="af-a5-stack">
                    <div className="af-a5-split-head">
                      <strong className="af-a5-card-title">Stored response</strong>
                      <div className="af-a5-inline">
                        {selectedPattern.response_time_ms ? (
                          <span className="af-a5-hint af-tabular">{selectedPattern.response_time_ms} ms</span>
                        ) : null}
                        {selectedPattern.response_status ? (
                          <HttpStatusCode code={selectedPattern.response_status} />
                        ) : (
                          <span className="af-a5-tag">Not sent</span>
                        )}
                      </div>
                    </div>

                    {selectedReplay && (
                      <Callout tone={selectedReplay.changed ? 'warning' : 'success'} compact>
                        Replayed at {selectedReplay.at.toLocaleTimeString()}, {selectedReplay.timeMs} ms.
                        {selectedReplay.changed
                          ? ` Status moved from ${selectedReplay.previousStatus} to ${selectedReplay.status}.`
                          : ' Status is unchanged.'}
                      </Callout>
                    )}

                    <pre className="af-a5-well">
                      {rawResponse || '(nothing captured yet, click Replay)'}
                    </pre>
                  </div>
                )}
              </div>
            ) : null
          }
        />
      )}
    </AppModal>
  );
}
