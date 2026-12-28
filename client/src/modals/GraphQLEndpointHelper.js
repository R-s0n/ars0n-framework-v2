import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Button, Callout, PickerTable } from '../components/ui';
import { countOf } from '../utils/formatters';

export function appendEndpoints(current, found) {
  const existing = new Set(
    String(current || '')
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean),
  );
  const added = found.filter((f) => !existing.has(f));
  if (added.length === 0) return current;
  const prefix = String(current || '').trim();
  return (prefix ? `${prefix}\n` : '') + added.join('\n');
}

export function removeEndpoint(current, url) {
  return String(current || '')
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .filter((s) => s !== url)
    .join('\n');
}

function GraphQLEndpointHelper({ activeTarget, current, onAppend, onSet, category, tool }) {
  const [known, setKnown] = useState([]);
  const [candidates, setCandidates] = useState(null);
  const [loadingCandidates, setLoadingCandidates] = useState(false);
  const [detecting, setDetecting] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [gitFound, setGitFound] = useState([]);
  const [denied, setDenied] = useState([]);
  const [deniedElsewhere, setDeniedElsewhere] = useState(0);

  const selected = useMemo(
    () => new Set(String(current || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean)),
    [current],
  );

  const picksRequests = tool === 'upload-bypass';

  const loadKnown = useCallback(async () => {
    if (!activeTarget) return;
    try {
      const res = await fetch(`/api/graphql/${activeTarget.id}/known-endpoints`);
      if (!res.ok) return;
      const data = await res.json();
      setKnown(data.endpoints || []);
    } catch {
      // Non-fatal helper
    }
  }, [activeTarget]);

  const loadCandidates = useCallback(async () => {
    if (!activeTarget) return;
    setLoadingCandidates(true);
    setError('');
    try {
      const path = picksRequests
        ? `/api/misc/${activeTarget.id}/upload-candidates`
        : `/api/${category || 'graphql'}/${activeTarget.id}/candidate-endpoints`;
      const res = await fetch(path);
      if (!res.ok) throw new Error(`could not load targets (${res.status})`);
      setCandidates(await res.json());
    } catch (e) {
      setError(e.message);
    } finally {
      setLoadingCandidates(false);
    }
  }, [activeTarget, category, picksRequests]);

  const loadDenied = useCallback(async () => {
    if (!activeTarget || category !== 'access-bypass') return;
    try {
      const res = await fetch(`/api/access-bypass/${activeTarget.id}/denied-endpoints`);
      if (!res.ok) return;
      const data = await res.json();
      const own = (data.denied || []).filter((d) => d.primary);
      setDenied(own.filter((d) => d.in_scope));
      setDeniedElsewhere(own.filter((d) => !d.in_scope).length);
    } catch {
      // Optional convenience
    }
  }, [activeTarget, category]);

  const loadGitFound = useCallback(async () => {
    if (!activeTarget || category !== 'exposed-git') return;
    try {
      const res = await fetch(`/api/exposed-git/${activeTarget.id}/git-endpoints`);
      if (!res.ok) return;
      const data = await res.json();
      setGitFound(data.found || []);
    } catch {
      // Optional convenience
    }
  }, [activeTarget, category]);

  useEffect(() => { loadGitFound(); }, [loadGitFound]);
  useEffect(() => { loadDenied(); }, [loadDenied]);
  useEffect(() => { if (category === 'graphql') loadKnown(); }, [loadKnown, category]);
  useEffect(() => { loadCandidates(); }, [loadCandidates]);

  const detect = async () => {
    if (!activeTarget) return;
    setDetecting(true);
    setError('');
    setResult(null);
    try {
      const res = await fetch('/api/graphql/detect-endpoints', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host: activeTarget.scope_target, scope_target_id: activeTarget.id }),
      });
      if (!res.ok) throw new Error((await res.text()).trim() || `detection failed (${res.status})`);
      setResult(await res.json());
    } catch (e) {
      setError(e.message);
    } finally {
      setDetecting(false);
    }
  };

  const rows = useMemo(() => (candidates?.candidates || []).slice(0, 200), [candidates]);

  const handleSelectionChange = useCallback(
    (nextSet) => {
      const added = [...nextSet].filter((k) => !selected.has(k));
      const removed = [...selected].filter((k) => !nextSet.has(k));
      if (added.length > 0 && removed.length === 0 && typeof onAppend === 'function') {
        onAppend(added);
        return;
      }
      onSet([...nextSet].join('\n'));
    },
    [selected, onAppend, onSet]
  );

  const columns = useMemo(
    () =>
      picksRequests
        ? [
            {
              key: 'request',
              label: 'Request',
              type: 'url',
              accessor: (c) => `${c.method || ''} ${c.url || ''}`.trim(),
              render: (c) => (
                <div className="d-flex flex-column gap-1">
                  <div className="d-flex align-items-center gap-2 flex-wrap">
                    <code className="af-mono" style={{ fontSize: 'var(--font-size-12)' }}>
                      {c.method} {c.url}
                    </code>
                    {c.looks_like_upload && <span className="af-a2-badge is-info">looks like an upload</span>}
                  </div>
                  {c.hint && (
                    <div
                      style={{
                        fontSize: 'var(--font-size-12)',
                        color: c.markable ? 'var(--text-secondary)' : 'var(--warning-text)',
                      }}
                    >
                      {c.hint}
                    </div>
                  )}
                </div>
              ),
            },
          ]
        : [
            {
              key: 'url',
              label: 'Endpoint',
              type: 'url',
              accessor: (c) => c.url,
              render: (c) => (
                <div className="d-flex align-items-center gap-2 flex-wrap">
                  <code className="af-mono" style={{ fontSize: 'var(--font-size-12)' }}>{c.url}</code>
                  {c.likely && <span className="af-a2-badge is-info">likely</span>}
                </div>
              ),
            },
          ],
    [picksRequests]
  );

  const elsewhere = known.filter((k) => !selected.has(k.url));

  return (
    <div className="d-flex flex-column gap-3 mt-2">
      <div className="d-flex align-items-center gap-2 flex-wrap">
        <span className="af-a2-badge is-muted">
          {picksRequests
            ? `${selected.size} request${selected.size === 1 ? '' : 's'} marked as uploads`
            : `${selected.size} endpoint${selected.size === 1 ? '' : 's'} selected for this tool`}
        </span>
        {category === 'graphql' && (
          <>
            <Button
              tier="secondary"
              size="sm"
              busy={detecting}
              disabled={!activeTarget || detecting}
              onClick={detect}
            >
              {detecting ? 'Detecting\u2026' : 'Detect a GraphQL endpoint'}
            </Button>
            <span className="af-option-note">
              Looks for GraphQL at common paths and stops at the first one it finds.
            </span>
          </>
        )}
      </div>

      {error && <Callout tone="danger" compact>{error}</Callout>}

      {result && (
        <div>
          {(result.found || []).length > 0 ? (
            <div className="d-flex align-items-center gap-2 flex-wrap">
              {(result.found || []).map((url) => (
                <span key={url} className="af-a2-badge is-muted af-mono">{url}</span>
              ))}
              <Button tier="secondary" size="sm" onClick={() => onAppend(result.found)}>
                Add {result.found.length} to this list
              </Button>
            </div>
          ) : (
            <div className="af-option-note">
              No GraphQL found at the common paths. Pick the endpoint below if you know where it is.
            </div>
          )}
        </div>
      )}

      {category === 'access-bypass' && (
        <div>
          {denied.length > 0 ? (
            <div className="d-flex flex-column gap-2">
              <div className="af-option-note">
                Endpoints of this target that answered 401 or 403.
              </div>
              <div className="d-flex align-items-center gap-2 flex-wrap">
                {denied.slice(0, 12).map((d) => (
                  <span key={d.url} className={`af-a2-badge ${selected.has(d.url) ? 'is-success' : 'is-warning'}`}>
                    {d.status_code} {d.url}
                  </span>
                ))}
                <Button tier="secondary" size="sm" onClick={() => onAppend(denied.map((d) => d.url))}>
                  Add all {denied.length} denied
                </Button>
              </div>
            </div>
          ) : (
            <div className="af-option-note">
              Nothing on this target has answered 401 or 403 yet. Run the URL workflow first, or pick any endpoint below.
            </div>
          )}
          {deniedElsewhere > 0 && (
            <div className="af-option-note mt-1">
              {countOf(deniedElsewhere, 'more denied endpoints')} on hosts that are not in scope. You can allow a host in
              the results of Manual crawling, under Hosts.
            </div>
          )}
        </div>
      )}

      {category === 'exposed-git' && (
        <div>
          {gitFound.length > 0 ? (
            <div className="d-flex flex-column gap-2">
              <div className="af-option-note">
                Git and SVN folders that snallygaster found on this target.
              </div>
              <div className="d-flex align-items-center gap-2 flex-wrap">
                {gitFound.map((g) => (
                  <span key={g.directory} className={`af-a2-badge ${selected.has(g.directory) ? 'is-success' : 'is-warning'}`}>
                    {g.directory}
                  </span>
                ))}
                <Button tier="secondary" size="sm" onClick={() => onAppend(gitFound.map((g) => g.directory))}>
                  Add all {gitFound.length} found
                </Button>
              </div>
            </div>
          ) : (
            <div className="af-option-note">
              No exposed .git found yet. Run snallygaster first, or pick a directory below.
            </div>
          )}
        </div>
      )}

      <PickerTable
        tableId={`endpoint-helper-${category || 'graphql'}-${tool || 'tool'}`}
        noun={picksRequests ? { one: 'request', many: 'requests' } : { one: 'endpoint', many: 'endpoints' }}
        rows={rows}
        columns={columns}
        rowKey={(c) => (picksRequests ? c.id : c.url)}
        selection={selected}
        onSelectionChange={handleSelectionChange}
        isRowSelectable={picksRequests ? (c) => (c.markable ? true : (c.hint || 'Cannot be rewritten')) : null}
        status={loadingCandidates ? 'loading' : 'ready'}
        searchPlaceholder={
          picksRequests
            ? "Filter this target's captured requests, e.g. upload"
            : "Filter this target's endpoints, e.g. graphql"
        }
        extraToolbar={
          <Button tier="secondary" size="sm" onClick={loadCandidates} disabled={loadingCandidates}>
            Refresh
          </Button>
        }
        maxHeight="34vh"
        empty={{
          title: picksRequests ? 'No captured requests yet' : 'No discovered endpoints yet',
          description: picksRequests
            ? 'Record a file upload with the manual crawl extension, or capture one as an attack vector.'
            : 'Run the URL workflow first, or paste the endpoint into the field above.',
        }}
      />

      {category === 'graphql' && elsewhere.length > 0 && (
        <div className="d-flex flex-column gap-1">
          <div className="af-option-note">
            Marked in another tool but not here, so this tool will skip it:
          </div>
          <div className="d-flex align-items-center gap-2 flex-wrap">
            {elsewhere.map((k) => (
              <span key={k.url} className="af-a2-badge is-warning">
                {k.url} ({k.tools.join(', ')})
              </span>
            ))}
            <Button tier="secondary" size="sm" onClick={() => onAppend(elsewhere.map((k) => k.url))}>
              Add all
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

export default GraphQLEndpointHelper;
