import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  HttpStatusCode,
  Tabs,
  standardRowActions,
} from '../components/ui';
import { NotInScopeTag, useNotInScope } from '../components/NotInScope';
import { showToast } from '../components/ui/ToastProvider';
import { countOf, formatCount, formatTimestamp } from '../utils/formatters';

// How many inputs an endpoint takes. Stored parameters are authoritative; a query string
// on the URL is counted too when consolidation did not break it out into rows.
function paramCount(ep) {
  const stored = (ep.parameters || []).length;
  if (stored > 0) return stored;
  const q = (ep.url || '').split('?')[1];
  return q ? q.split('&').filter(Boolean).length : 0;
}

function verdictOf(ep) {
  return ep.override_status || ep.validation_status || 'not_validated';
}

const VERDICT_META = {
  valid: { tone: 'is-success', label: 'Valid' },
  unverified: { tone: '', label: 'Unverified' },
  ruled_out: { tone: '', label: 'Ruled out' },
  skipped: { tone: '', label: 'Skipped' },
  not_validated: { tone: '', label: 'Not validated' },
};

// Raw HTTP request for one endpoint, rendered server-side via /api/fuzz/seed/:id
// so it matches byte-for-byte what downstream fuzzing seeds with.
function RawRequestPane({ endpointId }) {
  const [state, setState] = useState({ loading: true });
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let live = true;
    setState({ loading: true });
    fetch(`/api/fuzz/seed/${endpointId}`)
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error('could not be rendered'))))
      .then((data) => {
        if (live) setState({ loading: false, seed: data });
      })
      .catch((err) => {
        if (live) setState({ loading: false, error: err.message });
      });
    return () => {
      live = false;
    };
  }, [endpointId]);

  const handleCopy = () => {
    navigator.clipboard?.writeText(state.seed?.raw || '');
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="af-a5-stack">
      <div className="af-a5-split-head">
        <strong className="af-a5-card-title">Raw request</strong>
        <div className="af-a5-inline">
          {state.seed?.known_params?.length > 0 && (
            <span className="af-a5-hint">
              known parameters: {state.seed.known_params.join(', ')}
            </span>
          )}
          {state.seed?.raw && (
            <Button tier="link" size="sm" onClick={handleCopy}>
              {copied ? 'Copied' : 'Copy'}
            </Button>
          )}
        </div>
      </div>

      {state.loading && <div className="af-a5-muted">Rendering request…</div>}
      {state.error && (
        <div className="af-a5-muted">
          This endpoint could not be rendered as a request ({state.error}). That happens when the URL
          it was recorded with is unusable.
        </div>
      )}
      {state.seed?.raw && <pre className="af-a5-well">{state.seed.raw}</pre>}
      {state.seed &&
        !state.error &&
        (state.seed.notes || []).map((note, idx) => (
          <div key={idx} className="af-a5-hint">
            {note}
          </div>
        ))}
    </div>
  );
}

function EndpointExpandedDetail({ endpoint, showOrigin, investigation }) {
  const paramColumns = useMemo(
    () => [
      {
        key: 'param_type',
        label: 'Type',
        sortable: false,
        render: (p) => <span className="af-a5-tag">{p.param_type}</span>,
      },
      {
        key: 'param_name',
        label: 'Name',
        type: 'text',
        mono: true,
      },
      {
        key: 'example_values',
        label: 'Example values',
        sortable: false,
        wrap: true,
        render: (p) =>
          p.example_values && p.example_values.length > 0 ? (
            <div className="af-a5-inline">
              {p.example_values.map((val, idx) => (
                <code key={idx} className="af-a5-tag">
                  {val}
                </code>
              ))}
            </div>
          ) : (
            <span className="af-a5-hint">No examples</span>
          ),
      },
      {
        key: 'frequency',
        label: 'Frequency',
        type: 'count',
      },
    ],
    []
  );

  const cookieColumns = useMemo(
    () => [
      { key: 'name', label: 'Name', type: 'text', mono: true },
      {
        key: 'secure',
        label: 'Secure',
        sortable: false,
        render: (c) => (
          <span className={`af-a5-tag${c.secure ? ' is-success' : ' is-danger'}`}>
            {c.secure ? 'Yes' : 'No'}
          </span>
        ),
      },
      {
        key: 'httponly',
        label: 'HttpOnly',
        sortable: false,
        render: (c) => (
          <span className={`af-a5-tag${c.httponly ? ' is-success' : ' is-danger'}`}>
            {c.httponly ? 'Yes' : 'No'}
          </span>
        ),
      },
      {
        key: 'samesite',
        label: 'SameSite',
        sortable: false,
        render: (c) => <span className="af-a5-tag">{c.samesite || 'None'}</span>,
      },
    ],
    []
  );

  return (
    <div className="af-a5-stack">
      <RawRequestPane endpointId={endpoint.id} />

      <dl className="af-facts">
        <dt>Full URL</dt>
        <dd>
          <code className="af-mono">{endpoint.url}</code>
        </dd>
        <dt>Host type</dt>
        <dd>
          <span className="af-a5-tag">{endpoint.is_direct ? 'Direct' : 'Adjacent'}</span>
        </dd>
        <dt>Domain</dt>
        <dd>
          <code className="af-mono">{endpoint.domain}</code>
        </dd>
        {endpoint.sources?.length > 0 && (
          <>
            <dt>Sources</dt>
            <dd>
              <div className="af-a5-inline">
                {endpoint.sources.map((src, idx) => (
                  <span key={idx} className="af-a5-tag">
                    {src}
                  </span>
                ))}
              </div>
            </dd>
          </>
        )}
        {showOrigin && endpoint.origin_url && (
          <>
            <dt>Origin URL</dt>
            <dd>
              <code className="af-mono">{endpoint.origin_url}</code>
            </dd>
          </>
        )}
        {endpoint.first_seen && (
          <>
            <dt>First seen</dt>
            <dd>{formatTimestamp(endpoint.first_seen)}</dd>
          </>
        )}
        {endpoint.last_seen && (
          <>
            <dt>Last seen</dt>
            <dd>{formatTimestamp(endpoint.last_seen)}</dd>
          </>
        )}
      </dl>

      {endpoint.validation_reason && (
        <div className="af-a5-card">
          <div className="af-a5-muted">
            <strong>Validation:</strong> {endpoint.validation_reason}
          </div>
          <div className="af-a5-inline af-a5-hint">
            {endpoint.validation_confidence && <span>Confidence: {endpoint.validation_confidence}</span>}
            {endpoint.validation_testable === false && <span>Excluded from downstream testing</span>}
            {endpoint.validation_testable === null && <span>Still tested downstream</span>}
            {endpoint.validation_reason_code && <span>{endpoint.validation_reason_code}</span>}
          </div>
          {endpoint.override_status && (
            <div className="af-a5-muted">
              You overrode this to {endpoint.override_status}
              {endpoint.override_note ? `: ${endpoint.override_note}` : ''}.
            </div>
          )}
        </div>
      )}

      {(endpoint.manual_added || endpoint.deleted_at || endpoint.template_group_size > 1) && (
        <div className="af-a5-stack af-a5-hint">
          {endpoint.manual_added && (
            <div>Added by hand. Re-consolidating will not remove it.</div>
          )}
          {endpoint.deleted_at && (
            <div>
              Deleted{endpoint.deleted_reason ? `: ${endpoint.deleted_reason}` : ''}. The row
              is retained and can be restored with its verdict intact.
            </div>
          )}
          {endpoint.template_group_size > 1 && (
            <div>
              One of {endpoint.template_group_size} endpoints matching{' '}
              <code>{endpoint.templated_path}</code>.
            </div>
          )}
        </div>
      )}

      {endpoint.parameters && endpoint.parameters.length > 0 && (
        <div className="af-a5-stack">
          <strong className="af-a5-card-title">
            Parameters ({formatCount(endpoint.parameters.length)})
          </strong>
          <DataTable
            columns={paramColumns}
            rows={endpoint.parameters}
            rowKey={(p, idx) => `${p.param_type}-${p.param_name}-${idx}`}
            filter={false}
            maxHeight="18rem"
            density="compact"
            persist={false}
          />
        </div>
      )}

      {investigation && (
        <div className="af-a5-card">
          <strong className="af-a5-card-title">Investigation results</strong>

          {investigation.security_headers && (
            <div className="af-a5-stack">
              <strong className="af-a5-muted">Security headers</strong>
              {investigation.security_headers.missing?.length > 0 && (
                <div className="af-a5-inline">
                  <span className="af-a5-tag is-warning">Missing</span>
                  {investigation.security_headers.missing.map((h, idx) => (
                    <span key={idx} className="af-a5-tag">{h}</span>
                  ))}
                </div>
              )}
              {investigation.security_headers.strict_transport_security && (
                <div className="af-a5-hint">
                  <strong>HSTS:</strong> {investigation.security_headers.strict_transport_security}
                </div>
              )}
              {investigation.security_headers.content_security_policy && (
                <div className="af-a5-hint">
                  <strong>CSP:</strong> {investigation.security_headers.content_security_policy}
                </div>
              )}
              {investigation.security_headers.x_frame_options && (
                <div className="af-a5-hint">
                  <strong>X-Frame-Options:</strong> {investigation.security_headers.x_frame_options}
                </div>
              )}
            </div>
          )}

          {investigation.technologies?.length > 0 && (
            <div className="af-a5-inline">
              <strong className="af-a5-muted">Technologies:</strong>
              {investigation.technologies.map((tech, idx) => (
                <span key={idx} className="af-a5-tag">{tech}</span>
              ))}
            </div>
          )}

          {investigation.cookies?.length > 0 && (
            <div className="af-a5-stack">
              <strong className="af-a5-muted">
                Cookies ({formatCount(investigation.cookies.length)})
              </strong>
              <DataTable
                columns={cookieColumns}
                rows={investigation.cookies}
                rowKey={(c, idx) => `${c.name}-${idx}`}
                filter={false}
                maxHeight="14rem"
                density="compact"
                persist={false}
              />
            </div>
          )}

          {investigation.secrets?.length > 0 && (
            <div className="af-a5-stack">
              <strong className="af-a5-muted">
                Potential secrets found ({formatCount(investigation.secrets.length)})
              </strong>
              {investigation.secrets.map((secret, idx) => (
                <div key={idx} className="af-a5-inline">
                  <span className="af-a5-tag is-danger">{secret.type}</span>
                  <code>{secret.value}</code>
                </div>
              ))}
            </div>
          )}

          {investigation.misconfigurations?.length > 0 && (
            <div className="af-a5-stack">
              <strong className="af-a5-muted">
                Misconfigurations ({formatCount(investigation.misconfigurations.length)})
              </strong>
              {investigation.misconfigurations.map((m, idx) => (
                <div key={idx} className="af-a5-muted">{m}</div>
              ))}
            </div>
          )}

          {investigation.forms?.length > 0 && (
            <div className="af-a5-stack">
              <strong className="af-a5-muted">
                Forms found ({formatCount(investigation.forms.length)})
              </strong>
              {investigation.forms.map((form, idx) => (
                <div key={idx} className="af-a5-inline">
                  <span className="af-a5-tag">{form.method}</span>
                  {form.action && <code>{form.action}</code>}
                  {form.has_file && <span className="af-a5-tag is-warning">File upload</span>}
                  {form.fields?.length > 0 && (
                    <span className="af-a5-hint">Fields: {form.fields.join(', ')}</span>
                  )}
                </div>
              ))}
            </div>
          )}

          {investigation.apis?.length > 0 && (
            <div className="af-a5-stack">
              <strong className="af-a5-muted">
                API endpoints found ({formatCount(investigation.apis.length)})
              </strong>
              {investigation.apis.map((api, idx) => (
                <code key={idx}>{api}</code>
              ))}
            </div>
          )}

          {investigation.input_fields?.length > 0 && (
            <div className="af-a5-inline">
              <strong className="af-a5-muted">
                Input fields ({formatCount(investigation.input_fields.length)}):
              </strong>
              {investigation.input_fields.map((field, idx) => (
                <span key={idx} className="af-a5-tag">
                  {field.name} ({field.type})
                </span>
              ))}
            </div>
          )}

          {investigation.comments?.length > 0 && (
            <div className="af-a5-stack">
              <strong className="af-a5-muted">
                Comments found ({formatCount(investigation.comments.length)})
              </strong>
              {investigation.comments.map((comment, idx) => (
                <pre key={idx} className="af-a5-well">{comment}</pre>
              ))}
            </div>
          )}

          {investigation.cors && (
            <div className="af-a5-stack">
              <strong className="af-a5-muted">CORS configuration</strong>
              <div className="af-a5-hint">
                <strong>Allow-Origin:</strong> {investigation.cors.allow_origin}
              </div>
              {investigation.cors.allow_methods && (
                <div className="af-a5-hint">
                  <strong>Allow-Methods:</strong> {investigation.cors.allow_methods}
                </div>
              )}
              {investigation.cors.allow_credentials && (
                <span className="af-a5-tag is-warning">Credentials enabled</span>
              )}
              {investigation.cors.misconfigured &&
                investigation.cors.issues?.map((issue, idx) => (
                  <div key={idx} className="af-a5-muted">{issue}</div>
                ))}
            </div>
          )}

          <dl className="af-facts">
            <dt>Response time</dt>
            <dd className="af-tabular">{investigation.response_time_ms} ms</dd>
            <dt>Response size</dt>
            <dd className="af-tabular">{Math.round((investigation.response_size || 0) / 1024)} KB</dd>
            <dt>Server</dt>
            <dd>
              <code>{investigation.server || '-'}</code>
            </dd>
          </dl>
        </div>
      )}
    </div>
  );
}

export default function ManageEndpointsModal({ show, onHide, scopeTargetId, scopeTargetUrl }) {
  const notInScope = useNotInScope(scopeTargetId, show);
  const [endpoints, setEndpoints] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState('valid');
  const [statusFilter, setStatusFilter] = useState('');
  const [methodFilter, setMethodFilter] = useState('');
  const [paramFilter, setParamFilter] = useState('');
  const [classFilter, setClassFilter] = useState('');
  const [hostFilter, setHostFilter] = useState('');
  const [showDeleted, setShowDeleted] = useState(false);
  const [investigationResults, setInvestigationResults] = useState([]);
  const [selectedKeys, setSelectedKeys] = useState(() => new Set());
  const [busy, setBusy] = useState('');
  const [notice, setNotice] = useState('');
  const [addOpen, setAddOpen] = useState(false);
  const [addText, setAddText] = useState('');
  const [addNotes, setAddNotes] = useState('');

  const loadEndpoints = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    setError('');
    try {
      const response = await fetch(`/api/consolidated-endpoints/${scopeTargetId}`);
      if (response.ok) {
        const data = await response.json();
        setEndpoints(Array.isArray(data) ? data : []);
      } else {
        setError('Failed to load endpoints.');
      }
    } catch (err) {
      setError(`Could not load endpoints: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  const loadInvestigationResults = useCallback(async () => {
    if (!scopeTargetId) return;
    try {
      const response = await fetch(`/api/endpoint-investigation/${scopeTargetId}/results`);
      if (response.ok) {
        const data = await response.json();
        setInvestigationResults(Array.isArray(data) ? data : (data?.endpoints || []));
      }
    } catch {
      // Optional enrichment
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (show && scopeTargetId) {
      loadEndpoints();
      loadInvestigationResults();
    }
  }, [show, scopeTargetId, loadEndpoints, loadInvestigationResults]);

  const mutate = useCallback(
    async (path, body, label) => {
      setBusy(label);
      setError('');
      setNotice('');
      try {
        const response = await fetch(`/api/consolidated-endpoints/${scopeTargetId}/${path}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        if (!response.ok) throw new Error((await response.text()) || 'Request failed');
        const result = await response.json();
        setSelectedKeys(new Set());
        await loadEndpoints();
        return result;
      } catch (err) {
        setError(err.message);
        return null;
      } finally {
        setBusy('');
      }
    },
    [scopeTargetId, loadEndpoints]
  );

  const handleAdd = async () => {
    const result = await mutate('add', { urls: addText, notes: addNotes }, 'add');
    if (result) {
      const bits = [];
      if (result.added) bits.push(`${result.added} added`);
      if (result.restored) bits.push(`${result.restored} restored`);
      if (result.rejected?.length) bits.push(`${result.rejected.length} could not be parsed`);
      setNotice(bits.join(', ') || 'Nothing to add.');
      setAddText('');
      setAddNotes('');
      setAddOpen(false);
    }
  };

  const handleRestoreIds = useCallback(
    async (ids) => {
      if (!ids || ids.length === 0) return;
      const result = await mutate('restore', { ids }, 'restore');
      if (result) {
        showToast({
          variant: 'success',
          message: `Restored ${formatCount(result.restored ?? ids.length)} ${
            (result.restored ?? ids.length) === 1 ? 'endpoint' : 'endpoints'
          }.`,
        });
      }
    },
    [mutate]
  );

  // D13 soft delete: secondary button with NO confirm and NO danger, followed by Undo toast.
  const handleSoftDelete = useCallback(
    async (ids) => {
      if (!ids || ids.length === 0) return;
      const targetIds = [...ids];
      const result = await mutate('delete', { ids: targetIds }, 'delete');
      if (result) {
        const count = result.deleted ?? targetIds.length;
        showToast({
          variant: 'info',
          message: `${formatCount(count)} ${count === 1 ? 'endpoint' : 'endpoints'} moved to Deleted.`,
          duration: 8000,
          action: {
            label: 'Undo',
            onClick: () => handleRestoreIds(targetIds),
          },
        });
      }
    },
    [mutate, handleRestoreIds]
  );

  const handleSweepRuledOut = async () => {
    const result = await mutate(
      'delete',
      { filter: 'ruled_out', reason: 'swept after validation' },
      'sweep'
    );
    if (result) {
      setNotice(
        result.deleted > 0
          ? `${countOf(result.deleted, 'endpoints')} moved to Deleted. Only measured rule-outs are swept; pinned, manually added, and overridden rows were left alone.`
          : 'Nothing swept. Only rule-outs measured with confidence are eligible, and none qualified.'
      );
    }
  };

  const handleRestoreAll = async () => {
    const result = await mutate('restore', { all: true }, 'restore');
    if (result) {
      setNotice(`${countOf(result.restored, 'endpoints')} restored.`);
    }
  };

  const handleOverride = async (ids, status) => {
    if (!ids || ids.length === 0) return;
    const result = await mutate('override', { ids, status }, 'override');
    if (result) {
      setNotice(
        status
          ? `${countOf(result.updated, 'endpoints')} marked ${status.replace('_', ' ')} by you. Downstream tools follow your call over the scan's.`
          : `${countOf(result.updated, 'overrides')} cleared.`
      );
    }
  };

  const live = useMemo(() => endpoints.filter((ep) => !ep.deleted_at), [endpoints]);
  const deletedCount = endpoints.length - live.length;

  const tally = useCallback((values) => {
    const counts = new Map();
    values.forEach((v) => counts.set(v, (counts.get(v) || 0) + 1));
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, []);

  const statusOptions = useMemo(
    () =>
      tally(
        live.flatMap((ep) =>
          (ep.status_codes || []).length ? ep.status_codes.map(String) : ['none']
        )
      ),
    [live, tally]
  );
  const methodOptions = useMemo(() => tally(live.map((ep) => ep.method).filter(Boolean)), [live, tally]);
  const classOptions = useMemo(() => tally(live.map((ep) => ep.content_class).filter(Boolean)), [live, tally]);
  const hostOptions = useMemo(() => tally(live.map((ep) => ep.domain).filter(Boolean)), [live, tally]);
  const withParamsCount = useMemo(() => live.filter((ep) => paramCount(ep) > 0).length, [live]);

  const directCount = useMemo(() => live.filter((ep) => ep.is_direct).length, [live]);
  const adjacentCount = live.length - directCount;
  const validCount = useMemo(() => live.filter((ep) => verdictOf(ep) === 'valid').length, [live]);
  const unverifiedCount = useMemo(() => live.filter((ep) => verdictOf(ep) === 'unverified').length, [live]);
  const ruledOutCount = useMemo(() => live.filter((ep) => verdictOf(ep) === 'ruled_out').length, [live]);

  const investigationByEndpointId = useMemo(() => {
    const map = new Map();
    for (const inv of investigationResults) {
      if (inv?.endpoint_id) map.set(inv.endpoint_id, inv);
    }
    return map;
  }, [investigationResults]);

  const filteredRows = useMemo(() => {
    let list = endpoints.filter((ep) => (showDeleted ? ep.deleted_at : !ep.deleted_at));

    if (activeTab === 'direct') list = list.filter((ep) => ep.is_direct);
    else if (activeTab === 'adjacent') list = list.filter((ep) => !ep.is_direct);
    else if (activeTab === 'valid') list = list.filter((ep) => verdictOf(ep) === 'valid');
    else if (activeTab === 'unverified') list = list.filter((ep) => verdictOf(ep) === 'unverified');
    else if (activeTab === 'ruled_out') list = list.filter((ep) => verdictOf(ep) === 'ruled_out');

    if (statusFilter) {
      list =
        statusFilter === 'none'
          ? list.filter((ep) => (ep.status_codes || []).length === 0)
          : list.filter((ep) => (ep.status_codes || []).map(String).includes(statusFilter));
    }
    if (methodFilter) list = list.filter((ep) => ep.method === methodFilter);
    if (paramFilter) {
      list =
        paramFilter === 'with'
          ? list.filter((ep) => paramCount(ep) > 0)
          : list.filter((ep) => paramCount(ep) === 0);
    }
    if (classFilter) list = list.filter((ep) => (ep.content_class || '') === classFilter);
    if (hostFilter) list = list.filter((ep) => ep.domain === hostFilter);

    return list;
  }, [
    endpoints,
    showDeleted,
    activeTab,
    statusFilter,
    methodFilter,
    paramFilter,
    classFilter,
    hostFilter,
  ]);

  const hasExternalFilters = Boolean(
    statusFilter || methodFilter || paramFilter || classFilter || hostFilter || showDeleted
  );

  const handleClearExternalFilters = () => {
    setStatusFilter('');
    setMethodFilter('');
    setParamFilter('');
    setClassFilter('');
    setHostFilter('');
    setShowDeleted(false);
  };

  const facets = useMemo(() => {
    const list = [
      {
        key: 'method',
        label: 'Method',
        kind: 'select',
        value: methodFilter,
        onChange: setMethodFilter,
        options: [
          { value: '', label: 'Any method' },
          ...methodOptions.map(([m, n]) => ({ value: m, label: m, count: n })),
        ],
      },
      {
        key: 'status',
        label: 'Status',
        kind: 'select',
        value: statusFilter,
        onChange: setStatusFilter,
        options: [
          { value: '', label: 'Any status' },
          ...statusOptions.map(([code, n]) => ({
            value: code,
            label: code === 'none' ? 'No response' : code,
            count: n,
          })),
        ],
      },
      {
        key: 'params',
        label: 'Parameters',
        kind: 'select',
        value: paramFilter,
        onChange: setParamFilter,
        options: [
          { value: '', label: 'Any parameters' },
          { value: 'with', label: 'With parameters', count: withParamsCount },
          { value: 'without', label: 'No parameters', count: live.length - withParamsCount },
        ],
      },
      {
        key: 'kind',
        label: 'Kind',
        kind: 'select',
        value: classFilter,
        onChange: setClassFilter,
        options: [
          { value: '', label: 'Any kind' },
          ...classOptions.map(([c, n]) => ({ value: c, label: c, count: n })),
        ],
      },
      {
        key: 'host',
        label: 'Host',
        kind: 'select',
        value: hostFilter,
        onChange: setHostFilter,
        options: [
          { value: '', label: 'Any host' },
          ...hostOptions.map(([h, n]) => ({ value: h, label: h, count: n })),
        ],
      },
    ];
    if (deletedCount > 0) {
      list.push({
        key: 'show_deleted',
        label: 'Show deleted',
        kind: 'toggle',
        value: showDeleted,
        onChange: setShowDeleted,
        toggleLabel: `Show deleted (${formatCount(deletedCount)})`,
      });
    }
    return list;
  }, [
    methodFilter,
    methodOptions,
    statusFilter,
    statusOptions,
    paramFilter,
    withParamsCount,
    live.length,
    classFilter,
    classOptions,
    hostFilter,
    hostOptions,
    deletedCount,
    showDeleted,
  ]);

  const tabItems = useMemo(
    () => [
      { id: 'valid', label: 'Valid', count: validCount },
      { id: 'ruled_out', label: 'Ruled out', count: ruledOutCount },
      { id: 'unverified', label: 'Unverified', count: unverifiedCount },
      { id: 'direct', label: 'Direct', count: directCount },
      { id: 'adjacent', label: 'Adjacent', count: adjacentCount },
      { id: 'all', label: 'All', count: live.length },
    ],
    [validCount, ruledOutCount, unverifiedCount, directCount, adjacentCount, live.length]
  );

  const columns = useMemo(
    () => [
      {
        key: 'endpoint',
        label: 'Endpoint',
        type: 'url',
        accessor: (ep) => `${ep.domain || ''}${ep.path || ''}`,
        searchValue: (ep) => `${ep.method || ''} ${ep.url || ''} ${ep.domain || ''} ${ep.path || ''}`,
        render: (ep) => (
          <div className="af-a5-inline">
            <span className="af-a5-tag af-mono">{ep.method}</span>
            <code className="af-mono">
              {ep.domain}
              {ep.path}
            </code>
            {notInScope(ep.domain) && <NotInScopeTag />}
          </div>
        ),
      },
      {
        key: 'verdict',
        label: 'Verdict',
        accessor: (ep) => verdictOf(ep),
        render: (ep) => {
          const v = verdictOf(ep);
          const meta = VERDICT_META[v] || VERDICT_META.not_validated;
          return (
            <span className={`af-a5-tag ${meta.tone}`.trim()} title={ep.validation_reason || undefined}>
              {meta.label}
              {ep.override_status ? ' (yours)' : ''}
            </span>
          );
        },
      },
      {
        key: 'status_codes',
        label: 'Status',
        accessor: (ep) => (ep.status_codes || [])[0] ?? 9999,
        render: (ep) =>
          ep.status_codes && ep.status_codes.length > 0 ? (
            <div className="af-a5-inline">
              {ep.status_codes.map((code, idx) => (
                <HttpStatusCode key={idx} code={code} />
              ))}
            </div>
          ) : (
            <span className="af-cell-muted">-</span>
          ),
      },
      {
        key: 'params',
        label: 'Parameters',
        type: 'count',
        accessor: (ep) => paramCount(ep),
        render: (ep) => {
          const n = paramCount(ep);
          if (n === 0) return <span className="af-cell-muted">0</span>;
          const names = (ep.parameters || []).slice(0, 3).map((p) => p.param_name).filter(Boolean);
          return (
            <span className="af-tabular" title={names.join(', ') || undefined}>
              {formatCount(n)}
              {names.length > 0 ? ` (${names.join(', ')}${n > 3 ? `, +${n - 3}` : ''})` : ''}
            </span>
          );
        },
      },
      {
        key: 'request_count',
        label: 'Requests',
        type: 'count',
        accessor: (ep) => ep.request_count || 0,
      },
    ],
    [notInScope]
  );

  const rowActions = useMemo(
    () =>
      standardRowActions({
        copy: (ep) => ep.url,
        url: (ep) => ep.url,
        extra: (ep) => [
          {
            key: 'mark-valid',
            label: 'Mark valid',
            icon: 'bi-check2',
            onSelect: () => handleOverride([ep.id], 'valid'),
          },
          {
            key: 'rule-out',
            label: 'Rule out',
            icon: 'bi-slash-circle',
            onSelect: () => handleOverride([ep.id], 'ruled_out'),
          },
          ep.deleted_at
            ? {
                key: 'restore',
                label: 'Restore endpoint',
                icon: 'bi-arrow-counterclockwise',
                onSelect: () => handleRestoreIds([ep.id]),
              }
            : {
                key: 'soft-delete',
                label: 'Move to Deleted',
                icon: 'bi-trash',
                onSelect: () => handleSoftDelete([ep.id]),
              },
        ],
      }),
    [handleRestoreIds, handleSoftDelete]
  );

  const selectedIdsArray = useMemo(() => [...selectedKeys], [selectedKeys]);
  const selectedCount = selectedIdsArray.length;
  const footerMeta = `${formatCount(validCount)} valid \u00b7 ${formatCount(unverifiedCount)} unverified \u00b7 ${formatCount(ruledOutCount)} ruled out`;

  const bulkActions =
    selectedCount > 0 ? (
      <>
        <Button
          tier="secondary"
          size="sm"
          disabled={busy !== ''}
          onClick={() => handleOverride(selectedIdsArray, 'valid')}
        >
          Mark valid
        </Button>
        <Button
          tier="secondary"
          size="sm"
          disabled={busy !== ''}
          onClick={() => handleOverride(selectedIdsArray, 'ruled_out')}
        >
          Rule out
        </Button>
        <Button
          tier="secondary"
          size="sm"
          disabled={busy !== ''}
          onClick={() => handleOverride(selectedIdsArray, '')}
        >
          Clear override
        </Button>
        {showDeleted ? (
          <Button
            tier="secondary"
            size="sm"
            disabled={busy !== ''}
            onClick={() => handleRestoreIds(selectedIdsArray)}
          >
            Restore {formatCount(selectedCount)} {selectedCount === 1 ? 'endpoint' : 'endpoints'}
          </Button>
        ) : (
          <Button
            tier="secondary"
            size="sm"
            disabled={busy !== ''}
            onClick={() => handleSoftDelete(selectedIdsArray)}
          >
            Delete {formatCount(selectedCount)} {selectedCount === 1 ? 'endpoint' : 'endpoints'}
          </Button>
        )}
      </>
    ) : null;

  const extraActions = (
    <>
      {showDeleted && deletedCount > 0 && (
        <Button tier="secondary" size="sm" disabled={busy !== ''} onClick={handleRestoreAll}>
          Restore all
        </Button>
      )}
      {!showDeleted && ruledOutCount > 0 && (
        <Button
          tier="secondary"
          size="sm"
          disabled={busy !== ''}
          title="Removes only rule-outs the scan measured with confidence. Pinned, manually added, and overridden rows are never swept."
          onClick={handleSweepRuledOut}
        >
          Sweep ruled out
        </Button>
      )}
    </>
  );

  return (
    <AppModal
      show={show}
      onHide={onHide}
      size="xl"
      title="Manage endpoints"
      dirty={addOpen && [addText, addNotes].some((text) => text.trim() !== '')}
      lead={scopeTargetUrl || 'Inspect, validate, and manage consolidated endpoints'}
      headerActions={
        <Button
          tier="icon"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh endpoints"
          disabled={loading}
          onClick={loadEndpoints}
        />
      }
      tabs={
        <Tabs
          tabs={tabItems}
          active={activeTab}
          onChange={setActiveTab}
          overflowAfter={6}
          ariaLabel="Endpoint views"
        />
      }
      closeInFooter
      footerMeta={footerMeta}
    >
      <div className="af-a5-stack">
        {error && <Callout tone="danger" compact>{error}</Callout>}
        {notice && <Callout tone="info" compact>{notice}</Callout>}

        {addOpen && (
          <div className="af-a5-card">
            <div className="af-a5-card-head">
              <strong className="af-a5-card-title">Add endpoints</strong>
              <Button tier="link" size="sm" onClick={() => setAddOpen(false)}>
                Cancel
              </Button>
            </div>
            <Form.Label className="af-a5-muted mb-0">
              One per line. A bare path resolves against the scope target, and a line may carry its
              own verb.
            </Form.Label>
            <Form.Control
              as="textarea"
              rows={4}
              placeholder={'/api/internal/export\nPOST /api/v1/impersonate\nhttps://other.host/admin'}
              value={addText}
              onChange={(e) => setAddText(e.target.value)}
            />
            <Form.Control
              size="sm"
              placeholder="Note (optional): where this came from"
              value={addNotes}
              onChange={(e) => setAddNotes(e.target.value)}
            />
            <div className="af-a5-inline">
              <Button
                tier="primary"
                size="sm"
                busy={busy === 'add'}
                busyLabel="Adding…"
                disabled={!addText.trim() || busy !== ''}
                onClick={handleAdd}
              >
                Add endpoints
              </Button>
              <span className="af-a5-hint">
                Manually added endpoints survive every re-consolidation.
              </span>
            </div>
          </div>
        )}

        <DataTable
          tableId="manage-endpoints"
          noun={{ one: 'endpoint', many: 'endpoints' }}
          columns={columns}
          columnCap={5}
          rows={filteredRows}
          rowKey={(ep) => String(ep.id)}
          initialSort={[
            { key: 'params', dir: 'desc' },
            { key: 'request_count', dir: 'desc' },
          ]}
          filter={{
            preset: 'faceted',
            createAction: (
              <Button
                tier="primary"
                size="sm"
                icon="bi-plus-lg"
                onClick={() => setAddOpen((prev) => !prev)}
              >
                Add endpoints
              </Button>
            ),
            facets,
          }}
          searchable
          searchPlaceholder="Filter endpoints… (-term to exclude)"
          hasExternalFilters={hasExternalFilters}
          onClearExternalFilters={handleClearExternalFilters}
          copyable
          copyAccessor={(ep) => ep.url}
          exportable
          exportFilename="consolidated-endpoints"
          selectable
          selectedKeys={selectedKeys}
          onSelectionChange={setSelectedKeys}
          bulkActions={bulkActions}
          extraActions={extraActions}
          rowActions={rowActions}
          expandable={{
            single: true,
            render: (ep) => (
              <EndpointExpandedDetail
                endpoint={ep}
                showOrigin={activeTab === 'adjacent'}
                investigation={investigationByEndpointId.get(ep.id)}
              />
            ),
          }}
          status={loading ? 'loading' : error && endpoints.length === 0 ? 'error' : 'ready'}
          error={error}
          onRetry={loadEndpoints}
          emptyTitle="No endpoints yet"
          emptyDescription="Run endpoint discovery tools or use Manual Crawling to capture requests."
        />
      </div>
    </AppModal>
  );
}
