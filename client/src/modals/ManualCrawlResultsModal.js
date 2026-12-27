import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  HttpStatusCode,
  InlineConfirm,
  SegmentedControl,
  Spin,
  Tabs,
  showToast,
  standardRowActions,
} from '../components/ui';
import { countOf, formatCount, formatTimestamp } from '../utils/formatters';

function summarizeHosts(hosts) {
  const more = hosts.length > 4 ? ` and ${formatCount(hosts.length - 4)} more` : '';
  return `${formatCount(hosts.length)} recorded ${hosts.length === 1 ? 'host' : 'hosts'}: ${hosts.slice(0, 4).join(', ')}${more}`;
}

function getParameterSignature(capture) {
  const getParamNames = capture.get_params
    ? Object.keys(capture.get_params).sort().join(',')
    : '';
  let bodySignature = '';
  if (capture.post_params) {
    bodySignature = Object.keys(capture.post_params).sort().join(',');
  } else if (capture.has_post_data) {
    bodySignature = `RAW_BODY:${capture.body_type || 'unknown'}`;
  }
  if (getParamNames && bodySignature) return `GET:${getParamNames}|BODY:${bodySignature}`;
  if (getParamNames) return `GET:${getParamNames}`;
  if (bodySignature) return `BODY:${bodySignature}`;
  return 'NO_PARAMS';
}

function groupCapturesByEndpoint(captures) {
  const grouped = {};
  (captures || []).forEach((capture) => {
    const paramSignature = getParameterSignature(capture);
    let host = '';
    try {
      host = new URL(capture.url).hostname;
    } catch {
      host = '';
    }
    const key = `${host}:${capture.method}:${capture.endpoint}:${paramSignature}`;
    const candidate = { ...capture, paramSignature, __host: host };
    const existing = grouped[key];
    if (!existing) {
      grouped[key] = candidate;
      return;
    }
    const score = (c) => (c.has_response_body ? 2 : 0) + (c.has_post_data ? 1 : 0);
    const candidateScore = score(candidate);
    const existingScore = score(existing);
    if (
      candidateScore > existingScore ||
      (candidateScore === existingScore && new Date(candidate.timestamp) > new Date(existing.timestamp))
    ) {
      grouped[key] = candidate;
    }
  });
  return Object.values(grouped).sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
}

function hasBodySource(capture) {
  return (capture.sources || []).some((s) => s === 'hook' || s === 'debugger');
}

// The list comes without bodies. This is what stands in for one until the open row has been loaded.
function missingBody(capture) {
  return capture.body_error ? `(Could not load the body: ${capture.body_error})` : '(Loading the body)';
}

function buildRawRequest(capture) {
  let pathname = capture.endpoint || '/';
  let hostname = '';
  try {
    const parsed = new URL(capture.url);
    pathname = `${parsed.pathname}${parsed.search}`;
    hostname = parsed.hostname;
  } catch {
    // Keep fallback
  }
  let raw = `${capture.method || 'GET'} ${pathname} HTTP/1.1\n`;
  if (hostname) raw += `Host: ${hostname}\n`;
  if (capture.headers) {
    Object.entries(capture.headers).forEach(([key, value]) => {
      raw += `${key}: ${value}\n`;
    });
  }
  raw += '\n';
  if (capture.post_data) raw += capture.post_data;
  else if (capture.has_post_data) raw += missingBody(capture);
  return raw;
}

function buildRawResponse(capture) {
  let raw = `HTTP/1.1 ${capture.status_code || 0} ${capture.status_code < 400 ? 'OK' : 'Error'}\n`;
  if (capture.response_headers) {
    Object.entries(capture.response_headers).forEach(([key, value]) => {
      raw += `${key}: ${value}\n`;
    });
  }
  raw += '\n';
  if (capture.response_body) {
    raw += capture.response_body;
    if (capture.response_body_truncated) {
      raw += '\n\n... (truncated at the extension body size limit)';
    }
  } else if (capture.has_response_body) {
    raw += missingBody(capture);
  } else if (capture.error) {
    raw += `(No response: ${capture.error})`;
  } else if ((capture.sources || []).length && !hasBodySource(capture)) {
    raw += '(Response body not captured. Turn on Deep Capture in the extension to record bodies.)';
  } else {
    raw += '(Response body not captured)';
  }
  return raw;
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

function buildCurl(capture) {
  const parts = [`curl -i -X ${capture.method || 'GET'} ${shellQuote(capture.url)}`];
  Object.entries(capture.headers || {}).forEach(([key, value]) => {
    const lower = key.toLowerCase();
    if (['host', 'content-length', 'connection', 'accept-encoding'].includes(lower)) return;
    if (lower.startsWith(':')) return;
    parts.push(`  -H ${shellQuote(`${key}: ${Array.isArray(value) ? value.join(', ') : value}`)}`);
  });
  if (capture.post_data) {
    parts.push(`  --data-raw ${shellQuote(capture.post_data)}`);
  }
  return parts.join(' \\\n');
}

const ManualCrawlResultsModal = ({ show, onHide, scopeTargetId }) => {
  const [sessions, setSessions] = useState([]);
  const [captures, setCaptures] = useState([]);
  const [openedCaptures, setOpenedCaptures] = useState({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState('endpoints');
  const [allSessions, setAllSessions] = useState([]);
  const [scopeFilter, setScopeFilter] = useState('all');
  const [hosts, setHosts] = useState([]);
  const [scopeDescription, setScopeDescription] = useState('');
  const [hostsBusy, setHostsBusy] = useState(false);
  const [hostNotice, setHostNotice] = useState('');
  const [scopeRules, setScopeRules] = useState([]);
  const [rulesActive, setRulesActive] = useState(false);
  const [ruleInput, setRuleInput] = useState('');
  const [rulePreview, setRulePreview] = useState(null);
  const [ruleBusy, setRuleBusy] = useState(false);
  const [ruleError, setRuleError] = useState('');
  const [pendingWideRule, setPendingWideRule] = useState(null);
  const [footerMeta, setFooterMeta] = useState('');

  const loadScopeRules = useCallback(async () => {
    if (!scopeTargetId) return;
    try {
      const response = await fetch(`/api/scope-rules/${scopeTargetId}`);
      if (!response.ok) return;
      const data = await response.json();
      setScopeRules(data.rules || []);
      setRulesActive(Boolean(data.rules_active));
    } catch {
      // Non-blocking
    }
  }, [scopeTargetId]);

  const loadHosts = useCallback(async () => {
    if (!scopeTargetId) return;
    try {
      const response = await fetch(`/api/manual-crawl/hosts/${scopeTargetId}`);
      if (!response.ok) return;
      const data = await response.json();
      setHosts(data.hosts || []);
      setScopeDescription(data.scope || '');
    } catch {
      // Non-blocking
    }
  }, [scopeTargetId]);

  const loadSessions = useCallback(async () => {
    if (!scopeTargetId) return;
    try {
      const response = await fetch(`/api/manual-crawl/sessions/${scopeTargetId}`);
      if (response.ok) {
        const data = await response.json();
        setSessions(data || []);
      } else {
        setError('Failed to load sessions');
      }
    } catch (err) {
      setError(`Error connecting to framework: ${err.message}`);
    }
  }, [scopeTargetId]);

  const loadAllSessions = useCallback(async () => {
    try {
      await fetch('/api/manual-crawl/cleanup', { method: 'POST' });
      const response = await fetch('/api/manual-crawl/sessions/all');
      if (response.ok) {
        const data = await response.json();
        setAllSessions(data || []);
      }
    } catch {
      // Non-blocking
    }
  }, []);

  const loadAllCaptures = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    setError('');
    try {
      const response = await fetch(`/api/manual-crawl/captures/target/${scopeTargetId}?bodies=false`);
      if (!response.ok) {
        setError('Failed to load captures');
        return;
      }
      const data = await response.json();
      setCaptures(groupCapturesByEndpoint(data || []));
    } catch (err) {
      setError(`Error loading captures: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  const handleRefresh = useCallback(() => {
    loadSessions();
    loadAllSessions();
    loadAllCaptures();
    loadHosts();
    loadScopeRules();
  }, [loadSessions, loadAllSessions, loadAllCaptures, loadHosts, loadScopeRules]);

  useEffect(() => {
    if (show && scopeTargetId) {
      setPendingWideRule(null);
      handleRefresh();
    }
  }, [show, scopeTargetId, handleRefresh]);

  useEffect(() => {
    if (!show) return undefined;
    const typed = ruleInput.trim();
    if (!typed) {
      setRulePreview(null);
      return undefined;
    }
    let cancelled = false;
    const timer = setTimeout(async () => {
      try {
        const res = await fetch('/api/scope-rules/preview', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ scope_target_id: scopeTargetId, typed }),
        });
        const body = await res.json();
        if (!cancelled) setRulePreview(body);
      } catch {
        if (!cancelled) setRulePreview(null);
      }
    }, 300);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [ruleInput, show, scopeTargetId]);

  const submitScopeRule = async (typed, confirmWide) => {
    setRuleBusy(true);
    setRuleError('');
    try {
      const res = await fetch('/api/scope-rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope_target_id: scopeTargetId, typed, confirm_wide: confirmWide || '' }),
      });
      if (res.status === 428 && !confirmWide) {
        const message = await res.text();
        const canonical = (message.match(/confirm_wide exactly as "([^"]+)"/) || [])[1];
        if (!canonical) {
          setRuleError('Not added. Add "within <domain>" to bound it.');
          return;
        }
        setPendingWideRule({ typed, canonical, message });
        return;
      }
      if (!res.ok) {
        setRuleError((await res.text()) || `Framework returned ${res.status}`);
        return;
      }
      setPendingWideRule(null);
      setRuleInput('');
      setRulePreview(null);
      await loadScopeRules();
      await loadHosts();
    } catch (err) {
      setRuleError(err.message);
    } finally {
      setRuleBusy(false);
    }
  };

  const addScopeRule = () => {
    const typed = ruleInput.trim();
    if (!typed) return;
    submitScopeRule(typed, '');
  };

  const removeScopeRule = async (ruleId) => {
    setRuleBusy(true);
    try {
      await fetch(`/api/scope-rules/${ruleId}`, { method: 'DELETE' });
      await loadScopeRules();
      await loadHosts();
    } catch (err) {
      setRuleError(err.message);
    } finally {
      setRuleBusy(false);
    }
  };

  const setHostScope = async (hostList, inScope) => {
    if (!hostList.length) return;
    setHostsBusy(true);
    setHostNotice('');
    try {
      const response = await fetch(`/api/manual-crawl/hosts/${scopeTargetId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hosts: hostList, in_scope: inScope }),
      });
      if (!response.ok) {
        setError('Failed to update scope');
        return;
      }
      await loadHosts();
      setHostNotice(
        `${hostList.length} host${hostList.length === 1 ? '' : 's'} ${inScope ? 'included in' : 'excluded from'} scope.`
      );
    } catch (err) {
      setError(`Error updating scope: ${err.message}`);
    } finally {
      setHostsBusy(false);
    }
  };

  const promoteHosts = async (hostList) => {
    if (!hostList.length) return;
    setHostsBusy(true);
    setHostNotice('');
    try {
      const response = await fetch(`/api/manual-crawl/hosts/${scopeTargetId}/promote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hosts: hostList }),
      });
      if (!response.ok) {
        setError('Failed to add scope targets');
        return;
      }
      const data = await response.json();
      await loadHosts();
      const parts = [];
      if (data.created_count) parts.push(`${data.created_count} URL target${data.created_count === 1 ? '' : 's'} added`);
      if ((data.skipped || []).length) parts.push(`${data.skipped.length} already in your target list`);
      const failedCount = Object.keys(data.failed || {}).length;
      if (failedCount) parts.push(`${failedCount} failed`);
      setHostNotice(parts.join(', ') || 'Nothing to add.');
    } catch (err) {
      setError(`Error adding scope targets: ${err.message}`);
    } finally {
      setHostsBusy(false);
    }
  };

  const loadOpenedCapture = useCallback(async (captureId) => {
    if (!captureId) return;
    let loaded;
    try {
      const response = await fetch(`/api/manual-crawl/captures/target/${scopeTargetId}?capture=${captureId}`);
      if (!response.ok) throw new Error(`the framework answered ${response.status}`);
      const [row] = await response.json();
      if (!row) throw new Error('the request is no longer stored');
      loaded = { post_data: row.post_data, response_body: row.response_body };
    } catch (err) {
      loaded = { body_error: err.message };
    }
    setOpenedCaptures((prev) => ({ ...prev, [captureId]: loaded }));
  }, [scopeTargetId]);

  const loadSessionCaptures = async (sessionId) => {
    setLoading(true);
    try {
      const response = await fetch(`/api/manual-crawl/captures/${sessionId}?bodies=false`);
      if (response.ok) {
        const data = await response.json();
        setCaptures(groupCapturesByEndpoint(data || []));
        setActiveTab('endpoints');
      }
    } catch (err) {
      setError(`Error loading captures: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  const directCaptures = useMemo(() => captures.filter((c) => c.is_direct), [captures]);
  const adjacentCaptures = useMemo(() => captures.filter((c) => !c.is_direct), [captures]);
  const visibleCaptures = useMemo(
    () => (scopeFilter === 'direct' ? directCaptures : scopeFilter === 'adjacent' ? adjacentCaptures : captures),
    [scopeFilter, directCaptures, adjacentCaptures, captures]
  );

  const droppedHosts = useMemo(() => {
    return sessions.reduce((acc, session) => {
      Object.entries(session.observed_out_of_scope || {}).forEach(([host, count]) => {
        acc[host] = (acc[host] || 0) + count;
      });
      return acc;
    }, {});
  }, [sessions]);

  const promotableHosts = useMemo(
    () => hosts.filter((h) => !h.is_direct && !h.existing_target_id).map((h) => h.host),
    [hosts]
  );
  const excludedHosts = useMemo(
    () => hosts.filter((h) => !h.within_target_domain && !h.in_scope).map((h) => h.host),
    [hosts]
  );

  const endpointColumns = useMemo(
    () => [
      { key: 'method', label: 'Method', type: 'method', accessor: (c) => c.method || 'GET' },
      {
        key: 'scope',
        label: 'Host type',
        type: 'text',
        accessor: (c) => (c.is_direct ? 'Direct' : 'Adjacent'),
        render: (c) => (
          <span className="af-a2-badge is-muted">
            {c.is_direct ? 'Direct' : 'Adjacent'}
          </span>
        ),
      },
      {
        key: 'endpoint',
        label: 'Endpoint',
        type: 'url',
        accessor: (c) => (c.is_direct ? c.endpoint : `${c.__host}${c.endpoint}`),
        searchValue: (c) => `${c.method || ''} ${c.url || ''} ${c.endpoint || ''} ${c.__host || ''} ${c.paramSignature || ''}`,
      },
      {
        key: 'params',
        label: 'Parameters',
        type: 'text',
        mono: true,
        accessor: (c) => {
          const parts = [];
          if (c.get_params && Object.keys(c.get_params).length > 0) {
            parts.push(`?${Object.keys(c.get_params).join(', ')}`);
          }
          if (c.post_params && Object.keys(c.post_params).length > 0) {
            parts.push(`body: ${Object.keys(c.post_params).join(', ')}`);
          } else if (c.has_post_data) {
            parts.push(`body: ${c.body_type || 'raw'}`);
          }
          return parts.join(' ') || '-';
        },
      },
      {
        key: 'status_code',
        label: 'Status',
        type: 'status-code',
        accessor: (c) => (c.status_code ? Number(c.status_code) : null),
      },
      {
        key: 'timestamp',
        label: 'Captured',
        type: 'timestamp',
        accessor: (c) => c.timestamp || '',
      },
    ],
    []
  );

  const endpointDetail = useMemo(
    () => ({
      ariaLabel: 'Captured request details',
      render: (listed) => {
        const capture = { ...listed, ...openedCaptures[listed.id] };
        const curlCmd = buildCurl(capture);
        const facts = [
          { label: 'Method', value: capture.method || 'GET', mono: true },
          { label: 'Status', value: capture.error ? capture.error : <HttpStatusCode code={capture.status_code} /> },
          { label: 'Host', value: capture.__host || '-', mono: true },
          { label: 'Host type', value: capture.is_direct ? 'Direct' : 'Adjacent' },
          { label: 'Duration', value: capture.duration_ms > 0 ? `${capture.duration_ms} ms` : '-' },
          { label: 'Captured', value: capture.timestamp ? formatTimestamp(capture.timestamp) : '-' },
        ];

        const sections = [
          {
            key: 'request',
            type: 'http-request',
            title: 'Raw HTTP request',
            content: buildRawRequest(capture),
            curl: curlCmd,
          },
          {
            key: 'response',
            type: 'http-response',
            title: 'Raw HTTP response',
            content: buildRawResponse(capture),
          },
        ];

        if (capture.redirect_chain && capture.redirect_chain.length > 0) {
          sections.push({
            key: 'redirects',
            type: 'url-list',
            title: 'Redirect chain',
            content: capture.redirect_chain.map((hop) => `${hop.statusCode} ${hop.location}`),
          });
        }

        const allFields = [
          { label: 'Full URL', value: capture.url },
          { label: 'GraphQL operation', value: capture.graphql_operation },
          { label: 'Resource type', value: capture.resource_type },
          { label: 'Initiator', value: capture.initiator },
          { label: 'Body type', value: capture.body_type },
          { label: 'Sources', value: (capture.sources || []).join(', ') },
        ].filter((f) => f.value);

        return {
          title: `${capture.method || 'GET'} ${capture.endpoint || capture.url}`,
          facts,
          sections,
          allFields,
          footer: (
            <Button
              tier="secondary"
              size="sm"
              icon="bi-terminal"
              onClick={async () => {
                try {
                  await navigator.clipboard?.writeText(curlCmd);
                  showToast('Copied curl command', 'success');
                } catch {
                  showToast('Could not copy curl command', 'warning');
                }
              }}
            >
              Copy as curl
            </Button>
          ),
        };
      },
    }),
    [openedCaptures]
  );

  const hostColumns = useMemo(
    () => [
      { key: 'host', label: 'Host', type: 'host', accessor: (h) => h.host },
      { key: 'requests', label: 'Requests', type: 'count', accessor: (h) => h.requests ?? 0 },
      { key: 'endpoints', label: 'Endpoints', type: 'count', accessor: (h) => h.endpoints ?? 0 },
      {
        key: 'relation',
        label: 'Relation',
        type: 'text',
        accessor: (h) => (h.is_direct ? 'Direct' : 'Adjacent'),
        render: (h) => <span className="af-a2-badge is-muted">{h.is_direct ? 'Direct' : 'Adjacent'}</span>,
      },
      {
        key: 'scope',
        label: 'Scope',
        type: 'text',
        accessor: (h) => (h.within_target_domain ? 'always in scope' : (h.in_scope ? 'in scope' : 'excluded')),
        render: (h) => (
          <span className={`af-a2-badge ${h.within_target_domain || h.in_scope ? 'is-success' : 'is-danger'}`}>
            {h.within_target_domain ? 'Always in scope' : (h.in_scope ? 'In scope' : 'Excluded')}
          </span>
        ),
      },
    ],
    []
  );

  const sessionColumns = useMemo(
    () => [
      {
        key: 'status',
        label: 'Status',
        type: 'text',
        accessor: (s) => (s.status === 'active' ? (s.is_live ? 'recording' : 'stalled') : s.status),
        render: (s) => {
          const label = s.status === 'active' ? (s.is_live ? 'recording' : 'stalled') : s.status;
          const tone = s.status === 'failed' ? 'danger' : (label === 'recording' ? 'success' : 'muted');
          return <span className={`af-a2-badge is-${tone}`}>{label}</span>;
        },
      },
      { key: 'target_url', label: 'Target URL', type: 'url', accessor: (s) => s.target_url || '' },
      { key: 'request_count', label: 'Requests', type: 'count', accessor: (s) => s.request_count || 0 },
      { key: 'endpoint_count', label: 'Endpoints', type: 'count', accessor: (s) => s.endpoint_count || 0 },
      { key: 'started_at', label: 'Started', type: 'timestamp', accessor: (s) => s.started_at || '' },
    ],
    []
  );

  const tabs = [
    { key: 'endpoints', label: 'Endpoints', count: captures.length },
    { key: 'hosts', label: 'Hosts', count: hosts.length },
    { key: 'sessions', label: 'Sessions', count: sessions.length },
  ];

  const droppedCount = Object.keys(droppedHosts).length;

  return (
    <AppModal
      show={show}
      onHide={onHide}
      size="xl"
      title="Manual crawling results"
      lead="Captured browser endpoints, observed hosts, scope rules, and recording sessions"
      headerActions={
        <Button
          tier="ghost"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh manual crawl results"
          title="Refresh manual crawl results"
          disabled={loading}
          onClick={handleRefresh}
        />
      }
      tabs={<Tabs tabs={tabs} active={activeTab} onChange={setActiveTab} />}
      closeInFooter
      footerMeta={footerMeta}
    >
      <div className="d-flex flex-column gap-3">
        {error && <Callout tone="danger" compact>{error}</Callout>}

        {droppedCount > 0 && (
          <details className="af-a2-card">
            <summary style={{ cursor: 'pointer', fontSize: 'var(--font-size-13)', color: 'var(--warning-text)' }}>
              Traffic was seen on {formatCount(droppedCount)} out-of-scope host{droppedCount === 1 ? '' : 's'} and not captured
            </summary>
            <div className="mt-2 d-flex flex-column gap-2">
              <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                If the application API is among these hosts, add it in the extension popup under Scope and record again.
              </div>
              <div className="d-flex flex-wrap gap-2" style={{ maxHeight: '14rem', overflow: 'auto' }}>
                {Object.entries(droppedHosts)
                  .sort((a, b) => b[1] - a[1])
                  .map(([host, count]) => (
                    <span key={host} className="af-a2-badge is-warning">
                      {host} ({count})
                    </span>
                  ))}
              </div>
            </div>
          </details>
        )}

        {activeTab === 'endpoints' && (
          <div className="d-flex flex-column gap-3">
            <DataTable
              tableId="manual-crawl-endpoints"
              noun={{ one: 'endpoint', many: 'endpoints' }}
              rows={visibleCaptures}
              columns={endpointColumns}
              columnCap={6}
              density="user"
              status={loading ? 'loading' : 'ready'}
              rowKey={(c) => c.id}
              filter={{
                preset: 'faceted',
                placeholder: 'Filter endpoints, hosts, methods or parameters\u2026 (-term to exclude)',
                createAction: (
                  <SegmentedControl
                    ariaLabel="Host scope"
                    value={scopeFilter}
                    onChange={setScopeFilter}
                    options={[
                      { value: 'all', label: `All (${captures.length})` },
                      { value: 'direct', label: `Direct (${directCaptures.length})` },
                      { value: 'adjacent', label: `Adjacent (${adjacentCaptures.length})` },
                    ]}
                  />
                ),
                hasActiveFilters: scopeFilter !== 'all',
              }}
              hasExternalFilters={scopeFilter !== 'all'}
              onClearExternalFilters={() => setScopeFilter('all')}
              detail={endpointDetail}
              onActiveKeyChange={loadOpenedCapture}
              rowActions={standardRowActions({ copy: (c) => c.url, url: (c) => c.url })}
              copyAccessor={(c) => c.url}
              exportFilename="manual-crawl-endpoints"
              onFooterMetaChange={setFooterMeta}
              empty={{
                title: 'No endpoints captured yet',
                description: 'Start the Chrome extension and record traffic to see captured endpoints here.',
              }}
            />

            {captures.length === 0 && allSessions.length > 0 && (
              <Callout tone="info" compact>
                Found {countOf(allSessions.length, 'sessions')} recorded for other targets.
              </Callout>
            )}
          </div>
        )}

        {activeTab === 'hosts' && (
          <div className="d-flex flex-column gap-3">
            {scopeDescription && !rulesActive && (
              <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                Current scan boundary: <code className="af-mono" style={{ color: 'var(--text)' }}>{scopeDescription}</code>
              </div>
            )}

            <details className="af-a2-card">
              <summary style={{ cursor: 'pointer', fontSize: 'var(--font-size-13)', fontWeight: 'var(--font-weight-semibold)' }}>
                Scope rules ({scopeRules.length}){rulesActive ? ' - in force' : ''}
              </summary>
              <div className="mt-3 d-flex flex-column gap-2">
                {rulesActive && (
                  <Callout tone="warning" compact>
                    Rules are the whole boundary. Per-host toggles below are not consulted while any rule exists.
                  </Callout>
                )}

                {scopeRules.length === 0 ? (
                  <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                    No rules. The host list below is the boundary.
                  </div>
                ) : (
                  <div className="d-flex flex-column gap-2">
                    {scopeRules.map((rule) => (
                      <div key={rule.id} className="d-flex align-items-start gap-2">
                        <span className={`af-a2-badge ${rule.effect === 'deny' ? 'is-danger' : 'is-muted'}`}>
                          {rule.effect === 'deny' ? 'DENY' : 'ALLOW'}
                        </span>
                        <div className="flex-grow-1">
                          <div style={{ fontSize: 'var(--font-size-13)' }}>{rule.sentence}</div>
                          <code className="af-mono" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                            {rule.canonical}
                          </code>
                          {rule.blast === 'wide' && <span className="af-a2-badge is-warning ms-2">wide</span>}
                        </div>
                        <Button
                          tier="ghost"
                          size="sm"
                          icon="bi-x-lg"
                          aria-label={`Remove rule ${rule.canonical}`}
                          disabled={ruleBusy}
                          onClick={() => removeScopeRule(rule.id)}
                        />
                      </div>
                    ))}
                  </div>
                )}

                <div className="d-flex gap-2">
                  <input
                    type="text"
                    className="af-filter-search-input"
                    style={{ paddingLeft: 'var(--space-3)' }}
                    placeholder="e.g. *.example.com, =api.example.com, ~jivo within acme.io, !cdn.example.com"
                    value={ruleInput}
                    disabled={ruleBusy}
                    onChange={(e) => {
                      setRuleInput(e.target.value);
                      setRuleError('');
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        addScopeRule();
                      }
                    }}
                  />
                  <Button tier="primary" size="sm" disabled={ruleBusy || !ruleInput.trim()} onClick={addScopeRule}>
                    {ruleBusy ? <Spin size={14} /> : 'Add'}
                  </Button>
                </div>

                {pendingWideRule && (
                  <InlineConfirm
                    open
                    tone="primary"
                    title="Add wide scope rule?"
                    body={pendingWideRule.message}
                    confirmLabel="Add rule"
                    pending={ruleBusy}
                    onConfirm={() => submitScopeRule(pendingWideRule.typed, pendingWideRule.canonical)}
                    onCancel={() => {
                      setPendingWideRule(null);
                      setRuleError('Not added. Add "within <domain>" to bound it.');
                    }}
                  />
                )}

                {ruleError && <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--danger-text)' }}>{ruleError}</div>}

                {rulePreview && !rulePreview.ok && (
                  <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--danger-text)' }}>{rulePreview.error}</div>
                )}
                {rulePreview && rulePreview.ok && (
                  <div style={{ fontSize: 'var(--font-size-12)', color: rulePreview.rule.blast === 'wide' ? 'var(--warning-text)' : 'var(--info-text)' }}>
                    {rulePreview.rule.sentence}
                    {rulePreview.newly_allowed?.length > 0 && (
                      <div className="mt-1">Adds {summarizeHosts(rulePreview.newly_allowed)}</div>
                    )}
                    {rulePreview.newly_denied?.length > 0 && (
                      <div className="mt-1" style={{ color: 'var(--warning-text)' }}>
                        Removes {summarizeHosts(rulePreview.newly_denied)}
                      </div>
                    )}
                    {rulePreview.warning && <div className="mt-1">{rulePreview.warning}</div>}
                  </div>
                )}
              </div>
            </details>

            {hostNotice && <Callout tone="info" compact>{hostNotice}</Callout>}

            <div className="d-flex flex-wrap gap-2">
              <Button
                tier="secondary"
                size="sm"
                disabled={hostsBusy || promotableHosts.length === 0}
                onClick={() => promoteHosts(promotableHosts)}
              >
                Add all adjacent as URL targets ({promotableHosts.length})
              </Button>
              <Button
                tier="secondary"
                size="sm"
                disabled={hostsBusy || rulesActive || excludedHosts.length === 0}
                onClick={() => setHostScope(excludedHosts, true)}
              >
                Include all in scope ({excludedHosts.length})
              </Button>
            </div>

            <DataTable
              tableId="manual-crawl-hosts"
              noun={{ one: 'host', many: 'hosts' }}
              rows={hosts}
              columns={hostColumns}
              columnCap={5}
              density="user"
              rowKey={(h) => h.host}
              rowActions={(h) => {
                const items = [
                  { key: 'copy', label: 'Copy value', icon: 'bi-clipboard', copyText: h.host },
                ];
                if (!h.within_target_domain && !rulesActive) {
                  items.push({
                    key: 'toggle-scope',
                    label: h.in_scope ? 'Exclude from scope' : 'Include in scope',
                    icon: h.in_scope ? 'bi-dash-circle' : 'bi-plus-circle',
                    onSelect: () => setHostScope([h.host], !h.in_scope),
                  });
                }
                if (!h.existing_target_id) {
                  items.push({
                    key: 'promote',
                    label: 'Add as URL target',
                    icon: 'bi-bullseye',
                    onSelect: () => promoteHosts([h.host]),
                  });
                }
                return items;
              }}
              copyAccessor={(h) => h.host}
              exportFilename="manual-crawl-hosts"
              onFooterMetaChange={setFooterMeta}
              empty={{
                title: 'No hosts recorded yet',
                description: 'Record a session with the browser extension first.',
              }}
            />
          </div>
        )}

        {activeTab === 'sessions' && (
          <DataTable
            tableId="manual-crawl-sessions"
            noun={{ one: 'session', many: 'sessions' }}
            rows={sessions}
            columns={sessionColumns}
            columnCap={5}
            density="user"
            rowKey={(s) => s.id}
            onRowClick={(s) => loadSessionCaptures(s.id)}
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No capture sessions yet',
              description: 'Start a recording session from the Chrome extension to populate this list.',
            }}
          />
        )}
      </div>
    </AppModal>
  );
};

export default ManualCrawlResultsModal;
