import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  HttpStatusCode,
  SegmentedControl,
  Tabs,
  showToast,
  standardRowActions,
} from '../components/ui';
import { NotInScopeTag } from '../components/NotInScope';
import { useScopeRules } from '../components/ScopeRules';
import ManualCrawlHosts from './ManualCrawlHosts';
import { countOf, formatTimestamp } from '../utils/formatters';
import { throwIfRefused } from '../utils/scanPolling';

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

const ManualCrawlResultsModal = ({ show, onHide, scopeTargetId, initialTab = 'endpoints' }) => {
  const [sessions, setSessions] = useState([]);
  const [captures, setCaptures] = useState([]);
  const [openedCaptures, setOpenedCaptures] = useState({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState(initialTab);
  const [allSessions, setAllSessions] = useState([]);
  const [scopeFilter, setScopeFilter] = useState('all');
  const [hostList, setHostList] = useState({ hosts: [] });
  const [hostsStatus, setHostsStatus] = useState('loading');
  const [hostsError, setHostsError] = useState('');
  // The hosts that were only found, not recorded, take the server longer. They are read once their tab opens.
  const [withFound, setWithFound] = useState(initialTab === 'hosts');
  const hostsAsked = useRef(0);
  const [scopeRules, loadScopeRules] = useScopeRules(scopeTargetId);
  const [footerMeta, setFooterMeta] = useState('');

  const loadHosts = useCallback(async () => {
    if (!scopeTargetId) return;
    hostsAsked.current += 1;
    const asked = hostsAsked.current;
    try {
      const response = await fetch(`/api/manual-crawl/hosts/${scopeTargetId}${withFound ? '?found=1' : ''}`);
      await throwIfRefused(response);
      const data = await response.json();
      if (asked !== hostsAsked.current) return;
      setHostList({ ...data, hosts: data.hosts || [] });
      setHostsError('');
      setHostsStatus('ready');
    } catch (err) {
      if (asked !== hostsAsked.current) return;
      setHostsError(err.message);
      setHostsStatus('error');
    }
  }, [scopeTargetId, withFound]);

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
    loadScopeRules();
  }, [loadSessions, loadAllSessions, loadAllCaptures, loadScopeRules]);

  useEffect(() => {
    if (show && scopeTargetId) {
      handleRefresh();
    }
  }, [show, scopeTargetId, handleRefresh]);

  useEffect(() => {
    if (show) loadHosts();
  }, [show, loadHosts]);

  const openTab = (tab) => {
    setActiveTab(tab);
    if (tab === 'hosts' && !withFound) {
      setHostsStatus('loading');
      setWithFound(true);
    }
  };

  const { hosts } = hostList;
  const closedHosts = useMemo(() => new Set(hosts.filter((h) => !h.in_scope).map((h) => h.host)), [hosts]);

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
        render: (c) => (
          <span>
            <span className="af-mono" style={{ overflowWrap: 'anywhere' }} title={c.url}>
              {c.is_direct ? c.endpoint : `${c.__host}${c.endpoint}`}
            </span>
            {closedHosts.has(c.__host) && <NotInScopeTag />}
          </span>
        ),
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
    [closedHosts]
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
          onClick={() => {
            handleRefresh();
            loadHosts();
          }}
        />
      }
      tabs={<Tabs tabs={tabs} active={activeTab} onChange={openTab} />}
      closeInFooter
      footerMeta={footerMeta}
    >
      <div className="d-flex flex-column gap-3">
        {error && <Callout tone="danger" compact>{error}</Callout>}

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
          <ManualCrawlHosts
            scopeTargetId={scopeTargetId}
            list={hostList}
            status={hostsStatus}
            error={hostsError}
            onReload={loadHosts}
            scopeRules={scopeRules}
            onRulesChanged={async () => { await loadScopeRules(); await loadHosts(); }}
            onFooterMetaChange={setFooterMeta}
          />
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
