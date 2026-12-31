import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  DataTable,
  HttpStatusCode,
  MetricGrid,
  OlderRunNote,
  StatusPill,
  Tabs,
  showToast,
  standardRowActions,
} from '../components/ui';
import { renderServerUrl } from '../components/NoLongerLive';
import { buildMetadataSections } from './MetaDataModal';
import { urlTargetKey } from '../data/targetTypes';
import { addChildScopeTarget } from '../utils/addChildTarget';
import { formatBytes, formatCount, formatRelativeTime } from '../utils/formatters';

function statusBucket(code) {
  const num = Number(code);
  if (!Number.isFinite(num) || num <= 0) return 'no_response';
  if (num >= 200 && num < 300) return '2xx';
  if (num >= 300 && num < 400) return '3xx';
  if (num >= 400 && num < 500) return '4xx';
  if (num >= 500 && num < 600) return '5xx';
  return 'no_response';
}

function getSafeString(val) {
  if (!val) return '';
  if (typeof val === 'object' && 'String' in val) return val.String || '';
  return String(val);
}

function parseArrayField(raw) {
  if (!raw) return [];
  if (Array.isArray(raw)) return raw;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return raw.split(',').map((s) => s.trim()).filter(Boolean);
    }
  }
  return [];
}

const scoreOf = (row) => (Number.isFinite(row?.roi_score) ? row.roi_score : null);

const LiveWebServersResultsModal = ({
  show,
  onHide,
  activeTarget,
  consolidatedNetworkRanges = [],
  mostRecentIPPortScan,
  onPopulateBurp,
}) => {
  const [activeTab, setActiveTab] = useState('live-servers');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [liveWebServers, setLiveWebServers] = useState([]);
  const [discoveredIPs, setDiscoveredIPs] = useState([]);
  const [scanData, setScanData] = useState(null);
  const [metadataResults, setMetadataResults] = useState([]);
  const [metadataLoading, setMetadataLoading] = useState(false);
  const [metadataError, setMetadataError] = useState('');
  const [existingScopeTargets, setExistingScopeTargets] = useState([]);
  const [addingUrls, setAddingUrls] = useState(() => new Set());
  const [footerMeta, setFooterMeta] = useState('');

  // Filters for Live web servers tab
  const [statusFilter, setStatusFilter] = useState('');
  const [portFilter, setPortFilter] = useState('');
  const [protocolFilter, setProtocolFilter] = useState('');
  const [techFilter, setTechFilter] = useState('');

  const scanId = mostRecentIPPortScan?.scan_id;

  const fetchExistingScopeTargets = useCallback(async () => {
    try {
      const response = await fetch('/api/scopetarget/read');
      if (response.ok) {
        const data = await response.json();
        setExistingScopeTargets(Array.isArray(data) ? data : []);
      }
    } catch {
      // Non-blocking
    }
  }, []);

  const fetchIPPortScanData = useCallback(async () => {
    if (!scanId) return;
    setLoading(true);
    setError('');
    try {
      const [scanRes, webRes, ipRes] = await Promise.all([
        fetch(`/api/ip-port-scan/status/${scanId}`),
        fetch(`/api/ip-port-scan/${scanId}/live-web-servers`),
        fetch(`/api/ip-port-scan/${scanId}/discovered-ips`),
      ]);
      if (scanRes.ok) setScanData(await scanRes.json());
      if (webRes.ok) {
        const data = await webRes.json();
        setLiveWebServers(Array.isArray(data) ? data : []);
      }
      if (ipRes.ok) {
        const data = await ipRes.json();
        setDiscoveredIPs(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      setError(err.message || 'Failed to load IP/port scan data');
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  const fetchMetadataData = useCallback(async () => {
    if (!scanId) return;
    setMetadataLoading(true);
    setMetadataError('');
    try {
      const res = await fetch(`/api/ip-port-scan/${scanId}/metadata-results`);
      if (!res.ok) throw new Error('Could not load the metadata results.');
      const data = await res.json();
      setMetadataResults(Array.isArray(data) ? data : []);
    } catch (err) {
      setMetadataError(err.message || 'Could not load the metadata results.');
    } finally {
      setMetadataLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    if (show && scanId) {
      fetchIPPortScanData();
      fetchMetadataData();
      fetchExistingScopeTargets();
    }
  }, [show, scanId, fetchIPPortScanData, fetchMetadataData, fetchExistingScopeTargets]);

  const existingUrlSet = useMemo(() => {
    const s = new Set();
    for (const t of existingScopeTargets) {
      if (t.type === 'URL' && t.scope_target) s.add(urlTargetKey(t.scope_target));
    }
    return s;
  }, [existingScopeTargets]);

  const handleAddAsScopeTarget = async (server) => {
    if (!server?.url || addingUrls.has(server.url)) return;
    if (existingUrlSet.has(urlTargetKey(server.url))) {
      showToast(`${server.url} is already a URL scope target`, 'info');
      return;
    }
    setAddingUrls((prev) => new Set(prev).add(server.url));
    try {
      const added = await addChildScopeTarget({
        parentId: activeTarget?.id || null,
        type: 'URL',
        value: server.url,
      });
      await fetchExistingScopeTargets();
      if (added) showToast(`Added ${server.url} as a URL scope target`, 'success');
      else showToast(`${server.url} is already a URL scope target`, 'info');
    } catch (err) {
      showToast(`Failed to add ${server.url} as scope target: ${err.message}`, 'danger');
    } finally {
      setAddingUrls((prev) => {
        const next = new Set(prev);
        next.delete(server.url);
        return next;
      });
    }
  };

  const normalizedServers = useMemo(
    () =>
      liveWebServers.map((s, idx) => ({
        ...s,
        __key: s.id || `${s.url || s.ip_address}-${s.port || ''}-${idx}`,
        __status: s.status_code ? Number(s.status_code) : null,
        __tech: parseArrayField(s.technologies),
        __protocol: String(s.protocol || (String(s.url || '').startsWith('https') ? 'https' : 'http')).toLowerCase(),
        __port: s.port ? Number(s.port) : null,
      })),
    [liveWebServers]
  );

  const serverStatusCounts = useMemo(() => {
    const counts = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
    for (const s of normalizedServers) {
      const b = statusBucket(s.__status);
      if (counts[b] !== undefined) counts[b] += 1;
    }
    return counts;
  }, [normalizedServers]);

  const portOptions = useMemo(() => {
    const counts = new Map();
    for (const s of normalizedServers) {
      if (s.__port) {
        const p = String(s.__port);
        counts.set(p, (counts.get(p) || 0) + 1);
      }
    }
    return [
      { value: '', label: 'All ports' },
      ...[...counts.entries()]
        .sort((a, b) => Number(a[0]) - Number(b[0]))
        .map(([p, c]) => ({ value: p, label: `Port ${p}`, count: c })),
    ];
  }, [normalizedServers]);

  const protocolOptions = useMemo(() => {
    const counts = new Map();
    for (const s of normalizedServers) {
      if (s.__protocol) counts.set(s.__protocol, (counts.get(s.__protocol) || 0) + 1);
    }
    return [
      { value: '', label: 'All protocols' },
      ...[...counts.entries()]
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([p, c]) => ({ value: p, label: p.toUpperCase(), count: c })),
    ];
  }, [normalizedServers]);

  const techOptions = useMemo(() => {
    const counts = new Map();
    for (const s of normalizedServers) {
      for (const t of s.__tech) {
        counts.set(t, (counts.get(t) || 0) + 1);
      }
    }
    return [
      { value: '', label: 'All technologies' },
      ...[...counts.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([t, c]) => ({ value: t, label: t, count: c })),
    ];
  }, [normalizedServers]);

  const filteredServers = useMemo(() => {
    return normalizedServers.filter((s) => {
      if (statusFilter && statusBucket(s.__status) !== statusFilter) return false;
      if (portFilter && String(s.__port || '') !== portFilter) return false;
      if (protocolFilter && s.__protocol !== protocolFilter) return false;
      if (techFilter && !s.__tech.includes(techFilter)) return false;
      return true;
    });
  }, [normalizedServers, statusFilter, portFilter, protocolFilter, techFilter]);

  const clearServerFilters = () => {
    setStatusFilter('');
    setPortFilter('');
    setProtocolFilter('');
    setTechFilter('');
  };

  const serverColumns = useMemo(
    () => [
      {
        key: 'url',
        label: 'URL',
        type: 'url',
        accessor: (r) => r.url || '',
        searchValue: (r) => `${r.url || ''} ${r.hostname || ''} ${r.ip_address || ''} ${r.title || ''} ${r.__tech.join(' ')}`,
      },
      {
        key: 'status',
        label: 'Status',
        type: 'status-code',
        accessor: (r) => r.__status,
      },
      {
        key: 'title',
        label: 'Title',
        type: 'text',
        accessor: (r) => r.title || '',
      },
      {
        key: 'port',
        label: 'Port',
        type: 'count',
        accessor: (r) => r.__port,
      },
      {
        key: 'protocol',
        label: 'Protocol',
        type: 'text',
        mono: true,
        accessor: (r) => r.__protocol,
      },
      {
        key: 'technologies',
        label: 'Technologies',
        type: 'tags',
        accessor: (r) => r.__tech,
      },
      {
        key: 'ip_address',
        label: 'IP address',
        type: 'ip',
        defaultHidden: true,
        accessor: (r) => r.ip_address || '',
      },
      {
        key: 'hostname',
        label: 'Hostname',
        type: 'host',
        defaultHidden: true,
        accessor: (r) => r.hostname || '',
      },
      {
        key: 'server_header',
        label: 'Server',
        type: 'text',
        defaultHidden: true,
        accessor: (r) => r.server_header || r.webserver || '',
      },
      {
        key: 'content_length',
        label: 'Content length',
        type: 'bytes',
        defaultHidden: true,
        accessor: (r) => r.content_length ?? null,
      },
    ],
    []
  );

  const rangeColumns = useMemo(
    () => [
      { key: 'cidr_block', label: 'CIDR block', type: 'cidr', accessor: (r) => r.cidr_block || r.cidr || '' },
      { key: 'asn', label: 'ASN', type: 'text', mono: true, accessor: (r) => r.asn || '' },
      { key: 'organization', label: 'Organization', type: 'text', accessor: (r) => r.organization || '' },
      { key: 'country', label: 'Country', type: 'text', accessor: (r) => r.country || '' },
      {
        key: 'source',
        label: 'Source',
        type: 'tags',
        accessor: (r) => (r.source ? String(r.source).split(',').map((s) => s.trim()).filter(Boolean) : []),
      },
      { key: 'scan_type', label: 'Scan type', type: 'text', accessor: (r) => r.scan_type || '' },
      { key: 'description', label: 'Description', type: 'text', defaultHidden: true, accessor: (r) => r.description || '' },
    ],
    []
  );

  const ipColumns = useMemo(
    () => [
      { key: 'ip_address', label: 'IP address', type: 'ip', accessor: (r) => r.ip_address || '' },
      { key: 'hostname', label: 'Hostname', type: 'host', accessor: (r) => r.hostname || '' },
      { key: 'open_ports', label: 'Open ports', type: 'tags', accessor: (r) => (r.open_ports || []).map(String) },
      { key: 'network_range', label: 'Network range', type: 'cidr', accessor: (r) => r.network_range || '' },
      {
        key: 'ping_time_ms',
        label: 'Ping',
        type: 'duration',
        defaultHidden: true,
        accessor: (r) => (r.ping_time_ms !== undefined && r.ping_time_ms !== null ? Number(r.ping_time_ms) : null),
      },
      { key: 'discovered_at', label: 'Discovered', type: 'timestamp', accessor: (r) => r.discovered_at || r.created_at || '' },
    ],
    []
  );

  const scored = metadataResults.some((r) => scoreOf(r) !== null);
  const metadataColumns = useMemo(
    () => [
      { key: 'url', label: 'URL', type: 'url', accessor: (r) => r.url || '', render: renderServerUrl },
      ...(scored ? [{ key: 'score', label: 'Score', type: 'score', accessor: (r) => scoreOf(r) }] : []),
      { key: 'status', label: 'Status', type: 'status-code', accessor: (r) => (r.status_code ? Number(r.status_code) : null) },
      { key: 'title', label: 'Title', type: 'text', accessor: (r) => getSafeString(r.title) },
      { key: 'webserver', label: 'Server', type: 'text', accessor: (r) => getSafeString(r.webserver || r.web_server) },
      { key: 'technologies', label: 'Technologies', type: 'tags', accessor: (r) => parseArrayField(r.technologies) },
      { key: 'content_length', label: 'Content length', type: 'bytes', accessor: (r) => r.content_length ?? null },
    ],
    [scored]
  );

  const metadataDetail = useMemo(
    () => ({
      ariaLabel: 'Metadata details',
      render: (item) => {
        const facts = [
          { label: 'URL', value: item.url || '-', mono: true },
          { label: 'Status', value: <HttpStatusCode code={item.status_code} /> },
          ...(scoreOf(item) === null ? [] : [{ label: 'Score', value: String(scoreOf(item)), mono: true }]),
          { label: 'Title', value: getSafeString(item.title) || '-' },
          { label: 'Server', value: getSafeString(item.webserver || item.web_server) || '-' },
          { label: 'Content length', value: item.content_length ? formatBytes(item.content_length) : '-' },
        ];
        return {
          title: item.url || 'Server metadata',
          facts,
          sections: buildMetadataSections(item),
          allFields: Object.entries(item)
            .filter(([k]) => !k.startsWith('__') && k !== 'http_response_headers' && k !== 'screenshot')
            .map(([label, value]) => ({ label, value })),
        };
      },
    }),
    []
  );

  const tabs = [
    { key: 'network-ranges', label: 'Network ranges', count: consolidatedNetworkRanges.length },
    { key: 'discovered-ips', label: 'Discovered IPs', count: discoveredIPs.length },
    { key: 'live-servers', label: 'Live web servers', count: normalizedServers.length },
    { key: 'metadata', label: 'Metadata', count: metadataResults.length },
  ];

  const leadParts = [];
  if (activeTarget?.scope_target) leadParts.push(activeTarget.scope_target);
  if (scanData?.created_at || mostRecentIPPortScan?.created_at) {
    leadParts.push(`ran ${formatRelativeTime(scanData?.created_at || mostRecentIPPortScan?.created_at)}`);
  }

  return (
    <AppModal
      show={show}
      onHide={onHide}
      size="xl"
      title="IP and port scan results"
      lead={leadParts.join(' \u00b7 ') || 'Network ranges, discovered IPs, live web servers, and metadata'}
      status={
        (scanData?.status || mostRecentIPPortScan?.status) ? (
          <StatusPill status={scanData?.status || mostRecentIPPortScan?.status} />
        ) : null
      }
      tabs={<Tabs tabs={tabs} active={activeTab} onChange={setActiveTab} />}
      tools={
        <MetricGrid
          metrics={[
            { label: 'Network ranges', value: formatCount(consolidatedNetworkRanges.length) },
            { label: 'Discovered IPs', value: formatCount(discoveredIPs.length) },
            { label: 'Live web servers', value: formatCount(normalizedServers.length) },
            { label: 'Metadata records', value: formatCount(metadataResults.length) },
          ]}
        />
      }
      closeInFooter
      footerMeta={footerMeta}
    >
      <OlderRunNote run={mostRecentIPPortScan} />
      {activeTab === 'network-ranges' && (
        <DataTable
          tableId="ip-port-network-ranges"
          noun={{ one: 'network range', many: 'network ranges' }}
          rows={consolidatedNetworkRanges}
          columns={rangeColumns}
          columnCap={6}
          filter={{ preset: 'simple', placeholder: 'Filter network ranges\u2026 (-term to exclude)' }}
          rowKey={(r, i) => r.id || `${r.cidr_block || r.cidr}-${i}`}
          rowActions={standardRowActions({ copy: (r) => r.cidr_block || r.cidr })}
          copyAccessor={(r) => r.cidr_block || r.cidr}
          exportFilename="consolidated-network-ranges"
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No consolidated network ranges yet',
            description: 'Consolidate network ranges from Amass Intel and Metabigor first.',
          }}
        />
      )}

      {activeTab === 'discovered-ips' && (
        <DataTable
          tableId="ip-port-discovered-ips"
          noun={{ one: 'IP address', many: 'IP addresses' }}
          rows={discoveredIPs}
          columns={ipColumns}
          columnCap={5}
          filter={{ preset: 'simple', placeholder: 'Filter IP addresses\u2026 (-term to exclude)' }}
          status={loading ? 'loading' : (error ? 'error' : 'ready')}
          error={error}
          onRetry={fetchIPPortScanData}
          rowKey={(r, i) => r.id || `${r.ip_address}-${i}`}
          rowActions={standardRowActions({ copy: (r) => r.ip_address })}
          copyAccessor={(r) => r.ip_address}
          exportFilename="discovered-ips"
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No discovered IPs yet',
            description: 'Run an IP and port scan to discover responsive hosts.',
          }}
        />
      )}

      {activeTab === 'live-servers' && (
        <DataTable
          tableId="ip-port-live-servers"
          noun={{ one: 'live web server', many: 'live web servers' }}
          rows={filteredServers}
          columns={serverColumns}
          columnCap={6}
          density="user"
          selectable
          status={loading ? 'loading' : (error ? 'error' : 'ready')}
          error={error}
          onRetry={fetchIPPortScanData}
          rowKey={(r) => r.__key}
          initialSort={[{ key: 'status', dir: 'asc' }]}
          filter={{
            preset: 'faceted',
            placeholder: 'Filter live web servers\u2026 (-term to exclude)',
            chips: [
              { key: '2xx', label: '2xx', count: serverStatusCounts['2xx'], pressed: statusFilter === '2xx', onToggle: () => setStatusFilter((v) => (v === '2xx' ? '' : '2xx')) },
              { key: '3xx', label: '3xx', count: serverStatusCounts['3xx'], pressed: statusFilter === '3xx', onToggle: () => setStatusFilter((v) => (v === '3xx' ? '' : '3xx')) },
              { key: '4xx', label: '4xx', count: serverStatusCounts['4xx'], pressed: statusFilter === '4xx', onToggle: () => setStatusFilter((v) => (v === '4xx' ? '' : '4xx')) },
              { key: '5xx', label: '5xx', count: serverStatusCounts['5xx'], pressed: statusFilter === '5xx', onToggle: () => setStatusFilter((v) => (v === '5xx' ? '' : '5xx')) },
            ],
            facets: [
              { key: 'port', label: 'Port', kind: 'select', value: portFilter, onChange: setPortFilter, options: portOptions },
              { key: 'protocol', label: 'Protocol', kind: 'select', value: protocolFilter, onChange: setProtocolFilter, options: protocolOptions },
              { key: 'technology', label: 'Technology', kind: 'select', value: techFilter, onChange: setTechFilter, options: techOptions },
            ],
            hasActiveFilters: Boolean(statusFilter || portFilter || protocolFilter || techFilter),
          }}
          hasExternalFilters={Boolean(statusFilter || portFilter || protocolFilter || techFilter)}
          onClearExternalFilters={clearServerFilters}
          bulkActions={(selectedRows) => (
            <>
              <Button
                tier="secondary"
                size="sm"
                icon="bi-clipboard"
                onClick={async () => {
                  const urls = selectedRows.map((r) => r.url).filter(Boolean).join('\n');
                  try {
                    await navigator.clipboard.writeText(urls);
                    showToast(`Copied ${formatCount(selectedRows.length)} URLs`, 'success');
                  } catch {
                    showToast('Could not copy URLs', 'warning');
                  }
                }}
              >
                Copy URLs
              </Button>
              {onPopulateBurp && (
                <Button
                  tier="secondary"
                  size="sm"
                  icon="bi-send"
                  onClick={() => {
                    const urls = selectedRows.map((r) => r.url).filter(Boolean);
                    if (urls.length > 0) onPopulateBurp(urls);
                  }}
                >
                  Send to URL populator
                </Button>
              )}
            </>
          )}
          rowActions={standardRowActions({
            copy: (r) => r.url,
            url: (r) => r.url,
            onAddScopeTarget: handleAddAsScopeTarget,
          })}
          copyAccessor={(r) => r.url}
          exportFilename="live-web-servers"
          extraActions={
            onPopulateBurp
              ? (shownRows) => shownRows.length > 0 && (
                  <Button
                    tier="secondary"
                    size="sm"
                    icon="bi-send"
                    onClick={() => {
                      const urls = shownRows.map((r) => r.url).filter(Boolean);
                      if (urls.length > 0) onPopulateBurp(urls);
                    }}
                  >
                    Send to URL populator
                  </Button>
                )
              : null
          }
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No live web servers yet',
            description: 'Run an IP and port scan to find live HTTP and HTTPS services.',
          }}
        />
      )}

      {activeTab === 'metadata' && (
        <DataTable
          tableId="ip-port-metadata"
          noun={{ one: 'metadata record', many: 'metadata records' }}
          rows={metadataResults}
          columns={metadataColumns}
          columnCap={7}
          density="user"
          filter={{ preset: 'simple', placeholder: 'Filter URLs, titles, servers or technologies\u2026 (-term to exclude)' }}
          status={metadataLoading ? 'loading' : (metadataError ? 'error' : 'ready')}
          error={metadataError}
          onRetry={fetchMetadataData}
          rowKey={(r, i) => r.id || `${r.url}-${i}`}
          detail={metadataDetail}
          rowActions={standardRowActions({ copy: (r) => r.url, url: (r) => r.url })}
          copyAccessor={(r) => r.url}
          exportFilename="ip-port-metadata"
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No metadata captured yet',
            description: 'Capture metadata on discovered live web servers to inspect headers and technologies.',
          }}
        />
      )}
    </AppModal>
  );
};

export default LiveWebServersResultsModal;
