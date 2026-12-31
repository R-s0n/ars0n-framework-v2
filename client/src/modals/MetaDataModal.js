import React, { memo, useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  DataTable,
  HttpStatusCode,
  InlineConfirm,
  MetricGrid,
  StatusPill,
  showToast,
  standardRowActions,
} from '../components/ui';
import { ALL_SERVERS_GONE, NoLongerLiveSwitch, hasOlderData, isNoLongerLive, olderDataSection, renderServerUrl } from '../components/NoLongerLive';
import { calculateROIScore } from '../components/ROIReport';
import { urlTargetKey } from '../data/targetTypes';
import { addChildScopeTarget } from '../utils/addChildTarget';
import { formatBytes, formatCount, formatRelativeTime } from '../utils/formatters';
import { useOptionalWorkspace } from '../workspace/WorkspaceContext';

function getScreenshotSrc(item) {
  if (item?.screenshot) return `data:image/png;base64,${item.screenshot}`;
  if (item?.has_screenshot && item?.id) return `/api/api/target-urls/${item.id}/screenshot`;
  return null;
}

function getSafeString(value) {
  if (!value) return '';
  if (typeof value === 'object' && 'String' in value) return value.String || '';
  return String(value);
}

function getSSLIssues(url) {
  const issues = [];
  if (url?.has_deprecated_tls) issues.push('Deprecated TLS');
  if (url?.has_expired_ssl) issues.push('Expired SSL');
  if (url?.has_mismatched_ssl) issues.push('Mismatched SSL');
  if (url?.has_revoked_ssl) issues.push('Revoked SSL');
  if (url?.has_self_signed_ssl) issues.push('Self-Signed SSL');
  if (url?.has_untrusted_root_ssl) issues.push('Untrusted Root');
  return issues;
}

function parseJsonSafe(raw) {
  if (!raw) return null;
  if (typeof raw === 'object') return raw;
  if (typeof raw === 'string') {
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }
  return null;
}

function extractTechnologies(url) {
  const names = Array.isArray(url?.technologies) ? url.technologies.map(String) : [];
  const findings = Array.isArray(url?.findings_json)
    ? url.findings_json
    : (parseJsonSafe(url?.findings_json) || []);
  if (!Array.isArray(findings)) return names;
  for (const f of findings) {
    const template = f?.info?.name || f?.['template-id'] || (typeof f === 'string' ? f : '');
    const name = [template, f?.['matcher-name']].filter(Boolean).join(': ');
    if (name && !names.includes(name)) names.push(name);
  }
  return names;
}

function extractKatanaUrls(url) {
  const parsed = parseJsonSafe(url?.katana_results);
  if (Array.isArray(parsed)) return parsed.map((u) => (typeof u === 'string' ? u : u?.url || '')).filter(Boolean);
  return [];
}

function extractFfufEndpoints(url) {
  const parsed = parseJsonSafe(url?.ffuf_results);
  if (parsed && Array.isArray(parsed.endpoints)) {
    return parsed.endpoints
      .map((e) => {
        if (typeof e === 'string') return e;
        const path = e?.url || (e?.path ? `/${String(e.path).replace(/^\/+/, '')}` : '');
        const facts = [e?.status, e?.size !== undefined && e?.size !== null ? formatBytes(e.size) : null]
          .filter(Boolean)
          .join(', ');
        return path && facts ? `${path} (${facts})` : path;
      })
      .filter(Boolean);
  }
  return [];
}

function extractDnsEntries(url) {
  const fields = [
    ['A', url?.dns_a_records],
    ['AAAA', url?.dns_aaaa_records],
    ['CNAME', url?.dns_cname_records],
    ['MX', url?.dns_mx_records],
    ['TXT', url?.dns_txt_records],
    ['NS', url?.dns_ns_records],
    ['PTR', url?.dns_ptr_records],
    ['SRV', url?.dns_srv_records],
  ];
  const entries = [];
  for (const [label, raw] of fields) {
    const list = Array.isArray(raw) ? raw : parseJsonSafe(raw);
    if (Array.isArray(list) && list.length > 0) {
      entries.push({ label, value: list.join(', '), mono: true });
    }
  }
  return entries;
}

function statusBucket(code) {
  const num = Number(code);
  if (!Number.isFinite(num) || num <= 0) return 'no_response';
  if (num >= 200 && num < 300) return '2xx';
  if (num >= 300 && num < 400) return '3xx';
  if (num >= 400 && num < 500) return '4xx';
  if (num >= 500 && num < 600) return '5xx';
  return 'no_response';
}

// Drawer sections for one captured URL, shared with the live web servers dialog.
export function buildMetadataSections(item) {
  const screenshotSrc = getScreenshotSrc(item);
  const headersObj = parseJsonSafe(item.http_response_headers);
  const dnsEntries = extractDnsEntries(item);
  const sslIssues = getSSLIssues(item);
  const techs = extractTechnologies(item);
  const katanaUrls = extractKatanaUrls(item);
  const ffufEndpoints = extractFfufEndpoints(item);

  const sections = olderDataSection(item);
  if (screenshotSrc) {
    sections.push({
      key: 'screenshot',
      type: 'image',
      title: 'Screenshot',
      content: { src: screenshotSrc, alt: `Screenshot of ${item.url}` },
    });
  }

  const serverAndHeaders = [];
  if (sslIssues.length > 0) {
    serverAndHeaders.push({ label: 'SSL/TLS issues', value: sslIssues.join(', ') });
  }
  if (headersObj && typeof headersObj === 'object') {
    for (const [k, v] of Object.entries(headersObj)) {
      serverAndHeaders.push({
        label: k,
        value: Array.isArray(v) ? v.join(', ') : String(v ?? ''),
        mono: true,
      });
    }
  }
  if (serverAndHeaders.length > 0) {
    sections.push({
      key: 'server-headers',
      type: 'key-value',
      title: 'Server information and response headers',
      content: serverAndHeaders,
    });
  }

  if (dnsEntries.length > 0) {
    sections.push({
      key: 'dns',
      type: 'key-value',
      title: 'DNS records',
      content: dnsEntries,
    });
  }

  if (techs.length > 0) {
    sections.push({
      key: 'tech-stack',
      type: 'key-value',
      title: 'Technology stack',
      content: techs.map((t, i) => ({ label: `Item ${i + 1}`, value: t })),
    });
  }

  if (katanaUrls.length > 0) {
    sections.push({
      key: 'crawled-urls',
      type: 'url-list',
      title: 'Crawled URLs',
      content: katanaUrls,
    });
  }

  if (ffufEndpoints.length > 0) {
    sections.push({
      key: 'discovered-endpoints',
      type: 'url-list',
      title: 'Discovered endpoints (status, size)',
      content: ffufEndpoints,
    });
  }

  return sections;
}

const MetaDataModal = memo(({
  showMetaDataModal,
  handleCloseMetaDataModal,
  metaDataResults,
  targetURLs = [],
  setTargetURLs,
  fetchScopeTargets,
  onPopulateBurp,
  loading = false,
  error = null,
}) => {
  const [statusFilter, setStatusFilter] = useState('');
  const [serverFilter, setServerFilter] = useState('');
  const [techFilter, setTechFilter] = useState('');
  const [sslOnly, setSslOnly] = useState(false);
  const [lengthRange, setLengthRange] = useState({ min: '', max: '' });
  const [showGone, setShowGone] = useState(false);
  const [existingScopeTargets, setExistingScopeTargets] = useState([]);
  const [addingUrls, setAddingUrls] = useState(() => new Set());
  const [deletingIds, setDeletingIds] = useState(() => new Set());
  const [drawerDeleteId, setDrawerDeleteId] = useState(null);
  const [footerMeta, setFooterMeta] = useState('');

  useEffect(() => {
    if (!setTargetURLs) return undefined;
    const handleMetadataScanComplete = (event) => {
      setTargetURLs(event.detail);
    };
    window.addEventListener('metadataScanComplete', handleMetadataScanComplete);
    return () => window.removeEventListener('metadataScanComplete', handleMetadataScanComplete);
  }, [setTargetURLs]);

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

  useEffect(() => {
    if (showMetaDataModal) {
      fetchExistingScopeTargets();
      setDrawerDeleteId(null);
    }
  }, [showMetaDataModal, fetchExistingScopeTargets]);

  const existingUrlSet = useMemo(() => {
    const s = new Set();
    for (const t of existingScopeTargets) {
      if (t.type === 'URL' && t.scope_target) s.add(urlTargetKey(t.scope_target));
    }
    return s;
  }, [existingScopeTargets]);

  const goneCount = useMemo(
    () => (Array.isArray(targetURLs) ? targetURLs.filter(isNoLongerLive).length : 0),
    [targetURLs]
  );

  const normalizedRows = useMemo(() => {
    const list = (Array.isArray(targetURLs) ? targetURLs : []).filter((u) => showGone || !isNoLongerLive(u));
    return list.map((u, idx) => {
      let roiScore = 0;
      try {
        roiScore = calculateROIScore(u).score;
      } catch {
        roiScore = 0;
      }
      const sslIssues = getSSLIssues(u);
      const techs = extractTechnologies(u);
      const katana = extractKatanaUrls(u);
      const ffuf = extractFfufEndpoints(u);
      return {
        ...u,
        __key: u.id || `${u.url}-${idx}`,
        __title: getSafeString(u.title),
        __server: getSafeString(u.web_server || u.webserver),
        __status: u.status_code ? Number(u.status_code) : null,
        __length: u.content_length !== undefined && u.content_length !== null ? Number(u.content_length) : null,
        __sslIssues: sslIssues,
        __techs: techs,
        __katana: katana,
        __ffuf: ffuf,
        __roi: roiScore,
      };
    });
  }, [targetURLs, showGone]);

  const handleDeleteUrl = async (urlId) => {
    if (!urlId || deletingIds.has(urlId)) return;
    setDeletingIds((prev) => new Set(prev).add(urlId));
    try {
      const response = await fetch(`/api/api/target-urls/${urlId}`, { method: 'DELETE' });
      if (!response.ok) throw new Error('Failed to delete URL from database');
      if (setTargetURLs) {
        setTargetURLs((prev) => (Array.isArray(prev) ? prev.filter((u) => u.id !== urlId) : []));
      }
      setDrawerDeleteId(null);
      showToast('URL removed from metadata results', 'success');
    } catch (error) {
      showToast(`Failed to delete URL: ${error.message}`, 'danger');
    } finally {
      setDeletingIds((prev) => {
        const next = new Set(prev);
        next.delete(urlId);
        return next;
      });
    }
  };

  const ws = useOptionalWorkspace();

  const handleAddAsScopeTarget = async (row) => {
    if (!row?.url || addingUrls.has(row.id)) return;
    if (existingUrlSet.has(urlTargetKey(row.url))) {
      showToast(`${row.url} is already a URL scope target`, 'info');
      return;
    }
    setAddingUrls((prev) => new Set(prev).add(row.id));
    try {
      const added = await addChildScopeTarget({
        parentId: ws?.activeTarget?.id || null,
        type: 'URL',
        value: row.url,
      });
      await fetchExistingScopeTargets();
      if (fetchScopeTargets) await fetchScopeTargets();
      if (added) showToast(`Added ${row.url} as a URL scope target`, 'success');
      else showToast(`${row.url} is already a URL scope target`, 'info');
    } catch (error) {
      showToast(`Failed to add ${row.url} as scope target: ${error.message}`, 'danger');
    } finally {
      setAddingUrls((prev) => {
        const next = new Set(prev);
        next.delete(row.id);
        return next;
      });
    }
  };

  const statusCounts = useMemo(() => {
    const counts = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, no_response: 0 };
    for (const r of normalizedRows) {
      const b = statusBucket(r.__status);
      counts[b] = (counts[b] || 0) + 1;
    }
    return counts;
  }, [normalizedRows]);

  const serverOptions = useMemo(() => {
    const counts = new Map();
    for (const r of normalizedRows) {
      if (r.__server) counts.set(r.__server, (counts.get(r.__server) || 0) + 1);
    }
    return [
      { value: '', label: 'All servers' },
      ...[...counts.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([s, c]) => ({ value: s, label: s, count: c })),
    ];
  }, [normalizedRows]);

  const techOptions = useMemo(() => {
    const counts = new Map();
    for (const r of normalizedRows) {
      for (const t of r.__techs) counts.set(t, (counts.get(t) || 0) + 1);
    }
    return [
      { value: '', label: 'All technologies' },
      ...[...counts.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([t, c]) => ({ value: t, label: t, count: c })),
    ];
  }, [normalizedRows]);

  const filteredRows = useMemo(() => {
    const minLen = lengthRange.min !== '' ? Number(lengthRange.min) : null;
    const maxLen = lengthRange.max !== '' ? Number(lengthRange.max) : null;
    return normalizedRows.filter((r) => {
      if (statusFilter && statusBucket(r.__status) !== statusFilter) return false;
      if (serverFilter && r.__server !== serverFilter) return false;
      if (techFilter && !r.__techs.includes(techFilter)) return false;
      if (sslOnly && r.__sslIssues.length === 0) return false;
      if (minLen !== null && Number.isFinite(minLen) && (r.__length === null || r.__length < minLen)) {
        return false;
      }
      if (maxLen !== null && Number.isFinite(maxLen) && (r.__length === null || r.__length > maxLen)) {
        return false;
      }
      return true;
    });
  }, [normalizedRows, statusFilter, serverFilter, techFilter, sslOnly, lengthRange]);

  const clearFilters = () => {
    setStatusFilter('');
    setServerFilter('');
    setTechFilter('');
    setSslOnly(false);
    setLengthRange({ min: '', max: '' });
  };

  const columns = useMemo(
    () => [
      {
        key: 'url',
        label: 'URL',
        type: 'url',
        accessor: (r) => r.url || '',
        render: renderServerUrl,
        searchValue: (r) => `${r.url || ''} ${r.__title} ${r.__server} ${r.__techs.join(' ')}`,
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
        accessor: (r) => r.__title,
      },
      {
        key: 'server',
        label: 'Server',
        type: 'text',
        accessor: (r) => r.__server,
      },
      {
        key: 'technologies',
        label: 'Technologies',
        type: 'tags',
        accessor: (r) => r.__techs,
      },
      {
        key: 'content_length',
        label: 'Content length',
        type: 'bytes',
        accessor: (r) => r.__length,
      },
      {
        key: 'roi',
        label: 'ROI score',
        type: 'score',
        defaultHidden: true,
        accessor: (r) => r.__roi,
      },
      {
        key: 'ssl_issues',
        label: 'SSL issues',
        type: 'count',
        defaultHidden: true,
        accessor: (r) => r.__sslIssues.length,
      },
      {
        key: 'ip',
        label: 'IP address',
        type: 'ip',
        defaultHidden: true,
        accessor: (r) => r.ip_address || '',
      },
    ],
    []
  );

  const detailConfig = useMemo(
    () => ({
      ariaLabel: 'URL metadata details',
      render: (item) => {
        const facts = [
          { label: 'URL', value: item.url || '-', mono: true },
          { label: 'Status', value: <HttpStatusCode code={item.__status} /> },
          { label: 'Title', value: item.__title || '-' },
          { label: 'Server', value: item.__server || '-' },
          { label: 'IP address', value: item.ip_address || '-', mono: true },
          { label: 'Content length', value: item.__length !== null ? formatBytes(item.__length) : '-' },
        ];

        const allFields = [
          { label: 'ROI score', value: item.__roi },
          { label: 'Crawled URLs', value: item.__katana.length },
          { label: 'Discovered endpoints', value: item.__ffuf.length },
          { label: 'SSL issues', value: item.__sslIssues.join(', ') || 'None' },
          { label: 'Content type', value: getSafeString(item.content_type) },
          { label: 'Created', value: item.created_at || '' },
          { label: 'Updated', value: item.updated_at || '' },
        ].filter((f) => f.value !== '' && f.value !== null && f.value !== undefined);

        const isAdded = existingUrlSet.has(urlTargetKey(item.url));
        const isDeleting = deletingIds.has(item.id);
        const showConfirm = drawerDeleteId === item.id;

        return {
          title: item.url || 'Target URL',
          facts,
          sections: buildMetadataSections(item),
          allFields,
          footer: showConfirm ? (
            <InlineConfirm
              tone="danger"
              title="Delete this URL?"
              body="This removes the captured metadata record from this target. This cannot be undone."
              confirmLabel="Delete URL"
              pendingLabel="Deleting…"
              pending={isDeleting}
              onConfirm={() => handleDeleteUrl(item.id)}
              onCancel={() => setDrawerDeleteId(null)}
            />
          ) : (
            <>
              <Button
                tier="primary"
                size="sm"
                disabled={isAdded || addingUrls.has(item.id)}
                onClick={() => handleAddAsScopeTarget(item)}
              >
                {isAdded ? 'Scope target added' : 'Add as scope target'}
              </Button>
              <Button
                tier="secondary"
                size="sm"
                onClick={() => setDrawerDeleteId(item.id)}
              >
                Delete
              </Button>
            </>
          ),
        };
      },
    }),
    [existingUrlSet, addingUrls, deletingIds, drawerDeleteId]
  );

  const rowActions = useMemo(
    () =>
      standardRowActions({
        copy: (r) => r.url,
        url: (r) => r.url,
        onAddScopeTarget: handleAddAsScopeTarget,
        onDelete: (r) => handleDeleteUrl(r.id),
        deleteLabel: 'Delete URL',
        deleteConfirm: (r) => ({
          title: 'Delete this URL?',
          body: `Remove ${r.url} from captured metadata? This cannot be undone.`,
          confirmLabel: 'Delete URL',
          tone: 'danger',
        }),
      }),
    [existingUrlSet, addingUrls, deletingIds]
  );

  const sslCount = normalizedRows.filter((r) => r.__sslIssues.length > 0).length;
  const leadParts = [];
  if (metaDataResults?.created_at) leadParts.push(`ran ${formatRelativeTime(metaDataResults.created_at)}`);
  if (!loading && !error) leadParts.push(`${formatCount(normalizedRows.length)} URLs captured`);
  const olderCount = normalizedRows.filter(hasOlderData).length;
  if (olderCount > 0) leadParts.push(`${formatCount(olderCount)} with older data`);

  return (
    <AppModal
      show={showMetaDataModal}
      onHide={handleCloseMetaDataModal}
      size="xl"
      title="Metadata results"
      lead={leadParts.join(' \u00b7 ')}
      status={metaDataResults?.status ? <StatusPill status={metaDataResults.status} /> : null}
      tools={
        <>
          <MetricGrid
            metrics={[
              { label: 'Target URLs', value: formatCount(normalizedRows.length) },
              { label: '2xx', value: formatCount(statusCounts['2xx']) },
              { label: 'SSL issues', value: formatCount(sslCount) },
              { label: 'Screenshots', value: formatCount(normalizedRows.filter((r) => getScreenshotSrc(r)).length) },
            ]}
          />
          <NoLongerLiveSwitch id="metadata-show-gone" count={goneCount} checked={showGone} onChange={setShowGone} />
        </>
      }
      closeInFooter
      footerMeta={footerMeta || `${formatCount(normalizedRows.length)} URLs`}
    >
      <DataTable
        tableId="metadata-results"
        noun={{ one: 'URL', many: 'URLs' }}
        rows={filteredRows}
        columns={columns}
        columnCap={6}
        density="user"
        selectable
        status={loading ? 'loading' : (error ? 'error' : 'ready')}
        error={error?.message}
        rowKey={(r) => r.__key}
        initialSort={[{ key: 'roi', dir: 'desc' }]}
        filter={{
          preset: 'faceted',
          placeholder: 'Filter URLs, titles, servers or technologies\u2026 (-term to exclude)',
          chips: [
            { key: '2xx', label: '2xx', count: statusCounts['2xx'], pressed: statusFilter === '2xx', onToggle: () => setStatusFilter((v) => (v === '2xx' ? '' : '2xx')) },
            { key: '3xx', label: '3xx', count: statusCounts['3xx'], pressed: statusFilter === '3xx', onToggle: () => setStatusFilter((v) => (v === '3xx' ? '' : '3xx')) },
            { key: '4xx', label: '4xx', count: statusCounts['4xx'], pressed: statusFilter === '4xx', onToggle: () => setStatusFilter((v) => (v === '4xx' ? '' : '4xx')) },
            { key: '5xx', label: '5xx', count: statusCounts['5xx'], pressed: statusFilter === '5xx', onToggle: () => setStatusFilter((v) => (v === '5xx' ? '' : '5xx')) },
            { key: 'no_response', label: 'No response', count: statusCounts.no_response, pressed: statusFilter === 'no_response', onToggle: () => setStatusFilter((v) => (v === 'no_response' ? '' : 'no_response')) },
          ],
          facets: [
            { key: 'server', label: 'Server', kind: 'select', value: serverFilter, onChange: setServerFilter, options: serverOptions },
            { key: 'technology', label: 'Technology', kind: 'select', value: techFilter, onChange: setTechFilter, options: techOptions },
            { key: 'ssl_issues', label: 'SSL issues', kind: 'toggle', toggleLabel: 'Has SSL/TLS issues', value: sslOnly, onChange: setSslOnly },
            { key: 'content_length', label: 'Content length (bytes)', kind: 'range', value: lengthRange, onChange: setLengthRange },
          ],
          hasActiveFilters: Boolean(statusFilter || serverFilter || techFilter || sslOnly || lengthRange.min !== '' || lengthRange.max !== ''),
        }}
        hasExternalFilters={Boolean(statusFilter || serverFilter || techFilter || sslOnly || lengthRange.min !== '' || lengthRange.max !== '')}
        onClearExternalFilters={clearFilters}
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
        rowActions={rowActions}
        detail={detailConfig}
        copyAccessor={(r) => r.url}
        exportFilename="metadata-results"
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
        empty={goneCount > 0 ? ALL_SERVERS_GONE : {
          title: 'No metadata captured yet',
          description: 'Capture metadata on live web servers to inspect headers, screenshots, and DNS records.',
        }}
      />
    </AppModal>
  );
});

export default MetaDataModal;
