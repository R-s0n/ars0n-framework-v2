import React, { useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  DataTable,
  MetricGrid,
  OlderRunNote,
  StatusPill,
  showToast,
  standardRowActions,
} from '../components/ui';
import { urlTargetKey } from '../data/targetTypes';
import { addChildScopeTarget } from '../utils/addChildTarget';
import { countOf, formatCount, formatDuration, formatRelativeTime } from '../utils/formatters';
import { useOptionalWorkspace } from '../workspace/WorkspaceContext';

function parseHttpxResults(results) {
  if (!results) return [];
  const raw = typeof results.result === 'string'
    ? results.result
    : results.result?.String;
  if (!raw) return [];
  return raw
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line, idx) => {
      try {
        const parsed = JSON.parse(line);
        const tech = Array.isArray(parsed.tech)
          ? parsed.tech
          : (Array.isArray(parsed.technologies) ? parsed.technologies : []);
        return {
          ...parsed,
          __key: `${parsed.url || parsed.input || 'row'}-${idx}`,
          __status: parsed.status_code ? Number(parsed.status_code) : null,
          __tech: tech,
          __length: parsed.content_length !== undefined && parsed.content_length !== null
            ? Number(parsed.content_length)
            : null,
          __port: parsed.port ? Number(parsed.port) : null,
        };
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

function statusBucket(code) {
  if (!code) return 'no_response';
  if (code >= 200 && code < 300) return '2xx';
  if (code >= 300 && code < 400) return '3xx';
  if (code >= 400 && code < 500) return '4xx';
  if (code >= 500 && code < 600) return '5xx';
  return 'no_response';
}

export const HttpxResultsModal = ({
  showHttpxResultsModal,
  handleCloseHttpxResultsModal,
  httpxResults,
  onPopulateBurp,
}) => {
  const [statusFilter, setStatusFilter] = useState('');
  const [techFilter, setTechFilter] = useState('');
  const [serverFilter, setServerFilter] = useState('');
  const [lengthRange, setLengthRange] = useState({ min: '', max: '' });
  const [existingScopeTargets, setExistingScopeTargets] = useState([]);
  const [addingUrls, setAddingUrls] = useState(() => new Set());
  const [footerMeta, setFooterMeta] = useState('');

  const fetchExistingScopeTargets = async () => {
    try {
      const response = await fetch('/api/scopetarget/read');
      if (response.ok) {
        const data = await response.json();
        setExistingScopeTargets(Array.isArray(data) ? data : []);
      }
    } catch {
      // Non-blocking lookup
    }
  };

  useEffect(() => {
    if (showHttpxResultsModal) {
      fetchExistingScopeTargets();
    }
  }, [showHttpxResultsModal]);

  const parsedRows = useMemo(() => parseHttpxResults(httpxResults), [httpxResults]);

  const existingUrlSet = useMemo(() => {
    const s = new Set();
    for (const t of existingScopeTargets) {
      if (t.type === 'URL' && t.scope_target) s.add(urlTargetKey(t.scope_target));
    }
    return s;
  }, [existingScopeTargets]);

  const ws = useOptionalWorkspace();

  const handleAddAsScopeTarget = async (row) => {
    if (!row?.url || addingUrls.has(row.url) || existingUrlSet.has(urlTargetKey(row.url))) return;
    setAddingUrls((prev) => new Set(prev).add(row.url));
    try {
      const added = await addChildScopeTarget({
        parentId: ws?.activeTarget?.id || null,
        type: 'URL',
        value: row.url,
      });
      await fetchExistingScopeTargets();
      await ws?.fetchScopeTargets?.();
      if (added) showToast(`Added ${row.url} as a URL scope target`, 'success');
      else showToast(`${row.url} is already a URL scope target`, 'info');
    } catch (error) {
      showToast(`Failed to add ${row.url} as scope target: ${error.message}`, 'danger');
    } finally {
      setAddingUrls((prev) => {
        const next = new Set(prev);
        next.delete(row.url);
        return next;
      });
    }
  };

  const statusCounts = useMemo(() => {
    const counts = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, no_response: 0 };
    for (const r of parsedRows) {
      const b = statusBucket(r.__status);
      counts[b] = (counts[b] || 0) + 1;
    }
    return counts;
  }, [parsedRows]);

  const techOptions = useMemo(() => {
    const counts = new Map();
    for (const r of parsedRows) {
      for (const t of r.__tech) {
        counts.set(t, (counts.get(t) || 0) + 1);
      }
    }
    return [
      { value: '', label: 'All technologies' },
      ...[...counts.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([t, c]) => ({ value: t, label: t, count: c })),
    ];
  }, [parsedRows]);

  const serverOptions = useMemo(() => {
    const counts = new Map();
    for (const r of parsedRows) {
      if (r.webserver) counts.set(r.webserver, (counts.get(r.webserver) || 0) + 1);
    }
    return [
      { value: '', label: 'All servers' },
      ...[...counts.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([s, c]) => ({ value: s, label: s, count: c })),
    ];
  }, [parsedRows]);

  const filteredRows = useMemo(() => {
    const minLen = lengthRange.min !== '' ? Number(lengthRange.min) : null;
    const maxLen = lengthRange.max !== '' ? Number(lengthRange.max) : null;
    return parsedRows.filter((r) => {
      if (statusFilter && statusBucket(r.__status) !== statusFilter) return false;
      if (techFilter && !r.__tech.includes(techFilter)) return false;
      if (serverFilter && r.webserver !== serverFilter) return false;
      if (minLen !== null && Number.isFinite(minLen) && (r.__length === null || r.__length < minLen)) {
        return false;
      }
      if (maxLen !== null && Number.isFinite(maxLen) && (r.__length === null || r.__length > maxLen)) {
        return false;
      }
      return true;
    });
  }, [parsedRows, statusFilter, techFilter, serverFilter, lengthRange]);

  const hasCustomFilters =
    Boolean(statusFilter) ||
    Boolean(techFilter) ||
    Boolean(serverFilter) ||
    lengthRange.min !== '' ||
    lengthRange.max !== '';

  const handleClearFilters = () => {
    setStatusFilter('');
    setTechFilter('');
    setServerFilter('');
    setLengthRange({ min: '', max: '' });
  };

  const columns = useMemo(
    () => [
      {
        key: 'url',
        label: 'URL',
        type: 'url',
        accessor: (r) => r.url || '',
        searchValue: (r) => `${r.url || ''} ${r.title || ''} ${r.webserver || ''} ${r.__tech.join(' ')}`,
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
        key: 'server',
        label: 'Server',
        type: 'text',
        accessor: (r) => r.webserver || '',
      },
      {
        key: 'technologies',
        label: 'Technologies',
        type: 'tags',
        accessor: (r) => r.__tech,
      },
      {
        key: 'content_length',
        label: 'Content length',
        type: 'bytes',
        accessor: (r) => r.__length,
      },
      {
        key: 'ip',
        label: 'IP address',
        type: 'ip',
        defaultHidden: true,
        accessor: (r) => r.host || (Array.isArray(r.a) ? r.a[0] : '') || '',
      },
      {
        key: 'port',
        label: 'Port',
        type: 'count',
        defaultHidden: true,
        accessor: (r) => r.__port,
      },
      {
        key: 'content_type',
        label: 'Content type',
        type: 'text',
        defaultHidden: true,
        accessor: (r) => r.content_type || '',
      },
    ],
    []
  );

  const rowActions = useMemo(
    () =>
      standardRowActions({
        copy: (r) => r.url,
        url: (r) => r.url,
        onAddScopeTarget: (r) => {
          if (existingUrlSet.has(urlTargetKey(r.url))) {
            showToast(`${r.url} is already a URL scope target`, 'info');
            return;
          }
          handleAddAsScopeTarget(r);
        },
      }),
    [existingUrlSet, addingUrls]
  );

  const statusChips = [
    { key: '2xx', label: '2xx', count: statusCounts['2xx'], pressed: statusFilter === '2xx', onToggle: () => setStatusFilter((v) => (v === '2xx' ? '' : '2xx')) },
    { key: '3xx', label: '3xx', count: statusCounts['3xx'], pressed: statusFilter === '3xx', onToggle: () => setStatusFilter((v) => (v === '3xx' ? '' : '3xx')) },
    { key: '4xx', label: '4xx', count: statusCounts['4xx'], pressed: statusFilter === '4xx', onToggle: () => setStatusFilter((v) => (v === '4xx' ? '' : '4xx')) },
    { key: '5xx', label: '5xx', count: statusCounts['5xx'], pressed: statusFilter === '5xx', onToggle: () => setStatusFilter((v) => (v === '5xx' ? '' : '5xx')) },
    { key: 'no_response', label: 'No response', count: statusCounts.no_response, pressed: statusFilter === 'no_response', onToggle: () => setStatusFilter((v) => (v === 'no_response' ? '' : 'no_response')) },
  ];

  const facets = [
    {
      key: 'technology',
      label: 'Technology',
      kind: 'select',
      value: techFilter,
      onChange: setTechFilter,
      options: techOptions,
    },
    {
      key: 'server',
      label: 'Server',
      kind: 'select',
      value: serverFilter,
      onChange: setServerFilter,
      options: serverOptions,
    },
    {
      key: 'content_length',
      label: 'Content length (bytes)',
      kind: 'range',
      value: lengthRange,
      onChange: setLengthRange,
    },
  ];

  const leadParts = [];
  if (httpxResults?.created_at) leadParts.push(`ran ${formatRelativeTime(httpxResults.created_at)}`);
  const rawDuration = httpxResults?.execution_time;
  const httpxDuration = typeof rawDuration === 'object' ? rawDuration?.String : rawDuration;
  if (httpxDuration) leadParts.push(formatDuration(httpxDuration));

  return (
    <AppModal
      show={showHttpxResultsModal}
      onHide={handleCloseHttpxResultsModal}
      size="xl"
      title="httpx results"
      lead={leadParts.join(' \u00b7 ') || 'Live web servers discovered by httpx'}
      status={httpxResults?.status ? <StatusPill status={httpxResults.status} /> : null}
      tools={
        <MetricGrid
          metrics={[
            { label: 'Live web servers', value: formatCount(parsedRows.length) },
            { label: '2xx', value: formatCount(statusCounts['2xx']) },
            { label: '3xx', value: formatCount(statusCounts['3xx']) },
            { label: '4xx / 5xx', value: formatCount(statusCounts['4xx'] + statusCounts['5xx']) },
          ]}
        />
      }
      closeInFooter
      footerMeta={footerMeta || countOf(parsedRows.length, 'live web servers')}
    >
      <OlderRunNote run={httpxResults} />
      <DataTable
        tableId="httpx-results"
        noun={{ one: 'web server', many: 'web servers' }}
        rows={filteredRows}
        columns={columns}
        columnCap={6}
        density="user"
        selectable
        rowKey={(r) => r.__key}
        initialSort={[{ key: 'status', dir: 'asc' }]}
        filter={{
          preset: 'faceted',
          placeholder: 'Filter by URL or title\u2026 (-term to exclude)',
          chips: statusChips,
          facets,
          hasActiveFilters: hasCustomFilters,
        }}
        hasExternalFilters={hasCustomFilters}
        onClearExternalFilters={handleClearFilters}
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
        copyAccessor={(r) => r.url}
        exportFilename="httpx-results"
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
          description: 'Run an httpx probe to discover live web servers.',
        }}
      />
    </AppModal>
  );
};

export default HttpxResultsModal;
