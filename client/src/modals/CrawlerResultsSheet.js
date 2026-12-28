import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  DataTable,
  SegmentedControl,
  StatusPill,
  standardRowActions,
} from '../components/ui';
import { NotInScopeTag, useNotInScope } from '../components/NotInScope';
import { ArchiveHostSummary } from './ArchiveHostSummary';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';

export const CRAWLER_META = {
  gau: {
    name: 'GAU',
    section: 'Archive and JavaScript mining',
    filename: 'gau-endpoints',
  },
  waybackurls: {
    name: 'Waybackurls',
    section: 'Archive and JavaScript mining',
    filename: 'waybackurls-endpoints',
  },
  gospider: {
    name: 'GoSpider',
    section: 'Active crawling',
    filename: 'gospider-endpoints',
  },
  katana: {
    name: 'Katana',
    section: 'Active crawling',
    filename: 'katana-endpoints',
  },
  linkfinder: {
    name: 'LinkFinder',
    section: 'Archive and JavaScript mining',
    filename: 'linkfinder-endpoints',
  },
};

function getStatusClass(code) {
  const num = Number(code);
  if (!Number.isFinite(num) || num < 100 || num >= 600) return null;
  return `${Math.floor(num / 100)}xx`;
}

function EndpointExpansion({ row }) {
  const paramCols = useMemo(
    () => [
      { key: 'name', label: 'Name', type: 'text', mono: true },
      { key: 'type', label: 'Type', type: 'tags', width: '110px' },
      { key: 'example_value', label: 'Example value', type: 'text', mono: true },
    ],
    []
  );

  const paramRows = useMemo(
    () =>
      (Array.isArray(row.parameters) ? row.parameters : []).map((p, idx) => ({
        id: `${p.name || ''}-${idx}`,
        name: p.name || '',
        type: p.type || '',
        example_value: p.example_value || '',
      })),
    [row.parameters]
  );

  return (
    <div>
      <dl className="af-facts mb-2">
        <dt>Domain</dt>
        <dd className="af-mono">{row.domain || '-'}</dd>
        <dt>Path</dt>
        <dd className="af-mono">{row.path || '-'}</dd>
        <dt>Normalized path</dt>
        <dd className="af-mono">{row.normalized_path || '-'}</dd>
      </dl>
      {paramRows.length > 0 && (
        <div className="mt-2">
          <div className="af-section-eyebrow mb-1">Parameters</div>
          <DataTable
            columns={paramCols}
            rows={paramRows}
            rowKey={(p) => p.id}
            filter={false}
            columnsMenu={false}
            columnCap={Infinity}
            copyable={false}
            exportable={false}
            maxHeight="220px"
          />
        </div>
      )}
    </div>
  );
}

export function CrawlerResultsTable({
  activeTarget,
  tool,
  scan = null,
  show = true,
  showHostSummary = true,
  onFooterMetaChange = null,
}) {
  const meta = CRAWLER_META[tool] || CRAWLER_META.gau;
  const [endpoints, setEndpoints] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [hostScope, setHostScope] = useState('all');
  const notInScope = useNotInScope(activeTarget?.id, show);
  const [selectedStatusClasses, setSelectedStatusClasses] = useState(new Set());

  const loadEndpoints = useCallback(async () => {
    if (!activeTarget?.id || !tool) return;
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`/api/tool-endpoints/${activeTarget.id}/${tool}`);
      if (!response.ok) {
        throw new Error(`Failed to fetch endpoints (HTTP ${response.status})`);
      }
      const data = await response.json();
      setEndpoints(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error(`Error loading ${meta.name} results:`, err);
      setError(err?.message || `Failed to load ${meta.name} results`);
      setEndpoints([]);
    } finally {
      setLoading(false);
    }
  }, [activeTarget?.id, tool, meta.name]);

  useEffect(() => {
    if (show && activeTarget?.id && tool) {
      setHostScope('all');
      setSelectedStatusClasses(new Set());
      loadEndpoints();
    }
  }, [show, activeTarget?.id, tool, loadEndpoints]);

  const directCount = useMemo(
    () => endpoints.filter((ep) => Boolean(ep.is_direct)).length,
    [endpoints]
  );
  const adjacentCount = useMemo(
    () => endpoints.filter((ep) => !ep.is_direct).length,
    [endpoints]
  );

  const scopedEndpoints = useMemo(() => {
    if (hostScope === 'direct') return endpoints.filter((ep) => Boolean(ep.is_direct));
    if (hostScope === 'adjacent') return endpoints.filter((ep) => !ep.is_direct);
    return endpoints;
  }, [endpoints, hostScope]);

  const statusCounts = useMemo(() => {
    const counts = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0 };
    scopedEndpoints.forEach((ep) => {
      const cls = getStatusClass(ep.status_code);
      if (cls && counts[cls] !== undefined) counts[cls] += 1;
    });
    return counts;
  }, [scopedEndpoints]);

  const filteredEndpoints = useMemo(() => {
    if (selectedStatusClasses.size === 0) return scopedEndpoints;
    return scopedEndpoints.filter((ep) => {
      const cls = getStatusClass(ep.status_code);
      return cls && selectedStatusClasses.has(cls);
    });
  }, [scopedEndpoints, selectedStatusClasses]);

  const statusChips = useMemo(
    () =>
      ['2xx', '3xx', '4xx', '5xx']
        .filter((cls) => statusCounts[cls] > 0 || selectedStatusClasses.has(cls))
        .map((cls) => ({
          key: cls,
          label: cls,
          count: statusCounts[cls],
          active: selectedStatusClasses.has(cls),
          onClick: () => {
            setSelectedStatusClasses((prev) => {
              const next = new Set(prev);
              if (next.has(cls)) next.delete(cls);
              else next.add(cls);
              return next;
            });
          },
        })),
    [statusCounts, selectedStatusClasses]
  );

  const columns = useMemo(
    () => [
      {
        key: 'url',
        label: 'URL',
        type: 'url',
        wrap: true,
        searchValue: (r) =>
          [r.url, r.domain, r.path, r.normalized_path].filter(Boolean).join(' '),
        render: (r) => (
          <span>
            <span className="af-mono" style={{ overflowWrap: 'anywhere' }}>{r.url}</span>
            {notInScope(r.url) && <NotInScopeTag />}
          </span>
        ),
      },
      {
        key: 'status_code',
        label: 'Status',
        type: 'status-code',
        width: '96px',
      },
      {
        key: 'parameters',
        label: 'Parameters',
        type: 'count',
        width: '110px',
        accessor: (r) => (Array.isArray(r.parameters) ? r.parameters.length : 0),
        exportValue: (r) => (Array.isArray(r.parameters) ? r.parameters.map((p) => p.name).join('; ') : ''),
      },
      {
        key: 'host_type',
        label: 'Host type',
        type: 'tags',
        width: '110px',
        accessor: (r) => (r.is_direct ? 'Direct' : 'Adjacent'),
      },
    ],
    [notInScope]
  );

  const hostScopeControl = (
    <SegmentedControl
      ariaLabel="Host scope"
      size="sm"
      value={hostScope}
      onChange={setHostScope}
      options={[
        { value: 'direct', label: 'Direct', count: directCount },
        { value: 'adjacent', label: 'Adjacent', count: adjacentCount },
        { value: 'all', label: 'All', count: endpoints.length },
      ]}
    />
  );

  return (
    <>
      {scan && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val">
              <StatusPill status={scan.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${endpoints.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(endpoints.length)}
            </div>
            <div className="af-metric-label">Endpoints</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">{formatDuration(scan.execution_time)}</div>
            <div className="af-metric-label">Duration</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">{formatTimestamp(scan.created_at)}</div>
            <div className="af-metric-label">Started</div>
          </div>
        </div>
      )}
      {scan?.status === 'success' && scan.result && <div className="af-option-note mb-3">{scan.result}</div>}

      {showHostSummary && <ArchiveHostSummary scan={scan} />}

      <DataTable
        tableId={`crawler-${tool}`}
        noun={{ one: 'endpoint', many: 'endpoints' }}
        columns={columns}
        rows={filteredEndpoints}
        rowKey={(r, i) => r.id ?? `${r.url || ''}-${i}`}
        status={loading ? 'loading' : error ? 'error' : 'ready'}
        error={error}
        onRetry={loadEndpoints}
        filter={{
          preset: 'faceted',
          placeholder: 'Filter URLs, domains, or paths... (-term to exclude)',
          createAction: hostScopeControl,
          chips: statusChips,
        }}
        hasExternalFilters={hostScope !== 'all' || selectedStatusClasses.size > 0}
        onClearExternalFilters={() => {
          setHostScope('all');
          setSelectedStatusClasses(new Set());
        }}
        expandable={{
          render: (row) => <EndpointExpansion row={row} />,
          label: (row) => `Show details for ${row.url}`,
        }}
        rowActions={standardRowActions({
          copy: (r) => r.url,
          url: (r) => r.url,
        })}
        copyAccessor={(r) => r.url}
        exportFilename={meta.filename}
        initialSort={{ key: 'url', dir: 'asc' }}
        onFooterMetaChange={onFooterMetaChange}
        empty={{
          title: 'No endpoints yet',
          description: `Run ${meta.name} to collect endpoints for this target.`,
        }}
      />
    </>
  );
}

export function CrawlerResultsSheet({
  show,
  onHide,
  activeTarget,
  tool = 'gau',
  scan = null,
}) {
  const meta = CRAWLER_META[tool] || CRAWLER_META.gau;
  const [footerMeta, setFooterMeta] = useState('');

  const leadParts = [];
  if (activeTarget?.scope_target) leadParts.push(activeTarget.scope_target);
  leadParts.push(meta.section);
  if (scan?.created_at) leadParts.push(`completed ${formatTimestamp(scan.created_at)}`);

  return (
    <AppModal
      show={show}
      onHide={onHide}
      title={`${meta.name} results`}
      lead={leadParts.join(' \u00b7 ')}
      badge={scan ? <StatusPill status={scan.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <CrawlerResultsTable
        activeTarget={activeTarget}
        tool={tool}
        scan={scan}
        show={show}
        showHostSummary
        onFooterMetaChange={setFooterMeta}
      />
    </AppModal>
  );
}

export default CrawlerResultsSheet;
