import React, { useMemo, useState } from 'react';
import { AppModal, DataTable, StatusPill, EmptyState, ErrorBanner } from '../components/ui';
import { formatCount, formatDuration, formatEmpty } from '../utils/formatters';

function parseCloudEnumAssets(result) {
  if (!result) return [];
  try {
    const parsed = JSON.parse(result);
    if (Array.isArray(parsed)) {
      return parsed.filter((asset) => asset && asset.platform && asset.target);
    }
  } catch {
    // Fallback for newline-delimited JSON payloads
    const out = [];
    String(result)
      .split('\n')
      .filter((line) => line.trim())
      .forEach((line) => {
        try {
          const item = JSON.parse(line);
          if (item && item.platform && item.target) out.push(item);
        } catch {
          // Ignore non-JSON lines
        }
      });
    return out;
  }
  return [];
}

function getAccessTone(access) {
  const lower = String(access || '').toLowerCase();
  if (lower === 'public') return 'danger';
  if (lower === 'protected') return 'warning';
  if (lower === 'private') return 'success';
  return 'muted';
}

export const CloudEnumResultsModal = ({
  showCloudEnumResultsModal,
  handleCloseCloudEnumResultsModal,
  cloudEnumResults,
}) => {
  const [platformFilter, setPlatformFilter] = useState('all');
  const [accessFilter, setAccessFilter] = useState('all');

  const allAssets = useMemo(
    () => parseCloudEnumAssets(cloudEnumResults?.result).map((asset, idx) => ({
      id: idx + 1,
      platform: String(asset.platform || '').toUpperCase(),
      msg: asset.msg || '-',
      target: asset.target || '',
      access: asset.access || 'Unknown',
    })),
    [cloudEnumResults]
  );

  const platforms = useMemo(
    () => Array.from(new Set(allAssets.map((a) => a.platform).filter(Boolean))).sort(),
    [allAssets]
  );

  const accesses = useMemo(
    () => Array.from(new Set(allAssets.map((a) => a.access).filter(Boolean))).sort(),
    [allAssets]
  );

  const filteredAssets = useMemo(
    () => allAssets.filter((a) => (
      (platformFilter === 'all' || a.platform === platformFilter) &&
      (accessFilter === 'all' || a.access === accessFilter)
    )),
    [allAssets, platformFilter, accessFilter]
  );

  const facets = useMemo(() => {
    const list = [];
    if (platforms.length > 0) {
      list.push({
        key: 'platform',
        label: 'Filter by platform',
        value: platformFilter,
        onChange: setPlatformFilter,
        options: [
          { value: 'all', label: 'All Platforms' },
          ...platforms.map((p) => ({ value: p, label: p })),
        ],
      });
    }
    if (accesses.length > 0) {
      list.push({
        key: 'access',
        label: 'Filter by access level',
        value: accessFilter,
        onChange: setAccessFilter,
        options: [
          { value: 'all', label: 'All Access Levels' },
          ...accesses.map((a) => ({ value: a, label: a })),
        ],
      });
    }
    return list;
  }, [platforms, accesses, platformFilter, accessFilter]);

  const columns = useMemo(() => [
    {
      key: 'platform',
      label: 'Platform',
      sortable: true,
      width: '105px',
      render: (r) => <span className="af-tag af-mono">{r.platform}</span>,
    },
    { key: 'msg', label: 'Asset Type', sortable: true, accessor: (r) => formatEmpty(r.msg) },
    {
      key: 'target',
      label: 'Target',
      sortable: true,
      cellClassName: 'af-mono text-break',
      render: (r) => (
        <a href={r.target} target="_blank" rel="noopener noreferrer" className="text-decoration-none">
          {r.target}
        </a>
      ),
    },
    {
      key: 'access',
      label: 'Access',
      sortable: true,
      width: '130px',
      render: (r) => <StatusPill label={r.access} tone={getAccessTone(r.access)} />,
    },
  ], []);

  return (
    <AppModal
      show={showCloudEnumResultsModal}
      onHide={handleCloseCloudEnumResultsModal}
      title="Cloud Enum Results"
      subtitle={cloudEnumResults?.company_name ? `Company: ${cloudEnumResults.company_name}` : null}
      badge={<span className="af-tag af-num">{formatCount(allAssets.length)} assets</span>}
      wide
      showDefaultClose
    >
      {cloudEnumResults ? (
        <>
          <div className="af-metric-grid mb-3">
            <div className="af-metric-cell">
              <div className="af-metric-val" style={{ fontSize: '1rem' }}><StatusPill status={cloudEnumResults.status} /></div>
              <div className="af-metric-label">Status</div>
            </div>
            <div className="af-metric-cell">
              <div className={`af-metric-val ${allAssets.length > 0 ? '' : 'is-zero'}`}>{formatCount(allAssets.length)}</div>
              <div className="af-metric-label">Cloud Assets</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val" style={{ fontSize: '1.05rem' }}>{formatDuration(cloudEnumResults.execution_time)}</div>
              <div className="af-metric-label">Execution Time</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val" style={{ fontSize: '0.88rem' }}>
                {cloudEnumResults.created_at ? new Date(cloudEnumResults.created_at).toLocaleString() : '-'}
              </div>
              <div className="af-metric-label">Created At</div>
            </div>
          </div>

          {cloudEnumResults.status === 'error' && cloudEnumResults.error && (
            <ErrorBanner error={cloudEnumResults.error} />
          )}

          <DataTable
            columns={columns}
            rows={filteredAssets}
            searchable
            searchPlaceholder="Filter targets, asset types, or providers... (use -term to exclude)"
            facets={facets}
            hasExternalFilters={platformFilter !== 'all' || accessFilter !== 'all'}
            onClearExternalFilters={() => {
              setPlatformFilter('all');
              setAccessFilter('all');
            }}
            copyable
            copyAccessor={(r) => r.target}
            exportable
            exportFilename="cloud-enum-assets.csv"
            initialSort={{ key: 'platform', dir: 'asc' }}
            emptyTitle="No cloud assets found"
            emptyDescription="No public cloud resources were discovered for this target."
          />
        </>
      ) : (
        <EmptyState
          title="No scan results available"
          description="Run a Cloud Enum scan to discover public AWS, Azure, and GCP assets."
        />
      )}
    </AppModal>
  );
};

export const CloudEnumHistoryModal = ({
  showCloudEnumHistoryModal,
  handleCloseCloudEnumHistoryModal,
  cloudEnumScans = [],
}) => {
  const rows = useMemo(() => {
    const list = Array.isArray(cloudEnumScans) ? cloudEnumScans : [];
    return list.map((scan, idx) => ({
      ...scan,
      id: scan.scan_id ?? idx,
      assetCount: parseCloudEnumAssets(scan.result).length,
    }));
  }, [cloudEnumScans]);

  const columns = useMemo(() => [
    { key: 'company_name', label: 'Company Name', sortable: true, accessor: (r) => formatEmpty(r.company_name) },
    {
      key: 'status',
      label: 'Status',
      sortable: true,
      width: '140px',
      render: (r) => <StatusPill status={r.status} />,
    },
    {
      key: 'assetCount',
      label: 'Assets Found',
      sortable: true,
      width: '130px',
      cellClassName: 'af-mono',
      render: (r) => formatCount(r.assetCount),
    },
    {
      key: 'execution_time',
      label: 'Execution Time',
      sortable: true,
      width: '140px',
      accessor: (r) => formatDuration(r.execution_time),
      cellClassName: 'af-mono text-secondary',
    },
    {
      key: 'created_at',
      label: 'Created At',
      sortable: true,
      sortValue: (r) => (r.created_at ? new Date(r.created_at).getTime() : 0),
      render: (r) => (r.created_at ? new Date(r.created_at).toLocaleString() : '-'),
      cellClassName: 'af-mono text-secondary',
    },
    { key: 'scan_id', label: 'Scan ID', sortable: true, accessor: (r) => formatEmpty(r.scan_id), cellClassName: 'af-mono small text-secondary' },
  ], []);

  return (
    <AppModal
      show={showCloudEnumHistoryModal}
      onHide={handleCloseCloudEnumHistoryModal}
      title="Cloud Enum Scan History"
      badge={<span className="af-tag af-num">{formatCount(rows.length)}</span>}
      size="xl"
      showDefaultClose
    >
      <DataTable
        columns={columns}
        rows={rows}
        searchable
        searchPlaceholder="Filter Cloud Enum scan history..."
        exportable
        exportFilename="cloud-enum-history.csv"
        initialSort={{ key: 'created_at', dir: 'desc' }}
        emptyTitle="No scan history available"
        emptyDescription="Cloud Enum scans will appear here once completed."
      />
    </AppModal>
  );
};
