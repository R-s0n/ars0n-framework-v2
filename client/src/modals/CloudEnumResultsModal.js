import React, { useMemo, useState } from 'react';
import {
  AppModal,
  DataTable,
  EmptyState,
  ErrorBanner,
  RunHistorySheet,
  OlderRunNote,
  StatusPill,
  standardRowActions,
} from '../components/ui';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';

function parseCloudEnumAssets(result) {
  if (!result) return [];
  try {
    const parsed = JSON.parse(result);
    if (Array.isArray(parsed)) {
      return parsed.filter((asset) => asset && asset.platform && asset.target);
    }
  } catch {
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

export const CloudEnumResultsModal = ({
  showCloudEnumResultsModal,
  handleCloseCloudEnumResultsModal,
  cloudEnumResults,
}) => {
  const [platformFilter, setPlatformFilter] = useState('all');
  const [accessFilter, setAccessFilter] = useState('all');
  const [footerMeta, setFooterMeta] = useState('');

  const allAssets = useMemo(
    () =>
      parseCloudEnumAssets(cloudEnumResults?.result).map((asset, idx) => ({
        id: `${asset.platform || ''}-${asset.target || ''}-${idx}`,
        platform: String(asset.platform || '').toUpperCase(),
        msg: asset.msg || '',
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
    () =>
      allAssets.filter(
        (a) =>
          (platformFilter === 'all' || a.platform === platformFilter) &&
          (accessFilter === 'all' || a.access === accessFilter)
      ),
    [allAssets, platformFilter, accessFilter]
  );

  const facets = useMemo(() => {
    const list = [];
    if (platforms.length > 0) {
      list.push({
        key: 'platform',
        label: 'Platform',
        value: platformFilter,
        onChange: setPlatformFilter,
        options: [
          { value: 'all', label: 'All platforms' },
          ...platforms.map((p) => ({
            value: p,
            label: p,
            count: allAssets.filter((a) => a.platform === p).length,
          })),
        ],
      });
    }
    if (accesses.length > 0) {
      list.push({
        key: 'access',
        label: 'Access level',
        value: accessFilter,
        onChange: setAccessFilter,
        options: [
          { value: 'all', label: 'All access levels' },
          ...accesses.map((a) => ({
            value: a,
            label: a,
            count: allAssets.filter((item) => item.access === a).length,
          })),
        ],
      });
    }
    return list;
  }, [platforms, accesses, platformFilter, accessFilter, allAssets]);

  const columns = useMemo(
    () => [
      { key: 'target', label: 'Target', type: 'url', wrap: true },
      { key: 'platform', label: 'Platform', type: 'tags', width: '105px' },
      { key: 'msg', label: 'Asset type', type: 'text' },
      { key: 'access', label: 'Access', type: 'tags', width: '120px' },
    ],
    []
  );

  const leadParts = [];
  if (cloudEnumResults?.company_name) leadParts.push(cloudEnumResults.company_name);
  if (cloudEnumResults?.created_at) {
    leadParts.push(`started ${formatTimestamp(cloudEnumResults.created_at)}`);
  }

  return (
    <AppModal
      show={showCloudEnumResultsModal}
      onHide={handleCloseCloudEnumResultsModal}
      title="Cloud Enum results"
      lead={leadParts.join(' \u00b7 ') || null}
      badge={cloudEnumResults ? <StatusPill status={cloudEnumResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={cloudEnumResults ? footerMeta : null}
    >
      <OlderRunNote run={cloudEnumResults} />
      {cloudEnumResults ? (
        <>
          <div className="af-metric-grid mb-3">
            <div className="af-metric-cell">
              <div className="af-metric-val">
                <StatusPill status={cloudEnumResults.status} />
              </div>
              <div className="af-metric-label">Status</div>
            </div>
            <div className="af-metric-cell">
              <div className={`af-metric-val ${allAssets.length > 0 ? '' : 'is-zero'}`}>
                {formatCount(allAssets.length)}
              </div>
              <div className="af-metric-label">Cloud assets</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val">
                {formatDuration(cloudEnumResults.execution_time)}
              </div>
              <div className="af-metric-label">Duration</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val">
                {formatTimestamp(cloudEnumResults.created_at)}
              </div>
              <div className="af-metric-label">Started</div>
            </div>
          </div>

          {cloudEnumResults.status === 'error' && cloudEnumResults.error && (
            <ErrorBanner error={cloudEnumResults.error} />
          )}

          <DataTable
            tableId="cloud-enum-assets"
            noun={{ one: 'cloud asset', many: 'cloud assets' }}
            columns={columns}
            rows={filteredAssets}
            rowKey={(r) => r.id}
            filter={{
              preset: 'faceted',
              placeholder: 'Filter targets, asset types, or providers... (-term to exclude)',
              facets,
            }}
            hasExternalFilters={platformFilter !== 'all' || accessFilter !== 'all'}
            onClearExternalFilters={() => {
              setPlatformFilter('all');
              setAccessFilter('all');
            }}
            rowActions={standardRowActions({
              copy: (r) => r.target,
              url: (r) => r.target,
            })}
            copyAccessor={(r) => r.target}
            exportFilename="cloud-enum-assets"
            initialSort={{ key: 'target', dir: 'asc' }}
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No cloud assets yet',
              description: 'Run Cloud Enum to discover public AWS, Azure, and GCP assets.',
            }}
          />
        </>
      ) : (
        <EmptyState
          title="No cloud assets yet"
          description="Run Cloud Enum to discover public AWS, Azure, and GCP assets."
        />
      )}
    </AppModal>
  );
};

export const CloudEnumHistoryModal = ({
  showCloudEnumHistoryModal,
  handleCloseCloudEnumHistoryModal,
  cloudEnumScans = [],
  scopeTarget = '',
}) => {
  const targetPrefix = scopeTarget ? `${scopeTarget} \u00b7 ` : '';
  return (
    <RunHistorySheet
      show={showCloudEnumHistoryModal}
      onHide={handleCloseCloudEnumHistoryModal}
      title="Cloud Enum history"
      lead={`${targetPrefix}Cloud assets (enumeration) \u00b7 select a run to see it`}
      runs={cloudEnumScans}
      foundLabel="Cloud assets"
      foundValue={(scan) => parseCloudEnumAssets(scan?.result).length}
      tableId="cloud-enum-history"
      emptyTitle="No Cloud Enum runs yet"
      emptyDescription="Run a Cloud Enum scan to see run history here."
    />
  );
};
