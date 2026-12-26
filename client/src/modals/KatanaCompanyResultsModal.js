import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AppModal, DataTable, StatusPill, standardRowActions } from '../components/ui';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';

function getProviderLabel(service) {
  const lower = String(service || '').toLowerCase();
  if (lower.includes('aws')) return 'AWS';
  if (lower.includes('gcp')) return 'GCP';
  if (lower.includes('azure')) return 'Azure';
  return 'Other';
}

const KatanaCompanyResultsModal = ({
  show,
  handleClose,
  activeTarget,
  mostRecentKatanaCompanyScan,
}) => {
  const [cloudAssets, setCloudAssets] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState(null);
  const [selectedProviders, setSelectedProviders] = useState(new Set());
  const [footerMeta, setFooterMeta] = useState('');

  const loadResults = useCallback(async () => {
    if (!activeTarget?.id) return;
    setIsLoading(true);
    setError(null);
    try {
      const response = await fetch(`/api/katana-company/target/${activeTarget.id}/cloud-assets`);
      if (!response.ok) throw new Error('Failed to fetch cloud assets');
      const assets = await response.json();
      setCloudAssets(Array.isArray(assets) ? assets : []);
    } catch (err) {
      console.error('Error fetching Katana Company results:', err);
      setError('Failed to load cloud assets');
    } finally {
      setIsLoading(false);
    }
  }, [activeTarget?.id]);

  useEffect(() => {
    if (show && activeTarget?.id) {
      setSelectedProviders(new Set());
      loadResults();
    }
  }, [show, activeTarget?.id, mostRecentKatanaCompanyScan?.scan_id, loadResults]);

  const rows = useMemo(
    () =>
      cloudAssets.map((asset, idx) => {
        const fqdn = String(asset.url || '').replace(/^https?:\/\//, '');
        return {
          id: asset.id ?? `${fqdn}-${idx}`,
          fqdn,
          url: asset.url || (fqdn ? `https://${fqdn}` : ''),
          root_domain: asset.root_domain || '',
          provider: getProviderLabel(asset.service),
          discovered: asset.created_at || asset.last_scanned_at || null,
        };
      }),
    [cloudAssets]
  );

  const providers = useMemo(
    () => Array.from(new Set(rows.map((r) => r.provider).filter(Boolean))).sort(),
    [rows]
  );

  const filteredRows = useMemo(() => {
    if (selectedProviders.size === 0) return rows;
    return rows.filter((r) => selectedProviders.has(r.provider));
  }, [rows, selectedProviders]);

  const providerChips = useMemo(
    () =>
      providers.map((provider) => ({
        key: provider,
        label: provider,
        count: rows.filter((r) => r.provider === provider).length,
        active: selectedProviders.has(provider),
        onClick: () => {
          setSelectedProviders((prev) => {
            const next = new Set(prev);
            if (next.has(provider)) next.delete(provider);
            else next.add(provider);
            return next;
          });
        },
      })),
    [providers, rows, selectedProviders]
  );

  const columns = useMemo(
    () => [
      { key: 'fqdn', label: 'Cloud domain', type: 'host' },
      { key: 'root_domain', label: 'Original domain', type: 'host' },
      { key: 'provider', label: 'Provider', type: 'tags', width: '110px' },
      { key: 'discovered', label: 'Discovered', type: 'timestamp', width: '160px' },
    ],
    []
  );

  const leadParts = [];
  if (activeTarget?.scope_target) leadParts.push(activeTarget.scope_target);
  leadParts.push('Cloud assets (DNS and crawling)');
  if (mostRecentKatanaCompanyScan?.created_at) {
    leadParts.push(`completed ${formatTimestamp(mostRecentKatanaCompanyScan.created_at)}`);
  }

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="Katana results"
      lead={leadParts.join(' \u00b7 ')}
      badge={
        mostRecentKatanaCompanyScan ? (
          <StatusPill status={mostRecentKatanaCompanyScan.status} />
        ) : null
      }
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      {mostRecentKatanaCompanyScan && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val">
              <StatusPill status={mostRecentKatanaCompanyScan.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${rows.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(rows.length)}
            </div>
            <div className="af-metric-label">Cloud assets</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatDuration(mostRecentKatanaCompanyScan.execution_time)}
            </div>
            <div className="af-metric-label">Duration</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatTimestamp(mostRecentKatanaCompanyScan.created_at)}
            </div>
            <div className="af-metric-label">Started</div>
          </div>
        </div>
      )}

      <DataTable
        tableId="katana-company-cloud-assets"
        noun={{ one: 'cloud asset', many: 'cloud assets' }}
        columns={columns}
        rows={filteredRows}
        rowKey={(r) => r.id}
        status={isLoading ? 'loading' : error ? 'error' : 'ready'}
        error={error}
        onRetry={loadResults}
        filter={{
          preset: 'faceted',
          placeholder: 'Filter cloud domains or original domains... (-term to exclude)',
          chips: providerChips,
        }}
        hasExternalFilters={selectedProviders.size > 0}
        onClearExternalFilters={() => setSelectedProviders(new Set())}
        rowActions={standardRowActions({
          copy: (r) => r.fqdn,
          url: (r) => r.url,
        })}
        copyAccessor={(r) => r.fqdn}
        exportFilename="katana-cloud-assets"
        initialSort={{ key: 'fqdn', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No cloud assets yet',
          description: 'Run Katana on company domains to crawl for linked cloud resources.',
        }}
      />
    </AppModal>
  );
};

export default KatanaCompanyResultsModal;
