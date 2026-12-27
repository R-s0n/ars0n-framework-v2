import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  DataTable,
  EmptyState,
  ErrorBanner,
  LoadingState,
  OlderRunNote,
  StatusPill,
  Tabs,
  standardRowActions,
} from '../components/ui';
import { fetchAmassEnumRawResults } from '../utils/fetchAmassEnumRawResults';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';

function formatProvider(type) {
  const lower = String(type || '').toLowerCase();
  if (lower === 'aws') return 'AWS';
  if (lower === 'gcp') return 'GCP';
  if (lower === 'azure') return 'Azure';
  return type ? String(type).toUpperCase() : 'Other';
}

export const AmassEnumCompanyResultsModal = ({
  show,
  handleClose,
  activeTarget,
  mostRecentAmassEnumCompanyScan,
}) => {
  const [cloudDomains, setCloudDomains] = useState([]);
  const [rawResults, setRawResults] = useState([]);
  const [loading, setLoading] = useState(false);
  const [rawResultsLoading, setRawResultsLoading] = useState(false);
  const [error, setError] = useState(null);
  const [rawResultsError, setRawResultsError] = useState(null);
  const [activeTab, setActiveTab] = useState('cloud-domains');
  const [selectedProviders, setSelectedProviders] = useState(new Set());
  const [footerMeta, setFooterMeta] = useState('');

  const scanId = mostRecentAmassEnumCompanyScan?.scan_id;

  const fetchCloudDomains = useCallback(async () => {
    if (!scanId) return;
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`/api/amass-enum-company/${scanId}/cloud-domains`);
      if (!response.ok) throw new Error('Failed to fetch cloud domains');
      const domains = await response.json();
      setCloudDomains(Array.isArray(domains) ? domains : []);
    } catch (err) {
      console.error('Error fetching cloud domains:', err);
      setError('Failed to load cloud domains');
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  const fetchRawResults = useCallback(async () => {
    if (!scanId) return;
    setRawResultsLoading(true);
    setRawResultsError(null);
    try {
      const results = await fetchAmassEnumRawResults(scanId);
      setRawResults(Array.isArray(results) ? results : []);
    } catch (err) {
      console.error('Error fetching raw results:', err);
      setRawResultsError('Failed to load raw results');
    } finally {
      setRawResultsLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    if (show && scanId) {
      setSelectedProviders(new Set());
      fetchCloudDomains();
      fetchRawResults();
    }
  }, [show, scanId, fetchCloudDomains, fetchRawResults]);

  const rows = useMemo(
    () =>
      cloudDomains.map((d, idx) => ({
        id: d.id ?? `${d.domain || ''}-${idx}`,
        domain: d.domain || '',
        root_domain: d.root_domain || '',
        provider: formatProvider(d.type),
        created_at: d.created_at || null,
      })),
    [cloudDomains]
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
      { key: 'domain', label: 'Cloud domain', type: 'host' },
      { key: 'root_domain', label: 'Original domain', type: 'host' },
      { key: 'provider', label: 'Provider', type: 'tags', width: '110px' },
      { key: 'created_at', label: 'Discovered', type: 'timestamp', width: '160px' },
    ],
    []
  );

  const tabs = useMemo(() => {
    const list = [{ key: 'cloud-domains', label: 'Cloud domains', count: rows.length }];
    if (rawResults.length > 0 || rawResultsLoading || rawResultsError) {
      list.push({ key: 'raw-results', label: 'Raw output', count: rawResults.length });
    }
    return list;
  }, [rows.length, rawResults.length, rawResultsLoading, rawResultsError]);

  const leadParts = [];
  if (activeTarget?.scope_target) leadParts.push(activeTarget.scope_target);
  leadParts.push('Cloud assets (DNS and crawling)');
  if (mostRecentAmassEnumCompanyScan?.created_at) {
    leadParts.push(`started ${formatTimestamp(mostRecentAmassEnumCompanyScan.created_at)}`);
  }

  const effectiveFooterMeta =
    activeTab === 'raw-results'
      ? `${formatCount(rawResults.length)} ${rawResults.length === 1 ? 'domain output' : 'domain outputs'}`
      : footerMeta;

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="Amass Enum results"
      lead={leadParts.join(' \u00b7 ')}
      badge={
        mostRecentAmassEnumCompanyScan ? (
          <StatusPill status={mostRecentAmassEnumCompanyScan.status} />
        ) : null
      }
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={effectiveFooterMeta}
      tabs={
        <Tabs
          tabs={tabs}
          active={activeTab}
          onChange={setActiveTab}
          pinnedLast="raw-results"
          ariaLabel="Amass Enum result views"
        />
      }
    >
      <OlderRunNote run={mostRecentAmassEnumCompanyScan} />
      {mostRecentAmassEnumCompanyScan && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val">
              <StatusPill status={mostRecentAmassEnumCompanyScan.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${rows.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(rows.length)}
            </div>
            <div className="af-metric-label">Cloud domains</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatDuration(mostRecentAmassEnumCompanyScan.execution_time)}
            </div>
            <div className="af-metric-label">Duration</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatTimestamp(mostRecentAmassEnumCompanyScan.created_at)}
            </div>
            <div className="af-metric-label">Started</div>
          </div>
        </div>
      )}

      {activeTab === 'cloud-domains' ? (
        <DataTable
          tableId="amass-enum-company-cloud-domains"
          noun={{ one: 'cloud domain', many: 'cloud domains' }}
          columns={columns}
          rows={filteredRows}
          rowKey={(r) => r.id}
          status={loading ? 'loading' : error ? 'error' : 'ready'}
          error={error}
          onRetry={fetchCloudDomains}
          filter={{
            preset: 'faceted',
            placeholder: 'Filter cloud domains... (-term to exclude)',
            chips: providerChips,
          }}
          hasExternalFilters={selectedProviders.size > 0}
          onClearExternalFilters={() => setSelectedProviders(new Set())}
          rowActions={standardRowActions({
            copy: (r) => r.domain,
            url: (r) => (r.domain ? `https://${r.domain}` : null),
          })}
          copyAccessor={(r) => r.domain}
          exportFilename="amass-enum-cloud-domains"
          initialSort={{ key: 'domain', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No cloud domains yet',
            description: 'Run Amass Enum on company domains to discover cloud-hosted subdomains.',
          }}
        />
      ) : rawResultsLoading ? (
        <LoadingState message="Loading raw output..." />
      ) : rawResultsError ? (
        <ErrorBanner error={rawResultsError} onRetry={fetchRawResults} />
      ) : rawResults.length === 0 ? (
        <EmptyState
          title="No raw output yet"
          description="Raw scan output is not available for this run."
        />
      ) : (
        <div className="d-flex flex-column gap-2">
          {rawResults.map((result, idx) => (
            <details key={result.id ?? `${result.domain || ''}-${idx}`} className="af-collapsible">
              <summary className="af-collapsible-summary">
                <span className="af-mono">{result.domain || 'Unknown domain'}</span>
                {result.created_at && (
                  <span className="ms-auto" style={{ color: 'var(--text-tertiary)' }}>
                    {formatTimestamp(result.created_at)}
                  </span>
                )}
              </summary>
              <pre
                className="af-well af-mono mt-2 mb-0"
                style={{ maxHeight: '280px', overflow: 'auto', whiteSpace: 'pre-wrap' }}
              >
                {result.raw_output || 'No output recorded.'}
              </pre>
            </details>
          ))}
        </div>
      )}
    </AppModal>
  );
};

export default AmassEnumCompanyResultsModal;
