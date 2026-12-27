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
import { fetchDNSxRawResults } from '../utils/fetchDNSxRawResults';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';

export const DNSxCompanyResultsModal = ({
  show,
  handleClose,
  activeTarget,
  mostRecentDNSxCompanyScan,
}) => {
  const [dnsRecords, setDNSRecords] = useState([]);
  const [rawResults, setRawResults] = useState([]);
  const [loading, setLoading] = useState(false);
  const [rawResultsLoading, setRawResultsLoading] = useState(false);
  const [error, setError] = useState(null);
  const [rawResultsError, setRawResultsError] = useState(null);
  const [activeTab, setActiveTab] = useState('dns-records');
  const [selectedTypes, setSelectedTypes] = useState(new Set());
  const [footerMeta, setFooterMeta] = useState('');

  const scanId = mostRecentDNSxCompanyScan?.scan_id;

  const fetchDNSRecords = useCallback(async () => {
    if (!scanId) return;
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`/api/dnsx-company/${scanId}/dns-records`);
      if (!response.ok) throw new Error('Failed to fetch DNS records');
      const records = await response.json();
      setDNSRecords(Array.isArray(records) ? records : []);
    } catch (err) {
      console.error('Error fetching DNS records:', err);
      setError('Failed to load DNS records');
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  const fetchRawResults = useCallback(async () => {
    if (!scanId) return;
    setRawResultsLoading(true);
    setRawResultsError(null);
    try {
      const results = await fetchDNSxRawResults(scanId);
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
      setSelectedTypes(new Set());
      fetchDNSRecords();
      fetchRawResults();
    }
  }, [show, scanId, fetchDNSRecords, fetchRawResults]);

  const rows = useMemo(
    () =>
      dnsRecords.map((r, idx) => ({
        id: r.id ?? `${r.domain || ''}-${r.record_type || r.type || ''}-${r.record || ''}-${idx}`,
        domain: r.domain || '',
        recordType: r.record_type || r.type || '',
        record: r.record || '',
        created_at: r.created_at || null,
      })),
    [dnsRecords]
  );

  const recordTypes = useMemo(
    () => Array.from(new Set(rows.map((r) => r.recordType).filter(Boolean))).sort(),
    [rows]
  );

  const filteredRows = useMemo(() => {
    if (selectedTypes.size === 0) return rows;
    return rows.filter((r) => selectedTypes.has(r.recordType));
  }, [rows, selectedTypes]);

  const typeChips = useMemo(
    () =>
      recordTypes.map((type) => ({
        key: type,
        label: type,
        count: rows.filter((r) => r.recordType === type).length,
        active: selectedTypes.has(type),
        onClick: () => {
          setSelectedTypes((prev) => {
            const next = new Set(prev);
            if (next.has(type)) next.delete(type);
            else next.add(type);
            return next;
          });
        },
      })),
    [recordTypes, rows, selectedTypes]
  );

  const columns = useMemo(
    () => [
      { key: 'domain', label: 'Domain', type: 'host' },
      { key: 'recordType', label: 'Record type', type: 'tags', width: '110px' },
      { key: 'record', label: 'Record', type: 'text', mono: true, wrap: true },
      { key: 'created_at', label: 'Found', type: 'timestamp', width: '160px' },
    ],
    []
  );

  const tabs = useMemo(() => {
    const list = [{ key: 'dns-records', label: 'DNS records', count: rows.length }];
    if (rawResults.length > 0 || rawResultsLoading || rawResultsError) {
      list.push({ key: 'raw-results', label: 'Raw output', count: rawResults.length });
    }
    return list;
  }, [rows.length, rawResults.length, rawResultsLoading, rawResultsError]);

  const leadParts = [];
  if (activeTarget?.scope_target) leadParts.push(activeTarget.scope_target);
  if (mostRecentDNSxCompanyScan?.created_at) {
    leadParts.push(`started ${formatTimestamp(mostRecentDNSxCompanyScan.created_at)}`);
  }

  const effectiveFooterMeta =
    activeTab === 'raw-results'
      ? `${formatCount(rawResults.length)} ${rawResults.length === 1 ? 'domain output' : 'domain outputs'}`
      : footerMeta;

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="dnsx results"
      lead={leadParts.join(' \u00b7 ') || null}
      badge={
        mostRecentDNSxCompanyScan ? (
          <StatusPill status={mostRecentDNSxCompanyScan.status} />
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
          ariaLabel="dnsx result views"
        />
      }
    >
      <OlderRunNote run={mostRecentDNSxCompanyScan} />
      {mostRecentDNSxCompanyScan && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val">
              <StatusPill status={mostRecentDNSxCompanyScan.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${rows.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(rows.length)}
            </div>
            <div className="af-metric-label">DNS records</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatDuration(mostRecentDNSxCompanyScan.execution_time)}
            </div>
            <div className="af-metric-label">Duration</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatTimestamp(mostRecentDNSxCompanyScan.created_at)}
            </div>
            <div className="af-metric-label">Started</div>
          </div>
        </div>
      )}

      {activeTab === 'dns-records' ? (
        <DataTable
          tableId="dnsx-company-records"
          noun={{ one: 'DNS record', many: 'DNS records' }}
          columns={columns}
          rows={filteredRows}
          rowKey={(r) => r.id}
          status={loading ? 'loading' : error ? 'error' : 'ready'}
          error={error}
          onRetry={fetchDNSRecords}
          filter={{
            preset: 'faceted',
            placeholder: 'Filter domains, records, or types... (-term to exclude)',
            chips: typeChips,
          }}
          hasExternalFilters={selectedTypes.size > 0}
          onClearExternalFilters={() => setSelectedTypes(new Set())}
          rowActions={standardRowActions({ copy: (r) => r.record || r.domain })}
          copyAccessor={(r) => `${r.domain} ${r.recordType} ${r.record}`.trim()}
          exportFilename="dnsx-dns-records"
          initialSort={{ key: 'domain', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No DNS records yet',
            description: 'Run DNSx to resolve DNS records for company domains.',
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

export default DNSxCompanyResultsModal;
