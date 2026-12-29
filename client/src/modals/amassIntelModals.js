import React, { useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Callout,
  DataTable,
  EmptyState,
  ErrorBanner,
  LoadingState,
  RunHistorySheet,
  OlderRunNote,
  StatusPill,
  Tabs,
  standardRowActions,
} from '../components/ui';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';
import { rangeSourceNames } from '../utils/rangeSource';

export const AmassIntelResultsModal = ({
  showAmassIntelResultsModal,
  handleCloseAmassIntelResultsModal,
  amassIntelResults,
}) => {
  const [activeTab, setActiveTab] = useState('networks');
  const [networkRanges, setNetworkRanges] = useState([]);
  const [asnData, setAsnData] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [footerMeta, setFooterMeta] = useState('');

  useEffect(() => {
    if (showAmassIntelResultsModal && amassIntelResults?.scan_id) {
      fetchAmassIntelData(amassIntelResults.scan_id);
    } else if (showAmassIntelResultsModal && amassIntelResults) {
      if (amassIntelResults.status === 'error') {
        setError('Scan failed. Check the run details and try again.');
        setLoading(false);
      } else if (!amassIntelResults.scan_id) {
        setError('No scan ID available for this run.');
        setLoading(false);
      }
    }
  }, [showAmassIntelResultsModal, amassIntelResults]);

  const fetchAmassIntelData = async (scanId) => {
    setLoading(true);
    setError(null);
    setNetworkRanges([]);
    setAsnData([]);

    try {
      const [networkResponse, asnResponse] = await Promise.all([
        fetch(`/api/amass-intel/${scanId}/networks`),
        fetch(`/api/amass-intel/${scanId}/asn`),
      ]);
      if (networkResponse.ok) {
        const networkData = await networkResponse.json();
        setNetworkRanges(Array.isArray(networkData) ? networkData : []);
      }
      if (asnResponse.ok) {
        const asnDataResult = await asnResponse.json();
        setAsnData(Array.isArray(asnDataResult) ? asnDataResult : []);
      }
    } catch (err) {
      console.error('Error fetching Amass Intel data:', err);
      setError('Failed to fetch scan results. Try again.');
    } finally {
      setLoading(false);
    }
  };

  const networkColumns = useMemo(
    () => [
      { key: 'cidr_block', label: 'CIDR block', type: 'cidr' },
      { key: 'asn', label: 'ASN', type: 'text', mono: true },
      { key: 'source', label: 'Source', type: 'text', accessor: (r) => rangeSourceNames(r.scan_type || 'amass_intel') },
      { key: 'organization', label: 'Organization', type: 'text' },
      { key: 'description', label: 'Description', type: 'text' },
      { key: 'country', label: 'Country', type: 'tags', width: '100px' },
    ],
    []
  );

  const asnColumns = useMemo(
    () => [
      {
        key: 'asn_number',
        label: 'ASN',
        type: 'text',
        mono: true,
        accessor: (r) => (r.asn_number ? `AS${r.asn_number}` : ''),
      },
      { key: 'organization', label: 'Organization', type: 'text' },
      { key: 'description', label: 'Description', type: 'text' },
      { key: 'country', label: 'Country', type: 'tags', width: '100px' },
    ],
    []
  );

  const leadParts = [];
  if (amassIntelResults?.company_name) leadParts.push(amassIntelResults.company_name);
  if (amassIntelResults?.created_at) {
    leadParts.push(`started ${formatTimestamp(amassIntelResults.created_at)}`);
  }

  const tabs = useMemo(
    () => [
      { key: 'networks', label: 'Network ranges', count: networkRanges.length },
      { key: 'asn', label: 'ASNs', count: asnData.length },
    ],
    [networkRanges.length, asnData.length]
  );

  const showTabs =
    !loading &&
    !error &&
    amassIntelResults?.status !== 'error' &&
    (networkRanges.length > 0 || asnData.length > 0);

  return (
    <AppModal
      show={showAmassIntelResultsModal}
      onHide={handleCloseAmassIntelResultsModal}
      title="Amass Intel results"
      lead={leadParts.join(' \u00b7 ') || null}
      badge={amassIntelResults ? <StatusPill status={amassIntelResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={showTabs ? footerMeta : null}
      tabs={
        showTabs ? (
          <Tabs
            tabs={tabs}
            active={activeTab}
            onChange={setActiveTab}
            ariaLabel="Amass Intel result views"
          />
        ) : null
      }
    >
      <OlderRunNote run={amassIntelResults} />
      {amassIntelResults && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val">
              <StatusPill status={amassIntelResults.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${networkRanges.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(networkRanges.length)}
            </div>
            <div className="af-metric-label">Network ranges</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">{formatDuration(amassIntelResults.execution_time)}</div>
            <div className="af-metric-label">Duration</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">{formatTimestamp(amassIntelResults.created_at)}</div>
            <div className="af-metric-label">Started</div>
          </div>
        </div>
      )}

      {amassIntelResults?.status === 'error' ? (
        <ErrorBanner error={amassIntelResults.stderr || 'The Amass Intel scan failed.'} />
      ) : loading ? (
        <LoadingState message="Loading Amass Intel results..." />
      ) : error ? (
        <ErrorBanner
          error={error}
          onRetry={
            amassIntelResults?.scan_id
              ? () => fetchAmassIntelData(amassIntelResults.scan_id)
              : null
          }
        />
      ) : networkRanges.length === 0 && asnData.length === 0 ? (
        <div>
          <EmptyState
            icon="bi-cloud"
            title="No network ranges yet"
            description="This company may use cloud-hosted infrastructure without direct ASN ownership. Focus on root domain and cloud asset enumeration."
          />
          <Callout tone="info" compact className="mt-3">
            Cloud-first organizations commonly host services under AWS, Azure, or GCP ASNs rather than owning dedicated netblocks.
          </Callout>
        </div>
      ) : activeTab === 'networks' ? (
        <DataTable
          tableId="amass-intel-networks"
          noun={{ one: 'network range', many: 'network ranges' }}
          columns={networkColumns}
          rows={networkRanges}
          rowKey={(r, i) => r.id ?? `${r.cidr_block}-${i}`}
          filter={{
            preset: 'simple',
            placeholder: 'Filter CIDR blocks, ASNs, organizations, or countries... (-term to exclude)',
          }}
          rowActions={standardRowActions({ copy: (r) => r.cidr_block })}
          copyAccessor={(r) => r.cidr_block}
          exportFilename="amass-intel-networks"
          initialSort={{ key: 'cidr_block', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No network ranges yet',
            description: 'Run an Amass Intel scan to collect CIDR blocks.',
          }}
        />
      ) : (
        <DataTable
          tableId="amass-intel-asns"
          noun={{ one: 'ASN', many: 'ASNs' }}
          columns={asnColumns}
          rows={asnData}
          rowKey={(r, i) => r.id ?? `${r.asn_number}-${i}`}
          filter={{
            preset: 'simple',
            placeholder: 'Filter ASNs, organizations, or countries... (-term to exclude)',
          }}
          rowActions={standardRowActions({ copy: (r) => `AS${r.asn_number}` })}
          copyAccessor={(r) => `AS${r.asn_number}`}
          exportFilename="amass-intel-asns"
          initialSort={{ key: 'asn_number', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No ASNs yet',
            description: 'Run an Amass Intel scan to collect ASN records.',
          }}
        />
      )}
    </AppModal>
  );
};

export const AmassIntelHistoryModal = ({
  showAmassIntelHistoryModal,
  handleCloseAmassIntelHistoryModal,
  amassIntelScans = [],
  scopeTarget = '',
}) => {
  const targetPrefix = scopeTarget ? `${scopeTarget} \u00b7 ` : '';
  return (
    <RunHistorySheet
      show={showAmassIntelHistoryModal}
      onHide={handleCloseAmassIntelHistoryModal}
      title="Amass Intel history"
      lead={`${targetPrefix}ASN and network ranges \u00b7 select a run to see it`}
      runs={amassIntelScans}
      tableId="amass-intel-history"
      emptyTitle="No Amass Intel runs yet"
      emptyDescription="Run an Amass Intel scan to see run history here."
    />
  );
};
