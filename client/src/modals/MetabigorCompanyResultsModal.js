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
import OwnerName from '../components/OwnerName';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';
import { isAnnouncedRange } from '../utils/rangeSource';

export const MetabigorCompanyResultsModal = ({
  showMetabigorCompanyResultsModal,
  handleCloseMetabigorCompanyResultsModal,
  metabigorCompanyResults,
}) => {
  const [activeTab, setActiveTab] = useState('networks');
  const [networkRanges, setNetworkRanges] = useState([]);
  const [asnData, setAsnData] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [footerMeta, setFooterMeta] = useState('');

  useEffect(() => {
    if (showMetabigorCompanyResultsModal && metabigorCompanyResults?.scan_id) {
      fetchMetabigorData(metabigorCompanyResults.scan_id);
    } else if (showMetabigorCompanyResultsModal && metabigorCompanyResults) {
      if (metabigorCompanyResults.status === 'error') {
        setError('Scan failed. Check the run details and try again.');
        setLoading(false);
      } else if (!metabigorCompanyResults.scan_id) {
        setError('No scan ID available for this run.');
        setLoading(false);
      }
    }
  }, [showMetabigorCompanyResultsModal, metabigorCompanyResults]);

  const fetchMetabigorData = async (scanId) => {
    setLoading(true);
    setError(null);
    setNetworkRanges([]);
    setAsnData([]);

    try {
      const [networkResponse, asnResponse] = await Promise.all([
        fetch(`/api/metabigor-company/${scanId}/networks`),
        fetch(`/api/metabigor-company/${scanId}/asn`),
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
      console.error('Error fetching Metabigor data:', err);
      setError('Failed to fetch scan results. Try again.');
    } finally {
      setLoading(false);
    }
  };

  const company = metabigorCompanyResults?.company_name;
  const ownerColumn = useMemo(
    () => ({
      key: 'organization',
      label: 'Organization',
      type: 'text',
      render: (r) => <OwnerName owner={r.organization} company={company} />,
    }),
    [company]
  );

  const networkColumns = useMemo(
    () => [
      { key: 'cidr_block', label: 'CIDR block', type: 'cidr' },
      { key: 'asn', label: 'ASN', type: 'text', mono: true },
      { key: 'source', label: 'Source', type: 'text', accessor: (r) => (isAnnouncedRange(r) ? 'RIPEstat' : 'Metabigor') },
      ownerColumn,
      { key: 'country', label: 'Country', type: 'tags', width: '100px' },
    ],
    [ownerColumn]
  );

  const asnColumns = useMemo(
    () => [
      { key: 'asn_number', label: 'ASN', type: 'text', mono: true },
      ownerColumn,
      { key: 'scan_type', label: 'Scan type', type: 'tags', width: '120px' },
      { key: 'country', label: 'Country', type: 'tags', width: '100px' },
    ],
    [ownerColumn]
  );

  const leadParts = [];
  if (metabigorCompanyResults?.company_name) leadParts.push(metabigorCompanyResults.company_name);
  if (metabigorCompanyResults?.created_at) {
    leadParts.push(`started ${formatTimestamp(metabigorCompanyResults.created_at)}`);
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
    metabigorCompanyResults?.status !== 'error' &&
    (networkRanges.length > 0 || asnData.length > 0);

  return (
    <AppModal
      show={showMetabigorCompanyResultsModal}
      onHide={handleCloseMetabigorCompanyResultsModal}
      title="Metabigor results"
      lead={leadParts.join(' \u00b7 ') || null}
      badge={metabigorCompanyResults ? <StatusPill status={metabigorCompanyResults.status} /> : null}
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
            ariaLabel="Metabigor result views"
          />
        ) : null
      }
    >
      <OlderRunNote run={metabigorCompanyResults} />
      {metabigorCompanyResults && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val">
              <StatusPill status={metabigorCompanyResults.status} />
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
            <div className="af-metric-val">
              {formatDuration(metabigorCompanyResults.execution_time)}
            </div>
            <div className="af-metric-label">Duration</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">
              {formatTimestamp(metabigorCompanyResults.created_at)}
            </div>
            <div className="af-metric-label">Started</div>
          </div>
        </div>
      )}

      {metabigorCompanyResults?.status === 'error' ? (
        <ErrorBanner error={metabigorCompanyResults.error || 'The Metabigor scan failed.'} />
      ) : loading ? (
        <LoadingState message="Loading Metabigor results..." />
      ) : error ? (
        <ErrorBanner
          error={error}
          onRetry={
            metabigorCompanyResults?.scan_id
              ? () => fetchMetabigorData(metabigorCompanyResults.scan_id)
              : null
          }
        />
      ) : networkRanges.length === 0 && asnData.length === 0 ? (
        <div>
          <EmptyState
            icon="bi-cloud"
            title="No network ranges yet"
            description="The scan completed with no direct ASN or CIDR netblocks. This typically indicates cloud-hosted infrastructure."
          />
          <Callout tone="info" compact className="mt-3">
            Use root domain discovery and cloud asset enumeration for cloud-native targets.
          </Callout>
        </div>
      ) : activeTab === 'networks' ? (
        <DataTable
          tableId="metabigor-networks"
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
          exportFilename="metabigor-networks"
          initialSort={{ key: 'cidr_block', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No network ranges yet',
            description: 'Run a Metabigor scan to collect network ranges.',
          }}
        />
      ) : (
        <DataTable
          tableId="metabigor-asns"
          noun={{ one: 'ASN', many: 'ASNs' }}
          columns={asnColumns}
          rows={asnData}
          rowKey={(r, i) => r.id ?? `${r.asn_number}-${i}`}
          filter={{
            preset: 'simple',
            placeholder: 'Filter ASNs, organizations, or countries... (-term to exclude)',
          }}
          rowActions={standardRowActions({ copy: (r) => r.asn_number })}
          copyAccessor={(r) => r.asn_number}
          exportFilename="metabigor-asns"
          initialSort={{ key: 'asn_number', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No ASNs yet',
            description: 'Run a Metabigor scan to collect ASN records.',
          }}
        />
      )}
    </AppModal>
  );
};

export const MetabigorCompanyHistoryModal = ({
  showMetabigorCompanyHistoryModal,
  handleCloseMetabigorCompanyHistoryModal,
  metabigorCompanyScans = [],
  scopeTarget = '',
}) => {
  const targetPrefix = scopeTarget ? `${scopeTarget} \u00b7 ` : '';
  return (
    <RunHistorySheet
      show={showMetabigorCompanyHistoryModal}
      onHide={handleCloseMetabigorCompanyHistoryModal}
      title="Metabigor history"
      lead={`${targetPrefix}ASN and network ranges \u00b7 select a run to see it`}
      runs={metabigorCompanyScans}
      tableId="metabigor-company-history"
      emptyTitle="No Metabigor runs yet"
      emptyDescription="Run a Metabigor scan to see run history here."
    />
  );
};
