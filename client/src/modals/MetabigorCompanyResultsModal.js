import React, { useState, useEffect, useMemo } from 'react';
import { Nav, Button, Alert } from 'react-bootstrap';
import { AppModal, DataTable, StatusPill, LoadingState, EmptyState, ErrorBanner } from '../components/ui';
import { formatCount, formatDuration, formatEmpty } from '../utils/formatters';

export const MetabigorCompanyResultsModal = ({
  showMetabigorCompanyResultsModal,
  handleCloseMetabigorCompanyResultsModal,
  metabigorCompanyResults,
  setShowToast,
}) => {
  const [activeTab, setActiveTab] = useState('networks');
  const [networkRanges, setNetworkRanges] = useState([]);
  const [asnData, setAsnData] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (showMetabigorCompanyResultsModal && metabigorCompanyResults?.scan_id) {
      fetchMetabigorData(metabigorCompanyResults.scan_id);
    } else if (showMetabigorCompanyResultsModal && metabigorCompanyResults) {
      if (metabigorCompanyResults.status === 'error') {
        setError('Scan failed. Please check the scan details and try again.');
        setLoading(false);
      } else if (!metabigorCompanyResults.scan_id) {
        setError('No scan ID available for this scan.');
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
      setError('Failed to fetch scan results. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const handleCopyText = async (text) => {
    try {
      await navigator.clipboard.writeText(text);
      if (setShowToast) {
        setShowToast(true);
        setTimeout(() => setShowToast(false), 3000);
      }
    } catch (err) {
      console.error('Failed to copy text:', err);
    }
  };

  const networkColumns = useMemo(() => [
    { key: 'cidr_block', label: 'CIDR Block', sortable: true, cellClassName: 'af-mono' },
    { key: 'asn', label: 'ASN', sortable: true, accessor: (r) => formatEmpty(r.asn), cellClassName: 'af-mono' },
    { key: 'organization', label: 'Organization', sortable: true, accessor: (r) => formatEmpty(r.organization) },
    {
      key: 'scan_type',
      label: 'Scan Type',
      sortable: true,
      width: '120px',
      accessor: (r) => formatEmpty(r.scan_type),
      render: (r) => (r.scan_type ? <span className="af-tag">{r.scan_type}</span> : <span className="text-secondary">-</span>),
    },
    {
      key: 'country',
      label: 'Country',
      sortable: true,
      width: '100px',
      accessor: (r) => formatEmpty(r.country),
      render: (r) => (r.country ? <span className="af-tag">{r.country}</span> : <span className="text-secondary">-</span>),
    },
    {
      key: 'actions',
      label: 'Copy',
      width: '72px',
      exportable: false,
      copyable: false,
      cellClassName: 'text-end',
      render: (r) => (
        <Button
          variant="secondary"
          size="sm"
          className="af-btn-ghost py-0 px-2"
          onClick={() => handleCopyText(r.cidr_block)}
          title={`Copy ${r.cidr_block}`}
          aria-label={`Copy ${r.cidr_block}`}
        >
          <i className="bi bi-clipboard" aria-hidden="true" />
        </Button>
      ),
    },
  ], []);

  const asnColumns = useMemo(() => [
    { key: 'asn_number', label: 'ASN Number', sortable: true, cellClassName: 'af-mono' },
    { key: 'organization', label: 'Organization', sortable: true, accessor: (r) => formatEmpty(r.organization) },
    {
      key: 'scan_type',
      label: 'Scan Type',
      sortable: true,
      width: '120px',
      accessor: (r) => formatEmpty(r.scan_type),
      render: (r) => (r.scan_type ? <span className="af-tag">{r.scan_type}</span> : <span className="text-secondary">-</span>),
    },
    {
      key: 'country',
      label: 'Country',
      sortable: true,
      width: '100px',
      accessor: (r) => formatEmpty(r.country),
      render: (r) => (r.country ? <span className="af-tag">{r.country}</span> : <span className="text-secondary">-</span>),
    },
    {
      key: 'actions',
      label: 'Copy',
      width: '72px',
      exportable: false,
      copyable: false,
      cellClassName: 'text-end',
      render: (r) => (
        <Button
          variant="secondary"
          size="sm"
          className="af-btn-ghost py-0 px-2"
          onClick={() => handleCopyText(r.asn_number)}
          title={`Copy ${r.asn_number}`}
          aria-label={`Copy ${r.asn_number}`}
        >
          <i className="bi bi-clipboard" aria-hidden="true" />
        </Button>
      ),
    },
  ], []);

  return (
    <AppModal
      show={showMetabigorCompanyResultsModal}
      onHide={handleCloseMetabigorCompanyResultsModal}
      title="Metabigor Results"
      subtitle={metabigorCompanyResults?.company_name ? `Company: ${metabigorCompanyResults.company_name}` : null}
      badge={metabigorCompanyResults && <StatusPill status={metabigorCompanyResults.status} />}
      wide
      showDefaultClose
    >
      {metabigorCompanyResults && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val" style={{ fontSize: '1rem' }}>
              <StatusPill status={metabigorCompanyResults.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val" style={{ fontSize: '1.05rem' }}>
              {formatDuration(metabigorCompanyResults.execution_time)}
            </div>
            <div className="af-metric-label">Execution Time</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${networkRanges.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(networkRanges.length)}
            </div>
            <div className="af-metric-label">Network Ranges</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${asnData.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(asnData.length)}
            </div>
            <div className="af-metric-label">ASN Records</div>
          </div>
        </div>
      )}

      {metabigorCompanyResults?.status === 'error' ? (
        <ErrorBanner error={metabigorCompanyResults.error || 'The Metabigor scan encountered an error.'} />
      ) : loading ? (
        <LoadingState message="Loading Metabigor results..." />
      ) : error ? (
        <ErrorBanner error={error} />
      ) : networkRanges.length === 0 && asnData.length === 0 ? (
        <div>
          <EmptyState
            icon="bi-cloud"
            title="No Network Ranges Found"
            description="The scan completed with no direct ASN or CIDR netblocks. This typically indicates cloud-hosted infrastructure."
          />
          <Alert variant="info" className="small mb-0">
            <i className="bi bi-info-circle me-2" aria-hidden="true" />
            <strong>Tip:</strong> Use root domain discovery and cloud asset enumeration for cloud-native targets.
          </Alert>
        </div>
      ) : (
        <>
          <Nav variant="tabs" className="mb-3">
            <Nav.Item>
              <Nav.Link active={activeTab === 'networks'} onClick={() => setActiveTab('networks')}>
                Network Ranges ({formatCount(networkRanges.length)})
              </Nav.Link>
            </Nav.Item>
            <Nav.Item>
              <Nav.Link active={activeTab === 'asn'} onClick={() => setActiveTab('asn')}>
                ASN Data ({formatCount(asnData.length)})
              </Nav.Link>
            </Nav.Item>
          </Nav>

          {activeTab === 'networks' && (
            <DataTable
              columns={networkColumns}
              rows={networkRanges}
              rowKey={(r, i) => r.id ?? `${r.cidr_block}-${i}`}
              searchable
              searchPlaceholder="Filter CIDR blocks, ASNs, orgs, or countries... (use -term to exclude)"
              copyable
              copyAccessor={(r) => r.cidr_block}
              exportable
              exportFilename="metabigor-networks.csv"
              initialSort={{ key: 'cidr_block', dir: 'asc' }}
              emptyTitle="No network ranges found"
            />
          )}

          {activeTab === 'asn' && (
            <DataTable
              columns={asnColumns}
              rows={asnData}
              rowKey={(r, i) => r.id ?? `${r.asn_number}-${i}`}
              searchable
              searchPlaceholder="Filter ASN numbers, orgs, or countries... (use -term to exclude)"
              copyable
              copyAccessor={(r) => r.asn_number}
              exportable
              exportFilename="metabigor-asns.csv"
              initialSort={{ key: 'asn_number', dir: 'asc' }}
              emptyTitle="No ASN data found"
            />
          )}
        </>
      )}
    </AppModal>
  );
};

export const MetabigorCompanyHistoryModal = ({
  showMetabigorCompanyHistoryModal,
  handleCloseMetabigorCompanyHistoryModal,
  metabigorCompanyScans = [],
}) => {
  const rows = useMemo(
    () => (Array.isArray(metabigorCompanyScans) ? metabigorCompanyScans : []),
    [metabigorCompanyScans]
  );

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
      key: 'execution_time',
      label: 'Execution Time',
      sortable: true,
      width: '150px',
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
  ], []);

  return (
    <AppModal
      show={showMetabigorCompanyHistoryModal}
      onHide={handleCloseMetabigorCompanyHistoryModal}
      title="Metabigor Scan History"
      subtitle="Network & ASN discovery runs"
      badge={<span className="af-tag af-num">{formatCount(rows.length)}</span>}
      size="xl"
      showDefaultClose
    >
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r, i) => r.scan_id ?? r.id ?? i}
        searchable
        searchPlaceholder="Filter scan history..."
        exportable
        exportFilename="metabigor-history.csv"
        initialSort={{ key: 'created_at', dir: 'desc' }}
        emptyTitle="No Metabigor scans found"
        emptyDescription="Run a Metabigor scan to see scan history here."
      />
    </AppModal>
  );
};
