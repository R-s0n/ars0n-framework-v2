import React, { useState, useEffect, useMemo } from 'react';
import { Nav, Button, Alert } from 'react-bootstrap';
import { AppModal, DataTable, StatusPill, LoadingState, EmptyState, ErrorBanner } from '../components/ui';
import { formatCount, formatDuration, formatEmpty } from '../utils/formatters';

export const AmassIntelResultsModal = ({
  showAmassIntelResultsModal,
  handleCloseAmassIntelResultsModal,
  amassIntelResults,
  setShowToast,
}) => {
  const [activeTab, setActiveTab] = useState('networks');
  const [networkRanges, setNetworkRanges] = useState([]);
  const [asnData, setAsnData] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (showAmassIntelResultsModal && amassIntelResults?.scan_id) {
      fetchAmassIntelData(amassIntelResults.scan_id);
    } else if (showAmassIntelResultsModal && amassIntelResults) {
      if (amassIntelResults.status === 'error') {
        setError('Scan failed. Please check the scan details and try again.');
        setLoading(false);
      } else if (!amassIntelResults.scan_id) {
        setError('No scan ID available for this scan.');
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
    { key: 'description', label: 'Description', sortable: true, accessor: (r) => formatEmpty(r.description) },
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
    {
      key: 'asn_number',
      label: 'ASN Number',
      sortable: true,
      accessor: (r) => `AS${r.asn_number}`,
      cellClassName: 'af-mono',
    },
    { key: 'organization', label: 'Organization', sortable: true, accessor: (r) => formatEmpty(r.organization) },
    { key: 'description', label: 'Description', sortable: true, accessor: (r) => formatEmpty(r.description) },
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
          onClick={() => handleCopyText(`AS${r.asn_number}`)}
          title={`Copy AS${r.asn_number}`}
          aria-label={`Copy AS${r.asn_number}`}
        >
          <i className="bi bi-clipboard" aria-hidden="true" />
        </Button>
      ),
    },
  ], []);

  return (
    <AppModal
      show={showAmassIntelResultsModal}
      onHide={handleCloseAmassIntelResultsModal}
      title="Amass Intel Results"
      subtitle={amassIntelResults?.company_name ? `Company: ${amassIntelResults.company_name}` : null}
      badge={amassIntelResults && <StatusPill status={amassIntelResults.status} />}
      wide
      showDefaultClose
    >
      {amassIntelResults && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val" style={{ fontSize: '1rem' }}>
              <StatusPill status={amassIntelResults.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val" style={{ fontSize: '1.05rem' }}>
              {formatDuration(amassIntelResults.execution_time)}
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

      {amassIntelResults?.status === 'error' ? (
        <ErrorBanner error={amassIntelResults.stderr || 'The Amass Intel scan encountered an error.'} />
      ) : loading ? (
        <LoadingState message="Loading Amass Intel results..." />
      ) : error ? (
        <ErrorBanner error={error} />
      ) : networkRanges.length === 0 && asnData.length === 0 ? (
        <div>
          <EmptyState
            icon="bi-cloud"
            title="No Network Ranges Found"
            description="This company may use cloud-hosted infrastructure without direct ASN ownership. Consider focusing on root domain and cloud asset enumeration."
          />
          <Alert variant="info" className="small mb-0">
            <i className="bi bi-info-circle me-2" aria-hidden="true" />
            <strong>Tip:</strong> Cloud-first organizations commonly host services under AWS, Azure, or GCP ASNs rather than owning dedicated netblocks.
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
              exportFilename="amass-intel-networks.csv"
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
              copyAccessor={(r) => `AS${r.asn_number}`}
              exportable
              exportFilename="amass-intel-asns.csv"
              initialSort={{ key: 'asn_number', dir: 'asc' }}
              emptyTitle="No ASN data found"
            />
          )}
        </>
      )}
    </AppModal>
  );
};

export const AmassIntelHistoryModal = ({
  showAmassIntelHistoryModal,
  handleCloseAmassIntelHistoryModal,
  amassIntelScans = [],
}) => {
  const rows = useMemo(() => (Array.isArray(amassIntelScans) ? amassIntelScans : []), [amassIntelScans]);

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
      show={showAmassIntelHistoryModal}
      onHide={handleCloseAmassIntelHistoryModal}
      title="Amass Intel Scan History"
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
        exportFilename="amass-intel-history.csv"
        initialSort={{ key: 'created_at', dir: 'desc' }}
        emptyTitle="No Amass Intel scans found"
        emptyDescription="Run an Amass Intel scan to see scan history here."
      />
    </AppModal>
  );
};
