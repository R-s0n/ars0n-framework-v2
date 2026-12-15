import React, { useMemo } from 'react';
import { Button } from 'react-bootstrap';
import { AppModal, DataTable } from '../components/ui';
import { copyToClipboard } from '../utils/miscUtils';
import { formatCount } from '../utils/formatters';

export const UniqueSubdomainsModal = ({
  showUniqueSubdomainsModal,
  handleCloseUniqueSubdomainsModal,
  consolidatedSubdomains = [],
  setShowToast,
}) => {
  const safeList = Array.isArray(consolidatedSubdomains) ? consolidatedSubdomains : [];

  const handleCopySubdomain = async (subdomain) => {
    const success = await copyToClipboard(subdomain);
    if (success && setShowToast) {
      setShowToast(true);
      setTimeout(() => setShowToast(false), 3000);
    }
  };

  const rows = useMemo(
    () => safeList.map((subdomain, idx) => ({ id: idx + 1, subdomain })),
    [safeList]
  );

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
    {
      key: 'action',
      label: 'Copy',
      width: '72px',
      exportable: false,
      copyable: false,
      cellClassName: 'text-end',
      render: (row) => (
        <Button
          variant="secondary"
          size="sm"
          className="af-btn-ghost py-0 px-2"
          onClick={() => handleCopySubdomain(row.subdomain)}
          title={`Copy ${row.subdomain}`}
          aria-label={`Copy ${row.subdomain}`}
        >
          <i className="bi bi-clipboard" aria-hidden="true" />
        </Button>
      ),
    },
  ], []);

  return (
    <AppModal
      show={showUniqueSubdomainsModal}
      onHide={handleCloseUniqueSubdomainsModal}
      title="Unique Subdomains"
      badge={<span className="af-tag af-num">{formatCount(rows.length)}</span>}
      size="xl"
      showDefaultClose
    >
      <DataTable
        columns={columns}
        rows={rows}
        searchable
        searchPlaceholder="Filter unique subdomains... (use -term to exclude)"
        copyable
        copyAccessor={(r) => r.subdomain}
        exportable
        exportFilename="unique-subdomains.csv"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        emptyTitle="No consolidated subdomains"
        emptyDescription="Run subdomain enumeration tools and click Consolidate to populate this list."
      />
    </AppModal>
  );
};
