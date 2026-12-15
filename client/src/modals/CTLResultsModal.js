import { useMemo } from 'react';
import { AppModal, DataTable } from '../components/ui';
import { formatCount } from '../utils/formatters';

export const CTLResultsModal = ({
  showCTLResultsModal,
  handleCloseCTLResultsModal,
  ctlResults,
}) => {
  const rows = useMemo(() => {
    if (!ctlResults?.result) return [];
    try {
      return ctlResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: idx + 1, subdomain }));
    } catch (error) {
      console.error('Error parsing CTL results:', error);
      return [];
    }
  }, [ctlResults]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={showCTLResultsModal}
      onHide={handleCloseCTLResultsModal}
      title="CTL Results"
      badge={<span className="af-tag af-num">{formatCount(rows.length)}</span>}
      size="xl"
      showDefaultClose
    >
      <DataTable
        columns={columns}
        rows={rows}
        searchable
        searchPlaceholder="Filter subdomains... (use -term to exclude)"
        copyable
        copyAccessor={(r) => r.subdomain}
        exportable
        exportFilename="ctl-subdomains.csv"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        emptyTitle="No subdomains found"
        emptyDescription="Run a CTL scan to query Certificate Transparency logs."
      />
    </AppModal>
  );
};

export default CTLResultsModal;
