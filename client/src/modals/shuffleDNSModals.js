import { useMemo } from 'react';
import { AppModal, DataTable } from '../components/ui';
import { formatCount } from '../utils/formatters';

export const ShuffleDNSResultsModal = ({
  showShuffleDNSResultsModal,
  handleCloseShuffleDNSResultsModal,
  shuffleDNSResults,
}) => {
  const rows = useMemo(() => {
    if (!shuffleDNSResults?.result) return [];
    try {
      return shuffleDNSResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: idx + 1, subdomain }));
    } catch (error) {
      console.error('Error parsing ShuffleDNS results:', error);
      return [];
    }
  }, [shuffleDNSResults]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={showShuffleDNSResultsModal}
      onHide={handleCloseShuffleDNSResultsModal}
      title="ShuffleDNS Results"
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
        exportFilename="shuffledns-subdomains.csv"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        emptyTitle="No subdomains found"
        emptyDescription="Run a ShuffleDNS brute-force scan to resolve subdomains."
      />
    </AppModal>
  );
};
