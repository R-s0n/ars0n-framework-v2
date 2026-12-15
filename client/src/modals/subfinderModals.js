import { useMemo } from 'react';
import { AppModal, DataTable } from '../components/ui';
import { formatCount } from '../utils/formatters';

export const SubfinderResultsModal = ({
  showSubfinderResultsModal,
  handleCloseSubfinderResultsModal,
  subfinderResults,
}) => {
  const rows = useMemo(() => {
    if (!subfinderResults?.result) return [];
    try {
      return subfinderResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: idx + 1, subdomain }));
    } catch (error) {
      console.error('Error parsing Subfinder results:', error);
      return [];
    }
  }, [subfinderResults]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={showSubfinderResultsModal}
      onHide={handleCloseSubfinderResultsModal}
      title="Subfinder Results"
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
        exportFilename="subfinder-subdomains.csv"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        emptyTitle="No subdomains found"
        emptyDescription="Run a Subfinder scan to enumerate subdomains passively."
      />
    </AppModal>
  );
};
