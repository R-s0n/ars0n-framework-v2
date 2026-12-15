import { useMemo } from 'react';
import { AppModal, DataTable } from '../components/ui';
import { formatCount } from '../utils/formatters';

export const Sublist3rResultsModal = ({
  showSublist3rResultsModal,
  handleCloseSublist3rResultsModal,
  sublist3rResults,
}) => {
  const rows = useMemo(() => {
    if (!sublist3rResults?.result) return [];
    try {
      return sublist3rResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: idx + 1, subdomain }));
    } catch (error) {
      console.error('Error parsing Sublist3r results:', error);
      return [];
    }
  }, [sublist3rResults]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={showSublist3rResultsModal}
      onHide={handleCloseSublist3rResultsModal}
      title="Passive OSINT Results"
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
        exportFilename="passive-osint-subdomains.csv"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        emptyTitle="No subdomains found"
        emptyDescription="Run Passive OSINT to gather subdomains from free keyless sources."
      />
    </AppModal>
  );
};
