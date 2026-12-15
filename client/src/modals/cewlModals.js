import { useMemo } from 'react';
import { AppModal, DataTable } from '../components/ui';
import { formatCount } from '../utils/formatters';

export const CeWLResultsModal = ({
  showCeWLResultsModal,
  handleCloseCeWLResultsModal,
  cewlResults,
}) => {
  const rows = useMemo(() => {
    if (!cewlResults?.result) return [];
    try {
      return cewlResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: idx + 1, subdomain }));
    } catch (error) {
      console.error('Error parsing CeWL results:', error);
      return [];
    }
  }, [cewlResults]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={showCeWLResultsModal}
      onHide={handleCloseCeWLResultsModal}
      title="CeWL Generated Subdomains"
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
        exportFilename="cewl-subdomains.csv"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        emptyTitle="No subdomains found"
        emptyDescription="Run a CeWL scan to generate target-specific wordlists and resolve subdomains."
      />
    </AppModal>
  );
};
