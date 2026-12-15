import { useMemo } from 'react';
import { AppModal, DataTable } from '../components/ui';
import { formatCount } from '../utils/formatters';

export const SubdomainizerResultsModal = ({
  showSubdomainizerResultsModal,
  handleCloseSubdomainizerResultsModal,
  subdomainizerResults,
}) => {
  const rows = useMemo(() => {
    if (!subdomainizerResults || (!subdomainizerResults.result && !subdomainizerResults.stdout)) return [];
    try {
      const source = subdomainizerResults.result || subdomainizerResults.stdout || '';
      return source
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: idx + 1, subdomain }));
    } catch (error) {
      console.error('Error parsing Subdomainizer results:', error);
      return [];
    }
  }, [subdomainizerResults]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={showSubdomainizerResultsModal}
      onHide={handleCloseSubdomainizerResultsModal}
      title="Subdomainizer Results"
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
        exportFilename="subdomainizer-subdomains.csv"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        emptyTitle="No subdomains found"
        emptyDescription="Run Subdomainizer to extract subdomains from JavaScript files."
      />
    </AppModal>
  );
};
