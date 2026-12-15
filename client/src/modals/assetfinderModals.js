import { useMemo } from 'react';
import { AppModal, DataTable } from '../components/ui';
import { formatCount } from '../utils/formatters';

export const AssetfinderResultsModal = ({
  showAssetfinderResultsModal,
  handleCloseAssetfinderResultsModal,
  assetfinderResults,
}) => {
  const rows = useMemo(() => {
    if (!assetfinderResults?.result) return [];
    try {
      return assetfinderResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: idx + 1, subdomain }));
    } catch (error) {
      console.error('Error parsing Assetfinder results:', error);
      return [];
    }
  }, [assetfinderResults]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={showAssetfinderResultsModal}
      onHide={handleCloseAssetfinderResultsModal}
      title="Assetfinder Results"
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
        exportFilename="assetfinder-subdomains.csv"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        emptyTitle="No subdomains found"
        emptyDescription="Run an Assetfinder scan to populate discovered subdomains."
      />
    </AppModal>
  );
};
