import { useMemo } from 'react';
import { AppModal, DataTable } from '../components/ui';
import { formatCount } from '../utils/formatters';

export const GoSpiderResultsModal = ({
  showGoSpiderResultsModal,
  handleCloseGoSpiderResultsModal,
  gospiderResults,
}) => {
  const rows = useMemo(() => {
    if (!gospiderResults || (!gospiderResults.result && !gospiderResults.stdout)) return [];
    try {
      let list = [];
      if (gospiderResults.result) {
        list = gospiderResults.result.split('\n').map((line) => line.trim()).filter(Boolean);
      } else if (gospiderResults.stdout) {
        const subdomains = new Set();
        gospiderResults.stdout.split('\n').forEach((line) => {
          const parts = line.split(' ');
          if (parts.length > 2) {
            const urlParts = parts[2].split('/');
            if (urlParts.length > 2) {
              subdomains.add(urlParts[2]);
            }
          }
        });
        list = Array.from(subdomains);
      }
      return list.map((subdomain, idx) => ({ id: idx + 1, subdomain }));
    } catch (error) {
      console.error('Error parsing GoSpider results:', error);
      return [];
    }
  }, [gospiderResults]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'subdomain', label: 'Subdomain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={showGoSpiderResultsModal}
      onHide={handleCloseGoSpiderResultsModal}
      title="GoSpider Results"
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
        exportFilename="gospider-subdomains.csv"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        emptyTitle="No subdomains found"
        emptyDescription="Run a GoSpider crawl to discover subdomains from links and pages."
      />
    </AppModal>
  );
};
