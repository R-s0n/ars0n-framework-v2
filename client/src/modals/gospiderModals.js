import React, { useMemo, useState } from 'react';
import { AppModal, DataTable, OlderRunNote, StatusPill, standardRowActions } from '../components/ui';
import { formatTimestamp } from '../utils/formatters';

export const GoSpiderResultsModal = ({
  showGoSpiderResultsModal,
  handleCloseGoSpiderResultsModal,
  gospiderResults,
}) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!gospiderResults || (!gospiderResults.result && !gospiderResults.stdout)) return [];
    try {
      let list = [];
      if (gospiderResults.result) {
        list = gospiderResults.result
          .split('\n')
          .map((line) => line.trim())
          .filter(Boolean);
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
      return list.map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain }));
    } catch (error) {
      console.error('Error parsing GoSpider results:', error);
      return [];
    }
  }, [gospiderResults]);

  const columns = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  const leadParts = ['JavaScript discovery'];
  if (gospiderResults?.created_at) {
    leadParts.push(`started ${formatTimestamp(gospiderResults.created_at)}`);
  }

  return (
    <AppModal
      show={showGoSpiderResultsModal}
      onHide={handleCloseGoSpiderResultsModal}
      title="GoSpider results"
      lead={leadParts.join(' \u00b7 ')}
      badge={gospiderResults ? <StatusPill status={gospiderResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <OlderRunNote run={gospiderResults} />
      <DataTable
        tableId="gospider-results"
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        filter={{ preset: 'simple', placeholder: 'Filter subdomains... (-term to exclude)' }}
        rowActions={standardRowActions({ copy: (r) => r.subdomain })}
        copyAccessor={(r) => r.subdomain}
        exportFilename="gospider-subdomains"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No subdomains yet',
          description: 'Run a GoSpider crawl to discover subdomains from links and pages.',
        }}
      />
    </AppModal>
  );
};
