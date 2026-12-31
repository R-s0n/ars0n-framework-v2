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
    // The raw output stays on the server. Everything found in it is in result.
    return String(gospiderResults?.result || '')
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain }));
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
