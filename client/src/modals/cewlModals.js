import React, { useMemo, useState } from 'react';
import { AppModal, DataTable, OlderRunNote, StatusPill, standardRowActions } from '../components/ui';
import { formatTimestamp } from '../utils/formatters';

export const CeWLResultsModal = ({
  showCeWLResultsModal,
  handleCloseCeWLResultsModal,
  cewlResults,
}) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!cewlResults?.result) return [];
    try {
      return cewlResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain }));
    } catch (error) {
      console.error('Error parsing CeWL results:', error);
      return [];
    }
  }, [cewlResults]);

  const columns = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  const lead = cewlResults?.created_at
    ? `started ${formatTimestamp(cewlResults.created_at)}`
    : null;

  return (
    <AppModal
      show={showCeWLResultsModal}
      onHide={handleCloseCeWLResultsModal}
      title="CeWL results"
      lead={lead}
      badge={cewlResults ? <StatusPill status={cewlResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <OlderRunNote run={cewlResults} />
      <DataTable
        tableId="cewl-results"
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        filter={{ preset: 'simple', placeholder: 'Filter subdomains... (-term to exclude)' }}
        rowActions={standardRowActions({ copy: (r) => r.subdomain })}
        copyAccessor={(r) => r.subdomain}
        exportFilename="cewl-subdomains"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No subdomains yet',
          description: 'Run a CeWL scan to generate target-specific wordlists and resolve subdomains.',
        }}
      />
    </AppModal>
  );
};
