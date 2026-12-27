import React, { useMemo, useState } from 'react';
import { AppModal, DataTable, OlderRunNote, StatusPill, standardRowActions } from '../components/ui';
import { formatTimestamp } from '../utils/formatters';

export const SubdomainizerResultsModal = ({
  showSubdomainizerResultsModal,
  handleCloseSubdomainizerResultsModal,
  subdomainizerResults,
}) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!subdomainizerResults || (!subdomainizerResults.result && !subdomainizerResults.stdout)) return [];
    try {
      const source = subdomainizerResults.result || subdomainizerResults.stdout || '';
      return source
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain }));
    } catch (error) {
      console.error('Error parsing Subdomainizer results:', error);
      return [];
    }
  }, [subdomainizerResults]);

  const columns = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  const lead = subdomainizerResults?.created_at
    ? `started ${formatTimestamp(subdomainizerResults.created_at)}`
    : null;

  return (
    <AppModal
      show={showSubdomainizerResultsModal}
      onHide={handleCloseSubdomainizerResultsModal}
      title="Subdomainizer results"
      lead={lead}
      badge={subdomainizerResults ? <StatusPill status={subdomainizerResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <OlderRunNote run={subdomainizerResults} />
      <DataTable
        tableId="subdomainizer-results"
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        filter={{ preset: 'simple', placeholder: 'Filter subdomains... (-term to exclude)' }}
        rowActions={standardRowActions({ copy: (r) => r.subdomain })}
        copyAccessor={(r) => r.subdomain}
        exportFilename="subdomainizer-subdomains"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No subdomains yet',
          description: 'Run Subdomainizer to extract subdomains from JavaScript files.',
        }}
      />
    </AppModal>
  );
};
