import React, { useMemo, useState } from 'react';
import { AppModal, DataTable, OlderRunNote, StatusPill, standardRowActions } from '../components/ui';
import { formatTimestamp } from '../utils/formatters';

export const ShuffleDNSResultsModal = ({
  showShuffleDNSResultsModal,
  handleCloseShuffleDNSResultsModal,
  shuffleDNSResults,
}) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!shuffleDNSResults?.result) return [];
    try {
      return shuffleDNSResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain }));
    } catch (error) {
      console.error('Error parsing ShuffleDNS results:', error);
      return [];
    }
  }, [shuffleDNSResults]);

  const columns = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  const lead = shuffleDNSResults?.created_at
    ? `started ${formatTimestamp(shuffleDNSResults.created_at)}`
    : null;

  return (
    <AppModal
      show={showShuffleDNSResultsModal}
      onHide={handleCloseShuffleDNSResultsModal}
      title="ShuffleDNS results"
      lead={lead}
      badge={shuffleDNSResults ? <StatusPill status={shuffleDNSResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <OlderRunNote run={shuffleDNSResults} />
      <DataTable
        tableId="shuffledns-results"
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        filter={{ preset: 'simple', placeholder: 'Filter subdomains... (-term to exclude)' }}
        rowActions={standardRowActions({ copy: (r) => r.subdomain })}
        copyAccessor={(r) => r.subdomain}
        exportFilename="shuffledns-subdomains"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No subdomains yet',
          description: 'Run a ShuffleDNS brute-force scan to resolve subdomains.',
        }}
      />
    </AppModal>
  );
};
