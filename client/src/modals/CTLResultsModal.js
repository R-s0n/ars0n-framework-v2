import React, { useMemo, useState } from 'react';
import { AppModal, DataTable, OlderRunNote, StatusPill, standardRowActions } from '../components/ui';
import { formatTimestamp } from '../utils/formatters';

export const CTLResultsModal = ({
  showCTLResultsModal,
  handleCloseCTLResultsModal,
  ctlResults,
}) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!ctlResults?.result) return [];
    try {
      return ctlResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain }));
    } catch (error) {
      console.error('Error parsing CTL results:', error);
      return [];
    }
  }, [ctlResults]);

  const columns = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  const leadParts = ['Subdomain scraping'];
  if (ctlResults?.created_at) {
    leadParts.push(`started ${formatTimestamp(ctlResults.created_at)}`);
  }

  return (
    <AppModal
      show={showCTLResultsModal}
      onHide={handleCloseCTLResultsModal}
      title="CTL results"
      lead={leadParts.join(' \u00b7 ')}
      badge={ctlResults ? <StatusPill status={ctlResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <OlderRunNote run={ctlResults} />
      <DataTable
        tableId="ctl-results"
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        filter={{ preset: 'simple', placeholder: 'Filter subdomains... (-term to exclude)' }}
        rowActions={standardRowActions({ copy: (r) => r.subdomain })}
        copyAccessor={(r) => r.subdomain}
        exportFilename="ctl-subdomains"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No subdomains yet',
          description: 'Run CTL to query crt.sh Certificate Transparency logs for subdomains.',
        }}
      />
    </AppModal>
  );
};

export default CTLResultsModal;
