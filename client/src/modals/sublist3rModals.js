import React, { useMemo, useState } from 'react';
import { AppModal, Callout, DataTable, OlderRunNote, StatusPill, standardRowActions } from '../components/ui';
import { formatTimestamp } from '../utils/formatters';

export const Sublist3rResultsModal = ({
  showSublist3rResultsModal,
  handleCloseSublist3rResultsModal,
  sublist3rResults,
}) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!sublist3rResults?.result) return [];
    try {
      return sublist3rResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain }));
    } catch (error) {
      console.error('Error parsing Passive OSINT results:', error);
      return [];
    }
  }, [sublist3rResults]);

  const columns = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  const finished = sublist3rResults?.status === 'success';
  const sourceErrors = String(sublist3rResults?.stderr || '').trim();

  const lead = sublist3rResults?.created_at
    ? `started ${formatTimestamp(sublist3rResults.created_at)}`
    : null;

  return (
    <AppModal
      show={showSublist3rResultsModal}
      onHide={handleCloseSublist3rResultsModal}
      title="Passive OSINT results"
      lead={lead}
      badge={sublist3rResults ? <StatusPill status={sublist3rResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <OlderRunNote run={sublist3rResults} />
      {sourceErrors && (
        <Callout tone={finished ? 'info' : 'danger'} compact className="mb-3">
          {finished ? `Some sources did not answer: ${sourceErrors}` : sourceErrors}
        </Callout>
      )}
      <DataTable
        tableId="passive-osint-results"
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        filter={{ preset: 'simple', placeholder: 'Filter subdomains... (-term to exclude)' }}
        rowActions={standardRowActions({ copy: (r) => r.subdomain })}
        copyAccessor={(r) => r.subdomain}
        exportFilename="passive-osint-subdomains"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={
          finished
            ? {
                title: 'No subdomains found',
                description: 'The sources that answered know no names under this target.',
              }
            : {
                title: 'No subdomains yet',
                description: 'Run Passive OSINT to gather subdomains from free keyless sources.',
              }
        }
      />
    </AppModal>
  );
};
