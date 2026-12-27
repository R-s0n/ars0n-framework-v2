import React, { useMemo, useState } from 'react';
import { AppModal, DataTable, OlderRunNote, StatusPill, standardRowActions } from '../components/ui';
import { formatTimestamp } from '../utils/formatters';

export const AssetfinderResultsModal = ({
  showAssetfinderResultsModal,
  handleCloseAssetfinderResultsModal,
  assetfinderResults,
}) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!assetfinderResults?.result) return [];
    try {
      return assetfinderResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain }));
    } catch (error) {
      console.error('Error parsing Assetfinder results:', error);
      return [];
    }
  }, [assetfinderResults]);

  const columns = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  const lead = assetfinderResults?.created_at
    ? `started ${formatTimestamp(assetfinderResults.created_at)}`
    : null;

  return (
    <AppModal
      show={showAssetfinderResultsModal}
      onHide={handleCloseAssetfinderResultsModal}
      title="Assetfinder results"
      lead={lead}
      badge={assetfinderResults ? <StatusPill status={assetfinderResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <OlderRunNote run={assetfinderResults} />
      <DataTable
        tableId="assetfinder-results"
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        filter={{ preset: 'simple', placeholder: 'Filter subdomains... (-term to exclude)' }}
        rowActions={standardRowActions({ copy: (r) => r.subdomain })}
        copyAccessor={(r) => r.subdomain}
        exportFilename="assetfinder-subdomains"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No subdomains yet',
          description: 'Run an Assetfinder scan to populate discovered subdomains.',
        }}
      />
    </AppModal>
  );
};
