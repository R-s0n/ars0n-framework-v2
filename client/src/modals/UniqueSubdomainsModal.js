import React, { useMemo, useState } from 'react';
import { AppModal, DataTable, standardRowActions } from '../components/ui';

export const UniqueSubdomainsModal = ({
  showUniqueSubdomainsModal,
  handleCloseUniqueSubdomainsModal,
  consolidatedSubdomains = [],
}) => {
  const [footerMeta, setFooterMeta] = useState('');
  const safeList = Array.isArray(consolidatedSubdomains) ? consolidatedSubdomains : [];

  const rows = useMemo(
    () => safeList.map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain })),
    [safeList]
  );

  const columns = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  return (
    <AppModal
      show={showUniqueSubdomainsModal}
      onHide={handleCloseUniqueSubdomainsModal}
      title="Unique subdomains"
      lead="Consolidated across subdomain discovery runs"
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <DataTable
        tableId="unique-subdomains"
        noun={{ one: 'subdomain', many: 'subdomains' }}
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        filter={{ preset: 'simple', placeholder: 'Filter unique subdomains... (-term to exclude)' }}
        rowActions={standardRowActions({ copy: (r) => r.subdomain })}
        copyAccessor={(r) => r.subdomain}
        exportFilename="unique-subdomains"
        initialSort={{ key: 'subdomain', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No consolidated subdomains yet',
          description: 'Run subdomain enumeration tools and click Consolidate to populate this list.',
        }}
      />
    </AppModal>
  );
};
