import React, { useMemo, useState } from 'react';
import { AppModal, Button, DataTable, standardRowActions } from '../components/ui';

const SOURCE_META = {
  google_dorking: {
    title: 'Google dorking results',
    tableId: 'google-dorking-domains',
    filename: 'google-dorking-domains',
    emptyDescription: 'Open dorking to search and add company domains.',
    emptyActionLabel: 'Open dorking',
  },
  reverse_whois: {
    title: 'Reverse whois results',
    tableId: 'reverse-whois-domains',
    filename: 'reverse-whois-domains',
    emptyDescription: 'Open lookup to search and add company domains.',
    emptyActionLabel: 'Open lookup',
  },
};

export function ManualDomainResultsModal({
  show,
  onHide,
  source = 'google_dorking',
  scopeTarget = '',
  domains = [],
  onDeleteDomain = null,
  onOpenManualTool = null,
}) {
  const meta = SOURCE_META[source] || SOURCE_META.google_dorking;
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(
    () =>
      (Array.isArray(domains) ? domains : []).map((d, idx) => ({
        id: d.id ?? `${d.domain || ''}-${idx}`,
        domain: d.domain || '',
        created_at: d.created_at || null,
      })),
    [domains]
  );

  const columns = useMemo(
    () => [
      { key: 'domain', label: 'Domain', type: 'host' },
      { key: 'created_at', label: 'Added', type: 'timestamp', width: '170px' },
    ],
    []
  );

  const rowActions = useMemo(
    () =>
      standardRowActions({
        copy: (r) => r.domain,
        onDelete: onDeleteDomain ? (r) => onDeleteDomain(r.id) : null,
        deleteConfirm: (r) => ({
          title: `Delete ${r.domain}?`,
          body: 'This removes the domain from your discovered list.',
          confirmLabel: 'Delete domain',
        }),
      }),
    [onDeleteDomain]
  );

  const lead = [scopeTarget || null, 'Root domains (open sources)']
    .filter(Boolean)
    .join(' \u00b7 ');

  const emptyAction = onOpenManualTool ? (
    <Button
      tier="primary"
      size="sm"
      onClick={() => {
        onHide?.();
        onOpenManualTool();
      }}
    >
      {meta.emptyActionLabel}
    </Button>
  ) : null;

  return (
    <AppModal
      show={show}
      onHide={onHide}
      title={meta.title}
      lead={lead}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={footerMeta}
    >
      <DataTable
        tableId={meta.tableId}
        noun={{ one: 'domain', many: 'domains' }}
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        filter={{ preset: 'simple', placeholder: 'Filter domains... (-term to exclude)' }}
        rowActions={rowActions}
        copyAccessor={(r) => r.domain}
        exportFilename={meta.filename}
        initialSort={{ key: 'domain', dir: 'asc' }}
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No domains yet',
          description: meta.emptyDescription,
          action: emptyAction,
        }}
      />
    </AppModal>
  );
}

export default ManualDomainResultsModal;
