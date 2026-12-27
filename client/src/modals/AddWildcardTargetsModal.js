import React, { useCallback, useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  HttpStatusCode,
  standardRowActions,
} from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import { addChildScopeTarget } from '../utils/addChildTarget';
import { formatCount } from '../utils/formatters';
import { useOptionalWorkspace } from '../workspace/WorkspaceContext';

function getSSLStatusValue(sslInfo) {
  if (!sslInfo) return 'no_ssl';
  if (sslInfo.is_expired) return 'expired';
  if (sslInfo.is_self_signed) return 'self_signed';
  if (sslInfo.is_mismatched) return 'mismatched';
  const expiration = new Date(sslInfo.expiration);
  const daysUntilExpiry = Math.ceil((expiration - new Date()) / (1000 * 60 * 60 * 24));
  if (daysUntilExpiry < 30) return 'expiring_soon';
  return 'valid';
}

function sslStatusLabel(sslValue) {
  switch (sslValue) {
    case 'valid':
      return { text: 'Valid SSL', tone: 'is-success' };
    case 'expiring_soon':
      return { text: 'Expires soon', tone: 'is-warning' };
    case 'expired':
      return { text: 'Expired', tone: 'is-danger' };
    case 'self_signed':
      return { text: 'Self-signed', tone: 'is-warning' };
    case 'mismatched':
      return { text: 'Mismatched', tone: 'is-warning' };
    case 'no_ssl':
      return { text: 'No SSL', tone: '' };
    default:
      return null;
  }
}

function httpClassOf(code) {
  if (!code) return 'no_response';
  if (code >= 200 && code < 300) return '2xx';
  if (code >= 300 && code < 400) return '3xx';
  if (code >= 400 && code < 500) return '4xx';
  if (code >= 500 && code < 600) return '5xx';
  return 'no_response';
}

export default function AddWildcardTargetsModal({
  show,
  handleClose,
  onHide,
  consolidatedCompanyDomains = [],
  scopeTargets = [],
  fetchScopeTargets,
  investigateResults = [],
}) {
  const closeFn = onHide || handleClose;

  const [addingDomains, setAddingDomains] = useState(() => new Set());
  const [addedDomains, setAddedDomains] = useState(() => new Set());
  const [error, setError] = useState('');
  const [sslFilter, setSslFilter] = useState('');
  const [httpFilter, setHttpFilter] = useState('');
  const [companyFilter, setCompanyFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const investigateByDomain = useMemo(() => {
    const map = new Map();
    for (const r of investigateResults) {
      if (r?.domain) map.set(r.domain, r);
    }
    return map;
  }, [investigateResults]);

  const existingWildcardSet = useMemo(() => {
    const set = new Set();
    for (const target of scopeTargets) {
      if (target && target.type === 'Wildcard' && target.scope_target) {
        const lower = target.scope_target.toLowerCase();
        set.add(lower);
        if (lower.startsWith('*.')) set.add(lower.slice(2));
      }
    }
    return set;
  }, [scopeTargets]);

  const ws = useOptionalWorkspace();
  const parentId = ws?.activeTarget?.type === 'Company' ? ws.activeTarget.id : null;

  const handleAddDomain = useCallback(
    async (domain) => {
      if (addingDomains.has(domain) || addedDomains.has(domain)) return;
      setAddingDomains((prev) => new Set([...prev, domain]));
      setError('');
      try {
        const added = await addChildScopeTarget({
          parentId,
          type: 'Wildcard',
          value: `*.${domain}`,
        });
        setAddedDomains((prev) => new Set([...prev, domain]));
        showToast(added
          ? { variant: 'success', title: `Added *.${domain} as target` }
          : { variant: 'info', title: `*.${domain} is already a target` });
        try {
          await fetchScopeTargets?.();
        } catch {
          // Non-fatal refresh error
        }
      } catch (err) {
        setError(`Could not add ${domain}: ${err.message}`);
      } finally {
        setAddingDomains((prev) => {
          const next = new Set(prev);
          next.delete(domain);
          return next;
        });
      }
    },
    [addingDomains, addedDomains, fetchScopeTargets, parentId]
  );

  const normalizedRows = useMemo(() => {
    return consolidatedCompanyDomains
      .map((item) => {
        const domain = typeof item === 'string' ? item : item?.domain;
        if (!domain) return null;
        const inv = investigateByDomain.get(domain) || null;
        const isExisting =
          addedDomains.has(domain) || existingWildcardSet.has(domain.toLowerCase());
        const isAdding = addingDomains.has(domain);
        const domainStatus = isExisting ? 'added' : isAdding ? 'adding' : 'available';
        const sslValue = inv ? getSSLStatusValue(inv.ssl) : 'not_checked';
        const httpCode = inv?.http?.status_code || null;
        const companyMatchVal =
          inv?.company_match === true
            ? 'match'
            : inv?.company_match === false
              ? 'no_match'
              : 'unknown';
        return {
          domain,
          ip: inv?.ip_address || '',
          title: inv?.http?.title || '',
          ssl: inv?.ssl || null,
          sslValue,
          asnProvider: inv?.asn?.provider || '',
          http: inv?.http || null,
          httpCode,
          httpClass: httpClassOf(httpCode),
          companyMatch: inv?.company_match,
          companyMatchVal,
          domainStatus,
          isExisting,
          isAdding,
        };
      })
      .filter(Boolean);
  }, [consolidatedCompanyDomains, investigateByDomain, addedDomains, existingWildcardSet, addingDomains]);

  const filteredRows = useMemo(() => {
    return normalizedRows.filter((row) => {
      if (sslFilter && row.sslValue !== sslFilter) return false;
      if (httpFilter && row.httpClass !== httpFilter) return false;
      if (companyFilter && row.companyMatchVal !== companyFilter) return false;
      if (statusFilter && row.domainStatus !== statusFilter) return false;
      return true;
    });
  }, [normalizedRows, sslFilter, httpFilter, companyFilter, statusFilter]);

  const hasExternalFilters = Boolean(sslFilter || httpFilter || companyFilter || statusFilter);
  const clearExternalFilters = () => {
    setSslFilter('');
    setHttpFilter('');
    setCompanyFilter('');
    setStatusFilter('');
  };

  const facets = useMemo(
    () => [
      {
        key: 'ssl',
        label: 'SSL status',
        kind: 'select',
        value: sslFilter,
        onChange: setSslFilter,
        options: [
          { value: '', label: 'All SSL status' },
          { value: 'valid', label: 'Valid SSL' },
          { value: 'expiring_soon', label: 'Expires soon' },
          { value: 'expired', label: 'Expired' },
          { value: 'self_signed', label: 'Self-signed' },
          { value: 'mismatched', label: 'Mismatched' },
          { value: 'no_ssl', label: 'No SSL' },
          { value: 'not_checked', label: 'Not checked' },
        ],
      },
      {
        key: 'http',
        label: 'HTTP status',
        kind: 'select',
        value: httpFilter,
        onChange: setHttpFilter,
        options: [
          { value: '', label: 'All HTTP status' },
          { value: '2xx', label: '2xx' },
          { value: '3xx', label: '3xx' },
          { value: '4xx', label: '4xx' },
          { value: '5xx', label: '5xx' },
          { value: 'no_response', label: 'No response' },
        ],
      },
      {
        key: 'company_match',
        label: 'Company match',
        kind: 'select',
        value: companyFilter,
        onChange: setCompanyFilter,
        options: [
          { value: '', label: 'All company match' },
          { value: 'match', label: 'Match' },
          { value: 'no_match', label: 'No match' },
          { value: 'unknown', label: 'Unknown' },
        ],
      },
      {
        key: 'domain_status',
        label: 'Domain status',
        kind: 'select',
        value: statusFilter,
        onChange: setStatusFilter,
        options: [
          { value: '', label: 'All status' },
          { value: 'available', label: 'Available' },
          { value: 'added', label: 'Existing target' },
        ],
      },
    ],
    [sslFilter, httpFilter, companyFilter, statusFilter]
  );

  const columns = useMemo(
    () => [
      {
        key: 'domain',
        label: 'Domain',
        type: 'host',
        searchValue: (r) => `${r.domain} ${r.asnProvider} ${r.title} ${r.ip}`,
        render: (r) => (
          <a href={`https://${r.domain}`} target="_blank" rel="noopener noreferrer" className="af-mono">
            {r.domain}
          </a>
        ),
      },
      {
        key: 'httpCode',
        label: 'HTTP',
        accessor: (r) => r.httpCode || 0,
        render: (r) =>
          r.httpCode ? (
            <span title={[r.http?.title, r.http?.server].filter(Boolean).join(' \u00b7 ') || undefined}>
              <HttpStatusCode code={r.httpCode} />
            </span>
          ) : (
            <span className="af-cell-muted">-</span>
          ),
      },
      {
        key: 'sslValue',
        label: 'SSL status',
        render: (r) => {
          const badge = sslStatusLabel(r.sslValue);
          if (!badge) return <span className="af-cell-muted">-</span>;
          const tip = r.ssl
            ? `Issuer: ${r.ssl.issuer || 'Unknown'} \u00b7 Expires: ${new Date(r.ssl.expiration).toLocaleDateString()}`
            : undefined;
          return (
            <span className={`af-a5-tag ${badge.tone}`.trim()} title={tip}>
              {badge.text}
            </span>
          );
        },
      },
      {
        key: 'asnProvider',
        label: 'ASN provider',
        render: (r) => r.asnProvider || <span className="af-cell-muted">-</span>,
      },
      {
        key: 'companyMatchVal',
        label: 'Company match',
        render: (r) =>
          r.companyMatch === true ? (
            <span className="af-a5-tag is-success">Match</span>
          ) : r.companyMatch === false ? (
            <span className="af-a5-tag">No match</span>
          ) : (
            <span className="af-cell-muted">-</span>
          ),
      },
      {
        key: 'ip',
        label: 'IP address',
        type: 'ip',
        defaultHidden: true,
      },
      {
        key: 'title',
        label: 'Title',
        defaultHidden: true,
      },
      {
        key: 'action',
        label: 'Target',
        sortable: false,
        hideable: false,
        align: 'right',
        render: (r) =>
          r.isExisting ? (
            <span className="af-a5-tag">Existing target</span>
          ) : (
            <Button
              tier="secondary"
              size="sm"
              busy={r.isAdding}
              busyLabel="Adding…"
              disabled={r.isAdding}
              onClick={() => handleAddDomain(r.domain)}
            >
              Add as target
            </Button>
          ),
      },
    ],
    [handleAddDomain]
  );

  const rowActions = useMemo(
    () =>
      standardRowActions({
        copy: (r) => r.domain,
        url: (r) => `https://${r.domain}`,
      }),
    []
  );

  const handleHide = () => {
    setAddingDomains(new Set());
    setAddedDomains(new Set());
    setError('');
    closeFn?.();
  };

  const existingCount = normalizedRows.filter((r) => r.isExisting).length;
  const footerMeta = `${formatCount(normalizedRows.length)} domains \u00b7 ${formatCount(existingCount)} existing targets`;

  return (
    <AppModal
      show={show}
      onHide={handleHide}
      size="xl"
      title="Add wildcard targets"
      lead="Promote discovered company domains into Wildcard scope targets"
      closeInFooter
      footerMeta={footerMeta}
    >
      <div className="af-a5-stack">
        {error && <Callout tone="danger" compact>{error}</Callout>}

        {normalizedRows.length > 0 && investigateResults.length === 0 && (
          <Callout tone="info" compact>
            Run Investigate first to populate SSL, ASN, and HTTP status columns for these domains.
          </Callout>
        )}

        <DataTable
          tableId="add-wildcard-targets"
          noun={{ one: 'domain', many: 'domains' }}
          columns={columns}
          columnCap={6}
          rows={filteredRows}
          rowKey={(r) => r.domain}
          filter={{
            preset: 'faceted',
            facets,
          }}
          searchable
          searchPlaceholder="Filter domains or ASN provider… (-term to exclude)"
          hasExternalFilters={hasExternalFilters}
          onClearExternalFilters={clearExternalFilters}
          copyable
          copyAccessor={(r) => r.domain}
          exportable
          exportFilename="wildcard-candidates"
          rowActions={rowActions}
          emptyTitle="No consolidated domains yet"
          emptyDescription="Run the company domain discovery tools and consolidate the results first."
        />
      </div>
    </AppModal>
  );
}
