import React, { useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  DataTable,
  EmptyState,
  ErrorBanner,
  FilterBar,
  RunHistorySheet,
  OlderRunNote,
  StatusPill,
  Tabs,
  standardRowActions,
} from '../components/ui';
import { formatCount, formatDuration, formatTimestamp, matchesQuery } from '../utils/formatters';

function parseGitHubDomains(result) {
  if (!result || result === '' || result === 'undefined' || result === 'null') return [];
  try {
    const parsed = JSON.parse(result);
    if (Array.isArray(parsed)) {
      return parsed.map((d) => (typeof d === 'string' ? d : d?.domain || String(d)));
    }
    if (Array.isArray(parsed?.domains)) {
      return parsed.domains.map((d) => (typeof d === 'string' ? d : d?.domain || String(d)));
    }
    return [];
  } catch {
    return [];
  }
}

export const GitHubReconResultsModal = ({ show, handleClose, scan }) => {
  const [activeTab, setActiveTab] = useState('domains');
  const [rawQuery, setRawQuery] = useState('');
  const [rawCopied, setRawCopied] = useState(false);
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(
    () =>
      parseGitHubDomains(scan?.result).map((domain, idx) => ({
        id: `${domain}-${idx}`,
        domain,
      })),
    [scan]
  );

  const rawLines = useMemo(() => {
    if (typeof scan?.stdout !== 'string' || !scan.stdout) return [];
    return scan.stdout.split(/\r?\n/).filter((line) => line.length > 0);
  }, [scan?.stdout]);

  const filteredRawLines = useMemo(() => {
    if (!rawQuery.trim()) return rawLines;
    return rawLines.filter((line) => matchesQuery(line, rawQuery));
  }, [rawLines, rawQuery]);

  const columns = useMemo(
    () => [{ key: 'domain', label: 'Domain', type: 'host' }],
    []
  );

  const tabs = useMemo(() => {
    const list = [{ key: 'domains', label: 'Domains', count: rows.length }];
    if (rawLines.length > 0) {
      list.push({ key: 'raw', label: 'Raw output' });
    }
    return list;
  }, [rows.length, rawLines.length]);

  const leadParts = [];
  if (scan?.company_name) leadParts.push(scan.company_name);
  if (scan?.created_at) leadParts.push(`started ${formatTimestamp(scan.created_at)}`);

  const effectiveFooterMeta =
    activeTab === 'raw'
      ? `${formatCount(filteredRawLines.length)} ${filteredRawLines.length === 1 ? 'line' : 'lines'}`
      : footerMeta;

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="GitHub Recon Tools results"
      lead={leadParts.join(' \u00b7 ') || null}
      badge={scan ? <StatusPill status={scan.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={scan ? effectiveFooterMeta : null}
      tabs={
        scan && tabs.length > 1 ? (
          <Tabs
            tabs={tabs}
            active={activeTab}
            onChange={setActiveTab}
            pinnedLast="raw"
            ariaLabel="GitHub Recon Tools result views"
          />
        ) : null
      }
    >
      <OlderRunNote run={scan} />
      {scan ? (
        <>
          <div className="af-metric-grid mb-3">
            <div className="af-metric-cell">
              <div className="af-metric-val">
                <StatusPill status={scan.status} />
              </div>
              <div className="af-metric-label">Status</div>
            </div>
            <div className="af-metric-cell">
              <div className={`af-metric-val ${rows.length > 0 ? '' : 'is-zero'}`}>
                {formatCount(rows.length)}
              </div>
              <div className="af-metric-label">Domains</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val">{formatDuration(scan.execution_time)}</div>
              <div className="af-metric-label">Duration</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val">{formatTimestamp(scan.created_at)}</div>
              <div className="af-metric-label">Started</div>
            </div>
          </div>

          {scan.error && <ErrorBanner error={scan.error} />}

          {activeTab === 'raw' && rawLines.length > 0 ? (
            <div>
              <FilterBar
                preset="simple"
                searchValue={rawQuery}
                onSearchChange={setRawQuery}
                searchPlaceholder="Filter raw output lines... (-term to exclude)"
                totalCount={rawLines.length}
                filteredCount={filteredRawLines.length}
                noun={{ one: 'line', many: 'lines' }}
                hasActiveFilters={Boolean(rawQuery.trim())}
                onClearFilters={() => setRawQuery('')}
                extraActions={
                  <Button
                    tier="secondary"
                    size="sm"
                    disabled={filteredRawLines.length === 0}
                    onClick={() => {
                      navigator.clipboard?.writeText(filteredRawLines.join('\n')).catch(() => {});
                      setRawCopied(true);
                      setTimeout(() => setRawCopied(false), 1800);
                    }}
                  >
                    {rawCopied ? 'Copied' : 'Copy all'}
                  </Button>
                }
              />
              <div className="af-well af-mono" style={{ maxHeight: '50vh', overflow: 'auto' }}>
                {filteredRawLines.map((line, idx) => (
                  <div key={idx}>{line}</div>
                ))}
              </div>
            </div>
          ) : (
            <DataTable
              tableId="github-recon-domains"
              noun={{ one: 'domain', many: 'domains' }}
              columns={columns}
              rows={rows}
              rowKey={(r) => r.id}
              filter={{ preset: 'simple', placeholder: 'Filter domains... (-term to exclude)' }}
              rowActions={standardRowActions({ copy: (r) => r.domain })}
              copyAccessor={(r) => r.domain}
              exportFilename="github-recon-domains"
              initialSort={{ key: 'domain', dir: 'asc' }}
              onFooterMetaChange={setFooterMeta}
              empty={{
                title: 'No domains yet',
                description: 'Run GitHub Recon Tools to discover domains mentioned in public repositories.',
              }}
            />
          )}
        </>
      ) : (
        <EmptyState
          title="No domains yet"
          description="Run GitHub Recon Tools to discover domains mentioned in public repositories."
        />
      )}
    </AppModal>
  );
};

export const GitHubReconHistoryModal = ({
  show,
  handleClose,
  scans = [],
  scopeTarget = '',
}) => {
  const targetPrefix = scopeTarget ? `${scopeTarget} \u00b7 ` : '';
  return (
    <RunHistorySheet
      show={show}
      onHide={handleClose}
      title="GitHub Recon Tools history"
      lead={`${targetPrefix}Root domains (API sources) \u00b7 select a run to see it`}
      runs={scans}
      foundLabel="Domains"
      foundValue={(scan) => parseGitHubDomains(scan?.result).length}
      tableId="github-recon-history"
      emptyTitle="No GitHub Recon Tools runs yet"
      emptyDescription="Run a GitHub Recon Tools scan to see run history here."
    />
  );
};
