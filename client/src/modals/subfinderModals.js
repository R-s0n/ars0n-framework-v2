import React, { useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  DataTable,
  FilterBar,
  OlderRunNote,
  StatusPill,
  Tabs,
  standardRowActions,
} from '../components/ui';
import { formatCount, formatDuration, formatTimestamp, matchesQuery } from '../utils/formatters';

export const SubfinderResultsModal = ({
  showSubfinderResultsModal,
  handleCloseSubfinderResultsModal,
  subfinderResults,
}) => {
  const [activeTab, setActiveTab] = useState('subdomains');
  const [rawQuery, setRawQuery] = useState('');
  const [rawCopied, setRawCopied] = useState(false);
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!subfinderResults?.result) return [];
    try {
      return subfinderResults.result
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)
        .map((subdomain, idx) => ({ id: `${subdomain}-${idx}`, subdomain }));
    } catch (error) {
      console.error('Error parsing Subfinder results:', error);
      return [];
    }
  }, [subfinderResults]);

  const rawLines = useMemo(() => {
    const raw = subfinderResults?.stdout || subfinderResults?.result || '';
    if (!raw) return [];
    return String(raw).split(/\r?\n/).filter((line) => line.length > 0);
  }, [subfinderResults]);

  const filteredRawLines = useMemo(() => {
    if (!rawQuery.trim()) return rawLines;
    return rawLines.filter((line) => matchesQuery(line, rawQuery));
  }, [rawLines, rawQuery]);

  const columns = useMemo(
    () => [{ key: 'subdomain', label: 'Subdomain', type: 'host' }],
    []
  );

  const tabs = useMemo(() => {
    const list = [{ key: 'subdomains', label: 'Subdomains', count: rows.length }];
    if (rawLines.length > 0) {
      list.push({ key: 'raw', label: 'Raw output' });
    }
    return list;
  }, [rows.length, rawLines.length]);

  const lead = subfinderResults?.created_at
    ? `started ${formatTimestamp(subfinderResults.created_at)}`
    : null;

  const effectiveFooterMeta =
    activeTab === 'raw'
      ? `${formatCount(filteredRawLines.length)} ${filteredRawLines.length === 1 ? 'line' : 'lines'}`
      : footerMeta;

  return (
    <AppModal
      show={showSubfinderResultsModal}
      onHide={handleCloseSubfinderResultsModal}
      title="Subfinder results"
      lead={lead}
      badge={subfinderResults ? <StatusPill status={subfinderResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={effectiveFooterMeta}
      tabs={
        tabs.length > 1 ? (
          <Tabs
            tabs={tabs}
            active={activeTab}
            onChange={setActiveTab}
            pinnedLast="raw"
            ariaLabel="Subfinder result views"
          />
        ) : null
      }
    >
      <OlderRunNote run={subfinderResults} />
      {subfinderResults && (
        <div className="af-metric-grid mb-3">
          <div className="af-metric-cell">
            <div className="af-metric-val">
              <StatusPill status={subfinderResults.status} />
            </div>
            <div className="af-metric-label">Status</div>
          </div>
          <div className="af-metric-cell">
            <div className={`af-metric-val ${rows.length > 0 ? '' : 'is-zero'}`}>
              {formatCount(rows.length)}
            </div>
            <div className="af-metric-label">Subdomains</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">{formatDuration(subfinderResults.execution_time)}</div>
            <div className="af-metric-label">Duration</div>
          </div>
          <div className="af-metric-cell">
            <div className="af-metric-val">{formatTimestamp(subfinderResults.created_at)}</div>
            <div className="af-metric-label">Started</div>
          </div>
        </div>
      )}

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
          tableId="subfinder-results"
          noun={{ one: 'subdomain', many: 'subdomains' }}
          columns={columns}
          rows={rows}
          rowKey={(r) => r.id}
          filter={{ preset: 'simple', placeholder: 'Filter subdomains... (-term to exclude)' }}
          rowActions={standardRowActions({ copy: (r) => r.subdomain })}
          copyAccessor={(r) => r.subdomain}
          exportFilename="subfinder-subdomains"
          initialSort={{ key: 'subdomain', dir: 'asc' }}
          onFooterMetaChange={setFooterMeta}
          empty={{
            title: 'No subdomains yet',
            description: 'Run a Subfinder scan to enumerate subdomains passively.',
          }}
        />
      )}
    </AppModal>
  );
};
