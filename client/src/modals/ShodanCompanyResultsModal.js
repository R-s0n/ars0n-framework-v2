import React, { useMemo, useState } from 'react';
import {
  AppModal,
  DataTable,
  EmptyState,
  RunErrorNote,
  RunHistorySheet,
  OlderRunNote,
  StatusPill,
  standardRowActions,
} from '../components/ui';
import {
  isStrongShodanReason,
  shodanHowLabel,
  shodanMatchedText,
  shodanReasonRank,
} from '../data/investigateWords';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';

function pickPrimaryReason(entries) {
  if (!Array.isArray(entries) || entries.length === 0) return null;
  const sorted = [...entries].sort((a, b) => shodanReasonRank(a?.how) - shodanReasonRank(b?.how));
  return sorted[0];
}

export const ShodanCompanyResultsModal = ({ show, handleClose, scan }) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!scan?.result) return [];
    try {
      const parsed = JSON.parse(scan.result);
      const domains = Array.isArray(parsed?.domains) ? parsed.domains : [];
      const foundMap = {};
      if (parsed?.found && typeof parsed.found === 'object') {
        for (const [k, v] of Object.entries(parsed.found)) {
          foundMap[String(k).toLowerCase()] = Array.isArray(v) ? v : [];
        }
      }
      return domains.map((domain, idx) => {
        const key = String(domain || '').toLowerCase();
        const reasons = foundMap[key] || [];
        const primary = pickPrimaryReason(reasons);
        const how = primary?.how || '';
        const howLabel = how ? shodanHowLabel(how) : '';
        const matchedText = primary ? shodanMatchedText(how, primary.matched) : '';
        return {
          id: `${domain}-${idx}`,
          domain,
          how,
          howLabel,
          howRank: how ? shodanReasonRank(how) : 99,
          strong: isStrongShodanReason(how),
          matchedText,
          extraReasons: reasons.length > 1 ? reasons.slice(1) : [],
        };
      });
    } catch {
      return [];
    }
  }, [scan]);

  const columns = useMemo(
    () => [
      {
        key: 'domain',
        label: 'Domain',
        type: 'host',
        searchValue: (r) => `${r.domain} ${r.howLabel} ${r.matchedText}`,
      },
      {
        key: 'how',
        label: 'How Shodan found it',
        accessor: (r) => r.howRank,
        render: (r) => {
          if (!r.howLabel) return <span className="af-cell-muted">-</span>;
          return (
            <span className={r.strong ? 'af-shodan-how-strong' : 'af-shodan-how-weak'}>
              {r.howLabel}
            </span>
          );
        },
      },
      {
        key: 'matched',
        label: 'What it matched',
        accessor: (r) => r.matchedText,
        render: (r) => {
          if (!r.matchedText || r.matchedText === '-') {
            return <span className="af-cell-muted">-</span>;
          }
          return <span className="af-shodan-matched">{r.matchedText}</span>;
        },
      },
    ],
    []
  );

  const leadParts = [];
  if (scan?.company_name) leadParts.push(scan.company_name);
  if (scan?.created_at) leadParts.push(`started ${formatTimestamp(scan.created_at)}`);

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="Shodan CLI / API results"
      lead={leadParts.join(' \u00b7 ') || null}
      badge={scan ? <StatusPill status={scan.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={scan ? footerMeta : null}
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

          <RunErrorNote run={scan} />

          <DataTable
            tableId="shodan-company-domains"
            noun={{ one: 'domain', many: 'domains' }}
            columns={columns}
            rows={rows}
            rowKey={(r) => r.id}
            filter={{ preset: 'simple', placeholder: 'Filter domains or match reason... (-term to exclude)' }}
            rowActions={standardRowActions({ copy: (r) => r.domain })}
            copyAccessor={(r) => r.domain}
            exportFilename="shodan-company-domains"
            initialSort={{ key: 'how', dir: 'asc' }}
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No domains yet',
              description: 'Run Shodan CLI / API to discover domains for this company.',
            }}
          />
        </>
      ) : (
        <EmptyState
          title="No domains yet"
          description="Run Shodan CLI / API to populate results."
        />
      )}
    </AppModal>
  );
};

export const ShodanCompanyHistoryModal = ({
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
      title="Shodan CLI / API history"
      lead={`${targetPrefix}Root domains (API sources) \u00b7 select a run to see it`}
      runs={scans}
      foundLabel="Domains"
      foundValue={(scan) => {
        if (!scan?.result) return 0;
        try {
          return JSON.parse(scan.result)?.domains?.length || 0;
        } catch {
          return 0;
        }
      }}
      tableId="shodan-company-history"
      emptyTitle="No Shodan CLI / API runs yet"
      emptyDescription="Run a Shodan CLI / API scan to see run history here."
    />
  );
};
