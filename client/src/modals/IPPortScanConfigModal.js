import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button,
  Callout,
  ConfigureToolSheet,
  DataTable,
  MetricGrid,
  draftFromToolSettings,
} from '../components/ui';
import { formatCount } from '../utils/formatters';
import { countAddresses, rangeSourceNames } from '../utils/rangeSource';
import {
  useCompanyToolSettings,
  CompanyToolSettingsPane,
  CompanyToolReferencePane,
  CompanyToolStatusStrip,
} from './CompanyToolSettings';

const NUM_AT_START = /^\s*(\d+)/;

const declaredDefault = (meta) => {
  const m = NUM_AT_START.exec(String(meta?.placeholder || ''));
  return m ? Number(m[1]) : null;
};

const parseCidr = (cidr) => {
  const s = String(cidr || '').trim();
  const slash = s.lastIndexOf('/');
  if (slash === -1) return null;
  const host = s.slice(0, slash);
  const prefix = Number(s.slice(slash + 1));
  if (!Number.isInteger(prefix) || prefix < 0) return null;
  if (host.includes(':')) return { host, prefix, family: 6 };
  const octets = host.split('.');
  if (octets.length !== 4) return null;
  const nums = octets.map((o) => Number(o));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  if (prefix > 32) return null;
  return { host, prefix, family: 4, base: ((nums[0] * 256 + nums[1]) * 256 + nums[2]) * 256 + nums[3] };
};

const intToIPv4 = (n) => [
  Math.floor(n / 16777216) % 256,
  Math.floor(n / 65536) % 256,
  Math.floor(n / 256) % 256,
  n % 256,
].join('.');

const ENUMERATION_CAP = 65536;

const coverageOf = (cidr, perRangeLimit) => {
  const parsed = parseCidr(cidr);
  if (!parsed) {
    return { usable: 0, scanned: 0, skipped: 0, note: 'This is not a valid network range.' };
  }
  if (parsed.family === 6) {
    return {
      usable: 0,
      scanned: 0,
      skipped: 0,
      note: 'IPv6 ranges are not scanned.',
    };
  }
  const size = Math.pow(2, 32 - parsed.prefix);
  const capped = Math.min(size, ENUMERATION_CAP);
  const usable = Math.max(0, capped - 2);
  const scanned = perRangeLimit === null ? usable : Math.min(usable, perRangeLimit);
  const notes = [];
  if (usable === 0) {
    notes.push('This range is too small. The scan leaves out the first and last address.');
  }
  if (size > ENUMERATION_CAP) {
    notes.push(`Only the first ${ENUMERATION_CAP.toLocaleString()} addresses of a range this large can be scanned.`);
  }
  if (scanned < usable) {
    notes.push(`The first ${scanned.toLocaleString()} addresses are scanned and ${(usable - scanned).toLocaleString()} are left out. Raise the limit under Options to scan more.`);
  }
  return {
    start: parsed.base + 1,
    usable,
    scanned,
    skipped: usable - scanned,
    first: usable > 0 ? intToIPv4(parsed.base + 1) : null,
    lastScanned: scanned > 0 ? intToIPv4(parsed.base + scanned) : null,
    firstSkipped: usable > scanned ? intToIPv4(parsed.base + scanned + 1) : null,
    lastUsable: usable > 0 ? intToIPv4(parsed.base + usable) : null,
    note: notes.join(' '),
  };
};

function TargetsPane({ ctl, activeTarget, onTrimNetworkRanges, onClose }) {
  const [ranges, setRanges] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    if (!activeTarget?.id) return;
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`/api/consolidated-network-ranges/${activeTarget.id}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.json();
      setRanges(Array.isArray(body.network_ranges) ? body.network_ranges : []);
    } catch (err) {
      setError('Could not load the consolidated network ranges: ' + err.message);
      setRanges([]);
    } finally {
      setLoading(false);
    }
  }, [activeTarget?.id]);

  useEffect(() => {
    load();
  }, [load]);

  const limitMeta = ctl.options?.maxIpsPerRange;
  const typed = String(ctl.values?.maxIpsPerRange ?? '').trim();
  const fallback = declaredDefault(limitMeta);
  const perRangeLimit = typed !== '' && Number.isFinite(Number(typed)) ? Math.trunc(Number(typed)) : fallback;
  const usingDefault = typed === '';

  const rows = useMemo(
    () => ranges.map((r, idx) => ({ ...r, __key: `${r.cidr_block}-${idx}`, coverage: coverageOf(r.cidr_block, perRangeLimit) })),
    [ranges, perRangeLimit]
  );

  const totals = useMemo(() => {
    const addresses = (key) =>
      countAddresses(rows.filter((r) => r.coverage[key] > 0).map((r) => ({ first: r.coverage.start, count: r.coverage[key] })));
    return {
      usable: addresses('usable'),
      scanned: addresses('scanned'),
      dead: rows.filter((r) => r.coverage.usable === 0).length,
    };
  }, [rows]);

  const columns = useMemo(
    () => [
      {
        key: 'cidr_block',
        label: 'CIDR block',
        type: 'cidr',
        accessor: (r) => r.cidr_block,
        render: (r) => (
          <div>
            <span className="af-mono">{r.cidr_block}</span>
            {r.asn ? (
              <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
                AS{String(r.asn).replace(/^AS/i, '')}
              </div>
            ) : null}
          </div>
        ),
      },
      { key: 'source', label: 'Source', type: 'text', accessor: (r) => rangeSourceNames(r.source || r.scan_type) || '-' },
      { key: 'organization', label: 'Organization', type: 'text', accessor: (r) => r.organization || '-' },
      {
        key: 'probed',
        label: 'Scanned / total',
        type: 'count',
        accessor: (r) => r.coverage.scanned,
        render: (r) =>
          r.coverage.usable === 0 ? (
            <span className="af-a2-badge is-danger">0</span>
          ) : (
            <span className="af-tabular">
              <span style={{ color: r.coverage.skipped > 0 ? 'var(--warning-text)' : 'var(--text)' }}>
                {formatCount(r.coverage.scanned)}
              </span>
              <span style={{ color: 'var(--text-tertiary)' }}> / {formatCount(r.coverage.usable)}</span>
            </span>
          ),
      },
      {
        key: 'addresses',
        label: 'Addresses scanned',
        type: 'text',
        wrap: true,
        sortable: false,
        accessor: (r) => `${r.coverage.first || ''} ${r.coverage.lastScanned || ''} ${r.coverage.note || ''}`,
        render: (r) => (
          <div className="d-flex flex-column gap-1" style={{ fontSize: 'var(--font-size-12)' }}>
            {r.coverage.scanned > 0 && (
              <div className="af-mono">
                {r.coverage.first} - {r.coverage.lastScanned}
              </div>
            )}
            {r.coverage.skipped > 0 && (
              <div className="af-mono" style={{ color: 'var(--warning-text)' }}>
                Left out: {r.coverage.firstSkipped} - {r.coverage.lastUsable}
              </div>
            )}
            {r.coverage.note && (
              <div style={{ color: 'var(--text-secondary)' }}>{r.coverage.note}</div>
            )}
          </div>
        ),
      },
    ],
    []
  );

  return (
    <div className="d-flex flex-column gap-3">
      <CompanyToolStatusStrip ctl={ctl} />

      <div className="af-option-help">
        The scan first looks for hosts that answer on common ports, then checks each one for web
        servers. It does not use Nmap.
      </div>

      <Callout tone="warning" compact>
        Every range below is scanned. To leave one out, use <strong>Trim network ranges</strong>, then
        consolidate again. <strong>Addresses to check in each range</strong> under Options limits how many
        addresses of each range are scanned.
      </Callout>

      {rows.length > 0 && (
        <>
          <MetricGrid
            metrics={[
              { label: 'Ranges in scope', value: formatCount(rows.length) },
              { label: 'Addresses in total', value: formatCount(totals.usable) },
              { label: 'Addresses scanned', value: formatCount(totals.scanned) },
              { label: 'Left out', value: formatCount(totals.usable - totals.scanned) },
            ]}
          />

          <div className="af-option-note">
            Limit for each range:{' '}
            <strong style={{ color: 'var(--text)' }}>
              {perRangeLimit === null ? 'unknown' : formatCount(perRangeLimit)}
            </strong>
            {usingDefault
              ? ' (default)'
              : ' (set under Options)'}.
            {totals.dead > 0
              ? ` ${formatCount(totals.dead)} ${totals.dead === 1 ? 'range is' : 'ranges are'} not scanned at all.`
              : ''}
          </div>
        </>
      )}

      <DataTable
        tableId="ip-port-config-ranges"
        noun={{ one: 'network range', many: 'network ranges' }}
        rows={rows}
        columns={columns}
        rowKey={(r) => r.__key}
        columnCap={Infinity}
        columnsMenu={false}
        status={loading ? 'loading' : (error ? 'error' : 'ready')}
        error={error}
        onRetry={load}
        maxHeight="42vh"
        empty={{
          title: 'No consolidated network ranges yet',
          description: 'Run Amass Intel and Metabigor, then consolidate their results.',
        }}
      />

      <div className="d-flex gap-2">
        <Button tier="secondary" size="sm" icon="bi-arrow-clockwise" onClick={load} disabled={loading}>
          Reload ranges
        </Button>
        {onTrimNetworkRanges && (
          <Button
            tier="link"
            size="sm"
            icon="bi-scissors"
            onClick={() => {
              onClose?.();
              onTrimNetworkRanges();
            }}
          >
            Trim network ranges
          </Button>
        )}
      </div>
    </div>
  );
}

function IPPortScanConfigModal({ show, handleClose, activeTarget, onTrimNetworkRanges }) {
  const ctl = useCompanyToolSettings({ activeTarget, toolKey: 'ip_port_scan', show });
  const draft = useMemo(() => draftFromToolSettings(ctl), [ctl]);

  const tabs = useMemo(() => {
    const list = [
      {
        key: 'targets',
        kind: 'targets',
        label: 'Targets',
        render: () => (
          <TargetsPane
            ctl={ctl}
            activeTarget={activeTarget}
            onTrimNetworkRanges={onTrimNetworkRanges}
            onClose={handleClose}
          />
        ),
      },
    ];
    if (ctl.hasVocabulary) {
      list.push({
        key: 'options',
        kind: 'options',
        label: 'Options',
        count: ctl.configuredCount > 0 ? `${ctl.configuredCount} set` : undefined,
        render: () => <CompanyToolSettingsPane ctl={ctl} />,
      });
    }
    if (ctl.data) {
      list.push({
        key: 'what-runs',
        kind: 'what-runs',
        label: 'What runs',
        render: () => <CompanyToolReferencePane ctl={ctl} />,
      });
    }
    return list;
  }, [ctl, activeTarget, onTrimNetworkRanges, handleClose]);

  const leadParts = [activeTarget?.scope_target, 'Discover live web servers (on-prem)'].filter(Boolean);

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="xl"
      title="Configure IP/Port scan"
      lead={leadParts.join(' \u00b7 ')}
      tabs={tabs}
      draft={draft}
      showSave={Boolean(ctl.hasVocabulary)}
      showReset={Boolean(ctl.hasVocabulary)}
      metaText={
        ctl.hasVocabulary
          ? `${ctl.configuredCount} of ${ctl.optionCount} options set`
          : 'No settings'
      }
    />
  );
}

export default IPPortScanConfigModal;
